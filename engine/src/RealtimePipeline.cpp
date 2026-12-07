#include "RealtimePipeline.hpp"
#include "HashUtil.hpp"
#include "hardening/SecurityHardening.hpp"
#include "docmedia/DocMediaTypes.hpp"
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <ctime>
#include <algorithm>

namespace kestrel {

static std::string currentIsoTimestamp() {
    auto now = std::chrono::system_clock::now();
    std::time_t t = std::chrono::system_clock::to_time_t(now);
    std::tm tmBuf{};
    ::localtime_r(&t, &tmBuf);
    char buf[32];
    std::strftime(buf, sizeof(buf), "%H:%M:%S", &tmBuf);
    return std::string(buf);
}

RealtimePipeline::RealtimePipeline(ScanEngine& scanEngine, QuarantineManager& quarantineMgr, const std::string& auditLogPath)
    : scanEngine_(scanEngine), quarantineMgr_(quarantineMgr), auditLogPath_(auditLogPath) {
    selfProtectedPaths_ = {
        "/var/lib/kestrel", "/var/log/kestrel", "/etc/kestrel", "/usr/lib/kestrel",
        "/tmp/kestrel_test_vault", "/tmp/kestrel_events.log"
    };
}

RealtimePipeline::~RealtimePipeline() {
    stop();
}

void RealtimePipeline::start(int workerCount) {
    if (running_) return;
    workerCount_ = std::max(1, std::min(workerCount, 8));
    running_ = true;
    for (int i = 0; i < workerCount_; ++i) {
        workers_.emplace_back(&RealtimePipeline::workerLoop, this);
    }
    schedulerThread_ = std::thread(&RealtimePipeline::schedulerLoop, this);
}

void RealtimePipeline::stop() {
    if (!running_) return;
    running_ = false;
    queueCv_.notify_all();
    for (auto& t : workers_) {
        if (t.joinable()) t.join();
    }
    workers_.clear();
    if (schedulerThread_.joinable()) schedulerThread_.join();
}

void RealtimePipeline::logAudit(const std::string& level, const std::string& msg, const std::string& detailsJson) {
    if (auditLogPath_.empty()) return;
    hardening::AuditLog::logEvent(auditLogPath_, level, msg, detailsJson);
}

std::string RealtimePipeline::getProtectionState() {
    if (!protectionEnabled_) return "OFF";
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        if (pauseUntil_ != std::chrono::steady_clock::time_point{}) {
            if (std::chrono::steady_clock::now() < pauseUntil_) {
                return "PAUSED";
            }
            pauseUntil_ = {};
            logAudit("INFO", "Protection pause expired automatically", "{}");
        }
    }
    if (watchDegraded_ || droppedCount_ > 0 || circuitBreakerTripped_) {
        return "DEGRADED";
    }
    return "ON";
}

void RealtimePipeline::pauseForMinutes(int minutes, const std::string& who) {
    {
        std::lock_guard<std::mutex> lock(stateMutex_);
        pauseUntil_ = std::chrono::steady_clock::now() + std::chrono::minutes(std::max(1, minutes));
    }
    logAudit("WARN", "Protection paused", "{\"by\":\"" + docmedia::json_escape(who) + "\",\"minutes\":" + std::to_string(minutes) + "}");
    pushBehaviorAlert("system_alert", "", "Protection paused for " + std::to_string(minutes) + " min by " + who);
}

void RealtimePipeline::setProtectionEnabled(bool enabled, const std::string& who) {
    protectionEnabled_ = enabled;
    if (enabled) {
        std::lock_guard<std::mutex> lock(stateMutex_);
        pauseUntil_ = {};
    }
    logAudit(enabled ? "INFO" : "WARN",
             enabled ? "Protection enabled" : "Protection disabled permanently",
             "{\"by\":\"" + docmedia::json_escape(who) + "\"}");
}

void RealtimePipeline::setWatchDegraded(bool degraded, size_t watched, size_t total) {
    watchDegraded_ = degraded;
    watchedFolders_ = watched;
    totalTargetFolders_ = total;
}

void RealtimePipeline::setWorkerCount(int n) {
    workerCount_ = std::max(1, std::min(n, 8));
}

void RealtimePipeline::setResponseMode(const std::string& mode) {
    std::lock_guard<std::mutex> lock(stateMutex_);
    responseMode_ = mode;
}

std::string RealtimePipeline::getResponseMode() const {
    return responseMode_;
}

void RealtimePipeline::setDpkgLockPaths(const std::vector<std::string>& paths) {
    std::lock_guard<std::mutex> lock(stateMutex_);
    dpkgLockPaths_ = paths;
}

void RealtimePipeline::setSelfProtectedPaths(const std::vector<std::string>& paths) {
    std::lock_guard<std::mutex> lock(stateMutex_);
    selfProtectedPaths_ = paths;
}

void RealtimePipeline::resetCircuitBreaker(const std::string& who) {
    std::lock_guard<std::mutex> lock(cbMutex_);
    circuitBreakerTripped_ = false;
    recentQuarantines_.clear();
    logAudit("INFO", "Circuit breaker reset", "{\"by\":\"" + docmedia::json_escape(who) + "\"}");
    pushBehaviorAlert("system_alert", "", "Quarantine circuit breaker reset by " + who);
}

bool RealtimePipeline::isSelfPath(const std::string& path) const {
    if (path.find("Kestrel_Results") != std::string::npos) return true;
    for (const auto& sp : selfProtectedPaths_) {
        if (!sp.empty() && path.rfind(sp, 0) == 0) return true;
    }
    return false;
}

bool RealtimePipeline::isPartialDownload(const std::string& path) const {
    for (const char* ext : {".part", ".crdownload", ".tmp", ".download"}) {
        std::string s(ext);
        if (path.size() >= s.size() && path.compare(path.size() - s.size(), s.size(), s) == 0) {
            return true;
        }
    }
    return false;
}

bool RealtimePipeline::isPackageManagerLocked() const {
    for (const auto& lp : dpkgLockPaths_) {
        struct stat st{};
        if (::stat(lp.c_str(), &st) == 0) {
            int fd = ::open(lp.c_str(), O_RDONLY);
            if (fd >= 0) {
                struct flock fl{};
                fl.l_type = F_WRLCK;
                fl.l_whence = SEEK_SET;
                fl.l_start = 0;
                fl.l_len = 0;
                bool locked = (::fcntl(fd, F_GETLK, &fl) == 0 && fl.l_type != F_UNLCK);
                ::close(fd);
                if (locked) return true;
            }
            // Also honor synthetic lock files in tests if KESTREL_TEST_BUILD
#ifdef KESTREL_TEST_BUILD
            if (lp.find("/tmp/") == 0) return true;
#endif
        }
    }
    return false;
}

bool RealtimePipeline::isSystemPath(const std::string& path) const {
    for (const char* pfx : {"/usr/", "/bin/", "/sbin/", "/lib", "/etc/", "/boot/", "/opt/"}) {
        if (path.rfind(pfx, 0) == 0) return true;
    }
    return false;
}

int RealtimePipeline::computePriority(const std::string& path) const {
    struct stat st{};
    if (::lstat(path.c_str(), &st) == 0 && (st.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0) {
        return 3;
    }
    for (const char* ext : {".sh", ".py", ".pl", ".elf", ".bin", ".exe", ".dll", ".php", ".jsp"}) {
        std::string s(ext);
        if (path.size() >= s.size() && path.compare(path.size() - s.size(), s.size(), s) == 0) {
            return 3;
        }
    }
    if (path.find("/Downloads/") != std::string::npos || path.rfind("/tmp/", 0) == 0 ||
        path.rfind("/var/tmp/", 0) == 0 || path.rfind("/dev/shm/", 0) == 0) {
        return 2;
    }
    return 1;
}

void RealtimePipeline::enqueueFileEvent(const FileEvent& ev) {
    if (getProtectionState() == "OFF" || getProtectionState() == "PAUSED") return;
    if (ev.path.empty() || isSelfPath(ev.path) || isPartialDownload(ev.path)) return;

    if (isSystemPath(ev.path) && isPackageManagerLocked()) {
        std::lock_guard<std::mutex> lock(stateMutex_);
        deferredPkgPaths_.push_back(ev.path);
        return;
    }

    int prio = computePriority(ev.path);
    auto ready = std::chrono::steady_clock::now() + std::chrono::milliseconds(debounceMs_);

    bool dropped = false;
    std::string droppedPath;
    {
        std::lock_guard<std::mutex> lock(queueMutex_);
        auto it = pendingMap_.find(ev.path);
        if (it != pendingMap_.end()) {
            it->second.eventType = ev.eventType;
            it->second.priority = std::max(it->second.priority, prio);
            it->second.readyAt = ready;
        } else {
            if (pendingMap_.size() >= maxQueueSize_) {
                // Drop lowest-priority oldest item
                auto victim = pendingMap_.end();
                for (auto cur = pendingMap_.begin(); cur != pendingMap_.end(); ++cur) {
                    if (victim == pendingMap_.end() ||
                        cur->second.priority < victim->second.priority ||
                        (cur->second.priority == victim->second.priority && cur->second.seq < victim->second.seq)) {
                        victim = cur;
                    }
                }
                if (victim != pendingMap_.end()) {
                    droppedPath = victim->first;
                    pendingMap_.erase(victim);
                    droppedCount_++;
                    dropped = true;
                }
            }
            pendingMap_[ev.path] = QueuedScanItem{ev.path, ev.eventType, prio, 0, ready, nextSeq_++};
        }
    }
    if (dropped) {
        pushBehaviorAlert("system_alert", droppedPath, "Scan queue full (" + std::to_string(maxQueueSize_) + "); dropped low-priority item");
    }
    queueCv_.notify_one();
}

void RealtimePipeline::pushBehaviorAlert(const std::string& alertType, const std::string& path, const std::string& details) {
    LiveEvent ev;
    ev.timestamp = currentIsoTimestamp();
    ev.eventType = alertType;
    ev.path = path;
    ev.verdict = "Check";
    ev.score = 60;
    ev.action = "alerted";
    ev.details = details;
    recordLiveEvent(ev);
}

void RealtimePipeline::recordLiveEvent(const LiveEvent& ev) {
    {
        std::lock_guard<std::mutex> lock(eventsMutex_);
        recentEvents_.push_front(ev);
        if (recentEvents_.size() > 5000) recentEvents_.pop_back();
    }
    {
        std::lock_guard<std::mutex> lock(statsMutex_);
        eventTimes_.push_back(std::chrono::steady_clock::now());
        if (ev.verdict == "MALICIOUS" || ev.verdict == "Checkmate" || ev.verdict == "SUSPICIOUS" || ev.verdict == "Check") {
            lastDetection_ = ev.timestamp + " " + ev.path + " (" + ev.verdict + ")";
        }
    }
    if (liveCb_) liveCb_(ev);
}

std::string RealtimePipeline::applyResponsePolicy(const ScanResult& res, const std::string& eventType) {
    (void)eventType;
    if (res.verdict == ThreatVerdict::CLEAN || res.verdict == ThreatVerdict::SKIPPED || res.verdict == ThreatVerdict::LOW_RISK || res.verdict == ThreatVerdict::NOTED) {
        return "none";
    }
    if (res.verdict == ThreatVerdict::SUSPICIOUS) {
        return "alerted";
    }
    if (res.verdict != ThreatVerdict::MALICIOUS) {
        return "alerted";
    }

    std::string rmode = getResponseMode();
    if (rmode != "Automatic" || circuitBreakerTripped_) {
        return "alerted";
    }

    // Never auto-quarantine package-owned files, system-modified files, or files under system paths
    if (res.provenance == "SYSTEM_VERIFIED" || res.provenance == "SYSTEM_MODIFIED" ||
        res.provenance == "SYSTEM_DIVERTED" || res.provenance == "SYSTEM_UNVERIFIABLE" ||
        isSystemPath(res.filePath) || isSelfPath(res.filePath)) {
        logAudit("WARN", "System/package MALICIOUS file not auto-quarantined",
                 "{\"path\":\"" + docmedia::json_escape(res.filePath) + "\",\"provenance\":\"" + res.provenance + "\"}");
        return "alerted";
    }

    // Re-stat, refuse symlinks, and re-hash before acting
    struct stat lst{};
    if (::lstat(res.filePath.c_str(), &lst) != 0 || S_ISLNK(lst.st_mode) || !S_ISREG(lst.st_mode)) {
        return "refused_symlink_or_missing";
    }
    auto rehash = HashUtil::computeAllHashes(res.filePath);
    if (rehash.sha256.empty() || rehash.sha256 != res.sha256) {
        return "refused_toctou";
    }

    // Circuit breaker check (>20 quarantines in 60s)
    {
        std::lock_guard<std::mutex> lock(cbMutex_);
        auto now = std::chrono::steady_clock::now();
        while (!recentQuarantines_.empty() &&
               std::chrono::duration_cast<std::chrono::seconds>(now - recentQuarantines_.front()).count() >= 60) {
            recentQuarantines_.pop_front();
        }
        if (recentQuarantines_.size() >= 20) {
            circuitBreakerTripped_ = true;
            responseMode_ = "Notify only";
            logAudit("ALERT", "Quarantine circuit breaker tripped (>20 in 60s)", "{}");
            pushBehaviorAlert("system_alert", res.filePath, "Circuit breaker tripped: possible rule problem; switched to Notify only");
            return "alerted";
        }
    }

    std::string qid;
    ProcessAttribution procAttr = ProcessAttributor::findAttributionForFile(res.filePath);
    if (quarantineMgr_.quarantineFile(res.filePath, res, procAttr, qid)) {
        {
            std::lock_guard<std::mutex> lock(cbMutex_);
            recentQuarantines_.push_back(std::chrono::steady_clock::now());
        }
        logAudit("INFO", "Auto-quarantined malicious file",
                 "{\"path\":\"" + docmedia::json_escape(res.filePath) + "\",\"qid\":\"" + qid + "\"}");
        return "quarantined";
    }
    return "alerted";
}

void RealtimePipeline::workerLoop() {
    while (running_) {
        QueuedScanItem item;
        {
            std::unique_lock<std::mutex> lock(queueMutex_);
            auto now = std::chrono::steady_clock::now();
            auto best = pendingMap_.end();
            for (auto it = pendingMap_.begin(); it != pendingMap_.end(); ++it) {
                if (it->second.readyAt <= now) {
                    if (best == pendingMap_.end() ||
                        it->second.priority > best->second.priority ||
                        (it->second.priority == best->second.priority && it->second.seq < best->second.seq)) {
                        best = it;
                    }
                }
            }
            if (best == pendingMap_.end()) {
                queueCv_.wait_for(lock, std::chrono::milliseconds(100));
                continue;
            }
            item = std::move(best->second);
            pendingMap_.erase(best);
        }

        if (isThrottled()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(250));
        }

        activeWorkers_++;
        auto t0 = std::chrono::steady_clock::now();
        ScanResult res = scanEngine_.scanFile(item.path);
        double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
        activeWorkers_--;

        {
            std::lock_guard<std::mutex> lock(statsMutex_);
            totalScanMs_ += ms;
            totalScans_++;
        }

        int limitMs = (item.retries > 0 ? ondemandTimeoutSec_ : realtimeTimeoutSec_) * 1000;
        std::string action = "none";
        if (ms > limitMs && res.verdict == ThreatVerdict::CLEAN) {
            res.verdict = ThreatVerdict::UNSCANNED;
            res.details = "UNSCANNED (timeout after " + std::to_string(static_cast<int>(ms)) + " ms)";
            action = "timeout_retry";
            if (item.retries < 3) {
                std::lock_guard<std::mutex> lock(queueMutex_);
                item.retries++;
                item.priority = 1;
                item.readyAt = std::chrono::steady_clock::now() + std::chrono::seconds(2 * item.retries);
                pendingMap_[item.path] = item;
            }
        } else {
            action = applyResponsePolicy(res, item.eventType);
        }

        LiveEvent lev;
        lev.timestamp = currentIsoTimestamp();
        lev.eventType = item.eventType;
        lev.path = res.filePath;
        lev.verdict = verdictToString(res.verdict);
        lev.score = res.score;
        lev.action = action;
        lev.latencyMs = ms;
        lev.provenance = res.provenance;
        lev.details = res.details;
        recordLiveEvent(lev);
    }
}

void RealtimePipeline::schedulerLoop() {
    while (running_) {
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
        if (!running_) break;

        // Check if package manager lock was released -> provenance verify deferred paths
        if (!isPackageManagerLocked()) {
            std::vector<std::string> toVerify;
            {
                std::lock_guard<std::mutex> lock(stateMutex_);
                toVerify.swap(deferredPkgPaths_);
            }
            for (const auto& p : toVerify) {
                struct stat st{};
                if (::lstat(p.c_str(), &st) == 0 && S_ISREG(st.st_mode)) {
                    auto h = HashUtil::computeAllHashes(p);
                    auto prov = scanEngine_.getProvenanceResolver().resolve(p, h.md5, st.st_uid, st.st_mode);
                    if (prov.classification == ProvenanceClass::SYSTEM_MODIFIED) {
                        pushBehaviorAlert("system_alert", p, "Post-dpkg provenance check: system file differs from package");
                    }
                }
            }
        }
    }
}

bool RealtimePipeline::isThrottled() {
    // Check battery power
    for (const char* bat : {"/sys/class/power_supply/BAT0/status", "/sys/class/power_supply/BAT1/status"}) {
        std::ifstream bf(bat);
        std::string st;
        if (bf.is_open() && std::getline(bf, st)) {
            if (st.find("Discharging") != std::string::npos) return true;
        }
    }
    // Check load average > 80% of CPU count
    double loads[1] = {0.0};
    if (::getloadavg(loads, 1) == 1) {
        long cpus = ::sysconf(_SC_NPROCESSORS_ONLN);
        if (cpus > 0 && loads[0] > 0.8 * static_cast<double>(cpus)) {
            return true;
        }
    }
    return false;
}

size_t RealtimePipeline::getQueueDepth() {
    std::lock_guard<std::mutex> lock(queueMutex_);
    return pendingMap_.size();
}

double RealtimePipeline::getAvgScanMs() const {
    return totalScans_ > 0 ? (totalScanMs_ / static_cast<double>(totalScans_)) : 0.0;
}

double RealtimePipeline::getEventsPerMinute() {
    std::lock_guard<std::mutex> lock(statsMutex_);
    auto now = std::chrono::steady_clock::now();
    while (!eventTimes_.empty() &&
           std::chrono::duration_cast<std::chrono::seconds>(now - eventTimes_.front()).count() > 60) {
        eventTimes_.pop_front();
    }
    return static_cast<double>(eventTimes_.size());
}

std::string RealtimePipeline::getLastDetectionText() const {
    return lastDetection_;
}

std::vector<LiveEvent> RealtimePipeline::getRecentEvents(size_t maxCount) {
    std::lock_guard<std::mutex> lock(eventsMutex_);
    std::vector<LiveEvent> out;
    size_t n = std::min(maxCount, recentEvents_.size());
    for (size_t i = 0; i < n; ++i) out.push_back(recentEvents_[i]);
    return out;
}

} // namespace kestrel
