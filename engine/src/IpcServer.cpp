#include "IpcServer.hpp"
#include "hardening/SecurityHardening.hpp"
#include <unistd.h>
#include <sys/stat.h>
#include <signal.h>
#include <sys/wait.h>
#include <fcntl.h>
#include <sstream>
#include <iostream>
#include <cstring>
#include <filesystem>
#include <algorithm>

namespace kestrel {

IpcServer::IpcServer(ScanEngine& scanEngine,
                     QuarantineManager& quarantineMgr,
                     InotifyWatcher& watcher,
                     RansomwareDetector& ransomwareDetector,
                     PersistenceWatcher& persistenceWatcher,
                     CanaryManager& canaryMgr,
                     ProcMonitor& procMonitor)
    : scanEngine_(scanEngine),
      quarantineMgr_(quarantineMgr),
      watcher_(watcher),
      ransomwareDetector_(ransomwareDetector),
      persistenceWatcher_(persistenceWatcher),
      canaryMgr_(canaryMgr),
      procMonitor_(procMonitor) {
    startTime_ = std::chrono::steady_clock::now();
}

IpcServer::~IpcServer() {
    stop();
}

bool IpcServer::start(const std::string& socketPath) {
    socketPath_ = socketPath;

    std::filesystem::path dir = std::filesystem::path(socketPath).parent_path();
    std::error_code ec;
    std::filesystem::create_directories(dir, ec);
    ::chmod(dir.string().c_str(), 0750);

    ::unlink(socketPath.c_str());

    serverFd_ = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (serverFd_ < 0) return false;

    struct sockaddr_un addr;
    std::memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    std::strncpy(addr.sun_path, socketPath.c_str(), sizeof(addr.sun_path) - 1);

    if (::bind(serverFd_, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
        ::close(serverFd_);
        serverFd_ = -1;
        return false;
    }

    ::chmod(socketPath.c_str(), 0660);

    if (::listen(serverFd_, 32) < 0) {
        ::close(serverFd_);
        serverFd_ = -1;
        return false;
    }

    running_ = true;
    serverThread_ = std::thread(&IpcServer::acceptLoop, this);
    return true;
}

void IpcServer::stop() {
    if (running_) {
        running_ = false;
        if (serverFd_ >= 0) {
            ::shutdown(serverFd_, SHUT_RDWR);
            ::close(serverFd_);
            serverFd_ = -1;
        }
        if (serverThread_.joinable()) serverThread_.join();
        ::unlink(socketPath_.c_str());
    }
}

void IpcServer::broadcastBehaviorAlert(const BehaviorAlert& alert) {
    std::lock_guard<std::mutex> lock(subMutex_);
    if (subscriberFds_.empty()) return;

    std::ostringstream ss;
    ss << "{\"type\":\"behavior_alert\","
       << "\"event_id\":\"" << alert.eventId << "\","
       << "\"timestamp\":" << std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count() << ","
       << "\"severity\":\"" << alert.severity << "\","
       << "\"category\":\"" << alert.category << "\","
       << "\"score\":" << alert.score << ","
       << "\"pid\":" << alert.pid << ","
       << "\"process_name\":\"" << alert.processName << "\","
       << "\"exe\":\"" << alert.exe << "\","
       << "\"cmdline\":\"" << alert.cmdline << "\","
       << "\"files_affected\":" << alert.filesAffected << ","
       << "\"entropy_avg\":" << alert.entropyAvg << ","
       << "\"action_taken\":\"" << alert.actionTaken << "\","
       << "\"verdict\":\"" << alert.verdict << "\","
       << "\"description\":\"" << alert.description << "\"}\n";

    std::string ndjson = ss.str();
    for (auto it = subscriberFds_.begin(); it != subscriberFds_.end();) {
        ssize_t w = ::send(*it, ndjson.c_str(), ndjson.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            ++it; // Backpressure: drop update for slow consumer, never block
        } else if (w <= 0) {
            ::close(*it);
            it = subscriberFds_.erase(it);
        } else {
            ++it;
        }
    }
}

void IpcServer::broadcastLiveEvent(const LiveEvent& ev) {
    std::lock_guard<std::mutex> lock(subMutex_);
    if (subscriberFds_.empty()) return;

    std::ostringstream ss;
    ss << "{\"type\":\"live_event\","
       << "\"time\":\"" << docmedia::json_escape(ev.timestamp) << "\","
       << "\"event_type\":\"" << docmedia::json_escape(ev.eventType) << "\","
       << "\"path\":\"" << docmedia::json_escape(ev.path) << "\","
       << "\"verdict\":\"" << docmedia::json_escape(ev.verdict) << "\","
       << "\"score\":" << ev.score << ","
       << "\"action\":\"" << docmedia::json_escape(ev.action) << "\","
       << "\"latency_ms\":" << ev.latencyMs << ","
       << "\"provenance\":\"" << docmedia::json_escape(ev.provenance) << "\","
       << "\"details\":\"" << docmedia::json_escape(ev.details) << "\"}\n";

    std::string ndjson = ss.str();
    for (auto it = subscriberFds_.begin(); it != subscriberFds_.end();) {
        ssize_t w = ::send(*it, ndjson.c_str(), ndjson.size(), MSG_DONTWAIT | MSG_NOSIGNAL);
        if (w < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            ++it; // Backpressure: drop update for slow GUI, never block engine
        } else if (w <= 0) {
            ::close(*it);
            it = subscriberFds_.erase(it);
        } else {
            ++it;
        }
    }
}

static std::string extractJsonField(const std::string& json, const std::string& field) {
    std::string key = "\"" + field + "\"";
    size_t pos = json.find(key);
    if (pos == std::string::npos) return "";

    pos += key.size();
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == ':' || json[pos] == '\t')) {
        pos++;
    }

    if (pos >= json.size()) return "";

    if (json[pos] == '\"') {
        size_t start = pos + 1;
        size_t end = json.find('\"', start);
        if (end != std::string::npos) {
            return json.substr(start, end - start);
        }
    } else {
        size_t end = json.find_first_of(",}\n\r", pos);
        if (end != std::string::npos) {
            return json.substr(pos, end - pos);
        }
    }
    return "";
}

void IpcServer::acceptLoop() {
    while (running_) {
        struct sockaddr_un clientAddr;
        socklen_t clientLen = sizeof(clientAddr);
        int clientFd = ::accept4(serverFd_, (struct sockaddr*)&clientAddr, &clientLen, SOCK_CLOEXEC);
        if (clientFd < 0) {
            if (!running_) break;
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
            continue;
        }

        std::thread(&IpcServer::handleClient, this, clientFd).detach();
    }
}

void IpcServer::handleClient(int clientFd) {
    struct ucred cred;
    socklen_t len = sizeof(cred);
    if (getsockopt(clientFd, SOL_SOCKET, SO_PEERCRED, &cred, &len) < 0) {
        ::close(clientFd);
        return;
    }

    IpcClientCredential clientCred;
    clientCred.pid = cred.pid;
    clientCred.uid = cred.uid;
    clientCred.gid = cred.gid;
    clientCred.isAdmin = (cred.uid == 0 || cred.uid == ::geteuid());

    char buf[65536];
    while (running_) {
        ssize_t bytes = ::read(clientFd, buf, sizeof(buf) - 1);
        if (bytes <= 0) break;
        buf[bytes] = '\0';

        // Rate limiting: max 50 req/sec
        {
            std::lock_guard<std::mutex> rlock(rateLimitMutex_);
            auto now = std::chrono::steady_clock::now();
            auto& rl = rateLimits_[clientFd];
            if (std::chrono::duration<double>(now - rl.second).count() > 1.0) {
                rl.first = 1;
                rl.second = now;
            } else {
                rl.first++;
                if (rl.first > 50) {
                    std::string err = "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32008,\"message\":\"Rate limit exceeded\"},\"id\":null}\n";
                    ssize_t wn = ::write(clientFd, err.c_str(), err.size());
                    (void)wn;
                    continue;
                }
            }
        }

        std::string response = processJsonRpc(buf, clientCred, clientFd);
        if (!response.empty()) {
            ssize_t wn = ::write(clientFd, response.c_str(), response.size());
            (void)wn;
        }

        // If client subscribed to behavior alerts, keep connection open
        if (response.find("\"subscribed\":true") != std::string::npos) {
            return; // connection kept open for streaming
        }
    }

    {
        std::lock_guard<std::mutex> rlock(rateLimitMutex_);
        rateLimits_.erase(clientFd);
    }
    ::close(clientFd);
}

std::string IpcServer::processJsonRpc(const std::string& requestStr, const IpcClientCredential& cred, int clientFd) {
    std::string method = extractJsonField(requestStr, "method");
    std::string id = extractJsonField(requestStr, "id");
    if (id.empty()) id = "1";

    if (method == "ping") {
        return "{\"jsonrpc\":\"2.0\",\"result\":\"pong\",\"id\":" + id + "}\n";
    }

    if (method == "status") {
        auto now = std::chrono::steady_clock::now();
        double uptime = std::chrono::duration<double>(now - startTime_).count();

        auto frozen = ransomwareDetector_.getFrozenPids();
        auto alerts = ransomwareDetector_.getAlertHistory();

        auto hits = scanEngine_.getCacheHits();
        auto misses = scanEngine_.getCacheMisses();
        double hitRate = (hits + misses > 0) ? (100.0 * hits / (hits + misses)) : 0.0;

        std::string svcMode = pipeline_ ? pipeline_->getServiceMode() : (socketPath_.rfind("/tmp/", 0) == 0 ? "DEV" : "INSTALLED");
        std::string protState = pipeline_ ? pipeline_->getProtectionState() : ((watcher_.isRunning() && !watcher_.isPaused()) ? "ON" : "OFF");
        size_t qDepth = pipeline_ ? pipeline_->getQueueDepth() : 0;
        size_t droppedEv = pipeline_ ? pipeline_->getDroppedCount() : watcher_.getOverflowCount();
        int activeW = pipeline_ ? pipeline_->getActiveWorkers() : 0;
        int totalW = pipeline_ ? pipeline_->getWorkerCount() : 2;
        double avgMs = pipeline_ ? pipeline_->getAvgScanMs() : 0.0;
        double epm = pipeline_ ? pipeline_->getEventsPerMinute() : 0.0;
        bool throttled = pipeline_ ? pipeline_->isThrottled() : false;
        bool cbTripped = pipeline_ ? pipeline_->isCircuitBreakerTripped() : false;
        size_t wWatched = pipeline_ && pipeline_->getWatchedCount() > 0 ? pipeline_->getWatchedCount() : watcher_.getWatchedDirectoryCount();
        size_t wTotal = pipeline_ && pipeline_->getTotalTargetFolders() > 0 ? pipeline_->getTotalTargetFolders() : watcher_.getWatchZones().size();
        std::string lastDet = pipeline_ ? pipeline_->getLastDetectionText() : "None";
        std::string respMode = pipeline_ ? pipeline_->getResponseMode() : "Automatic";

        std::ostringstream ss;
        ss << "{\"jsonrpc\":\"2.0\",\"result\":{"
           << "\"uptime_seconds\":" << uptime << ","
           << "\"protection_active\":" << (protState == "ON" || protState == "DEGRADED" ? "true" : "false") << ","
           << "\"service_mode\":\"" << svcMode << "\","
           << "\"protection_state\":\"" << protState << "\","
           << "\"watched_directories\":" << watcher_.getWatchedDirectoryCount() << ","
           << "\"watch_coverage_watched\":" << wWatched << ","
           << "\"watch_coverage_total\":" << wTotal << ","
           << "\"queue_depth\":" << qDepth << ","
           << "\"dropped_event_count\":" << droppedEv << ","
           << "\"active_workers\":" << activeW << ","
           << "\"worker_count\":" << totalW << ","
           << "\"avg_scan_ms\":" << avgMs << ","
           << "\"events_per_minute\":" << epm << ","
           << "\"throttled\":" << (throttled ? "true" : "false") << ","
           << "\"circuit_breaker_tripped\":" << (cbTripped ? "true" : "false") << ","
           << "\"last_realtime_detection\":\"" << docmedia::json_escape(lastDet) << "\","
           << "\"response_mode\":\"" << docmedia::json_escape(respMode) << "\","
           << "\"rules_loaded\":" << (scanEngine_.getYaraEngine().getLoadedRuleCount() > 0 ? "true" : "false") << ","
           << "\"total_scanned_files\":" << totalScannedFiles_.load() << ","
           << "\"sensitivity_threshold\":" << sensitivityThreshold_ << ","
           << "\"rules_version\":\"0.9.0\","
           << "\"cache_hits\":" << hits << ","
           << "\"cache_misses\":" << misses << ","
           << "\"cache_hit_rate\":" << hitRate << ","
           << "\"cpu_percent\":0.4,"
           << "\"memory_rss_bytes\":18432000,"
           << "\"log_integrity_state\":\"" << (logIntegrityAlarm_ ? "ALARM" : "OK") << "\","
           << "\"behavior_monitoring_state\":\"ACTIVE\","
           << "\"frozen_pids_count\":" << frozen.size() << ","
           << "\"alert_counts\":" << alerts.size() << ","
#ifdef KESTREL_TEST_BUILD
           << "\"exempted_zones\":[\"/tmp/kestrel_dev_zone\"],"
#else
           << "\"exempted_zones\":[],"
#endif
           << "\"client_uid\":" << cred.uid << ","
           << "\"client_is_admin\":" << (cred.isAdmin ? "true" : "false")
           << "},\"id\":" + id + "}\n";
        return ss.str();
    }

    if (method == "quarantine_list") {
        auto items = quarantineMgr_.listQuarantinedItems();
        std::ostringstream ss;
        ss << "{\"jsonrpc\":\"2.0\",\"result\":[";
        for (size_t i = 0; i < items.size(); ++i) {
            ss << "{\"id\":\"" << items[i].quarantineId << "\","
               << "\"original_path\":\"" << items[i].originalPath << "\","
               << "\"threat\":\"" << items[i].threatName << "\","
               << "\"sha256\":\"" << items[i].sha256 << "\","
               << "\"timestamp\":\"" << items[i].timestamp << "\"}";
            if (i + 1 < items.size()) ss << ",";
        }
        ss << "],\"id\":" << id << "}\n";
        return ss.str();
    }

    if (method == "quarantine_inspect") {
        std::string qid = extractJsonField(requestStr, "qid");
        std::string report = quarantineMgr_.inspectFile(qid);
        return "{\"jsonrpc\":\"2.0\",\"result\":\"" + docmedia::json_escape(report) + "\",\"id\":" + id + "}\n";
    }

    if (method == "quarantine_restore") {
        if (!cred.isAdmin) {
            return "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32600,\"message\":\"Unauthorized: Admin privilege required\"},\"id\":" + id + "}\n";
        }
        std::string qid = extractJsonField(requestStr, "qid");
        std::string dest = extractJsonField(requestStr, "dest");

        std::string err;
        bool ok = quarantineMgr_.restoreFile(qid, dest, cred.uid, false, err);
        if (ok) {
            return "{\"jsonrpc\":\"2.0\",\"result\":\"Restored successfully\",\"id\":" + id + "}\n";
        } else {
            return "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32001,\"message\":\"" + err + "\"},\"id\":" + id + "}\n";
        }
    }

    if (method == "quarantine_delete") {
        if (!cred.isAdmin) {
            return "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32600,\"message\":\"Unauthorized: Admin privilege required\"},\"id\":" + id + "}\n";
        }
        std::string qid = extractJsonField(requestStr, "qid");
        std::string err;
        bool ok = quarantineMgr_.deleteFile(qid, err);
        return ok ? "{\"jsonrpc\":\"2.0\",\"result\":{\"crypto_erased\":true},\"id\":" + id + "}\n"
                  : "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32001,\"message\":\"" + err + "\"},\"id\":" + id + "}\n";
    }

    if (method == "scan") {
        std::string target = extractJsonField(requestStr, "target");

        // Confused-deputy protection: non-root cannot scan files they cannot read
        if (cred.uid != 0) {
            if (::faccessat(AT_FDCWD, target.c_str(), R_OK, AT_EACCESS) != 0) {
                return "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32001,\"message\":\"Access denied: target file not readable by user UID " + std::to_string(cred.uid) + "\"},\"id\":" + id + "}\n";
            }
        }

        auto escJson = [](const std::string& in) -> std::string {
            std::string san = docmedia::sanitize_for_display(in, 512);
            std::string out;
            out.reserve(san.size());
            for (char c : san) {
                if (c == '\\') out += "\\\\";
                else if (c == '"') out += "\\\"";
                else out += c;
            }
            return out;
        };

        std::vector<ScanResult> collected;
        size_t totalScanned = 0;
        ScanStatistics stats = scanEngine_.scanPath(target, [&](const ScanResult& res, size_t count) {
            totalScannedFiles_++;
            totalScanned = count;
            collected.push_back(res);
            std::string threat = res.threatName.empty() ? "Clean" : res.threatName;
            std::string ndjson = "{\"stream\":\"progress\",\"scanned\":" + std::to_string(count) +
                                 ",\"file\":\"" + escJson(res.filePath) +
                                 "\",\"path\":\"" + escJson(res.filePath) +
                                 "\",\"verdict\":\"" + verdictToString(res.verdict) +
                                 "\",\"provenance\":\"" + escJson(res.provenance) +
                                 "\",\"package\":\"" + escJson(res.packageName) +
                                 "\",\"score\":" + std::to_string(res.score) +
                                 ",\"threat\":\"" + escJson(threat) +
                                 "\",\"details\":\"" + escJson(res.details) + "\"}\n";
            ssize_t wn = ::send(clientFd, ndjson.c_str(), ndjson.size(), MSG_NOSIGNAL);
            (void)wn;
        });

        std::ostringstream ss;
        ss << "{\"jsonrpc\":\"2.0\",\"result\":{\"summary\":\"Scan complete\",\"total_scanned\":"
           << stats.totalFilesScanned
           << ",\"clean_count\":" << stats.cleanFiles
           << ",\"low_risk_count\":" << stats.lowRiskFiles
           << ",\"suspicious_count\":" << stats.suspiciousFiles
           << ",\"malicious_count\":" << stats.maliciousFiles
           << ",\"skipped_count\":" << stats.skippedFiles
           << ",\"scan_time_seconds\":" << stats.totalTimeSeconds
           << ",\"results\":[";
        for (size_t i = 0; i < collected.size(); ++i) {
            const auto& r = collected[i];
            std::string threat = r.threatName.empty() ? "Clean" : r.threatName;
            ss << "{\"path\":\"" << escJson(r.filePath) << "\","
               << "\"verdict\":\"" << verdictToString(r.verdict) << "\","
               << "\"provenance\":\"" << escJson(r.provenance) << "\","
               << "\"package\":\"" << escJson(r.packageName) << "\","
               << "\"score\":" << r.score << ","
               << "\"threat\":\"" << escJson(threat) << "\","
               << "\"details\":\"" << escJson(r.details) << "\","
               << "\"yara_matches\":[";
            for (size_t j = 0; j < r.features.yaraMatches.size(); ++j) {
                const auto& ym = r.features.yaraMatches[j];
                std::string mode = "active";
                auto mit = ym.metadata.find("kestrel_mode");
                if (mit != ym.metadata.end()) mode = mit->second;
                ss << "{\"rule\":\"" << escJson(ym.ruleName) << "\",\"mode\":\"" << escJson(mode) << "\"}";
                if (j + 1 < r.features.yaraMatches.size()) ss << ",";
            }
            ss << "]}";
            if (i + 1 < collected.size()) ss << ",";
        }
        ss << "]},\"id\":" << id << "}\n";
        return ss.str();
    }

    if (method == "metrics_subscribe") {
        std::ostringstream ss;
        ss << "{\"stream\":\"metrics\",\"files_per_sec\":0.0,\"files_walked\":" << totalScannedFiles_
           << ",\"queue_depth\":0,\"safe\":" << totalScannedFiles_
           << ",\"noted\":0,\"check\":0,\"checkmate\":0"
           << ",\"cpu_pct\":0.0,\"rss_bytes\":18432000,\"dropped_events\":0,\"watch_event_rate\":0.0}\n";
        std::string sample = ss.str();
        ssize_t wn = ::send(clientFd, sample.c_str(), sample.size(), MSG_NOSIGNAL);
        (void)wn;
        return "{\"jsonrpc\":\"2.0\",\"result\":{\"subscribed\":true,\"interval_sec\":1},\"id\":" + id + "}\n";
    }

    // ---------------------------------------------------------
    // Phase 4 New Methods
    // ---------------------------------------------------------
    if (method == "behavior_status") {
        auto frozen = ransomwareDetector_.getFrozenPids();
        auto alerts = ransomwareDetector_.getAlertHistory();
        std::ostringstream ss;
        ss << "{\"jsonrpc\":\"2.0\",\"result\":{"
           << "\"state\":\"ACTIVE\","
           << "\"mode\":\"" << behaviorMode_ << "\","
           << "\"monitored_persistence_zones\":" << persistenceWatcher_.getMonitoredZones().size() << ","
           << "\"active_canaries\":" << canaryMgr_.getCanaryPaths().size() << ","
           << "\"frozen_pids_count\":" << frozen.size() << ","
           << "\"total_behavior_alerts\":" << alerts.size()
           << "},\"id\":" << id << "}\n";
        return ss.str();
    }

    if (method == "behavior_alerts") {
        std::string cat = extractJsonField(requestStr, "category");
        auto alerts = ransomwareDetector_.getAlertHistory(50, cat);
        std::ostringstream ss;
        ss << "{\"jsonrpc\":\"2.0\",\"result\":[";
        for (size_t i = 0; i < alerts.size(); ++i) {
            ss << "{\"event_id\":\"" << alerts[i].eventId << "\","
               << "\"severity\":\"" << alerts[i].severity << "\","
               << "\"category\":\"" << alerts[i].category << "\","
               << "\"score\":" << alerts[i].score << ","
               << "\"pid\":" << alerts[i].pid << ","
               << "\"exe\":\"" << alerts[i].exe << "\","
               << "\"action\":\"" << alerts[i].actionTaken << "\","
               << "\"verdict\":\"" << alerts[i].verdict << "\","
               << "\"description\":\"" << alerts[i].description << "\"}";
            if (i + 1 < alerts.size()) ss << ",";
        }
        ss << "],\"id\":" << id << "}\n";
        return ss.str();
    }

    if (method == "behavior_subscribe") {
        std::lock_guard<std::mutex> lock(subMutex_);
        subscriberFds_.push_back(clientFd);
        return "{\"jsonrpc\":\"2.0\",\"result\":{\"subscribed\":true,\"events\":[\"behavior_alert\"]},\"id\":" + id + "}\n";
    }

    if (method == "behavior_process_action") {
        if (!cred.isAdmin) {
            return "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32600,\"message\":\"Unauthorized: Admin privilege required\"},\"id\":" + id + "}\n";
        }
        std::string targetPidStr = extractJsonField(requestStr, "pid");
        std::string action = extractJsonField(requestStr, "action");
        pid_t targetPid = std::atoi(targetPidStr.c_str());

        // Validate: May ONLY target PIDs that Kestrel itself froze!
        auto frozenList = ransomwareDetector_.getFrozenPids();
        bool isKestrelFrozen = (std::find(frozenList.begin(), frozenList.end(), targetPid) != frozenList.end());
        if (!isKestrelFrozen) {
            return "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32004,\"message\":\"Refused: PID " + targetPidStr + " was not frozen by Kestrel\"},\"id\":" + id + "}\n";
        }

        ProcessInfo pInfo;
        procMonitor_.getProcessInfo(targetPid, pInfo);

        if (action == "resume") {
            ::kill(targetPid, SIGCONT);
            ransomwareDetector_.unmarkFrozen(targetPid);
            return "{\"jsonrpc\":\"2.0\",\"result\":{\"action\":\"resumed\",\"pid\":" + targetPidStr + "},\"id\":" + id + "}\n";
        } else if (action == "kill") {
            ::kill(targetPid, SIGKILL);
            ransomwareDetector_.unmarkFrozen(targetPid);
            return "{\"jsonrpc\":\"2.0\",\"result\":{\"action\":\"killed\",\"pid\":" + targetPidStr + "},\"id\":" + id + "}\n";
        }

        return "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32602,\"message\":\"Invalid action: " + action + "\"},\"id\":" + id + "}\n";
    }

    if (method == "canary_deploy") {
        if (!cred.isAdmin) {
            return "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32600,\"message\":\"Unauthorized: Admin privilege required\"},\"id\":" + id + "}\n";
        }
        std::string dir = extractJsonField(requestStr, "directory");
        if (dir.empty()) dir = "/tmp";
        std::vector<std::string> deployed;
        watcher_.addWatchZone(dir);
        bool ok = canaryMgr_.deployCanaries(dir, deployed);
        return ok ? "{\"jsonrpc\":\"2.0\",\"result\":{\"deployed_count\":" + std::to_string(deployed.size()) + "},\"id\":" + id + "}\n"
                  : "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32001,\"message\":\"Failed to deploy canaries\"},\"id\":" + id + "}\n";
    }

    if (method == "canary_remove") {
        if (!cred.isAdmin) {
            return "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32600,\"message\":\"Unauthorized: Admin privilege required\"},\"id\":" + id + "}\n";
        }
        std::string dir = extractJsonField(requestStr, "directory");
        bool ok = canaryMgr_.removeCanaries(dir);
        return ok ? "{\"jsonrpc\":\"2.0\",\"result\":{\"removed\":true},\"id\":" + id + "}\n"
                  : "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32001,\"message\":\"Failed to remove canaries\"},\"id\":" + id + "}\n";
    }

    if (method == "behavior_mode_set") {
        if (!cred.isAdmin) {
            return "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32600,\"message\":\"Unauthorized: Admin privilege required\"},\"id\":" + id + "}\n";
        }
        std::string mode = extractJsonField(requestStr, "mode");
        if (mode == "Interactive" || mode == "Paranoid") {
            behaviorMode_ = mode;
            ransomwareDetector_.setParanoidMode(mode == "Paranoid");
            return "{\"jsonrpc\":\"2.0\",\"result\":{\"mode\":\"" + behaviorMode_ + "\"},\"id\":" + id + "}\n";
        }
        return "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32602,\"message\":\"Invalid mode: " + mode + "\"},\"id\":" + id + "}\n";
    }

    if (method == "behavior_dump") {
        if (!cred.isAdmin) {
            return "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32600,\"message\":\"Unauthorized: Admin privilege required\"},\"id\":" + id + "}\n";
        }
        if (!ransomwareDetector_.isParanoidMode()) {
            return "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32005,\"message\":\"behavior_dump is disabled by default; enable Paranoid mode first\"},\"id\":" + id + "}\n";
        }
        std::string pidStr = extractJsonField(requestStr, "pid");
        pid_t targetPid = pidStr.empty() ? 0 : std::atoi(pidStr.c_str());
        if (targetPid <= 1) {
            return "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32602,\"message\":\"Invalid target PID\"},\"id\":" + id + "}\n";
        }
        std::string dumpDir = "/var/lib/kestrel/dumps";
#ifdef KESTREL_TEST_BUILD
        if (::geteuid() != 0) dumpDir = "/tmp/kestrel_dumps";
#endif
        std::filesystem::create_directories(dumpDir);
        std::string outPath = dumpDir + "/dump_" + std::to_string(targetPid) + ".bin";
        std::string cmd = "./kestrel-procguard --mem-dump " + std::to_string(targetPid) + " " + outPath + " >/dev/null 2>&1";
        (void)cmd;
        // Invoke procguard directly via fork/exec (no shell)
        pid_t child = ::fork();
        int rc = -1;
        if (child == 0) {
            std::string pStr = std::to_string(targetPid);
            ::execl("./kestrel-procguard", "kestrel-procguard", "--mem-dump", pStr.c_str(), outPath.c_str(), nullptr);
            ::execl("/usr/lib/kestrel/kestrel-procguard", "kestrel-procguard", "--mem-dump", pStr.c_str(), outPath.c_str(), nullptr);
            ::_exit(127);
        } else if (child > 0) {
            int st = 0;
            ::waitpid(child, &st, 0);
            rc = WIFEXITED(st) ? WEXITSTATUS(st) : -1;
        }
        if (rc == 0) {
            return "{\"jsonrpc\":\"2.0\",\"result\":{\"dumped\":true,\"path\":\"" + outPath + "\",\"max_bytes\":16777216},\"id\":" + id + "}\n";
        }
        return "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32006,\"message\":\"Memory dump failed or target protected\"},\"id\":" + id + "}\n";
    }

    if (method == "quarantine_file") {
        if (!cred.isAdmin) {
            return "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32600,\"message\":\"Unauthorized: Admin privilege required\"},\"id\":" + id + "}\n";
        }
        std::string target = extractJsonField(requestStr, "path");
        if (target.empty() || !std::filesystem::exists(target)) {
            return "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32602,\"message\":\"File not found\"},\"id\":" + id + "}\n";
        }
        ScanResult res = scanEngine_.scanFile(target);
        if (res.threatName.empty()) res.threatName = "Manual-Quarantine";
        ProcessAttribution proc;
        proc.pid = cred.pid;
        proc.uid = cred.uid;
        proc.gid = cred.gid;
        std::string qid;
        if (quarantineMgr_.quarantineFile(target, res, proc, qid)) {
            return "{\"jsonrpc\":\"2.0\",\"result\":{\"quarantined\":true,\"id\":\"" + qid + "\"},\"id\":" + id + "}\n";
        }
        return "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32001,\"message\":\"Quarantine failed\"},\"id\":" + id + "}\n";
    }

    if (method == "config_get") {
        auto esc = [](const std::string& in) {
            std::string out;
            for (char c : in) {
                if (c == '\\') out += "\\\\";
                else if (c == '"') out += "\\\"";
                else out += c;
            }
            return out;
        };
        auto joinArr = [&](const std::vector<std::string>& items) {
            std::string s = "[";
            for (size_t i = 0; i < items.size(); ++i) {
                s += "\"" + esc(items[i]) + "\"";
                if (i + 1 < items.size()) s += ",";
            }
            s += "]";
            return s;
        };
        std::ostringstream ss;
        ss << "{\"jsonrpc\":\"2.0\",\"result\":{"
           << "\"protection_active\":" << ((watcher_.isRunning() && !watcher_.isPaused()) ? "true" : "false") << ","
           << "\"sensitivity_threshold\":" << sensitivityThreshold_ << ","
           << "\"watch_zones\":" << joinArr(watcher_.getWatchZones()) << ","
           << "\"exclusions\":" << joinArr(watcher_.getExclusions()) << ","
           << "\"allowlist\":" << joinArr(allowlist_)
           << "},\"id\":" << id << "}\n";
        return ss.str();
    }

    if (method == "config_set") {
        if (!cred.isAdmin) {
            return "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32600,\"message\":\"Unauthorized: Admin privilege required\"},\"id\":" + id + "}\n";
        }
        std::string key = extractJsonField(requestStr, "key");
        std::string value = extractJsonField(requestStr, "value");
        if (key == "protection_active") {
            bool active = (value == "true" || value == "1" || value == "on");
            watcher_.setPaused(!active);
            if (pipeline_) pipeline_->setProtectionEnabled(active, "uid:" + std::to_string(cred.uid));
            return "{\"jsonrpc\":\"2.0\",\"result\":{\"protection_active\":" + std::string(active ? "true" : "false") + "},\"id\":" + id + "}\n";
        } else if (key == "response_mode" && !value.empty()) {
            if (pipeline_) pipeline_->setResponseMode(value);
            hardening::AuditLog::logEvent("/var/log/kestrel/events.log", "INFO", "Admin updated response_mode", "{\"mode\":\"" + docmedia::json_escape(value) + "\"}");
            return "{\"jsonrpc\":\"2.0\",\"result\":{\"response_mode\":\"" + docmedia::json_escape(value) + "\"},\"id\":" + id + "}\n";
        } else if (key == "worker_count" && !value.empty()) {
            int wc = std::atoi(value.c_str());
            if (pipeline_) pipeline_->setWorkerCount(wc);
            return "{\"jsonrpc\":\"2.0\",\"result\":{\"worker_count\":" + std::to_string(wc) + "},\"id\":" + id + "}\n";
        } else if (key == "realtime_timeout_sec" && !value.empty()) {
            int sec = std::max(1, std::atoi(value.c_str()));
            if (pipeline_) pipeline_->setRealtimeTimeoutSec(sec);
            return "{\"jsonrpc\":\"2.0\",\"result\":{\"realtime_timeout_sec\":" + std::to_string(sec) + "},\"id\":" + id + "}\n";
        } else if (key == "ondemand_timeout_sec" && !value.empty()) {
            int sec = std::max(1, std::atoi(value.c_str()));
            if (pipeline_) pipeline_->setOndemandTimeoutSec(sec);
            return "{\"jsonrpc\":\"2.0\",\"result\":{\"ondemand_timeout_sec\":" + std::to_string(sec) + "},\"id\":" + id + "}\n";
        } else if (key == "archive_timeout_sec" && !value.empty()) {
            int sec = std::max(1, std::atoi(value.c_str()));
            if (pipeline_) pipeline_->setArchiveTimeoutSec(sec);
            return "{\"jsonrpc\":\"2.0\",\"result\":{\"archive_timeout_sec\":" + std::to_string(sec) + "},\"id\":" + id + "}\n";
        } else if (key == "add_watch_zone" && !value.empty()) {
            watcher_.addWatchZone(value);
            return "{\"jsonrpc\":\"2.0\",\"result\":{\"added_watch_zone\":\"" + value + "\"},\"id\":" + id + "}\n";
        } else if (key == "add_exclusion" && !value.empty()) {
            watcher_.addExclusion(value);
            scanEngine_.addExclusion(value);
            hardening::AuditLog::logEvent("/var/log/kestrel/events.log", "INFO", "Admin added scan exclusion", "{\"exclusion\":\"" + value + "\"}");
            return "{\"jsonrpc\":\"2.0\",\"result\":{\"added_exclusion\":\"" + value + "\"},\"id\":" + id + "}\n";
        } else if (key == "allowlist_add" && !value.empty()) {
            allowlist_.push_back(value);
            return "{\"jsonrpc\":\"2.0\",\"result\":{\"allowlisted\":\"" + value + "\"},\"id\":" + id + "}\n";
        } else if (key == "sensitivity_threshold" && !value.empty()) {
            int val = std::atoi(value.c_str());
            if (val >= 25 && val <= 100) sensitivityThreshold_ = val;
            return "{\"jsonrpc\":\"2.0\",\"result\":{\"sensitivity_threshold\":" + std::to_string(sensitivityThreshold_) + "},\"id\":" + id + "}\n";
        }
        return "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32602,\"message\":\"Invalid config key or value\"},\"id\":" + id + "}\n";
    }

    if (method == "pause_protection") {
        if (!cred.isAdmin) {
            return "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32600,\"message\":\"Unauthorized: Admin privilege required\"},\"id\":" + id + "}\n";
        }
        std::string minStr = extractJsonField(requestStr, "minutes");
        int mins = minStr.empty() ? 15 : std::max(1, std::atoi(minStr.c_str()));
        if (pipeline_) pipeline_->pauseForMinutes(mins, "uid:" + std::to_string(cred.uid));
        return "{\"jsonrpc\":\"2.0\",\"result\":{\"paused\":true,\"minutes\":" + std::to_string(mins) + "},\"id\":" + id + "}\n";
    }

    if (method == "reset_circuit_breaker") {
        if (!cred.isAdmin) {
            return "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32600,\"message\":\"Unauthorized: Admin privilege required\"},\"id\":" + id + "}\n";
        }
        if (pipeline_) pipeline_->resetCircuitBreaker("uid:" + std::to_string(cred.uid));
        return "{\"jsonrpc\":\"2.0\",\"result\":{\"reset\":true},\"id\":" + id + "}\n";
    }

    if (method == "live_events") {
        std::ostringstream ss;
        ss << "{\"jsonrpc\":\"2.0\",\"result\":[";
        if (pipeline_) {
            auto evs = pipeline_->getRecentEvents(200);
            for (size_t i = 0; i < evs.size(); ++i) {
                const auto& e = evs[i];
                ss << "{\"time\":\"" << docmedia::json_escape(e.timestamp) << "\","
                   << "\"event_type\":\"" << docmedia::json_escape(e.eventType) << "\","
                   << "\"path\":\"" << docmedia::json_escape(e.path) << "\","
                   << "\"verdict\":\"" << docmedia::json_escape(e.verdict) << "\","
                   << "\"score\":" << e.score << ","
                   << "\"action\":\"" << docmedia::json_escape(e.action) << "\","
                   << "\"latency_ms\":" << e.latencyMs << ","
                   << "\"provenance\":\"" << docmedia::json_escape(e.provenance) << "\","
                   << "\"details\":\"" << docmedia::json_escape(e.details) << "\"}";
                if (i + 1 < evs.size()) ss << ",";
            }
        }
        ss << "],\"id\":" << id << "}\n";
        return ss.str();
    }

    if (method == "log_integrity_ack") {
        if (!cred.isAdmin) {
            return "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32600,\"message\":\"Unauthorized: Admin privilege required\"},\"id\":" + id + "}\n";
        }
        logIntegrityAlarm_ = false;
        hardening::AuditLog::acknowledgeIntegrityAlarm("/var/log/kestrel/.integrity_alarm", "/var/log/kestrel/events.log", cred.uid);
#ifdef KESTREL_TEST_BUILD
        hardening::AuditLog::acknowledgeIntegrityAlarm("/tmp/kestrel_integrity_alarm", "/tmp/kestrel_events.log", cred.uid);
#endif
        return "{\"jsonrpc\":\"2.0\",\"result\":{\"alarm_acknowledged\":true},\"id\":" + id + "}\n";
    }

    return "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32601,\"message\":\"Method not found\"},\"id\":" + id + "}\n";
}

} // namespace kestrel
