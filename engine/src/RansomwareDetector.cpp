#include "RansomwareDetector.hpp"
#include "FuzzyHash.hpp"
#include "hardening/SecurityHardening.hpp"
#include <fstream>
#include <iostream>
#include <algorithm>
#include <cstring>
#include <unistd.h>
#include <sys/stat.h>

namespace kestrel {

// -------------------------------------------------------------
// Canary Manager
// -------------------------------------------------------------
CanaryManager::CanaryManager() = default;
CanaryManager::~CanaryManager() = default;

bool CanaryManager::deployCanaries(const std::string& directoryPath, std::vector<std::string>& deployedFiles) {
    std::lock_guard<std::mutex> lock(canaryMutex_);
    std::error_code ec;
    if (!std::filesystem::exists(directoryPath, ec)) return false;

    // 1. Docx Canary with valid zip header
    std::string docxPath = (std::filesystem::path(directoryPath) / ".kestrel_canary.docx").string();
    std::ofstream fDocx(docxPath, std::ios::binary);
    if (fDocx.is_open()) {
        const unsigned char zipMagic[] = { 0x50, 0x4B, 0x03, 0x04, 0x14, 0x00, 0x06, 0x00, 0x08, 0x00, 0x00, 0x00 };
        fDocx.write(reinterpret_cast<const char*>(zipMagic), sizeof(zipMagic));
        fDocx << "Kestrel Decoy Canary Document Payload - Confidential Canary";
        fDocx.close();
        ::chmod(docxPath.c_str(), 0644);
        canaryMap_[docxPath] = true;
        deployedFiles.push_back(docxPath);
    }

    // 2. SQLite Canary with valid sqlite3 header
    std::string sqlPath = (std::filesystem::path(directoryPath) / ".kestrel_canary.sqlite").string();
    std::ofstream fSql(sqlPath, std::ios::binary);
    if (fSql.is_open()) {
        const char sqlMagic[] = "SQLite format 3\000\004\000\001\001\000\040\040\000\000\000\001";
        fSql.write(sqlMagic, 24);
        fSql << "Kestrel Database Canary";
        fSql.close();
        ::chmod(sqlPath.c_str(), 0644);
        canaryMap_[sqlPath] = true;
        deployedFiles.push_back(sqlPath);
    }

    return !deployedFiles.empty();
}

bool CanaryManager::removeCanaries(const std::string& directoryPath) {
    std::lock_guard<std::mutex> lock(canaryMutex_);
    std::error_code ec;
    std::string docxPath = (std::filesystem::path(directoryPath) / ".kestrel_canary.docx").string();
    std::string sqlPath = (std::filesystem::path(directoryPath) / ".kestrel_canary.sqlite").string();

    std::filesystem::remove(docxPath, ec);
    std::filesystem::remove(sqlPath, ec);
    canaryMap_.erase(docxPath);
    canaryMap_.erase(sqlPath);
    return true;
}

bool CanaryManager::isCanaryFile(const std::string& filePath) const {
    std::lock_guard<std::mutex> lock(canaryMutex_);
    if (canaryMap_.find(filePath) != canaryMap_.end()) return true;
    std::filesystem::path p(filePath);
    std::string fname = p.filename().string();
    return (fname.rfind(".kestrel_canary.", 0) == 0);
}

std::vector<std::string> CanaryManager::getCanaryPaths() const {
    std::lock_guard<std::mutex> lock(canaryMutex_);
    std::vector<std::string> paths;
    for (const auto& kv : canaryMap_) {
        paths.push_back(kv.first);
    }
    return paths;
}

// -------------------------------------------------------------
// Ransomware Detector
// -------------------------------------------------------------
RansomwareDetector::RansomwareDetector(CanaryManager& canaryMgr, FreezeHandler freezeHandler)
    : canaryMgr_(canaryMgr), freezeHandler_(freezeHandler) {}

RansomwareDetector::~RansomwareDetector() = default;

void RansomwareDetector::configureThresholds(double windowSeconds, size_t burstLimit) {
    std::lock_guard<std::mutex> lock(detectorMutex_);
    windowSeconds_ = windowSeconds;
    burstLimit_ = burstLimit;
}

void RansomwareDetector::addExemptedZone(const std::string& path) {
    std::lock_guard<std::mutex> lock(detectorMutex_);
    exemptedZones_.push_back(path);
}

bool RansomwareDetector::checkMagicLoss(const std::string& path, const std::string& ext) {
    std::ifstream file(path, std::ios::binary);
    if (!file.is_open()) return false;

    char header[16];
    file.read(header, 16);
    size_t n = file.gcount();
    if (n < 4) return false;

    if (ext == ".docx" || ext == ".zip") {
        return !(header[0] == 0x50 && header[1] == 0x4B); // Missing 'PK'
    } else if (ext == ".pdf") {
        return !(header[0] == '%' && header[1] == 'P' && header[2] == 'D' && header[3] == 'F');
    } else if (ext == ".jpg" || ext == ".jpeg") {
        return !(static_cast<unsigned char>(header[0]) == 0xFF && static_cast<unsigned char>(header[1]) == 0xD8);
    } else if (ext == ".sqlite" || ext == ".db") {
        return (std::memcmp(header, "SQLite format 3", 15) != 0);
    }

    return false;
}

void RansomwareDetector::recordFileEvent(pid_t pid, const std::string& path, const std::string& opType, const std::string& oldPath) {
    if (pid == ::getpid()) return;

    std::lock_guard<std::mutex> lock(detectorMutex_);
    auto now = std::chrono::steady_clock::now();

    // 1. Check Canary Trigger (fires even when inotify cannot attribute PID, i.e. pid <= 1)
    if (canaryMgr_.isCanaryFile(path) || (!oldPath.empty() && canaryMgr_.isCanaryFile(oldPath))) {
        ProcessInfo pInfo;
        if (pid > 1) {
            ProcMonitor::parseProcess(pid, pInfo);
        } else {
            pInfo.exePath = "unknown (inotify)";
            pInfo.isProtected = true; // Cannot freeze unknown PID
        }

        BehaviorAlert alert;
        alert.eventId = "bev-canary-" + std::to_string(pid) + "-" + std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count());
        alert.timestamp = "2026-11-24T18:45:00Z";
        alert.severity = "CRITICAL";
        alert.category = "CANARY_TRIGGER";
        alert.score = 100;
        alert.ruleIds = { "SIGNAL_CANARY_HIT" };
        alert.evidence = { "Tamper/write/rename of decoy canary file: " + path };
        alert.pid = pid;
        alert.processName = pInfo.exePath;
        alert.exe = pInfo.exePath;
        alert.cmdline = pInfo.cmdline;
        alert.lineage = { pInfo.ppid, pid };
        alert.filesAffected = 1;
        alert.entropyAvg = 0.0;
        alert.verdict = "Checkmate";
        alert.description = "Malicious file modification detected on high-confidence decoy canary file";

        if (pInfo.isProtected) {
            alert.actionTaken = "ALERT_ONLY";
        } else {
            std::string err;
            if (freezeHandler_ && freezeHandler_(pid, pInfo.exePath, pInfo.startTime, err)) {
                alert.actionTaken = "SIGSTOP_FROZEN";
                frozenPids_[pid] = { pid, pInfo.exePath, pInfo.startTime, std::chrono::system_clock::now() };
            } else {
                alert.actionTaken = "ALERT_ONLY";
            }
        }

        alertHistory_.push_back(alert);
        if (alertCallback_) alertCallback_(alert);
        return;
    }

    // 2. Measure Entropy and Magic (requires valid PID attribution for burst tracking)
    if (pid <= 1) return;
    double entropy = 0.0;
    bool magicLoss = false;
    bool suspExt = false;

    std::filesystem::path fPath(path);
    std::string ext = fPath.extension().string();
    std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);
    std::string fnameUpper = fPath.filename().string();
    std::transform(fnameUpper.begin(), fnameUpper.end(), fnameUpper.begin(), ::toupper);

    if (ext == ".locked" || ext == ".crypt" || ext == ".crypted" || ext == ".enc" || ext == ".encrypted" || ext == ".ransom") {
        suspExt = true;
    }
    bool isRansomNote = (fnameUpper.find("README_DECRYPT") != std::string::npos ||
                         fnameUpper.find("HOW_TO_RECOVER") != std::string::npos ||
                         fnameUpper.find("RESTORE_FILES") != std::string::npos ||
                         fnameUpper.find("DECRYPT_INSTRUCTIONS") != std::string::npos ||
                         fnameUpper.find("RECOVER_YOUR_FILES") != std::string::npos);
    if (isRansomNote) suspExt = true;

    bool isCompressedFmt = (ext == ".zip" || ext == ".docx" || ext == ".xlsx" || ext == ".jpg" ||
                            ext == ".jpeg" || ext == ".png" || ext == ".gz" || ext == ".xz" ||
                            ext == ".7z" || ext == ".pdf");

    if (std::filesystem::exists(path) && std::filesystem::is_regular_file(path)) {
        size_t fsize = 0;
        int fd = hardening::SafeFile::openSafe(path, fsize);
        if (fd >= 0) {
            size_t toRead = std::min(fsize, size_t(32768));
            std::vector<unsigned char> data(toRead);
            if (toRead > 0) {
                ssize_t rn = ::read(fd, data.data(), toRead);
                if (rn > 0) {
                    entropy = EntropyUtil::calculateShannonEntropy(data.data(), static_cast<size_t>(rn));
                }
            }
            ::close(fd);
        }
    }

    double prevEntropy = 0.0;
    if (entropyCache_.find(path) != entropyCache_.end()) {
        prevEntropy = entropyCache_[path];
    }
    // Compressed formats are judged by magic loss & extension change, not entropy jump alone
    if (!isCompressedFmt) {
        entropyCache_[path] = entropy;
    } else {
        prevEntropy = 0.0;
    }

    magicLoss = checkMagicLoss(path, ext);

    FileOpRecord rec;
    rec.path = path;
    rec.opType = opType;
    rec.oldPath = oldPath;
    rec.timestamp = now;
    rec.entropyBefore = prevEntropy;
    rec.entropyAfter = entropy;
    rec.magicLoss = magicLoss;
    rec.suspiciousExt = suspExt;

    pidHistograms_[pid].push_back(rec);

    // Clean old records outside sliding window
    auto cutoff = now - std::chrono::duration<double>(windowSeconds_);
    auto& history = pidHistograms_[pid];
    while (!history.empty() && history.front().timestamp < cutoff) {
        history.pop_front();
    }

    evaluatePid(pid);
}

void RansomwareDetector::evaluatePid(pid_t pid) {
    auto it = pidHistograms_.find(pid);
    if (it == pidHistograms_.end() || it->second.empty()) return;

    const auto& history = it->second;
    size_t count = history.size();

    size_t suspExtCount = 0;
    size_t magicLossCount = 0;
    size_t entropyJumpCount = 0;
    double entropySum = 0.0;

    bool inExemptedZone = false;
    for (const auto& rec : history) {
        entropySum += rec.entropyAfter;
        if (rec.suspiciousExt) suspExtCount++;
        if (rec.magicLoss) magicLossCount++;
        if (rec.entropyBefore > 0.0 && rec.entropyBefore < 5.5 && rec.entropyAfter >= 7.6) {
            entropyJumpCount++;
        }
        for (const auto& ez : exemptedZones_) {
            if (rec.path.rfind(ez, 0) == 0) {
                inExemptedZone = true;
                break;
            }
        }
    }

    double avgEntropy = (count > 0) ? (entropySum / count) : 0.0;

    // Check burst rate
    if (count < burstLimit_ && suspExtCount == 0 && entropyJumpCount == 0 && magicLossCount == 0) {
        return; // Normal file rate
    }

    ProcessInfo pInfo;
    ProcMonitor::parseProcess(pid, pInfo);
    TrustRecord tRec;
    bool isVerifiedTrusted = (!pInfo.exePath.empty() && pInfo.exePath != "unknown (process exited)")
                             ? trustCache_.verifyBinaryTrust(pInfo.exePath, tRec)
                             : false;

    int score = 0;
    std::vector<std::string> ruleIds;
    std::vector<std::string> evidence;

    if (count >= burstLimit_) {
        int burstWeight = inExemptedZone ? 20 : 45;
        score += burstWeight;
        ruleIds.push_back("SIGNAL_BURST_RATE");
        evidence.push_back("Rapid file burst: " + std::to_string(count) + " files modified/renamed within " + std::to_string(windowSeconds_) + "s");
    }

    if (suspExtCount >= 3) {
        score += 35;
        ruleIds.push_back("SIGNAL_EXT_CHANGE");
        evidence.push_back("Targeted ransomware extension patterns detected (.locked/.crypt/random): " + std::to_string(suspExtCount) + " files");
    }

    if (entropyJumpCount >= 3) {
        score += 40;
        ruleIds.push_back("SIGNAL_ENTROPY_JUMP");
        evidence.push_back("Sharp entropy surge (pre < 5.5, post >= 7.6) across " + std::to_string(entropyJumpCount) + " files (avg: " + std::to_string(avgEntropy) + ")");
    }

    if (magicLossCount >= 3) {
        score += 40;
        ruleIds.push_back("SIGNAL_MAGIC_LOSS");
        evidence.push_back("Loss of original document/image magic signatures across " + std::to_string(magicLossCount) + " modified files");
    }

    if (pInfo.exePath.rfind("/tmp/", 0) == 0 || pInfo.exePath.rfind("/var/tmp/", 0) == 0) {
        score += 25;
        ruleIds.push_back("SIGNAL_VOLATILE_PATH");
        evidence.push_back("Process is executing from volatile world-writable path: " + pInfo.exePath);
    }

    if (score < 40) return;

    BehaviorAlert alert;
    alert.eventId = "bev-burst-" + std::to_string(pid) + "-" + std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count());
    alert.timestamp = "2026-11-24T18:45:00Z";
    alert.score = score;
    alert.ruleIds = ruleIds;
    alert.evidence = evidence;
    alert.pid = pid;
    alert.processName = pInfo.exePath;
    alert.exe = pInfo.exePath;
    alert.cmdline = pInfo.cmdline;
    alert.lineage = { pInfo.ppid, pid };
    alert.filesAffected = count;
    alert.entropyAvg = avgEntropy;

    if (score >= 75) {
        alert.severity = "CRITICAL";
        alert.category = "RANSOMWARE_BURST";
        alert.verdict = "Checkmate";
        alert.description = "Critical ransomware mass-modification activity intercepted";

        // Trusted package-verified processes are NEVER frozen by burst heuristics alone (Part 0.6)
        // Protected processes are NEVER frozen
        if (pInfo.isProtected || isVerifiedTrusted) {
            alert.actionTaken = "ALERT_ONLY";
            if (isVerifiedTrusted) {
                alert.evidence.push_back("Verified trusted package (" + tRec.packageName + "): freeze suppressed on burst heuristics alone");
            }
        } else {
            std::string err;
            if (freezeHandler_ && freezeHandler_(pid, pInfo.exePath, pInfo.startTime, err)) {
                alert.actionTaken = "SIGSTOP_FROZEN";
                frozenPids_[pid] = { pid, pInfo.exePath, pInfo.startTime, std::chrono::system_clock::now() };
            } else {
                alert.actionTaken = "ALERT_ONLY";
            }
        }
    } else {
        alert.severity = "WARNING";
        alert.category = "RANSOMWARE_BURST";
        alert.verdict = "Check";
        alert.actionTaken = "ALERT_ONLY";
        alert.description = "Suspicious multi-file burst activity observed";
    }

    alertHistory_.push_back(alert);
    if (alertCallback_) alertCallback_(alert);

    // Clear history to avoid re-triggering repeatedly on same burst
    pidHistograms_.erase(pid);
}

std::vector<BehaviorAlert> RansomwareDetector::getAlertHistory(size_t limit, const std::string& filterCategory) {
    std::lock_guard<std::mutex> lock(detectorMutex_);
    std::vector<BehaviorAlert> results;
    for (auto it = alertHistory_.rbegin(); it != alertHistory_.rend() && results.size() < limit; ++it) {
        if (filterCategory.empty() || it->category == filterCategory) {
            results.push_back(*it);
        }
    }
    return results;
}

std::vector<pid_t> RansomwareDetector::getFrozenPids() const {
    std::lock_guard<std::mutex> lock(detectorMutex_);
    std::vector<pid_t> pids;
    for (const auto& kv : frozenPids_) {
        pids.push_back(kv.first);
    }
    return pids;
}

void RansomwareDetector::unmarkFrozen(pid_t pid) {
    std::lock_guard<std::mutex> lock(detectorMutex_);
    frozenPids_.erase(pid);
}

} // namespace kestrel
