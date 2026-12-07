#pragma once

#include "ProcMonitor.hpp"
#include "TrustCache.hpp"
#include <string>
#include <vector>
#include <unordered_map>
#include <deque>
#include <mutex>
#include <chrono>
#include <functional>
#include <filesystem>

namespace kestrel {

struct FileOpRecord {
    std::string path;
    std::string opType; // "CREATE", "WRITE", "RENAME", "DELETE"
    std::string oldPath;
    std::chrono::steady_clock::time_point timestamp;
    double entropyBefore{0.0};
    double entropyAfter{0.0};
    bool magicLoss{false};
    bool suspiciousExt{false};
};

struct BehaviorAlert {
    std::string eventId;
    std::string timestamp;
    std::string severity; // "INFO", "WARNING", "CRITICAL"
    std::string category; // "RANSOMWARE_BURST", "CANARY_TRIGGER", "PERSISTENCE_TAMPER", "PROCESS_ANOMALY"
    int score{0};
    std::vector<std::string> ruleIds;
    std::vector<std::string> evidence;
    pid_t pid{0};
    std::string processName;
    std::string exe;
    std::string cmdline;
    std::vector<pid_t> lineage;
    size_t filesAffected{0};
    double entropyAvg{0.0};
    std::string actionTaken; // "ALERT_ONLY", "SIGSTOP_FROZEN", "KILLED", "BLOCKED"
    std::string verdict;     // "Safe", "Check", "Checkmate"
    std::string description;
};

class CanaryManager {
public:
    CanaryManager();
    ~CanaryManager();

    bool deployCanaries(const std::string& directoryPath, std::vector<std::string>& deployedFiles);
    bool removeCanaries(const std::string& directoryPath);
    bool isCanaryFile(const std::string& filePath) const;
    std::vector<std::string> getCanaryPaths() const;

private:
    mutable std::mutex canaryMutex_;
    std::unordered_map<std::string, bool> canaryMap_;
};

class RansomwareDetector {
public:
    using FreezeHandler = std::function<bool(pid_t pid, const std::string& exe, uint64_t starttime, std::string& err)>;
    using AlertCallback = std::function<void(const BehaviorAlert& alert)>;

    RansomwareDetector(CanaryManager& canaryMgr, FreezeHandler freezeHandler);
    ~RansomwareDetector();

    // Ingests a filesystem event from inotify watcher
    void recordFileEvent(pid_t pid, const std::string& path, const std::string& opType, const std::string& oldPath = "");

    // Sets custom burst window (default 2s) and burst threshold (default 15)
    void configureThresholds(double windowSeconds, size_t burstLimit);

    // Adds a safe development directory where burst score is reduced
    void addExemptedZone(const std::string& path);

    // Registers alert callback
    void setAlertCallback(AlertCallback cb) { alertCallback_ = cb; }

    // Evaluates magic bytes of file
    static bool checkMagicLoss(const std::string& path, const std::string& extension);

    void setParanoidMode(bool enabled) { paranoidMode_ = enabled; }
    bool isParanoidMode() const { return paranoidMode_; }

    // Gets current behavior alert history
    std::vector<BehaviorAlert> getAlertHistory(size_t limit = 100, const std::string& filterCategory = "");

    // Retrieves list of currently frozen PIDs
    std::vector<pid_t> getFrozenPids() const;

    // Remove or resume frozen PID
    void unmarkFrozen(pid_t pid);

private:
    void evaluatePid(pid_t pid);

    CanaryManager& canaryMgr_;
    FreezeHandler freezeHandler_;
    AlertCallback alertCallback_;

    mutable std::mutex detectorMutex_;
    TrustCache trustCache_;
    bool paranoidMode_{false};
    double windowSeconds_{2.0};
    size_t burstLimit_{15};

    // PID -> sliding window history of file operations
    std::unordered_map<pid_t, std::deque<FileOpRecord>> pidHistograms_;

    // Per-file pre-cached entropy (path -> entropy)
    std::unordered_map<std::string, double> entropyCache_;

    // Exempted safe development zones
    std::vector<std::string> exemptedZones_;

    // Alert history
    std::vector<BehaviorAlert> alertHistory_;

    // Set of currently frozen PIDs with their starttime and exe
    struct FrozenRecord {
        pid_t pid;
        std::string exe;
        uint64_t startTime;
        std::chrono::system_clock::time_point frozenAt;
    };
    std::unordered_map<pid_t, FrozenRecord> frozenPids_;
};

} // namespace kestrel
