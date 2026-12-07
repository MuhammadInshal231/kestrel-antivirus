#pragma once

#include "ProcMonitor.hpp"
#include "TrustCache.hpp"
#include "RansomwareDetector.hpp"
#include <string>
#include <vector>
#include <unordered_map>
#include <mutex>
#include <functional>
#include <filesystem>

namespace kestrel {

struct PersistenceEvent {
    std::string path;
    std::string opType;
    std::string sha256Before;
    std::string sha256After;
    size_t size{0};
    int changedLines{0};
    pid_t authorPid{0};
    std::string authorExe;
    std::string authorCmdline;
    uid_t authorUid{0};
    gid_t authorGid{0};
    bool isPackageManager{false};
};

class PersistenceWatcher {
public:
    using AlertCallback = std::function<void(const BehaviorAlert& alert)>;

    PersistenceWatcher(TrustCache& trustCache);
    ~PersistenceWatcher();

    // Adds a directory or file path to be monitored for persistence tampering
    void addPersistenceZone(const std::string& path);

    // Records and evaluates a filesystem change in a persistence location
    void onPersistenceFileChange(const std::string& path,
                                 const std::string& opType,
                                 pid_t pid,
                                 const std::string& auditLogPath);

    void setAlertCallback(AlertCallback cb) { alertCallback_ = cb; }

    std::vector<std::string> getMonitoredZones() const;
    bool isInPersistenceZone(const std::string& path) const;

private:
    TrustCache& trustCache_;
    AlertCallback alertCallback_;
    mutable std::mutex mutex_;
    std::vector<std::string> zones_;

    // Path -> last known SHA-256 and line count
    std::unordered_map<std::string, std::string> fileHashes_;
    std::unordered_map<std::string, size_t> fileLines_;
};

} // namespace kestrel
