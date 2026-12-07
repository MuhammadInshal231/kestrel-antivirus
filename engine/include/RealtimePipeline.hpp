#pragma once

#include "ScanEngine.hpp"
#include "QuarantineManager.hpp"
#include "Watchers.hpp"
#include <string>
#include <vector>
#include <deque>
#include <map>
#include <unordered_map>
#include <mutex>
#include <condition_variable>
#include <thread>
#include <atomic>
#include <functional>
#include <chrono>

namespace kestrel {

struct LiveEvent {
    std::string timestamp;
    std::string eventType; // created, modified, executed, moved, behavior_alert, system_alert
    std::string path;
    std::string verdict;
    int score{0};
    std::string action;    // none, quarantined, alerted, deferred, timeout_retry
    double latencyMs{0.0};
    std::string provenance;
    std::string details;
};

struct QueuedScanItem {
    std::string path;
    std::string eventType;
    int priority{1}; // 3=exec/script, 2=Downloads/tmp, 1=other
    int retries{0};
    std::chrono::steady_clock::time_point readyAt;
    uint64_t seq{0};
};

class RealtimePipeline {
public:
    RealtimePipeline(ScanEngine& scanEngine, QuarantineManager& quarantineMgr, const std::string& auditLogPath);
    ~RealtimePipeline();

    void start(int workerCount = 2);
    void stop();

    // Events pushed from InotifyWatcher or Behavior/Canary callbacks
    void enqueueFileEvent(const FileEvent& ev);
    void pushBehaviorAlert(const std::string& alertType, const std::string& path, const std::string& details);

    // Part 1: Service mode, state & pause
    void setServiceMode(const std::string& mode) { serviceMode_ = mode; }
    std::string getServiceMode() const { return serviceMode_; }
    std::string getProtectionState();
    void pauseForMinutes(int minutes, const std::string& who);
    void setProtectionEnabled(bool enabled, const std::string& who);
    void setWatchDegraded(bool degraded, size_t watched, size_t total);

    // Part 2 & 3 & 4: Config setters
    void setDebounceMs(int ms) { debounceMs_ = ms; }
    void setMaxQueueSize(size_t n) { maxQueueSize_ = n; }
    void setWorkerCount(int n);
    void setResponseMode(const std::string& mode);
    std::string getResponseMode() const;
    void setRealtimeTimeoutSec(int sec) { realtimeTimeoutSec_ = sec; }
    void setOndemandTimeoutSec(int sec) { ondemandTimeoutSec_ = sec; }
    void setArchiveTimeoutSec(int sec) { archiveTimeoutSec_ = sec; }
    int getRealtimeTimeoutSec() const { return realtimeTimeoutSec_; }
    int getOndemandTimeoutSec() const { return ondemandTimeoutSec_; }
    int getArchiveTimeoutSec() const { return archiveTimeoutSec_; }
    void setDpkgLockPaths(const std::vector<std::string>& paths);
    void setSelfProtectedPaths(const std::vector<std::string>& paths);
    void resetCircuitBreaker(const std::string& who);
    bool isCircuitBreakerTripped() const { return circuitBreakerTripped_; }

    // Metrics & Live Events
    size_t getQueueDepth();
    size_t getDroppedCount() const { return droppedCount_; }
    int getActiveWorkers() const { return activeWorkers_; }
    int getWorkerCount() const { return workerCount_; }
    double getAvgScanMs() const;
    double getEventsPerMinute();
    bool isThrottled();
    size_t getWatchedCount() const { return watchedFolders_; }
    size_t getTotalTargetFolders() const { return totalTargetFolders_; }
    std::string getLastDetectionText() const;
    std::vector<LiveEvent> getRecentEvents(size_t maxCount = 200);

    using LiveEventCallback = std::function<void(const LiveEvent&)>;
    void setLiveEventCallback(LiveEventCallback cb) { liveCb_ = std::move(cb); }

    // Exposed for unit testing / direct policy evaluation
    std::string applyResponsePolicy(const ScanResult& res, const std::string& eventType);

private:
    void workerLoop();
    void schedulerLoop();
    bool isSelfPath(const std::string& path) const;
    bool isPartialDownload(const std::string& path) const;
    bool isPackageManagerLocked() const;
    bool isSystemPath(const std::string& path) const;
    int computePriority(const std::string& path) const;
    void recordLiveEvent(const LiveEvent& ev);
    void logAudit(const std::string& level, const std::string& msg, const std::string& detailsJson);

    ScanEngine& scanEngine_;
    QuarantineManager& quarantineMgr_;
    std::string auditLogPath_;

    std::atomic<bool> running_{false};
    std::string serviceMode_{"DEV"};
    std::atomic<bool> protectionEnabled_{true};
    std::atomic<bool> watchDegraded_{false};
    std::atomic<size_t> watchedFolders_{0};
    std::atomic<size_t> totalTargetFolders_{0};
    std::chrono::steady_clock::time_point pauseUntil_{};
    std::mutex stateMutex_;

    int debounceMs_{1500};
    size_t maxQueueSize_{1000};
    int workerCount_{2};
    std::string responseMode_{"Automatic"};
    int realtimeTimeoutSec_{10};
    int ondemandTimeoutSec_{60};
    int archiveTimeoutSec_{20};

    std::vector<std::string> dpkgLockPaths_{
        "/var/lib/dpkg/lock-frontend", "/var/lib/dpkg/lock", "/var/lib/apt/lists/lock"
    };
    std::vector<std::string> selfProtectedPaths_;
    std::vector<std::string> deferredPkgPaths_;

    std::mutex queueMutex_;
    std::condition_variable queueCv_;
    std::unordered_map<std::string, QueuedScanItem> pendingMap_; // deduplicated by path
    uint64_t nextSeq_{1};
    std::atomic<size_t> droppedCount_{0};
    std::atomic<int> activeWorkers_{0};

    std::atomic<bool> circuitBreakerTripped_{false};
    std::deque<std::chrono::steady_clock::time_point> recentQuarantines_;
    std::mutex cbMutex_;

    std::mutex statsMutex_;
    double totalScanMs_{0.0};
    size_t totalScans_{0};
    std::deque<std::chrono::steady_clock::time_point> eventTimes_;
    std::string lastDetection_{"None"};

    std::mutex eventsMutex_;
    std::deque<LiveEvent> recentEvents_;
    LiveEventCallback liveCb_;

    std::vector<std::thread> workers_;
    std::thread schedulerThread_;
};

} // namespace kestrel
