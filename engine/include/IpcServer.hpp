#pragma once

#include "ScanEngine.hpp"
#include "QuarantineManager.hpp"
#include "Watchers.hpp"
#include "RansomwareDetector.hpp"
#include "PersistenceWatcher.hpp"
#include "ProcMonitor.hpp"
#include "RealtimePipeline.hpp"
#include <string>
#include <vector>
#include <thread>
#include <atomic>
#include <mutex>
#include <unordered_map>
#include <sys/socket.h>
#include <sys/un.h>

namespace kestrel {

struct IpcClientCredential {
    pid_t pid{0};
    uid_t uid{0};
    gid_t gid{0};
    bool isAdmin{false};
};

class IpcServer {
public:
    IpcServer(ScanEngine& scanEngine,
              QuarantineManager& quarantineMgr,
              InotifyWatcher& watcher,
              RansomwareDetector& ransomwareDetector,
              PersistenceWatcher& persistenceWatcher,
              CanaryManager& canaryMgr,
              ProcMonitor& procMonitor);
    ~IpcServer();

    bool start(const std::string& socketPath = "/run/kestrel/engine.sock");
    void stop();

    bool isRunning() const { return running_; }

    // Broadcasts an NDJSON alert event to all active subscriber client sockets
    void broadcastBehaviorAlert(const BehaviorAlert& alert);
    void broadcastLiveEvent(const LiveEvent& ev);
    void setRealtimePipeline(RealtimePipeline* p) { pipeline_ = p; }

    void setIntegrityAlarm(bool alarm) { logIntegrityAlarm_ = alarm; }
    bool getIntegrityAlarm() const { return logIntegrityAlarm_; }

private:
    void acceptLoop();
    void handleClient(int clientFd);
    std::string processJsonRpc(const std::string& requestStr, const IpcClientCredential& cred, int clientFd);

    ScanEngine& scanEngine_;
    QuarantineManager& quarantineMgr_;
    InotifyWatcher& watcher_;
    RansomwareDetector& ransomwareDetector_;
    PersistenceWatcher& persistenceWatcher_;
    CanaryManager& canaryMgr_;
    ProcMonitor& procMonitor_;
    RealtimePipeline* pipeline_{nullptr};

    int serverFd_{-1};
    std::string socketPath_;
    std::atomic<bool> running_{false};
    std::thread serverThread_;

    std::chrono::steady_clock::time_point startTime_;
    std::atomic<bool> logIntegrityAlarm_{false};
    std::string behaviorMode_{"Interactive"}; // "Interactive" or "Paranoid"
    int sensitivityThreshold_{75};
    std::vector<std::string> allowlist_;
    std::atomic<size_t> totalScannedFiles_{0};

    // Active subscribers for behavior alerts (NDJSON streaming)
    std::mutex subMutex_;
    std::vector<int> subscriberFds_;

    // Client rate-limiting map (fd -> request count in window)
    std::mutex rateLimitMutex_;
    std::unordered_map<int, std::pair<size_t, std::chrono::steady_clock::time_point>> rateLimits_;
};

} // namespace kestrel
