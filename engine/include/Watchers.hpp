#pragma once

#include <string>
#include <vector>
#include <functional>
#include <chrono>
#include <unordered_map>
#include <mutex>
#include <thread>
#include <atomic>
#include <filesystem>

namespace kestrel {

struct ProcessAttribution {
    pid_t pid{0};
    pid_t ppid{0};
    std::string exePath{"unknown (process exited)"};
    std::string cmdline;
    uid_t uid{0};
    gid_t gid{0};
    std::string startTime;
};

struct FileEvent {
    std::string path;
    std::string eventType; // "CREATE", "CLOSE_WRITE", "MOVED_TO", "EXEC_PERM"
    std::chrono::system_clock::time_point timestamp;
    ProcessAttribution process;
    bool isPriority{false}; // Entropy pre-filter >= 7.2
};

class ProcessAttributor {
public:
    static ProcessAttribution attributePid(pid_t pid);
    static ProcessAttribution findAttributionForFile(const std::string& filePath);
};

class InotifyWatcher {
public:
    using EventCallback = std::function<void(const FileEvent& event)>;

    InotifyWatcher();
    ~InotifyWatcher();

    bool addWatchZone(const std::string& path);
    void removeWatchZone(const std::string& path);
    void addExclusion(const std::string& path);

    bool start(EventCallback callback);
    void stop();

    void setPaused(bool p) { paused_ = p; }
    bool isPaused() const { return paused_; }
    bool isRunning() const { return running_; }
    std::vector<std::string> getWatchZones() {
        std::lock_guard<std::mutex> lock(watchMutex_);
        return watchZones_;
    }
    std::vector<std::string> getExclusions() {
        std::lock_guard<std::mutex> lock(watchMutex_);
        return exclusions_;
    }
    size_t getWatchedDirectoryCount();
    size_t getOverflowCount() const { return overflowCount_; }

private:
    void watchLoop();
    void addWatchRecursive(const std::filesystem::path& root);
    bool shouldDebounce(const std::string& path);

    int inotifyFd_{-1};
    std::atomic<bool> running_{false};
    std::atomic<bool> paused_{false};
    EventCallback callback_;
    std::thread workerThread_;

    std::mutex watchMutex_;
    std::unordered_map<int, std::string> wdToPath_;
    std::vector<std::string> watchZones_;
    std::vector<std::string> exclusions_;
    std::atomic<size_t> overflowCount_{0};

    // Sliding-window debounce map (path -> last seen time)
    std::mutex debounceMutex_;
    std::unordered_map<std::string, std::chrono::steady_clock::time_point> debounceMap_;
};

class FanotifyWatcher {
public:
    using EventCallback = std::function<void(const FileEvent& event, bool& allow)>;

    FanotifyWatcher();
    ~FanotifyWatcher();

    bool isSupported();
    bool start(EventCallback callback);
    void stop();

private:
    int fanotifyFd_{-1};
    std::atomic<bool> running_{false};
    EventCallback callback_;
    std::thread workerThread_;
};

} // namespace kestrel
