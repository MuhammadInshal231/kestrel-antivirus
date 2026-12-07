#include "Watchers.hpp"
#include "FuzzyHash.hpp"
#include <sys/inotify.h>
#include <sys/fanotify.h>
#include <sys/stat.h>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <fstream>
#include <iostream>
#include <cstring>
#include <algorithm>

namespace kestrel {

// -------------------------------------------------------------
// Process Attribution (/proc/<pid>)
// -------------------------------------------------------------
ProcessAttribution ProcessAttributor::attributePid(pid_t pid) {
    ProcessAttribution attr;
    if (pid <= 0) return attr;
    attr.pid = pid;

    std::string procPath = "/proc/" + std::to_string(pid);

    // Read exe symlink
    char exeBuf[PATH_MAX];
    ssize_t len = ::readlink((procPath + "/exe").c_str(), exeBuf, sizeof(exeBuf) - 1);
    if (len > 0) {
        exeBuf[len] = '\0';
        attr.exePath = exeBuf;
    }

    // Read cmdline
    std::ifstream cmdFile(procPath + "/cmdline", std::ios::binary);
    if (cmdFile.is_open()) {
        std::string cmd;
        char ch;
        while (cmdFile.get(ch)) {
            cmd += (ch == '\0') ? ' ' : ch;
        }
        attr.cmdline = cmd;
    }

    // Read stat for PPID
    std::ifstream statFile(procPath + "/stat");
    if (statFile.is_open()) {
        std::string dummy, comm;
        char state;
        pid_t ppid = 0;
        statFile >> dummy >> comm >> state >> ppid;
        attr.ppid = ppid;
    }

    // Read status for UID/GID
    std::ifstream statusFile(procPath + "/status");
    if (statusFile.is_open()) {
        std::string line;
        while (std::getline(statusFile, line)) {
            if (line.rfind("Uid:", 0) == 0) {
                std::sscanf(line.c_str(), "Uid:\t%d", &attr.uid);
            } else if (line.rfind("Gid:", 0) == 0) {
                std::sscanf(line.c_str(), "Gid:\t%d", &attr.gid);
            }
        }
    }

    return attr;
}

ProcessAttribution ProcessAttributor::findAttributionForFile(const std::string& filePath) {
    // Best-effort check through /proc/*/fd to identify active writer
    DIR* procDir = opendir("/proc");
    if (!procDir) return attributePid(0);

    struct dirent* entry = nullptr;
    while ((entry = readdir(procDir)) != nullptr) {
        if (entry->d_type == DT_DIR && isdigit(entry->d_name[0])) {
            pid_t pid = std::atoi(entry->d_name);
            if (pid == ::getpid()) continue;
            std::string fdDirPath = std::string("/proc/") + entry->d_name + "/fd";
            DIR* fdDir = opendir(fdDirPath.c_str());
            if (fdDir) {
                struct dirent* fdEntry = nullptr;
                while ((fdEntry = readdir(fdDir)) != nullptr) {
                    if (fdEntry->d_name[0] != '.') {
                        std::string linkPath = fdDirPath + "/" + fdEntry->d_name;
                        char targetBuf[PATH_MAX];
                        ssize_t tlen = ::readlink(linkPath.c_str(), targetBuf, sizeof(targetBuf) - 1);
                        if (tlen > 0) {
                            targetBuf[tlen] = '\0';
                            if (filePath == targetBuf) {
                                closedir(fdDir);
                                closedir(procDir);
                                return attributePid(pid);
                            }
                        }
                    }
                }
                closedir(fdDir);
            }
        }
    }
    closedir(procDir);
    return attributePid(0);
}

// -------------------------------------------------------------
// InotifyWatcher Implementation
// -------------------------------------------------------------
InotifyWatcher::InotifyWatcher() {
    inotifyFd_ = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
}

InotifyWatcher::~InotifyWatcher() {
    stop();
    if (inotifyFd_ >= 0) {
        ::close(inotifyFd_);
        inotifyFd_ = -1;
    }
}

bool InotifyWatcher::addWatchZone(const std::string& path) {
    std::lock_guard<std::mutex> lock(watchMutex_);
    watchZones_.push_back(path);
    if (running_) {
        addWatchRecursive(path);
    }
    return true;
}

void InotifyWatcher::removeWatchZone(const std::string& path) {
    std::lock_guard<std::mutex> lock(watchMutex_);
    watchZones_.erase(std::remove(watchZones_.begin(), watchZones_.end(), path), watchZones_.end());
}

void InotifyWatcher::addExclusion(const std::string& path) {
    std::lock_guard<std::mutex> lock(watchMutex_);
    exclusions_.push_back(path);
}

size_t InotifyWatcher::getWatchedDirectoryCount() {
    std::lock_guard<std::mutex> lock(watchMutex_);
    return wdToPath_.size();
}

void InotifyWatcher::addWatchRecursive(const std::filesystem::path& root) {
    std::error_code ec;
    if (!std::filesystem::exists(root, ec) || !std::filesystem::is_directory(root, ec)) {
        return;
    }

    uint32_t mask = IN_CREATE | IN_CLOSE_WRITE | IN_MOVED_TO | IN_ATTRIB | IN_Q_OVERFLOW;
    int wd = inotify_add_watch(inotifyFd_, root.string().c_str(), mask);
    if (wd >= 0) {
        wdToPath_[wd] = root.string();
    } else if (errno == ENOSPC) {
        overflowCount_++;
        return;
    }

    std::filesystem::recursive_directory_iterator iter(root, std::filesystem::directory_options::skip_permission_denied, ec);
    std::filesystem::recursive_directory_iterator end;

    while (!ec && iter != end) {
        if (iter->is_directory(ec)) {
            std::string pStr = iter->path().string();
            bool excluded = false;
            for (const auto& ex : exclusions_) {
                if (pStr.rfind(ex, 0) == 0) {
                    excluded = true;
                    break;
                }
            }
            if (!excluded) {
                int swd = inotify_add_watch(inotifyFd_, pStr.c_str(), mask);
                if (swd >= 0) {
                    wdToPath_[swd] = pStr;
                }
            }
        }
        iter.increment(ec);
    }
}

bool InotifyWatcher::shouldDebounce(const std::string& path) {
    // Never debounce canary decoy files
    if (path.find(".kestrel_canary.") != std::string::npos) {
        return false;
    }
    // Ignore temporary browser download extensions
    for (const std::string ext : {".part", ".crdownload", ".tmp"}) {
        if (path.size() > ext.size() && path.rfind(ext) == path.size() - ext.size()) {
            return true;
        }
    }

    std::lock_guard<std::mutex> lock(debounceMutex_);
    auto now = std::chrono::steady_clock::now();
    auto it = debounceMap_.find(path);
    if (it != debounceMap_.end()) {
        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(now - it->second).count();
        if (elapsed < 300) { // 300ms sliding debounce window
            it->second = now;
            return true;
        }
    }
    debounceMap_[path] = now;
    return false;
}

bool InotifyWatcher::start(EventCallback callback) {
    if (inotifyFd_ < 0) return false;
    callback_ = callback;
    running_ = true;

    {
        std::lock_guard<std::mutex> lock(watchMutex_);
        for (const auto& zone : watchZones_) {
            addWatchRecursive(zone);
        }
    }

    workerThread_ = std::thread(&InotifyWatcher::watchLoop, this);
    return true;
}

void InotifyWatcher::stop() {
    if (running_) {
        running_ = false;
        if (workerThread_.joinable()) {
            workerThread_.join();
        }
    }
}

void InotifyWatcher::watchLoop() {
    char buffer[16384] __attribute__((aligned(__alignof__(struct inotify_event))));

    while (running_) {
        ssize_t bytesRead = ::read(inotifyFd_, buffer, sizeof(buffer));
        if (bytesRead < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                std::this_thread::sleep_for(std::chrono::milliseconds(20));
                continue;
            }
            break;
        }

        ssize_t i = 0;
        while (i < bytesRead) {
            struct inotify_event* event = reinterpret_cast<struct inotify_event*>(&buffer[i]);

            if (event->mask & IN_Q_OVERFLOW) {
                overflowCount_++;
                // Rescan watched zones on overflow
                {
                    std::lock_guard<std::mutex> lock(watchMutex_);
                    for (const auto& zone : watchZones_) {
                        addWatchRecursive(zone);
                    }
                }
            } else if (event->len > 0) {
                std::string parentDir = "";
                {
                    std::lock_guard<std::mutex> lock(watchMutex_);
                    auto it = wdToPath_.find(event->wd);
                    if (it != wdToPath_.end()) parentDir = it->second;
                }

                if (!parentDir.empty()) {
                    std::filesystem::path fullPath = std::filesystem::path(parentDir) / event->name;
                    std::string fullPathStr = fullPath.string();

                    // Automatically add watch if newly created subdirectory
                    if ((event->mask & IN_ISDIR) && (event->mask & (IN_CREATE | IN_MOVED_TO))) {
                        std::lock_guard<std::mutex> lock(watchMutex_);
                        addWatchRecursive(fullPath);
                    } else if (!(event->mask & IN_ISDIR)) {
                        if (!shouldDebounce(fullPathStr)) {
                            FileEvent fe;
                            fe.path = fullPathStr;
                            fe.timestamp = std::chrono::system_clock::now();
                            if (event->mask & IN_CREATE) fe.eventType = "created";
                            else if (event->mask & IN_CLOSE_WRITE) fe.eventType = "modified";
                            else if (event->mask & IN_MOVED_TO) fe.eventType = "moved";
                            else if (event->mask & IN_ATTRIB) {
                                struct stat ast{};
                                if (::lstat(fullPathStr.c_str(), &ast) != 0 || (ast.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) == 0) {
                                    i += sizeof(struct inotify_event) + event->len;
                                    continue;
                                }
                                fe.eventType = "executed";
                            }

                            // Fast Entropy pre-filter on initial chunks
                            std::ifstream fchk(fullPathStr, std::ios::binary);
                            if (fchk.is_open()) {
                                std::vector<unsigned char> preBuf(4096);
                                fchk.read(reinterpret_cast<char*>(preBuf.data()), preBuf.size());
                                size_t gc = fchk.gcount();
                                if (gc > 128) {
                                    double ent = EntropyUtil::calculateShannonEntropy(preBuf.data(), gc);
                                    if (ent >= 7.2) {
                                        fe.isPriority = true;
                                    }
                                }
                            }

                            // Process attribution
                            fe.process = ProcessAttributor::findAttributionForFile(fullPathStr);

                            if (callback_) {
                                callback_(fe);
                            }
                        }
                    }
                }
            }

            i += sizeof(struct inotify_event) + event->len;
        }
    }
}

// -------------------------------------------------------------
// FanotifyWatcher Implementation (Optional, Mount-Wide & Exec)
// -------------------------------------------------------------
FanotifyWatcher::FanotifyWatcher() {
    fanotifyFd_ = fanotify_init(FAN_CLASS_CONTENT | FAN_NONBLOCK | FAN_CLOEXEC, O_RDONLY | O_LARGEFILE);
}

FanotifyWatcher::~FanotifyWatcher() {
    stop();
    if (fanotifyFd_ >= 0) {
        ::close(fanotifyFd_);
        fanotifyFd_ = -1;
    }
}

bool FanotifyWatcher::isSupported() {
    return (fanotifyFd_ >= 0);
}

bool FanotifyWatcher::start(EventCallback callback) {
    if (!isSupported()) return false;
    callback_ = callback;
    running_ = true;

    // Fail-open blocking mode on executions (FAN_OPEN_EXEC_PERM)
    fanotify_mark(fanotifyFd_, FAN_MARK_ADD | FAN_MARK_MOUNT, FAN_OPEN_EXEC_PERM | FAN_CLOSE_WRITE, AT_FDCWD, "/");

    workerThread_ = std::thread([this]() {
        char buf[4096];
        while (running_) {
            ssize_t len = ::read(fanotifyFd_, buf, sizeof(buf));
            if (len <= 0) {
                std::this_thread::sleep_for(std::chrono::milliseconds(50));
                continue;
            }

            struct fanotify_event_metadata* metadata = reinterpret_cast<struct fanotify_event_metadata*>(buf);
            while (FAN_EVENT_OK(metadata, len)) {
                if (metadata->mask & FAN_OPEN_EXEC_PERM) {
                    struct fanotify_response response;
                    response.fd = metadata->fd;
                    response.response = FAN_ALLOW; // Fail-open default to never deadlock system

                    bool allow = true;
                    if (callback_ && metadata->fd >= 0) {
                        char pathBuf[PATH_MAX];
                        std::string fdLink = "/proc/self/fd/" + std::to_string(metadata->fd);
                        ssize_t plen = ::readlink(fdLink.c_str(), pathBuf, sizeof(pathBuf) - 1);
                        if (plen > 0) {
                            pathBuf[plen] = '\0';
                            FileEvent fe;
                            fe.path = pathBuf;
                            fe.eventType = "OPEN_EXEC_PERM";
                            fe.process = ProcessAttributor::attributePid(metadata->pid);
                            callback_(fe, allow);
                        }
                    }

                    response.response = allow ? FAN_ALLOW : FAN_DENY;
                    ssize_t wr = write(fanotifyFd_, &response, sizeof(response));
                    (void)wr;
                }
                if (metadata->fd >= 0) ::close(metadata->fd);
                metadata = FAN_EVENT_NEXT(metadata, len);
            }
        }
    });

    return true;
}

void FanotifyWatcher::stop() {
    if (running_) {
        running_ = false;
        if (workerThread_.joinable()) workerThread_.join();
    }
}

} // namespace kestrel
