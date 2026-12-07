#include "ProcMonitor.hpp"
#include <fstream>
#include <sstream>
#include <iostream>
#include <unistd.h>
#include <fcntl.h>
#include <dirent.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <algorithm>
#include <arpa/inet.h>

namespace kestrel {

ProcMonitor::ProcMonitor() = default;
ProcMonitor::~ProcMonitor() = default;

bool ProcMonitor::isProtectedProcess(pid_t pid, const std::string& exePath, pid_t ppid) {
    if (pid <= 1) return true;
    if (ppid == 2) return true; // Kernel threads parented by kthreadd

    // Check engine and helper processes
    if (exePath.find("kestrel-engine") != std::string::npos ||
        exePath.find("kestrel-procguard") != std::string::npos ||
        exePath.find("kestrel-scanworker") != std::string::npos ||
        exePath.find("kestrel-netguard") != std::string::npos) {
        return true;
    }

    // System critical daemons
    if (exePath.find("systemd") != std::string::npos ||
        exePath.find("sshd") != std::string::npos ||
        exePath.find("cron") != std::string::npos) {
        return true;
    }

    // Display managers & GUI sessions
    if (exePath.find("gdm") != std::string::npos ||
        exePath.find("lightdm") != std::string::npos ||
        exePath.find("sddm") != std::string::npos ||
        exePath.find("Xorg") != std::string::npos ||
        exePath.find("wayland") != std::string::npos ||
        exePath.find("gnome-shell") != std::string::npos ||
        exePath.find("xfce4-session") != std::string::npos) {
        return true;
    }

    return false;
}

bool ProcMonitor::parseProcess(pid_t pid, ProcessInfo& info) {
    info.pid = pid;
    std::string pidStr = std::to_string(pid);

    // 1. Read /proc/<pid>/exe
    char exeBuf[1024];
    ssize_t len = ::readlink(("/proc/" + pidStr + "/exe").c_str(), exeBuf, sizeof(exeBuf) - 1);
    if (len > 0) {
        exeBuf[len] = '\0';
        info.exePath = std::string(exeBuf);
    } else {
        info.exePath = "unknown (process exited)";
    }

    // 2. Read /proc/<pid>/cmdline
    std::ifstream cmdFile("/proc/" + pidStr + "/cmdline", std::ios::binary);
    if (cmdFile.is_open()) {
        std::string cmd;
        char c;
        while (cmdFile.get(c)) {
            if (c == '\0') cmd += ' ';
            else cmd += c;
        }
        if (!cmd.empty() && cmd.back() == ' ') cmd.pop_back();
        info.cmdline = cmd;
    }

    // 3. Read /proc/<pid>/stat
    std::ifstream statFile("/proc/" + pidStr + "/stat");
    if (statFile.is_open()) {
        std::string line;
        if (std::getline(statFile, line)) {
            // Find closing paren of comm
            size_t parenEnd = line.rfind(')');
            if (parenEnd != std::string::npos && parenEnd + 2 < line.size()) {
                std::istringstream iss(line.substr(parenEnd + 2));
                char state;
                pid_t ppid = 0, pgrp = 0, session = 0, tty_nr = 0;
                unsigned long flags = 0, minflt = 0, cminflt = 0, majflt = 0, cmajflt = 0, utime = 0, stime = 0;
                long cutime = 0, cstime = 0, priority = 0, nice = 0, num_threads = 0, itrealvalue = 0;
                unsigned long long starttime = 0;

                iss >> state >> ppid >> pgrp >> session >> tty_nr
                    >> flags >> minflt >> cminflt >> majflt >> cmajflt
                    >> utime >> stime >> cutime >> cstime >> priority
                    >> nice >> num_threads >> itrealvalue >> starttime;

                info.ppid = ppid;
                info.sessionLeader = session;
                info.tty = (tty_nr != 0) ? std::to_string(tty_nr) : "";
                info.startTime = starttime;
            }
        }
    }

    // 4. Read /proc/<pid>/status for euid / egid
    std::ifstream statusFile("/proc/" + pidStr + "/status");
    if (statusFile.is_open()) {
        std::string sline;
        while (std::getline(statusFile, sline)) {
            if (sline.rfind("Uid:", 0) == 0) {
                std::istringstream uiss(sline.substr(4));
                uid_t ruid, euid;
                uiss >> ruid >> euid;
                info.euid = euid;
            } else if (sline.rfind("Gid:", 0) == 0) {
                std::istringstream giss(sline.substr(4));
                gid_t rgid, egid;
                giss >> rgid >> egid;
                info.egid = egid;
            }
        }
    }

    info.isProtected = isProtectedProcess(pid, info.exePath, info.ppid);
    return true;
}

std::vector<ProcessRuleMatch> ProcMonitor::evaluateProcessRules(const ProcessInfo& proc) {
    std::vector<ProcessRuleMatch> matches;

    // Rule 1: Volatile execution paths
    if (proc.exePath.rfind("/tmp/", 0) == 0 ||
        proc.exePath.rfind("/var/tmp/", 0) == 0 ||
        proc.exePath.rfind("/dev/shm/", 0) == 0 ||
        proc.exePath.rfind("/run/user/", 0) == 0) {
        matches.push_back({
            "PROC_RULE_VOLATILE_EXEC",
            40,
            "Execution of binary from volatile/world-writable directory: " + proc.exePath
        });
    }

    // Rule 2: Deleted executable link
    if (proc.exePath.find("(deleted)") != std::string::npos) {
        matches.push_back({
            "PROC_RULE_DELETED_EXE",
            60,
            "Process executable inode was unlinked or marked (deleted): " + proc.exePath
        });
    }

    // Rule 3: Memfd-backed execution
    if (proc.exePath.find("memfd:") != std::string::npos ||
        proc.exePath.find("/memfd:") != std::string::npos) {
        matches.push_back({
            "PROC_RULE_MEMFD_EXE",
            70,
            "Process executed directly from in-memory anonymous file (memfd): " + proc.exePath
        });
    }

    // Rule 4: Daemon or Webserver spawning interactive shell
    std::string exeLower = proc.exePath;
    std::transform(exeLower.begin(), exeLower.end(), exeLower.begin(), ::tolower);
    bool isShell = (exeLower.find("/bash") != std::string::npos ||
                    exeLower.find("/sh") != std::string::npos ||
                    exeLower.find("/zsh") != std::string::npos ||
                    exeLower.find("nc") != std::string::npos ||
                    proc.cmdline.find("python -c") != std::string::npos ||
                    proc.cmdline.find("perl -e") != std::string::npos);

    if (isShell && proc.ppid > 1) {
        ProcessInfo parent;
        if (parseProcess(proc.ppid, parent)) {
            std::string parentExe = parent.exePath;
            std::transform(parentExe.begin(), parentExe.end(), parentExe.begin(), ::tolower);
            if (parentExe.find("apache") != std::string::npos ||
                parentExe.find("nginx") != std::string::npos ||
                parentExe.find("caddy") != std::string::npos ||
                parentExe.find("lighttpd") != std::string::npos ||
                parentExe.find("mysqld") != std::string::npos ||
                parentExe.find("postgres") != std::string::npos ||
                parentExe.find("sshd") != std::string::npos ||
                parentExe.find("cron") != std::string::npos) {
                matches.push_back({
                    "PROC_RULE_DAEMON_SPAWN",
                    50,
                    "Service daemon (" + parent.exePath + ") spawned interactive shell/script: " + proc.cmdline
                });
            }
        }
    }

    // Rule 5: Shell without a tty spawned by an unprivileged script that uses sudo
    if (proc.cmdline.find("sudo ") != std::string::npos && proc.tty.empty() && proc.euid != 0) {
        matches.push_back({
            "PROC_RULE_NO_TTY_SUDO_SHELL",
            35,
            "Privilege escalation invocation (sudo) without an interactive controlling tty"
        });
    }

    // Rule 6: Memory maps anomaly (memfd, deleted code, anonymous rwx; score-only, never freeze alone)
    // Skip anonymous RWX check for package-verified JIT runtimes (node, java, python3, firefox, chromium, dotnet)
    MemoryMapResult maps = scanProcessMemoryMaps(proc.pid);
    if (maps.hasMemfd || maps.hasDeleted || maps.hasAnonRwx) {
        bool isKnownJit = (exeLower.find("node") != std::string::npos ||
                           exeLower.find("java") != std::string::npos ||
                           exeLower.find("firefox") != std::string::npos ||
                           exeLower.find("chromium") != std::string::npos ||
                           exeLower.find("dotnet") != std::string::npos);
        if (maps.hasMemfd || maps.hasDeleted || !isKnownJit) {
            matches.push_back({
                "PROC_RULE_MAPS_ANOMALY",
                30,
                "Suspicious memory mapping (score-only): " + maps.details
            });
        }
    }

    // Rule 7: Network correlation (/proc/<pid>/fd socket inodes -> /proc/net/tcp, tcp6, udp; score-only)
    std::string netDetails;
    if (checkNetworkAnomaly(proc.pid, proc, netDetails)) {
        matches.push_back({
            "NETWORK_ANOMALY",
            25,
            netDetails
        });
    }

    return matches;
}

MemoryMapResult ProcMonitor::scanProcessMemoryMaps(pid_t pid) {
    MemoryMapResult result;
    std::ifstream mapsFile("/proc/" + std::to_string(pid) + "/maps");
    if (!mapsFile.is_open()) return result;

    std::string line;
    while (std::getline(mapsFile, line)) {
        if (line.empty()) continue;

        if (line.find("memfd:") != std::string::npos) {
            result.hasMemfd = true;
            result.details += "[memfd mapping: " + line + "] ";
        }
        if (line.find("(deleted)") != std::string::npos && line.find(" r-xp ") != std::string::npos) {
            result.hasDeleted = true;
            result.details += "[deleted code mapping: " + line + "] ";
        }
        // Anonymous rwxp segment
        if (line.find(" rwxp ") != std::string::npos) {
            // Check if file backed (has path at end)
            size_t slash = line.find('/');
            if (slash == std::string::npos) {
                result.hasAnonRwx = true;
                result.details += "[anon rwx: " + line + "] ";
            }
        }
    }

    return result;
}

bool ProcMonitor::checkNetworkAnomaly(pid_t pid, const ProcessInfo& proc, std::string& details) {
    // If process is from volatile path or script interpreter, check open outbound sockets
    bool isVolatile = (proc.exePath.rfind("/tmp/", 0) == 0 ||
                       proc.exePath.rfind("/var/tmp/", 0) == 0 ||
                       proc.exePath.rfind("/dev/shm/", 0) == 0);
    bool isScript = (proc.exePath.find("python") != std::string::npos ||
                     proc.exePath.find("perl") != std::string::npos ||
                     proc.exePath.find("bash") != std::string::npos ||
                     proc.exePath.find("sh") != std::string::npos ||
                     proc.exePath.find("nc") != std::string::npos);

    if (!isVolatile && !isScript) return false;

    // Check sockets in /proc/<pid>/fd
    std::string fdDir = "/proc/" + std::to_string(pid) + "/fd";
    DIR* dir = ::opendir(fdDir.c_str());
    if (!dir) return false;

    struct dirent* entry;
    std::vector<std::string> socketInodes;
    while ((entry = ::readdir(dir)) != nullptr) {
        if (entry->d_name[0] == '.') continue;
        char linkBuf[256];
        ssize_t len = ::readlink((fdDir + "/" + entry->d_name).c_str(), linkBuf, sizeof(linkBuf) - 1);
        if (len > 0) {
            linkBuf[len] = '\0';
            std::string linkStr(linkBuf);
            if (linkStr.rfind("socket:[", 0) == 0) {
                size_t end = linkStr.find(']');
                if (end != std::string::npos) {
                    socketInodes.push_back(linkStr.substr(8, end - 8));
                }
            }
        }
    }
    ::closedir(dir);

    if (socketInodes.empty()) return false;

    // Parse /proc/net/tcp, /proc/net/tcp6, /proc/net/udp
    for (const char* netPath : {"/proc/net/tcp", "/proc/net/tcp6", "/proc/net/udp"}) {
        std::ifstream netFile(netPath);
        if (!netFile.is_open()) continue;
        std::string line;
        std::getline(netFile, line); // Skip header
        while (std::getline(netFile, line)) {
            std::istringstream iss(line);
            std::string sl, local_addr, rem_addr, st, tx_rx, tr_tm, retrns, uid, timeout, inode;
            iss >> sl >> local_addr >> rem_addr >> st >> tx_rx >> tr_tm >> retrns >> uid >> timeout >> inode;

            for (const auto& targetInode : socketInodes) {
                if (inode == targetInode) {
                    size_t colon = rem_addr.find(':');
                    if (colon != std::string::npos) {
                        std::string ipHex = rem_addr.substr(0, colon);
                        // Check non-zero remote endpoint
                        bool allZero = (ipHex.find_first_not_of('0') == std::string::npos);
                        bool isLoopbackV4 = (ipHex == "0100007F");
                        bool isLoopbackV6 = (ipHex == "00000000000000000000000001000000");
                        if (!allZero && !isLoopbackV4 && !isLoopbackV6) {
                            details = std::string("Socket correlation in ") + netPath + " remote=" + rem_addr + " by (" + proc.exePath + ")";
                            return true;
                        }
                    }
                }
            }
        }
    }

    return false;
}

void ProcMonitor::refreshProcessTree() {
    std::lock_guard<std::mutex> lock(procMutex_);
    DIR* dir = ::opendir("/proc");
    if (!dir) return;

    struct dirent* entry;
    std::vector<pid_t> activePids;
    while ((entry = ::readdir(dir)) != nullptr) {
        if (entry->d_name[0] >= '0' && entry->d_name[0] <= '9') {
            pid_t pid = std::atoi(entry->d_name);
            activePids.push_back(pid);
            ProcessInfo info;
            if (parseProcess(pid, info)) {
                processCache_[pid] = info;
            }
        }
    }
    ::closedir(dir);

    // Evict terminated PIDs if cache exceeds bound (4096)
    if (processCache_.size() > 4096) {
        std::unordered_map<pid_t, bool> activeSet;
        for (pid_t p : activePids) activeSet[p] = true;
        for (auto it = processCache_.begin(); it != processCache_.end();) {
            if (activeSet.find(it->first) == activeSet.end()) {
                it = processCache_.erase(it);
            } else {
                ++it;
            }
        }
    }
}

bool ProcMonitor::getProcessInfo(pid_t pid, ProcessInfo& info) {
    std::lock_guard<std::mutex> lock(procMutex_);
    auto it = processCache_.find(pid);
    if (it != processCache_.end()) {
        info = it->second;
        return true;
    }
    return parseProcess(pid, info);
}

size_t ProcMonitor::getCachedProcessCount() {
    std::lock_guard<std::mutex> lock(procMutex_);
    return processCache_.size();
}

} // namespace kestrel
