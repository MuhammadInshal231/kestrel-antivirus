#pragma once

#include <string>
#include <vector>
#include <unordered_map>
#include <mutex>
#include <chrono>
#include <memory>
#include <filesystem>

namespace kestrel {

struct ProcessInfo {
    pid_t pid{0};
    pid_t ppid{0};
    pid_t sessionLeader{0};
    std::string exePath;
    std::string cmdline;
    uid_t euid{0};
    gid_t egid{0};
    std::string tty;
    uint64_t startTime{0};
    bool isProtected{false};
    bool isTrusted{false};
};

struct ProcessRuleMatch {
    std::string ruleId;
    int weight{0};
    std::string evidence;
};

struct MemoryMapResult {
    bool hasMemfd{false};
    bool hasDeleted{false};
    bool hasAnonRwx{false};
    bool isJitProcess{false};
    std::string details;
};

class ProcMonitor {
public:
    ProcMonitor();
    ~ProcMonitor();

    // Parses a single process entry from /proc/<pid>
    static bool parseProcess(pid_t pid, ProcessInfo& info);

    // Checks if a process is protected (PID 1, kernel threads, display manager, sshd, engine)
    static bool isProtectedProcess(pid_t pid, const std::string& exePath, pid_t ppid);

    // Evaluates static process rules (volatile exec, daemon shells, deleted exe, memfd)
    std::vector<ProcessRuleMatch> evaluateProcessRules(const ProcessInfo& proc);

    // Analyzes /proc/<pid>/maps for suspicious mappings (memfd, deleted, anon rwx)
    static MemoryMapResult scanProcessMemoryMaps(pid_t pid);

    // Analyzes /proc/<pid>/fd network sockets and correlates with /proc/net/tcp, udp
    static bool checkNetworkAnomaly(pid_t pid, const ProcessInfo& proc, std::string& details);

    // Scans all processes in /proc and updates internal process cache
    void refreshProcessTree();

    // Retrieves cached process info
    bool getProcessInfo(pid_t pid, ProcessInfo& info);

    // Bounded process cache size
    size_t getCachedProcessCount();

private:
    std::mutex procMutex_;
    std::unordered_map<pid_t, ProcessInfo> processCache_;
};

} // namespace kestrel
