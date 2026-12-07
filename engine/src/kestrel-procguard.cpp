#include "ProcMonitor.hpp"
#include <iostream>
#include <fstream>
#include <sstream>
#include <vector>
#include <cstring>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <sys/stat.h>
#include <sys/resource.h>

#ifndef SYS_pidfd_open
#define SYS_pidfd_open 434
#endif

#ifndef SYS_pidfd_send_signal
#define SYS_pidfd_send_signal 424
#endif

// kestrel-procguard:
// Dedicated helper holding CAP_KILL, CAP_SYS_PTRACE, and CAP_DAC_READ_SEARCH.
// Performs process freezing (SIGSTOP), resumption (SIGCONT), termination (SIGKILL),
// memory map inspection, and bounded memory dumps.
//
// Rules enforced:
// 1. Refuses to signal any protected process (PID 1, kernel threads, engine ancestors, sshd, display managers).
// 2. Uses pidfd_open + pidfd_send_signal to prevent PID reuse race conditions.
// 3. Verifies expected executable path and starttime if supplied.

static bool sendSignalViaPidfd(pid_t pid, int sig, const std::string& expectedExe, uint64_t expectedStartTime, std::string& err) {
    kestrel::ProcessInfo info;
    if (!kestrel::ProcMonitor::parseProcess(pid, info)) {
        err = "Process not found or already exited: PID " + std::to_string(pid);
        return false;
    }

    // Protection check
    if (info.isProtected) {
        err = "REFUSED: Target PID " + std::to_string(pid) + " (" + info.exePath + ") is a PROTECTED process";
        return false;
    }

    // Start time and exe validation to prevent PID reuse attacks
    if (expectedStartTime != 0 && info.startTime != expectedStartTime) {
        err = "PID reuse detected! Expected starttime " + std::to_string(expectedStartTime) + ", got " + std::to_string(info.startTime);
        return false;
    }
    if (!expectedExe.empty() && info.exePath != expectedExe && info.exePath.find(expectedExe) == std::string::npos) {
        err = "PID identity mismatch! Expected exe " + expectedExe + ", got " + info.exePath;
        return false;
    }

    // Use pidfd_open + pidfd_send_signal exclusively (no plain kill() fallback to prevent PID reuse races)
    int pfd = static_cast<int>(::syscall(SYS_pidfd_open, pid, 0));
    if (pfd < 0) {
        err = "pidfd_open failed: " + std::string(strerror(errno));
        return false;
    }

    // Re-verify process identity after opening pidfd
    kestrel::ProcessInfo postInfo;
    if (!kestrel::ProcMonitor::parseProcess(pid, postInfo) ||
        (expectedStartTime != 0 && postInfo.startTime != expectedStartTime) ||
        (!expectedExe.empty() && postInfo.exePath != expectedExe && postInfo.exePath.find(expectedExe) == std::string::npos)) {
        ::close(pfd);
        err = "PID identity changed during pidfd_open (possible PID reuse)";
        return false;
    }

    long ret = ::syscall(SYS_pidfd_send_signal, pfd, sig, nullptr, 0);
    int savedErrno = errno;
    ::close(pfd);
    if (ret == 0) return true;

    err = "pidfd_send_signal failed: " + std::string(strerror(savedErrno));
    return false;
}

static bool dumpProcessMemory(pid_t pid, const std::string& outputPath, size_t maxBytes = 16 * 1024 * 1024) {
    kestrel::ProcessInfo info;
    if (!kestrel::ProcMonitor::parseProcess(pid, info) || info.isProtected) {
        return false;
    }

    std::ifstream maps("/proc/" + std::to_string(pid) + "/maps");
    if (!maps.is_open()) return false;

    int memFd = ::open(("/proc/" + std::to_string(pid) + "/mem").c_str(), O_RDONLY);
    if (memFd < 0) return false;

    int outFd = ::open(outputPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (outFd < 0) {
        ::close(memFd);
        return false;
    }

    size_t totalWritten = 0;
    std::string line;
    std::vector<char> buf(64 * 1024);

    while (std::getline(maps, line) && totalWritten < maxBytes) {
        // Read start and end addresses
        size_t dash = line.find('-');
        size_t space = line.find(' ');
        if (dash != std::string::npos && space != std::string::npos && dash < space) {
            uintptr_t start = std::stoull(line.substr(0, dash), nullptr, 16);
            uintptr_t end = std::stoull(line.substr(dash + 1, space - dash - 1), nullptr, 16);

            // Only dump readable segments
            std::string perms = line.substr(space + 1, 4);
            if (perms[0] == 'r') {
                size_t segLen = end - start;
                size_t toRead = std::min(segLen, maxBytes - totalWritten);
                toRead = std::min(toRead, size_t(512 * 1024)); // Chunk limit

                ssize_t n = ::pread(memFd, buf.data(), toRead, start);
                if (n > 0) {
                    ssize_t wn = ::write(outFd, buf.data(), n);
                    (void)wn;
                    totalWritten += n;
                }
            }
        }
    }

    ::close(memFd);
    ::close(outFd);
    return true;
}

static std::string handleCommand(const std::string& cmdLine) {
    std::istringstream iss(cmdLine);
    std::string cmd;
    iss >> cmd;

    if (cmd == "FREEZE") {
        pid_t pid;
        iss >> pid;
        std::string expectedExe, err;
        uint64_t expectedStartTime = 0;
        iss >> expectedExe >> expectedStartTime;

        if (sendSignalViaPidfd(pid, SIGSTOP, expectedExe, expectedStartTime, err)) {
            return "{\"status\":\"OK\",\"action\":\"FROZEN\",\"pid\":" + std::to_string(pid) + "}\n";
        } else {
            return "{\"status\":\"ERROR\",\"error\":\"" + err + "\",\"pid\":" + std::to_string(pid) + "}\n";
        }
    } else if (cmd == "RESUME") {
        pid_t pid;
        iss >> pid;
        std::string expectedExe, err;
        uint64_t expectedStartTime = 0;
        iss >> expectedExe >> expectedStartTime;

        if (sendSignalViaPidfd(pid, SIGCONT, expectedExe, expectedStartTime, err)) {
            return "{\"status\":\"OK\",\"action\":\"RESUMED\",\"pid\":" + std::to_string(pid) + "}\n";
        } else {
            return "{\"status\":\"ERROR\",\"error\":\"" + err + "\",\"pid\":" + std::to_string(pid) + "}\n";
        }
    } else if (cmd == "KILL") {
        pid_t pid;
        iss >> pid;
        std::string expectedExe, err;
        uint64_t expectedStartTime = 0;
        iss >> expectedExe >> expectedStartTime;

        if (sendSignalViaPidfd(pid, SIGKILL, expectedExe, expectedStartTime, err)) {
            return "{\"status\":\"OK\",\"action\":\"KILLED\",\"pid\":" + std::to_string(pid) + "}\n";
        } else {
            return "{\"status\":\"ERROR\",\"error\":\"" + err + "\",\"pid\":" + std::to_string(pid) + "}\n";
        }
    } else if (cmd == "MEM_SCAN") {
        pid_t pid;
        iss >> pid;
        auto res = kestrel::ProcMonitor::scanProcessMemoryMaps(pid);
        return "{\"status\":\"OK\",\"pid\":" + std::to_string(pid)
               + ",\"has_memfd\":" + (res.hasMemfd ? "true" : "false")
               + ",\"has_deleted\":" + (res.hasDeleted ? "true" : "false")
               + ",\"has_anon_rwx\":" + (res.hasAnonRwx ? "true" : "false")
               + ",\"details\":\"" + res.details + "\"}\n";
    } else if (cmd == "MEM_DUMP") {
        pid_t pid;
        std::string outPath;
        iss >> pid >> outPath;
        // Restrict dump output to staging directory only
        std::string allowedPrefix = "/var/lib/kestrel/dumps/";
#ifdef KESTREL_TEST_BUILD
        if (outPath.rfind("/tmp/kestrel_dumps/", 0) == 0) allowedPrefix = "/tmp/kestrel_dumps/";
#endif
        if (outPath.rfind(allowedPrefix, 0) != 0 || outPath.find("..") != std::string::npos) {
            return "{\"status\":\"ERROR\",\"error\":\"Refused: dump path outside staging directory\"}\n";
        }
        bool ok = dumpProcessMemory(pid, outPath);
        return ok ? "{\"status\":\"OK\",\"action\":\"DUMPED\",\"path\":\"" + outPath + "\"}\n"
                  : "{\"status\":\"ERROR\",\"error\":\"Failed to dump process memory\"}\n";
    }

    return "{\"status\":\"ERROR\",\"error\":\"Unknown command\"}\n";
}

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cerr << "Usage: kestrel-procguard --freeze <pid> [exe] [starttime]\n"
                  << "       kestrel-procguard --resume <pid> [exe] [starttime]\n"
                  << "       kestrel-procguard --kill <pid> [exe] [starttime]\n"
                  << "       kestrel-procguard --mem-scan <pid>\n"
                  << "       kestrel-procguard --mem-dump <pid> <out_path>\n"
                  << "       kestrel-procguard --daemon <socket_path>\n";
        return 1;
    }

    std::string action = argv[1];

    if (action == "--socketpair") {
        // Engine-managed socketpair communication (fd 3 or specified fd)
        int fd = (argc >= 3) ? std::atoi(argv[2]) : STDIN_FILENO;
        char lineBuf[1024];
        while (true) {
            ssize_t n = ::read(fd, lineBuf, sizeof(lineBuf) - 1);
            if (n <= 0) break;
            lineBuf[n] = '\0';
            std::string resp = handleCommand(std::string(lineBuf));
            ssize_t wn = ::write(fd, resp.c_str(), resp.size());
            (void)wn;
        }
        return 0;
    }

    if (action == "--daemon") {
        std::string sockPath = (argc >= 3) ? argv[2] : "/run/kestrel/procguard.sock";
        ::unlink(sockPath.c_str());

        int sfd = ::socket(AF_UNIX, SOCK_STREAM, 0);
        if (sfd < 0) return 1;

        struct sockaddr_un addr;
        std::memset(&addr, 0, sizeof(addr));
        addr.sun_family = AF_UNIX;
        std::strncpy(addr.sun_path, sockPath.c_str(), sizeof(addr.sun_path) - 1);

        if (::bind(sfd, (struct sockaddr*)&addr, sizeof(addr)) != 0) {
            ::close(sfd);
            return 1;
        }
        ::listen(sfd, 10);
        ::chmod(sockPath.c_str(), 0600);

        while (true) {
            int cfd = ::accept(sfd, nullptr, nullptr);
            if (cfd < 0) break;
            char lineBuf[1024];
            ssize_t n = ::read(cfd, lineBuf, sizeof(lineBuf) - 1);
            if (n > 0) {
                lineBuf[n] = '\0';
                std::string resp = handleCommand(std::string(lineBuf));
                ssize_t wn = ::write(cfd, resp.c_str(), resp.size());
                (void)wn;
            }
            ::close(cfd);
        }
        ::close(sfd);
        return 0;
    }

    // CLI mode
    std::string cmd;
    if (action == "--freeze") cmd = "FREEZE";
    else if (action == "--resume") cmd = "RESUME";
    else if (action == "--kill") cmd = "KILL";
    else if (action == "--mem-scan") cmd = "MEM_SCAN";
    else if (action == "--mem-dump") cmd = "MEM_DUMP";
    else {
        std::cerr << "Invalid action: " << action << "\n";
        return 1;
    }

    std::string fullCmd = cmd;
    for (int i = 2; i < argc; ++i) {
        fullCmd += " " + std::string(argv[i]);
    }

    std::string output = handleCommand(fullCmd);
    std::cout << output;
    return (output.find("\"status\":\"OK\"") != std::string::npos) ? 0 : 2;
}
