#include "ScanEngine.hpp"
#include "QuarantineManager.hpp"
#include "Watchers.hpp"
#include "IpcServer.hpp"
#include "ProcMonitor.hpp"
#include "TrustCache.hpp"
#include "RansomwareDetector.hpp"
#include "PersistenceWatcher.hpp"
#include "RealtimePipeline.hpp"
#include "hardening/SecurityHardening.hpp"
#include <iostream>
#include <fstream>
#include <csignal>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/wait.h>

#include <sys/syscall.h>
#include <linux/capability.h>

static void dropCapSysAdmin() {
    struct __user_cap_header_struct hdr{};
    struct __user_cap_data_struct data[2]{};
    hdr.version = _LINUX_CAPABILITY_VERSION_3;
    hdr.pid = 0;
    if (::syscall(SYS_capget, &hdr, data) == 0) {
        // Clear CAP_SYS_ADMIN (bit 21) from effective and permitted sets
        data[0].effective &= ~(1U << 21);
        data[0].permitted &= ~(1U << 21);
        data[0].inheritable &= ~(1U << 21);
        ::syscall(SYS_capset, &hdr, data);
    }
}

static std::string readCapEff() {
    std::ifstream f("/proc/self/status");
    std::string line;
    while (std::getline(f, line)) {
        if (line.rfind("CapEff:", 0) == 0) return line;
    }
    return "CapEff: unknown";
}

static volatile bool g_running = true;
void sigHandler(int) {
    g_running = false;
}

int main(int argc, char* argv[]) {
    (void)argc;
    (void)argv;
    signal(SIGINT, sigHandler);
    signal(SIGTERM, sigHandler);
    signal(SIGPIPE, SIG_IGN);
    if (::nice(10) == -1) {
        (void)0;
    }

    std::string dbPath = "";
    std::string rulesDir = "";
    for (const std::string p : {"rules/signatures.db", "../rules/signatures.db", "/etc/kestrel/signatures.db"}) {
        if (std::filesystem::exists(p)) { dbPath = p; break; }
    }
    for (const std::string r : {"rules/yara", "../rules/yara", "/etc/kestrel/rules/yara"}) {
        if (std::filesystem::exists(r)) { rulesDir = r; break; }
    }
    std::string vaultDir = "/var/lib/kestrel/quarantine";
    std::string sockPath = "/run/kestrel/engine.sock";
    std::string auditLogPath = "/var/log/kestrel/events.log";

#ifdef KESTREL_TEST_BUILD
    // Fallback paths for local non-root testing ONLY (compiled out in release builds)
    if (::geteuid() != 0) {
        vaultDir = "/tmp/kestrel_test_vault";
        sockPath = "/tmp/kestrel_engine.sock";
        auditLogPath = "/tmp/kestrel_events.log";
    }
#endif

    std::cout << "[kestrel-engine] Starting Kestrel Endpoint Daemon (Phase 5)...\n";

    kestrel::ScanEngine scanEngine;
    scanEngine.initialize(dbPath, rulesDir);

    kestrel::QuarantineManager quarantineMgr;
    quarantineMgr.initialize(vaultDir);

    kestrel::ProcMonitor procMonitor;
    kestrel::TrustCache trustCache;
    kestrel::CanaryManager canaryMgr;

    // Freeze Handler using socketpair + kestrel-procguard (pidfd_open + pidfd_send_signal), no plain kill()
    auto freezeHandler = [](pid_t pid, const std::string& exe, uint64_t starttime, std::string& err) -> bool {
        kestrel::ProcessInfo pInfo;
        if (!kestrel::ProcMonitor::parseProcess(pid, pInfo) || pInfo.isProtected) {
            err = "Refused: Protected process";
            return false;
        }
        int sv[2];
        if (::socketpair(AF_UNIX, SOCK_STREAM, 0, sv) == 0) {
            pid_t child = ::fork();
            if (child == 0) {
                ::close(sv[0]);
                std::string fdStr = std::to_string(sv[1]);
                ::execl("./kestrel-procguard", "kestrel-procguard", "--socketpair", fdStr.c_str(), nullptr);
                ::execl("/usr/lib/kestrel/kestrel-procguard", "kestrel-procguard", "--socketpair", fdStr.c_str(), nullptr);
                ::_exit(127);
            }
            ::close(sv[1]);
            std::string cmd = "FREEZE " + std::to_string(pid) + " " + exe + " " + std::to_string(starttime) + "\n";
            ssize_t wn = ::write(sv[0], cmd.c_str(), cmd.size());
            (void)wn;
            char resp[512] = {0};
            ssize_t rn = ::read(sv[0], resp, sizeof(resp) - 1);
            ::close(sv[0]);
            int status = 0;
            ::waitpid(child, &status, 0);
            if (rn > 0 && std::string(resp).find("\"status\":\"OK\"") != std::string::npos) {
                return true;
            }
            err = (rn > 0) ? std::string(resp) : "kestrel-procguard failed";
            return false;
        }
        err = "socketpair failed";
        return false;
    };

    kestrel::RansomwareDetector ransomwareDetector(canaryMgr, freezeHandler);
    kestrel::PersistenceWatcher persistenceWatcher(trustCache);

    kestrel::InotifyWatcher watcher;
    char* home = getenv("HOME");
    if (home) {
        std::string h(home);
        watcher.addWatchZone(h + "/Downloads");
        watcher.addWatchZone(h + "/Desktop");
        watcher.addWatchZone(h + "/Documents");
        watcher.addExclusion(h + "/.cache");
        watcher.addExclusion(h + "/Documents/Kestrel_Results");
    }
    watcher.addWatchZone("/tmp");
    watcher.addWatchZone("/var/tmp");
    watcher.addWatchZone("/dev/shm");
    watcher.addWatchZone("/media");
    watcher.addWatchZone("/run/media");
    watcher.addExclusion(vaultDir);
    watcher.addExclusion(auditLogPath);

    kestrel::RealtimePipeline pipeline(scanEngine, quarantineMgr, auditLogPath);
    pipeline.setServiceMode((::geteuid() == 0 && sockPath.rfind("/run/", 0) == 0) ? "INSTALLED" : "DEV");
    pipeline.setSelfProtectedPaths({vaultDir, auditLogPath, rulesDir, "/var/lib/kestrel", "/var/log/kestrel", "/etc/kestrel"});

    kestrel::IpcServer ipcServer(scanEngine, quarantineMgr, watcher, ransomwareDetector, persistenceWatcher, canaryMgr, procMonitor);
    ipcServer.setRealtimePipeline(&pipeline);

    // Wire alert broadcast to IPC streaming subscribers
    ransomwareDetector.setAlertCallback([&](const kestrel::BehaviorAlert& alert) {
        ipcServer.broadcastBehaviorAlert(alert);
        pipeline.pushBehaviorAlert("behavior_alert", alert.exe, alert.description);
        std::string meta = "{\"category\":\"" + alert.category + "\",\"score\":" + std::to_string(alert.score) + ",\"pid\":" + std::to_string(alert.pid) + "}";
        kestrel::hardening::AuditLog::logEvent(auditLogPath, alert.severity, alert.description, meta);
    });

    persistenceWatcher.setAlertCallback([&](const kestrel::BehaviorAlert& alert) {
        ipcServer.broadcastBehaviorAlert(alert);
        pipeline.pushBehaviorAlert("behavior_alert", "", alert.description);
    });

    pipeline.setLiveEventCallback([&](const kestrel::LiveEvent& ev) {
        ipcServer.broadcastLiveEvent(ev);
    });
    pipeline.start(2);

    // Real-Time Event Consumer (debounced, prioritized, policy-enforced via RealtimePipeline)
    watcher.start([&](const kestrel::FileEvent& ev) {
        if (watcher.isPaused()) return;
        ransomwareDetector.recordFileEvent(ev.process.pid, ev.path, ev.eventType);
        if (persistenceWatcher.isInPersistenceZone(ev.path)) {
            persistenceWatcher.onPersistenceFileChange(ev.path, ev.eventType, ev.process.pid, auditLogPath);
        }
        pipeline.enqueueFileEvent(ev);
    });

    // Drop CAP_SYS_ADMIN after watcher/fanotify initialization
    dropCapSysAdmin();
    std::cout << "[kestrel-engine] Post-init " << readCapEff() << "\n";

    ipcServer.start(sockPath);
    std::cout << "[kestrel-engine] Daemon running. Listening on " << sockPath << "\n";

    while (g_running) {
        sleep(1);
    }

    std::cout << "[kestrel-engine] Shutting down cleanly...\n";
    ipcServer.stop();
    watcher.stop();
    pipeline.stop();
    return 0;
}
