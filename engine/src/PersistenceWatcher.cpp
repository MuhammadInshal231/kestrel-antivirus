#include "PersistenceWatcher.hpp"
#include "HashUtil.hpp"
#include "hardening/SecurityHardening.hpp"
#include <fstream>
#include <sstream>
#include <iostream>
#include <chrono>

namespace kestrel {

PersistenceWatcher::PersistenceWatcher(TrustCache& trustCache) : trustCache_(trustCache) {
    // Default system and user persistence zones (Part 0.7)
    zones_ = {
        "/etc/cron.d", "/etc/cron.daily", "/etc/cron.hourly", "/etc/cron.monthly",
        "/etc/cron.weekly", "/var/spool/cron/crontabs", "/etc/anacrontab",
        "/etc/systemd/system", "/usr/lib/systemd/system",
        "/etc/rc.local", "/etc/profile", "/etc/profile.d", "/etc/shells",
        "/etc/xdg/autostart", "/usr/share/applications",
        "/etc/ld.so.preload", "/etc/ld.so.conf.d",
        "/etc/pam.d", "/lib/security", "/lib/x86_64-linux-gnu/security", "/usr/lib/x86_64-linux-gnu/security",
        "/etc/ssh/sshd_config", "/etc/sudoers", "/etc/sudoers.d"
    };
    const char* home = ::getenv("HOME");
    if (home) {
        std::string h(home);
        zones_.push_back(h + "/.config/systemd/user");
        zones_.push_back(h + "/.config/autostart");
        zones_.push_back(h + "/.bashrc");
        zones_.push_back(h + "/.profile");
        zones_.push_back(h + "/.zshrc");
        zones_.push_back(h + "/.zprofile");
        zones_.push_back(h + "/.config/fish/config.fish");
        zones_.push_back(h + "/.kshrc");
        zones_.push_back(h + "/.local/share/applications");
        zones_.push_back(h + "/.ssh/authorized_keys");
    }
}

PersistenceWatcher::~PersistenceWatcher() = default;

void PersistenceWatcher::addPersistenceZone(const std::string& path) {
    std::lock_guard<std::mutex> lock(mutex_);
    zones_.push_back(path);
}

std::vector<std::string> PersistenceWatcher::getMonitoredZones() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return zones_;
}

bool PersistenceWatcher::isInPersistenceZone(const std::string& path) const {
    std::lock_guard<std::mutex> lock(mutex_);
    for (const auto& z : zones_) {
        if (path == z || path.rfind(z + "/", 0) == 0) return true;
    }
    return false;
}

void PersistenceWatcher::onPersistenceFileChange(const std::string& path,
                                                 const std::string& opType,
                                                 pid_t pid,
                                                 const std::string& auditLogPath) {
    std::lock_guard<std::mutex> lock(mutex_);

    // Gather process attribution
    ProcessInfo author;
    ProcMonitor::parseProcess(pid, author);

    bool isPkgMgr = trustCache_.isVerifiedPackageManager(author.exePath);

    // Compute new hash and line count
    std::string newHash = "";
    size_t newLines = 0;

    if (std::filesystem::exists(path) && std::filesystem::is_regular_file(path)) {
        newHash = HashUtil::calculateSHA256(path);

        std::ifstream in(path);
        std::string line;
        while (std::getline(in, line)) newLines++;
    }

    std::string prevHash = fileHashes_[path];
    size_t prevLines = fileLines_[path];

    int lineDiff = static_cast<int>(newLines) - static_cast<int>(prevLines);
    if (lineDiff < 0) lineDiff = -lineDiff;

    fileHashes_[path] = newHash;
    fileLines_[path] = newLines;

    // Package manager modifications are logged as INFO and NOT alerted
    if (isPkgMgr) {
        std::string meta = "{\"path\":\"" + path + "\",\"op\":\"" + opType + "\",\"sha256\":\"" + newHash + "\",\"pkg_mgr\":\"" + author.exePath + "\"}";
        hardening::AuditLog::logEvent(auditLogPath, "INFO", "Verified package manager updated persistence file", meta);
        return;
    }

    // Evaluate persistence violation rules
    int score = 50;
    std::string severity = "WARNING";
    std::vector<std::string> ruleIds = { "RULE_PERSISTENCE_TAMPER" };
    std::vector<std::string> evidence;

    evidence.push_back("Persistence target modified: " + path + " by PID " + std::to_string(pid) + " (" + author.exePath + ")");
    evidence.push_back("Hash changed: " + prevHash.substr(0, 12) + "... -> " + newHash.substr(0, 12) + "... (lines changed: " + std::to_string(lineDiff) + ")");

    // Extra Rules:
    // 1. Any ld.so.preload entry
    if (path.find("ld.so.preload") != std::string::npos) {
        score = 90;
        severity = "CRITICAL";
        ruleIds.push_back("RULE_LD_PRELOAD_HIJACK");
        evidence.push_back("CRITICAL: Modification of dynamic linker preload configuration (/etc/ld.so.preload)");
    }

    // 2. PAM directory addition of .so
    if (path.find("/pam.d") != std::string::npos || path.find("/security") != std::string::npos) {
        if (path.find(".so") != std::string::npos) {
            score = 95;
            severity = "CRITICAL";
            ruleIds.push_back("RULE_PAM_MODULE_INJECTION");
            evidence.push_back("CRITICAL: Unauthorized shared object injected into PAM authentication stack: " + path);
        }
    }

    // 3. Systemd unit with ExecStart in volatile path
    if (path.find(".service") != std::string::npos && std::filesystem::exists(path)) {
        std::ifstream sfile(path);
        std::string sline;
        while (std::getline(sfile, sline)) {
            if (sline.rfind("ExecStart=", 0) == 0) {
                if (sline.find("/tmp/") != std::string::npos ||
                    sline.find("/var/tmp/") != std::string::npos ||
                    sline.find("/dev/shm/") != std::string::npos) {
                    score = 95;
                    severity = "CRITICAL";
                    ruleIds.push_back("RULE_SYSTEMD_VOLATILE_EXEC");
                    evidence.push_back("CRITICAL: Service unit installs ExecStart in volatile world-writable path: " + sline);
                    break;
                }
            }
        }
    }

    // 4. SSH authorized_keys modification
    if (path.find("authorized_keys") != std::string::npos) {
        score = 80;
        ruleIds.push_back("RULE_SSH_BACKDOOR_KEY");
        evidence.push_back("New public key injected into SSH authorized_keys file");
    }

    // Audit log
    std::string meta = "{\"path\":\"" + path + "\",\"pid\":" + std::to_string(pid) + ",\"exe\":\"" + author.exePath + "\",\"sha256\":\"" + newHash + "\",\"lines_diff\":" + std::to_string(lineDiff) + "}";
    hardening::AuditLog::logEvent(auditLogPath, severity, "Persistence location modified by non-package author", meta);

    // Create and dispatch BehaviorAlert
    BehaviorAlert alert;
    alert.eventId = "bev-persist-" + std::to_string(pid) + "-" + std::to_string(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count());
    alert.timestamp = "2026-11-24T18:50:00Z";
    alert.severity = severity;
    alert.category = "PERSISTENCE_TAMPER";
    alert.score = score;
    alert.ruleIds = ruleIds;
    alert.evidence = evidence;
    alert.pid = pid;
    alert.processName = author.exePath;
    alert.exe = author.exePath;
    alert.cmdline = author.cmdline;
    alert.lineage = { author.ppid, pid };
    alert.filesAffected = 1;
    alert.entropyAvg = 0.0;
    alert.actionTaken = "ALERT_ONLY";
    alert.verdict = (score >= 75) ? "Checkmate" : "Check";
    alert.description = "Unauthorized modification of critical Linux persistence configuration";

    if (alertCallback_) alertCallback_(alert);
}

} // namespace kestrel
