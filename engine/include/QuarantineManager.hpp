#pragma once

#include "ScanResult.hpp"
#include "Watchers.hpp"
#include <string>
#include <vector>
#include <memory>
#include <filesystem>
#include <chrono>

namespace kestrel {

struct QuarantinedItem {
    std::string quarantineId;
    std::string originalPath;
    std::string fileName;
    std::string sha256;
    std::string sha512;
    std::string ssdeep;
    std::string timestamp;
    std::string threatName;
    int verdictScore{0};
    std::string reasons;
    pid_t triggeringPid{0};
    std::string triggeringProcess;
    uid_t triggeringUid{0};
    std::string userAccount;
    mode_t originalMode{0};
    uid_t originalUid{0};
    gid_t originalGid{0};
    std::string state{"QUARANTINED"}; // "QUARANTINED", "RESTORED", "DELETED"
};

class QuarantineManager {
public:
    QuarantineManager();
    ~QuarantineManager();

    bool initialize(const std::string& vaultDir = "/var/lib/kestrel/quarantine");

    // Quarantines a file using two-phase commit, stripping execute bit, AES-256-GCM envelope encryption
    bool quarantineFile(const std::filesystem::path& targetPath,
                        const ScanResult& scanResult,
                        const ProcessAttribution& processAttr,
                        std::string& assignedQuarantineId);

    // Restores a quarantined file: verifies SHA-256, strips execute bit by default unless admin opt-in
    bool restoreFile(const std::string& quarantineId,
                     const std::filesystem::path& destinationPath,
                     uid_t requestingUid,
                     bool allowExecutePerm,
                     std::string& errorDetail);

    // Crypto-erases the per-file key, shreds/unlinks the vault blob
    bool deleteFile(const std::string& quarantineId, std::string& errorDetail);

    // Inspects quarantined file inside a bubblewrap / read-only sandbox without running it
    std::string inspectFile(const std::string& quarantineId);

    // Lists all quarantined items
    std::vector<QuarantinedItem> listQuarantinedItems();

    // Reconciles orphan blobs on startup
    void reconcileVault();

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace kestrel
