#pragma once

#include <string>
#include <vector>
#include <filesystem>

namespace kestrel {
namespace hardening {

class AuditLog {
public:
    // Writes a tamper-evident log entry where every entry contains the SHA-256 hash
    // of the previous entry (cryptographic hash chain).
    static bool logEvent(const std::string& logFilePath,
                         const std::string& level,
                         const std::string& message,
                         const std::string& metadata = "");

    // Verifies the cryptographic integrity of the entire audit log file.
    // Returns true if all hash chains match and no records were edited or deleted.
    static bool verifyLog(const std::string& logFilePath, size_t& verifiedCount, std::string& errorDetail);

    // Rotates the log file and inserts an ANCHOR record linking the old file's final hash
    static bool rotateLog(const std::string& currentLogPath, const std::string& rotatedLogPath);

    // Checks if the persistent integrity alarm flag file exists
    static bool hasIntegrityAlarm(const std::string& flagPath = "/var/log/kestrel/.integrity_alarm");

    // Sets the persistent integrity alarm flag file
    static bool setIntegrityAlarm(const std::string& flagPath, const std::string& reason);

    // Admin acknowledgement: clears the persistent integrity alarm and logs the action
    static bool acknowledgeIntegrityAlarm(const std::string& flagPath, const std::string& logFilePath, uid_t adminUid);
};

class TamperEvidence {
public:
    // Signs a directory or file using Ed25519 (via OpenSSL EVP Ed25519)
    static bool generateKeyPair(const std::string& privKeyPath, const std::string& pubKeyPath);
    static bool signFile(const std::string& targetPath, const std::string& privKeyPath, const std::string& sigPath);
    static bool verifyFile(const std::string& targetPath, const std::string& pubKeyPath, const std::string& sigPath);

    // Creates manifest of files in directory and signs it
    static bool createSignedManifest(const std::string& dirPath, const std::string& privKeyPath, const std::string& manifestPath);
    static bool verifySignedManifest(const std::string& dirPath, const std::string& pubKeyPath, const std::string& manifestPath);
};

class SafeFile {
public:
    // Opens a file descriptor with O_NOFOLLOW to avoid symlink-based TOCTOU attacks.
    // Verifies that the opened file is a regular file via fstat.
    static int openSafe(const std::filesystem::path& path, size_t& fileSize);

    // Checks whether target is located safely inside root directory
    static bool isSafeSubpath(const std::filesystem::path& root, const std::filesystem::path& target);
};

class SandboxWorker {
public:
    // Sandboxes worker process with Linux seccomp-bpf allowlist, drops privileges,
    // and enforces NO NETWORK (socket, connect, bind) and NO EXEC (execve, execveat).
    static bool applySeccompFilter();
};

} // namespace hardening
} // namespace kestrel
