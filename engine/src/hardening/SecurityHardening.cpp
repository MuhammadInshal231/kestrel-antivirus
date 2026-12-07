#include "hardening/SecurityHardening.hpp"
#include "HashUtil.hpp"
#include <fstream>
#include <sstream>
#include <iostream>
#include <fcntl.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <linux/seccomp.h>
#include <linux/filter.h>
#include <linux/audit.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <chrono>
#include <iomanip>
#include <cstddef>
#include <syslog.h>

namespace kestrel {
namespace hardening {

// -------------------------------------------------------------
// Tamper-Evident Hash-Chained Audit Log
// -------------------------------------------------------------
static std::string getLastLogHash(const std::string& logFilePath) {
    std::ifstream file(logFilePath);
    if (!file.is_open()) return "0000000000000000000000000000000000000000000000000000000000000000";

    std::string line, lastLine;
    while (std::getline(file, line)) {
        if (!line.empty()) lastLine = line;
    }

    if (lastLine.empty()) return "0000000000000000000000000000000000000000000000000000000000000000";

    // Extract "entry_hash":"<hash>"
    size_t pos = lastLine.find("\"entry_hash\":\"");
    if (pos != std::string::npos) {
        size_t start = pos + 14;
        size_t end = lastLine.find("\"", start);
        if (end != std::string::npos) {
            return lastLine.substr(start, end - start);
        }
    }

    return HashUtil::calculateSHA256Bytes(reinterpret_cast<const unsigned char*>(lastLine.data()), lastLine.size());
}

bool AuditLog::logEvent(const std::string& logFilePath,
                        const std::string& level,
                        const std::string& message,
                        const std::string& metadata) {
    std::string prevHash = getLastLogHash(logFilePath);

    auto now = std::chrono::system_clock::now();
    std::time_t nowTime = std::chrono::system_clock::to_time_t(now);
    char timeBuf[64];
    std::strftime(timeBuf, sizeof(timeBuf), "%Y-%m-%dT%H:%M:%SZ", std::gmtime(&nowTime));

    // Construct body
    std::string body = "{\"timestamp\":\"" + std::string(timeBuf) + "\""
                       + ",\"level\":\"" + level + "\""
                       + ",\"message\":\"" + message + "\""
                       + ",\"prev_hash\":\"" + prevHash + "\"";
    if (!metadata.empty()) {
        body += ",\"metadata\":" + metadata;
    }
    body += "}";

    // Compute entry hash
    std::string entryHash = HashUtil::calculateSHA256Bytes(reinterpret_cast<const unsigned char*>(body.data()), body.size());
    std::string fullEntry = "{\"entry_hash\":\"" + entryHash + "\",\"data\":" + body + "}\n";

    std::error_code ec;
    std::filesystem::path p(logFilePath);
    if (p.has_parent_path()) {
        std::filesystem::create_directories(p.parent_path(), ec);
    }

    std::ofstream out(logFilePath, std::ios::app);
    if (!out.is_open()) return false;
    out << fullEntry;
    out.flush();

    // Mirror to syslog / journald
    int sysPriority = LOG_INFO;
    if (level == "WARNING") sysPriority = LOG_WARNING;
    else if (level == "CRITICAL" || level == "ERROR") sysPriority = LOG_CRIT;
    syslog(sysPriority, "kestrel: [%s] %s %s", level.c_str(), message.c_str(), metadata.c_str());

    return true;
}

bool AuditLog::verifyLog(const std::string& logFilePath, size_t& verifiedCount, std::string& errorDetail) {
    std::ifstream file(logFilePath);
    if (!file.is_open()) {
        errorDetail = "Cannot open log file: " + logFilePath;
        return false;
    }

    std::string expectedPrevHash = "0000000000000000000000000000000000000000000000000000000000000000";
    std::string line;
    verifiedCount = 0;

    while (std::getline(file, line)) {
        if (line.empty()) continue;

        // Parse entry_hash
        size_t hpos = line.find("\"entry_hash\":\"");
        if (hpos == std::string::npos) {
            errorDetail = "Missing entry_hash at line " + std::to_string(verifiedCount + 1);
            return false;
        }
        size_t hstart = hpos + 14;
        size_t hend = line.find("\"", hstart);
        std::string entryHash = line.substr(hstart, hend - hstart);

        // Parse data body
        size_t dpos = line.find(",\"data\":");
        if (dpos == std::string::npos) {
            errorDetail = "Malformed entry at line " + std::to_string(verifiedCount + 1);
            return false;
        }
        std::string dataBody = line.substr(dpos + 8);
        if (!dataBody.empty() && dataBody.back() == '}') {
            dataBody.pop_back(); // Remove closing wrapper brace
        }

        // Verify body hash
        std::string computedHash = HashUtil::calculateSHA256Bytes(reinterpret_cast<const unsigned char*>(dataBody.data()), dataBody.size());
        if (computedHash != entryHash) {
            errorDetail = "Tampered record detected! Hash mismatch at record " + std::to_string(verifiedCount + 1);
            return false;
        }

        // Verify prev_hash link
        size_t ppos = dataBody.find("\"prev_hash\":\"");
        if (ppos == std::string::npos) {
            errorDetail = "Missing prev_hash link at record " + std::to_string(verifiedCount + 1);
            return false;
        }
        size_t pstart = ppos + 13;
        size_t pend = dataBody.find("\"", pstart);
        std::string prevHashInRecord = dataBody.substr(pstart, pend - pstart);

        // Check if this record is an ANCHOR
        bool isAnchor = (dataBody.find("\"ANCHOR\"") != std::string::npos);

        if (!isAnchor && verifiedCount > 0 && prevHashInRecord != expectedPrevHash) {
            errorDetail = "Broken hash chain at record " + std::to_string(verifiedCount + 1)
                          + ": expected " + expectedPrevHash + ", got " + prevHashInRecord;
            return false;
        }

        expectedPrevHash = entryHash;
        verifiedCount++;
    }

    return true;
}

bool AuditLog::rotateLog(const std::string& currentLogPath, const std::string& rotatedLogPath) {
    if (!std::filesystem::exists(currentLogPath)) return false;

    std::string closingHash = getLastLogHash(currentLogPath);
    std::error_code ec;
    std::filesystem::rename(currentLogPath, rotatedLogPath, ec);
    if (ec) return false;

    // Start new log with anchor entry referencing rotated log's closing hash
    std::string anchorMeta = "{\"type\":\"ANCHOR\",\"previous_log\":\"" + rotatedLogPath + "\",\"anchor_hash\":\"" + closingHash + "\"}";
    return logEvent(currentLogPath, "INFO", "Log rotated with cryptographic anchor", anchorMeta);
}

bool AuditLog::hasIntegrityAlarm(const std::string& flagPath) {
    return std::filesystem::exists(flagPath);
}

bool AuditLog::setIntegrityAlarm(const std::string& flagPath, const std::string& reason) {
    std::error_code ec;
    std::filesystem::path p(flagPath);
    if (p.has_parent_path()) {
        std::filesystem::create_directories(p.parent_path(), ec);
    }
    std::ofstream out(flagPath);
    if (!out.is_open()) return false;
    out << "CRITICAL INTEGRITY ALARM: " << reason << "\n";
    out.close();

    syslog(LOG_CRIT, "KESTREL CRITICAL ALARM: Audit log integrity failure: %s", reason.c_str());
    return true;
}

bool AuditLog::acknowledgeIntegrityAlarm(const std::string& flagPath, const std::string& logFilePath, uid_t adminUid) {
    std::error_code ec;
    std::filesystem::remove(flagPath, ec);

    std::string meta = "{\"admin_uid\":" + std::to_string(adminUid) + ",\"action\":\"INTEGRITY_ALARM_ACKNOWLEDGED\"}";
    logEvent(logFilePath, "WARNING", "Admin acknowledged audit log integrity alarm", meta);
    return true;
}

// -------------------------------------------------------------
// Safe File Handling (O_NOFOLLOW & fstat checks)
// -------------------------------------------------------------
int SafeFile::openSafe(const std::filesystem::path& path, size_t& fileSize) {
    fileSize = 0;
    int fd = ::open(path.string().c_str(), O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;

    struct stat st;
    if (::fstat(fd, &st) != 0) {
        ::close(fd);
        return -1;
    }

    if (!S_ISREG(st.st_mode)) {
        ::close(fd);
        return -1;
    }

    fileSize = static_cast<size_t>(st.st_size);
    return fd;
}

bool SafeFile::isSafeSubpath(const std::filesystem::path& root, const std::filesystem::path& target) {
    std::error_code ec;
    auto canonRoot = std::filesystem::weakly_canonical(root, ec);
    auto canonTarget = std::filesystem::weakly_canonical(target, ec);
    if (ec) return false;

    auto rootStr = canonRoot.string();
    auto targetStr = canonTarget.string();
    return (targetStr.rfind(rootStr, 0) == 0);
}

// -------------------------------------------------------------
// Ed25519 Cryptographic Signing & Tamper Evidence
// -------------------------------------------------------------
bool TamperEvidence::generateKeyPair(const std::string& privKeyPath, const std::string& pubKeyPath) {
    EVP_PKEY_CTX* pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
    if (!pctx) return false;

    if (EVP_PKEY_keygen_init(pctx) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        return false;
    }

    EVP_PKEY* pkey = nullptr;
    if (EVP_PKEY_keygen(pctx, &pkey) <= 0) {
        EVP_PKEY_CTX_free(pctx);
        return false;
    }
    EVP_PKEY_CTX_free(pctx);

    FILE* fpriv = fopen(privKeyPath.c_str(), "wb");
    if (fpriv) {
        PEM_write_PrivateKey(fpriv, pkey, nullptr, nullptr, 0, nullptr, nullptr);
        fclose(fpriv);
    }

    FILE* fpub = fopen(pubKeyPath.c_str(), "wb");
    if (fpub) {
        PEM_write_PUBKEY(fpub, pkey);
        fclose(fpub);
    }

    EVP_PKEY_free(pkey);
    return true;
}

bool TamperEvidence::signFile(const std::string& targetPath, const std::string& privKeyPath, const std::string& sigPath) {
    FILE* fpriv = fopen(privKeyPath.c_str(), "rb");
    if (!fpriv) return false;

    EVP_PKEY* pkey = PEM_read_PrivateKey(fpriv, nullptr, nullptr, nullptr);
    fclose(fpriv);
    if (!pkey) return false;

    std::string fileHash = HashUtil::calculateSHA256(targetPath);
    if (fileHash.empty()) {
        EVP_PKEY_free(pkey);
        return false;
    }

    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    if (!mdctx) {
        EVP_PKEY_free(pkey);
        return false;
    }

    if (EVP_DigestSignInit(mdctx, nullptr, nullptr, nullptr, pkey) <= 0) {
        EVP_MD_CTX_free(mdctx);
        EVP_PKEY_free(pkey);
        return false;
    }

    size_t siglen = 0;
    if (EVP_DigestSign(mdctx, nullptr, &siglen, reinterpret_cast<const unsigned char*>(fileHash.data()), fileHash.size()) <= 0) {
        EVP_MD_CTX_free(mdctx);
        EVP_PKEY_free(pkey);
        return false;
    }

    std::vector<unsigned char> sig(siglen);
    if (EVP_DigestSign(mdctx, sig.data(), &siglen, reinterpret_cast<const unsigned char*>(fileHash.data()), fileHash.size()) <= 0) {
        EVP_MD_CTX_free(mdctx);
        EVP_PKEY_free(pkey);
        return false;
    }

    EVP_MD_CTX_free(mdctx);
    EVP_PKEY_free(pkey);

    std::ofstream fsig(sigPath, std::ios::binary);
    if (!fsig.is_open()) return false;
    fsig.write(reinterpret_cast<const char*>(sig.data()), siglen);
    return true;
}

bool TamperEvidence::verifyFile(const std::string& targetPath, const std::string& pubKeyPath, const std::string& sigPath) {
    FILE* fpub = fopen(pubKeyPath.c_str(), "rb");
    if (!fpub) return false;

    EVP_PKEY* pkey = PEM_read_PUBKEY(fpub, nullptr, nullptr, nullptr);
    fclose(fpub);
    if (!pkey) return false;

    std::string fileHash = HashUtil::calculateSHA256(targetPath);
    if (fileHash.empty()) {
        EVP_PKEY_free(pkey);
        return false;
    }

    std::ifstream fsig(sigPath, std::ios::binary);
    if (!fsig.is_open()) {
        EVP_PKEY_free(pkey);
        return false;
    }
    fsig.seekg(0, std::ios::end);
    size_t siglen = fsig.tellg();
    fsig.seekg(0, std::ios::beg);
    std::vector<unsigned char> sig(siglen);
    fsig.read(reinterpret_cast<char*>(sig.data()), siglen);

    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    if (!mdctx) {
        EVP_PKEY_free(pkey);
        return false;
    }

    if (EVP_DigestVerifyInit(mdctx, nullptr, nullptr, nullptr, pkey) <= 0) {
        EVP_MD_CTX_free(mdctx);
        EVP_PKEY_free(pkey);
        return false;
    }

    int rc = EVP_DigestVerify(mdctx, sig.data(), siglen, reinterpret_cast<const unsigned char*>(fileHash.data()), fileHash.size());
    EVP_MD_CTX_free(mdctx);
    EVP_PKEY_free(pkey);
    return (rc == 1);
}

bool TamperEvidence::createSignedManifest(const std::string& dirPath, const std::string& privKeyPath, const std::string& manifestPath) {
    std::ostringstream ss;
    std::error_code ec;

    for (const auto& entry : std::filesystem::recursive_directory_iterator(dirPath, ec)) {
        if (entry.is_regular_file(ec)) {
            std::string h = HashUtil::calculateSHA256(entry.path());
            std::string rel = std::filesystem::relative(entry.path(), dirPath).string();
            ss << h << "  " << rel << "\n";
        }
    }

    std::string rawManifest = manifestPath + ".raw";
    std::ofstream out(rawManifest);
    if (!out.is_open()) return false;
    out << ss.str();
    out.close();

    bool signedOk = signFile(rawManifest, privKeyPath, manifestPath + ".sig");
    if (signedOk) {
        std::filesystem::rename(rawManifest, manifestPath);
    }
    return signedOk;
}

bool TamperEvidence::verifySignedManifest(const std::string& dirPath, const std::string& pubKeyPath, const std::string& manifestPath) {
    std::string sigPath = manifestPath + ".sig";
    if (!verifyFile(manifestPath, pubKeyPath, sigPath)) {
        return false;
    }

    std::ifstream in(manifestPath);
    if (!in.is_open()) return false;

    std::string line;
    while (std::getline(in, line)) {
        if (line.empty()) continue;
        std::stringstream ss(line);
        std::string expectedHash, relPath;
        ss >> expectedHash >> relPath;

        std::filesystem::path fullPath = std::filesystem::path(dirPath) / relPath;
        if (!std::filesystem::exists(fullPath)) return false;

        std::string currentHash = HashUtil::calculateSHA256(fullPath);
        if (currentHash != expectedHash) return false;
    }

    return true;
}

// -------------------------------------------------------------
// Seccomp Sandbox (NO NETWORK & NO EXEC)
// -------------------------------------------------------------
bool SandboxWorker::applySeccompFilter() {
    struct sock_filter filter[] = {
        // Validate architecture x86_64
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, arch))),
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, AUDIT_ARCH_X86_64, 1, 0),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),

        // Load syscall number
        BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (offsetof(struct seccomp_data, nr))),

        // Block execve
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_execve, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),

        // Block execveat
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_execveat, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),

        // Block socket
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_socket, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),

        // Block connect
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_connect, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),

        // Block bind
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_bind, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),

        // Block listen
        BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_listen, 0, 1),
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_KILL_PROCESS),

        // Allow all other syscalls needed for scanning
        BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW)
    };

    struct sock_fprog prog = {
        .len = (unsigned short)(sizeof(filter) / sizeof(filter[0])),
        .filter = filter,
    };

    if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) return false;
    if (prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog) != 0) return false;
    return true;
}

} // namespace hardening
} // namespace kestrel
