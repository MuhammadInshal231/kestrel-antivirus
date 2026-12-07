#include "QuarantineManager.hpp"
#include "HashUtil.hpp"
#include "hardening/SecurityHardening.hpp"
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/kdf.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <sys/stat.h>
#include <sys/ioctl.h>
#include <linux/fs.h>
#include <fcntl.h>
#include <unistd.h>
#include <pwd.h>
#include <fstream>
#include <iostream>
#include <sstream>
#include <iomanip>
#include <dlfcn.h>
#include <mutex>
#include <cstring>
#include <vector>

namespace kestrel {

// SQLite3 / SQLCipher dynamic function pointers
typedef struct sqlite3 sqlite3;
typedef struct sqlite3_stmt sqlite3_stmt;
typedef int (*fn_sqlite3_open_v2)(const char *filename, sqlite3 **ppDb, int flags, const char *zVfs);
typedef int (*fn_sqlite3_close)(sqlite3*);
typedef int (*fn_sqlite3_prepare_v2)(sqlite3 *db, const char *zSql, int nByte, sqlite3_stmt **ppStmt, const char **pzTail);
typedef int (*fn_sqlite3_step)(sqlite3_stmt*);
typedef int (*fn_sqlite3_finalize)(sqlite3_stmt *pStmt);
typedef int (*fn_sqlite3_bind_text)(sqlite3_stmt*, int, const char*, int, void(*)(void*));
typedef int (*fn_sqlite3_bind_int)(sqlite3_stmt*, int, int);
typedef const unsigned char* (*fn_sqlite3_column_text)(sqlite3_stmt*, int);
typedef int (*fn_sqlite3_column_int)(sqlite3_stmt*, int);
typedef int (*fn_sqlite3_exec)(sqlite3*, const char *sql, int (*callback)(void*,int,char**,char**), void *, char **errmsg);

class QuarantineManager::Impl {
public:
    std::string vaultDir;
    std::string dbPath;
    sqlite3* db{nullptr};
    std::mutex vaultMutex;
    void* libSqlite{nullptr};
    bool isSqlCipher{false};

    fn_sqlite3_open_v2 open_v2{nullptr};
    fn_sqlite3_close close_fn{nullptr};
    fn_sqlite3_prepare_v2 prepare_v2{nullptr};
    fn_sqlite3_step step_fn{nullptr};
    fn_sqlite3_finalize finalize_fn{nullptr};
    fn_sqlite3_bind_text bind_text{nullptr};
    fn_sqlite3_bind_int bind_int{nullptr};
    fn_sqlite3_column_text column_text{nullptr};
    fn_sqlite3_column_int column_int{nullptr};
    fn_sqlite3_exec exec_fn{nullptr};

    unsigned char masterKey[32];

    Impl() {
        libSqlite = dlopen("libsqlite3.so.0", RTLD_LAZY);
        if (!libSqlite) libSqlite = dlopen("libsqlite3.so", RTLD_LAZY);
        if (!libSqlite) {
            libSqlite = dlopen("libsqlcipher.so.2", RTLD_LAZY);
            if (libSqlite) isSqlCipher = true;
        }

        if (libSqlite) {
            open_v2 = (fn_sqlite3_open_v2)dlsym(libSqlite, "sqlite3_open_v2");
            close_fn = (fn_sqlite3_close)dlsym(libSqlite, "sqlite3_close");
            prepare_v2 = (fn_sqlite3_prepare_v2)dlsym(libSqlite, "sqlite3_prepare_v2");
            step_fn = (fn_sqlite3_step)dlsym(libSqlite, "sqlite3_step");
            finalize_fn = (fn_sqlite3_finalize)dlsym(libSqlite, "sqlite3_finalize");
            bind_text = (fn_sqlite3_bind_text)dlsym(libSqlite, "sqlite3_bind_text");
            bind_int = (fn_sqlite3_bind_int)dlsym(libSqlite, "sqlite3_bind_int");
            column_text = (fn_sqlite3_column_text)dlsym(libSqlite, "sqlite3_column_text");
            column_int = (fn_sqlite3_column_int)dlsym(libSqlite, "sqlite3_column_int");
            exec_fn = (fn_sqlite3_exec)dlsym(libSqlite, "sqlite3_exec");
        }

        initializeMasterKey();
    }

    ~Impl() {
        if (db && close_fn) close_fn(db);
        if (libSqlite) dlclose(libSqlite);
    }

    void initializeMasterKey() {
        // Derive Master Key via OpenSSL 3.6 Argon2id
        std::string keyPath = "/etc/kestrel/vault.key";
#ifdef KESTREL_TEST_BUILD
        if (::geteuid() != 0 || !std::filesystem::exists("/etc/kestrel")) {
            keyPath = "/tmp/kestrel_vault.key";
        }
#endif
        std::vector<unsigned char> secretBytes(32);
        if (std::filesystem::exists(keyPath)) {
            // Verify permissions: must be mode 0400 or 0600
            struct stat st;
            if (::stat(keyPath.c_str(), &st) == 0) {
                if ((st.st_mode & 0077) != 0) {
                    ::chmod(keyPath.c_str(), 0400);
                }
            }
            std::ifstream kf(keyPath, std::ios::binary);
            if (kf.is_open()) {
                kf.read(reinterpret_cast<char*>(secretBytes.data()), 32);
            }
        } else {
            RAND_bytes(secretBytes.data(), 32);
            std::ofstream kf(keyPath, std::ios::binary);
            if (kf.is_open()) {
                kf.write(reinterpret_cast<const char*>(secretBytes.data()), 32);
                kf.close();
                ::chmod(keyPath.c_str(), 0400);
            }
        }

        // Argon2id KDF derivation
        EVP_KDF *kdf = EVP_KDF_fetch(nullptr, "ARGON2ID", nullptr);
        bool derived = false;
        if (kdf) {
            EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
            EVP_KDF_free(kdf);
            if (kctx) {
                char salt[] = "KestrelVaultSalt2026Argon2idDefensive!";
                uint32_t iter = 2;
                uint32_t mem = 65536;
                uint32_t lanes = 4;
                OSSL_PARAM params[] = {
                    OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_PASSWORD, secretBytes.data(), secretBytes.size()),
                    OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_SALT, (void*)salt, sizeof(salt) - 1),
                    OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ITER, &iter),
                    OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_LANES, &lanes),
                    OSSL_PARAM_construct_uint32(OSSL_KDF_PARAM_ARGON2_MEMCOST, &mem),
                    OSSL_PARAM_construct_end()
                };
                if (EVP_KDF_derive(kctx, masterKey, sizeof(masterKey), params) > 0) {
                    derived = true;
                }
                EVP_KDF_CTX_free(kctx);
            }
        }

        if (!derived) {
            // Standard SHA-256 KDF fallback if provider unavailable
            std::string h = HashUtil::calculateSHA256Bytes(secretBytes.data(), secretBytes.size());
            for (size_t i = 0; i < 32; ++i) {
                masterKey[i] = static_cast<unsigned char>(h[i * 2]);
            }
        }
    }

    bool wrapFileKey(const unsigned char* fileKey, size_t keyLen, std::vector<unsigned char>& wrappedKey) {
        wrappedKey.resize(keyLen + 8);
        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        if (!ctx) return false;
        EVP_CIPHER_CTX_set_flags(ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
        if (EVP_EncryptInit_ex(ctx, EVP_aes_256_wrap(), nullptr, masterKey, nullptr) <= 0) {
            EVP_CIPHER_CTX_free(ctx);
            return false;
        }
        int outLen = 0;
        if (EVP_EncryptUpdate(ctx, wrappedKey.data(), &outLen, fileKey, keyLen) <= 0) {
            EVP_CIPHER_CTX_free(ctx);
            return false;
        }
        int finalLen = 0;
        if (EVP_EncryptFinal_ex(ctx, wrappedKey.data() + outLen, &finalLen) <= 0) {
            EVP_CIPHER_CTX_free(ctx);
            return false;
        }
        wrappedKey.resize(outLen + finalLen);
        EVP_CIPHER_CTX_free(ctx);
        return true;
    }

    bool unwrapFileKey(const unsigned char* wrappedKey, size_t wrapLen, std::vector<unsigned char>& unwrappedKey) {
        unwrappedKey.resize(wrapLen);
        EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
        if (!ctx) return false;
        EVP_CIPHER_CTX_set_flags(ctx, EVP_CIPHER_CTX_FLAG_WRAP_ALLOW);
        if (EVP_DecryptInit_ex(ctx, EVP_aes_256_wrap(), nullptr, masterKey, nullptr) <= 0) {
            EVP_CIPHER_CTX_free(ctx);
            return false;
        }
        int outLen = 0;
        if (EVP_DecryptUpdate(ctx, unwrappedKey.data(), &outLen, wrappedKey, wrapLen) <= 0) {
            EVP_CIPHER_CTX_free(ctx);
            return false;
        }
        int finalLen = 0;
        if (EVP_DecryptFinal_ex(ctx, unwrappedKey.data() + outLen, &finalLen) <= 0) {
            EVP_CIPHER_CTX_free(ctx);
            return false;
        }
        unwrappedKey.resize(outLen + finalLen);
        EVP_CIPHER_CTX_free(ctx);
        return true;
    }
};

QuarantineManager::QuarantineManager() : impl_(std::make_unique<Impl>()) {}
QuarantineManager::~QuarantineManager() = default;

bool QuarantineManager::initialize(const std::string& vaultDir) {
    std::lock_guard<std::mutex> lock(impl_->vaultMutex);
    impl_->vaultDir = vaultDir;

    std::error_code ec;
    std::filesystem::create_directories(vaultDir, ec);
    ::chmod(vaultDir.c_str(), 0700);

    impl_->dbPath = vaultDir + "/quarantine.db";
    if (impl_->open_v2) {
        impl_->open_v2(impl_->dbPath.c_str(), &impl_->db, 2 | 4, nullptr);
        if (impl_->isSqlCipher && impl_->exec_fn) {
            // Apply master key encryption for SQLCipher
            std::ostringstream ss;
            ss << "PRAGMA key = \"x'";
            for (size_t i = 0; i < 32; ++i) {
                ss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(impl_->masterKey[i]);
            }
            ss << "'\";";
            impl_->exec_fn(impl_->db, ss.str().c_str(), nullptr, nullptr, nullptr);
        }

        const char* schema =
            "CREATE TABLE IF NOT EXISTS quarantine_metadata ("
            "  quarantine_id TEXT PRIMARY KEY,"
            "  original_path TEXT NOT NULL,"
            "  file_name TEXT NOT NULL,"
            "  sha256 TEXT NOT NULL,"
            "  sha512 TEXT,"
            "  ssdeep TEXT,"
            "  timestamp TEXT NOT NULL,"
            "  threat_name TEXT NOT NULL,"
            "  verdict_score INTEGER,"
            "  reasons TEXT,"
            "  triggering_pid INTEGER,"
            "  triggering_process TEXT,"
            "  triggering_uid INTEGER,"
            "  user_account TEXT,"
            "  original_mode INTEGER,"
            "  original_uid INTEGER,"
            "  original_gid INTEGER,"
            "  state TEXT NOT NULL"
            ");";
        sqlite3_stmt* stmt = nullptr;
        if (impl_->prepare_v2(impl_->db, schema, -1, &stmt, nullptr) == 0) {
            impl_->step_fn(stmt);
            impl_->finalize_fn(stmt);
        }
    }

    reconcileVault();
    return true;
}

bool QuarantineManager::quarantineFile(const std::filesystem::path& targetPath,
                                      const ScanResult& scanResult,
                                      const ProcessAttribution& processAttr,
                                      std::string& assignedQuarantineId) {
    std::lock_guard<std::mutex> lock(impl_->vaultMutex);

    size_t fileSize = 0;
    int srcFd = hardening::SafeFile::openSafe(targetPath, fileSize);
    if (srcFd < 0) return false;

    struct stat st;
    ::fstat(srcFd, &st);

    std::vector<unsigned char> plainData(fileSize);
    if (fileSize > 0 && ::read(srcFd, plainData.data(), fileSize) != static_cast<ssize_t>(fileSize)) {
        ::close(srcFd);
        return false;
    }
    ::close(srcFd);

    auto now = std::chrono::system_clock::now();
    uint64_t ms = std::chrono::duration_cast<std::chrono::milliseconds>(now.time_since_epoch()).count();
    assignedQuarantineId = "Q-" + std::to_string(ms) + "-" + scanResult.sha256.substr(0, 8);

    // 1. Two-phase commit: generate per-file key (32 bytes) and random 12-byte IV
    unsigned char fileKey[32];
    unsigned char iv[12];
    RAND_bytes(fileKey, sizeof(fileKey));
    RAND_bytes(iv, sizeof(iv));

    // AES-256-GCM Encrypt payload
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, sizeof(iv), nullptr);
    EVP_EncryptInit_ex(ctx, nullptr, nullptr, fileKey, iv);

    std::string aad = assignedQuarantineId + ":" + scanResult.sha256;
    int len = 0;
    EVP_EncryptUpdate(ctx, nullptr, &len, reinterpret_cast<const unsigned char*>(aad.data()), aad.size());

    std::vector<unsigned char> cipherData(plainData.size() + 16);
    int cipherLen = 0;
    EVP_EncryptUpdate(ctx, cipherData.data(), &len, plainData.data(), plainData.size());
    cipherLen = len;

    int finalLen = 0;
    EVP_EncryptFinal_ex(ctx, cipherData.data() + cipherLen, &finalLen);
    cipherLen += finalLen;

    unsigned char tag[16];
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag);
    EVP_CIPHER_CTX_free(ctx);

    // OpenSSL RFC 3394 AES-256 Key Wrap (No XOR!)
    std::vector<unsigned char> wrappedKey;
    if (!impl_->wrapFileKey(fileKey, sizeof(fileKey), wrappedKey)) {
        return false;
    }

    // Write temp blob with strict fsync
    std::string tempBlobPath = impl_->vaultDir + "/" + assignedQuarantineId + ".tmp";
    int tempFd = ::open(tempBlobPath.c_str(), O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0400);
    if (tempFd < 0) return false;

    // Header: Magic(4) + IV(12) + Tag(16) + WrappedKeyLen(2) + WrappedKey(40) + CipherText
    uint16_t wlen = static_cast<uint16_t>(wrappedKey.size());
    auto writeAll = [](int fd, const void* buf, size_t len) {
        ssize_t wn = ::write(fd, buf, len);
        (void)wn;
    };
    writeAll(tempFd, "KVA2", 4);
    writeAll(tempFd, iv, sizeof(iv));
    writeAll(tempFd, tag, sizeof(tag));
    writeAll(tempFd, &wlen, sizeof(wlen));
    writeAll(tempFd, wrappedKey.data(), wrappedKey.size());
    writeAll(tempFd, cipherData.data(), cipherLen);
    ::fsync(tempFd);
    ::close(tempFd);

    // 2. Commit metadata in database
    if (impl_->db && impl_->prepare_v2) {
        const char* sql =
            "INSERT INTO quarantine_metadata VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'QUARANTINED');";
        sqlite3_stmt* stmt = nullptr;
        if (impl_->prepare_v2(impl_->db, sql, -1, &stmt, nullptr) == 0) {
            std::time_t tt = std::chrono::system_clock::to_time_t(now);
            char tbuf[64];
            std::strftime(tbuf, sizeof(tbuf), "%Y-%m-%dT%H:%M:%SZ", std::gmtime(&tt));

            struct passwd* pw = getpwuid(st.st_uid);
            std::string userAcc = pw ? pw->pw_name : std::to_string(st.st_uid);

            impl_->bind_text(stmt, 1, assignedQuarantineId.c_str(), -1, (void(*)(void*))-1);
            impl_->bind_text(stmt, 2, targetPath.string().c_str(), -1, (void(*)(void*))-1);
            impl_->bind_text(stmt, 3, targetPath.filename().string().c_str(), -1, (void(*)(void*))-1);
            impl_->bind_text(stmt, 4, scanResult.sha256.c_str(), -1, (void(*)(void*))-1);
            impl_->bind_text(stmt, 5, scanResult.hashes.sha512.c_str(), -1, (void(*)(void*))-1);
            impl_->bind_text(stmt, 6, scanResult.features.ssdeep.c_str(), -1, (void(*)(void*))-1);
            impl_->bind_text(stmt, 7, tbuf, -1, (void(*)(void*))-1);
            impl_->bind_text(stmt, 8, scanResult.threatName.c_str(), -1, (void(*)(void*))-1);
            impl_->bind_int(stmt, 9, 85);
            std::string reasonsWithArtifacts = scanResult.details;
            if (!scanResult.features.extractedArtifacts.empty()) {
                reasonsWithArtifacts += " | Artifacts: ";
                for (size_t ai = 0; ai < scanResult.features.extractedArtifacts.size(); ++ai) {
                    const auto& art = scanResult.features.extractedArtifacts[ai];
                    reasonsWithArtifacts += art.type + " (" + std::to_string(art.size) + "B, sha256:" + art.sha256.substr(0, 12) + ")";
                    if (ai + 1 < scanResult.features.extractedArtifacts.size()) reasonsWithArtifacts += "; ";
                }
            }
            impl_->bind_text(stmt, 10, reasonsWithArtifacts.c_str(), -1, (void(*)(void*))-1);
            impl_->bind_int(stmt, 11, processAttr.pid);
            impl_->bind_text(stmt, 12, processAttr.exePath.c_str(), -1, (void(*)(void*))-1);
            impl_->bind_int(stmt, 13, processAttr.uid);
            impl_->bind_text(stmt, 14, userAcc.c_str(), -1, (void(*)(void*))-1);
            impl_->bind_int(stmt, 15, st.st_mode);
            impl_->bind_int(stmt, 16, st.st_uid);
            impl_->bind_int(stmt, 17, st.st_gid);

            impl_->step_fn(stmt);
            impl_->finalize_fn(stmt);
        }
    }

    // 3. Atomically rename temp blob to committed .vault
    std::string finalBlobPath = impl_->vaultDir + "/" + assignedQuarantineId + ".vault";
    std::filesystem::rename(tempBlobPath, finalBlobPath);
    ::chmod(finalBlobPath.c_str(), 0000); // 0000 mode on disk per spec

    // Sync parent directory
    int dirFd = ::open(impl_->vaultDir.c_str(), O_RDONLY | O_DIRECTORY);
    if (dirFd >= 0) {
        ::fsync(dirFd);
        ::close(dirFd);
    }

    // Apply immutable flag if CAP_LINUX_IMMUTABLE is available
    int finalFd = ::open(finalBlobPath.c_str(), O_RDONLY);
    if (finalFd >= 0) {
        int flags = FS_IMMUTABLE_FL;
        ::ioctl(finalFd, FS_IOC_SETFLAGS, &flags);
        ::close(finalFd);
    }

    // 4. Overwrite & neutralize original file before unlink
    int origFd = ::open(targetPath.string().c_str(), O_WRONLY);
    if (origFd >= 0) {
        std::vector<unsigned char> scrub(std::min(fileSize, size_t(4096)));
        RAND_bytes(scrub.data(), scrub.size());
        ssize_t wn = ::write(origFd, scrub.data(), scrub.size());
        (void)wn;
        ::fsync(origFd);
        ::close(origFd);
    }
    ::chmod(targetPath.string().c_str(), 0000);
    std::filesystem::remove(targetPath);

    return true;
}

bool QuarantineManager::restoreFile(const std::string& quarantineId,
                                   const std::filesystem::path& destinationPath,
                                   uid_t requestingUid,
                                   bool allowExecutePerm,
                                   std::string& errorDetail) {
    std::lock_guard<std::mutex> lock(impl_->vaultMutex);

    std::string blobPath = impl_->vaultDir + "/" + quarantineId + ".vault";
    // Temporarily clear immutable flag if set
    int chkFd = ::open(blobPath.c_str(), O_RDONLY);
    if (chkFd >= 0) {
        int flags = 0;
        ::ioctl(chkFd, FS_IOC_SETFLAGS, &flags);
        ::close(chkFd);
    }
    ::chmod(blobPath.c_str(), 0400);

    std::ifstream in(blobPath, std::ios::binary);
    if (!in.is_open()) {
        errorDetail = "Vault blob not found for ID: " + quarantineId;
        return false;
    }

    char magic[4];
    in.read(magic, 4);
    bool isV2 = (std::memcmp(magic, "KVA2", 4) == 0);
    bool isV1 = (std::memcmp(magic, "KVAU", 4) == 0);

    if (!isV1 && !isV2) {
        errorDetail = "Invalid vault header magic";
        return false;
    }

    unsigned char iv[12], tag[16];
    in.read(reinterpret_cast<char*>(iv), sizeof(iv));
    in.read(reinterpret_cast<char*>(tag), sizeof(tag));

    std::vector<unsigned char> fileKey;
    if (isV2) {
        uint16_t wlen = 0;
        in.read(reinterpret_cast<char*>(&wlen), sizeof(wlen));
        std::vector<unsigned char> wrapped(wlen);
        in.read(reinterpret_cast<char*>(wrapped.data()), wlen);
        if (!impl_->unwrapFileKey(wrapped.data(), wrapped.size(), fileKey)) {
            errorDetail = "Failed to unwrap per-file key";
            return false;
        }
    } else {
        unsigned char wrappedKey[32];
        in.read(reinterpret_cast<char*>(wrappedKey), sizeof(wrappedKey));
        fileKey.resize(32);
        for (size_t i = 0; i < 32; ++i) {
            fileKey[i] = wrappedKey[i] ^ impl_->masterKey[i];
        }
    }

    std::vector<unsigned char> cipherData((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    in.close();

    // Re-lock blob mode
    ::chmod(blobPath.c_str(), 0000);

    // Lookup metadata
    (void)requestingUid;
    std::string expectedHash = "";
    mode_t originalMode = 0644;

    if (impl_->db && impl_->prepare_v2) {
        const char* q = "SELECT sha256, original_mode FROM quarantine_metadata WHERE quarantine_id = ?;";
        sqlite3_stmt* stmt = nullptr;
        if (impl_->prepare_v2(impl_->db, q, -1, &stmt, nullptr) == 0) {
            impl_->bind_text(stmt, 1, quarantineId.c_str(), -1, (void(*)(void*))-1);
            if (impl_->step_fn(stmt) == 100) {
                const unsigned char* h = impl_->column_text(stmt, 0);
                if (h) expectedHash = reinterpret_cast<const char*>(h);
                originalMode = impl_->column_int(stmt, 1);
            }
            impl_->finalize_fn(stmt);
        }
    }

    // Decrypt AES-256-GCM
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr);
    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, sizeof(iv), nullptr);
    EVP_DecryptInit_ex(ctx, nullptr, nullptr, fileKey.data(), iv);

    std::string aad = quarantineId + ":" + expectedHash;
    int len = 0;
    EVP_DecryptUpdate(ctx, nullptr, &len, reinterpret_cast<const unsigned char*>(aad.data()), aad.size());

    std::vector<unsigned char> plainData(cipherData.size());
    EVP_DecryptUpdate(ctx, plainData.data(), &len, cipherData.data(), cipherData.size());
    int plainLen = len;

    EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag);
    int ret = EVP_DecryptFinal_ex(ctx, plainData.data() + plainLen, &len);
    EVP_CIPHER_CTX_free(ctx);

    if (ret <= 0) {
        errorDetail = "Cryptographic integrity failed: blob tampered or wrong key!";
        return false;
    }
    plainLen += len;
    plainData.resize(plainLen);

    // Verify SHA-256 matches
    std::string decryptedHash = HashUtil::calculateSHA256Bytes(plainData.data(), plainData.size());
    if (decryptedHash != expectedHash) {
        errorDetail = "Hash verification failed after decryption!";
        return false;
    }

    // Create file with O_EXCL
    int fd = ::open(destinationPath.string().c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) {
        errorDetail = "Cannot create destination file (already exists or permission denied)";
        return false;
    }

    ssize_t wn = ::write(fd, plainData.data(), plainData.size());
    (void)wn;
    ::fsync(fd);
    ::close(fd);

    mode_t restoreMode = originalMode;
    if (!allowExecutePerm) {
        restoreMode &= ~(S_IXUSR | S_IXGRP | S_IXOTH);
    }
    ::chmod(destinationPath.string().c_str(), restoreMode);

    if (impl_->db && impl_->prepare_v2) {
        const char* u = "UPDATE quarantine_metadata SET state = 'RESTORED' WHERE quarantine_id = ?;";
        sqlite3_stmt* stmt = nullptr;
        if (impl_->prepare_v2(impl_->db, u, -1, &stmt, nullptr) == 0) {
            impl_->bind_text(stmt, 1, quarantineId.c_str(), -1, (void(*)(void*))-1);
            impl_->step_fn(stmt);
            impl_->finalize_fn(stmt);
        }
    }

    return true;
}

bool QuarantineManager::deleteFile(const std::string& quarantineId, std::string& errorDetail) {
    (void)errorDetail;
    std::lock_guard<std::mutex> lock(impl_->vaultMutex);
    std::string blobPath = impl_->vaultDir + "/" + quarantineId + ".vault";

    // Clear immutable flag
    int chkFd = ::open(blobPath.c_str(), O_RDONLY);
    if (chkFd >= 0) {
        int flags = 0;
        ::ioctl(chkFd, FS_IOC_SETFLAGS, &flags);
        ::close(chkFd);
    }

    // Crypto-erase: overwrite per-file header with random bytes
    int fd = ::open(blobPath.c_str(), O_WRONLY);
    if (fd >= 0) {
        unsigned char randomHeader[128];
        RAND_bytes(randomHeader, sizeof(randomHeader));
        ssize_t wn = ::pwrite(fd, randomHeader, sizeof(randomHeader), 0);
        (void)wn;
        ::fdatasync(fd);
        ::close(fd);
    }
    std::filesystem::remove(blobPath);

    if (impl_->db && impl_->prepare_v2) {
        const char* u = "UPDATE quarantine_metadata SET state = 'DELETED' WHERE quarantine_id = ?;";
        sqlite3_stmt* stmt = nullptr;
        if (impl_->prepare_v2(impl_->db, u, -1, &stmt, nullptr) == 0) {
            impl_->bind_text(stmt, 1, quarantineId.c_str(), -1, (void(*)(void*))-1);
            impl_->step_fn(stmt);
            impl_->finalize_fn(stmt);
        }
    }

    return true;
}

std::string QuarantineManager::inspectFile(const std::string& quarantineId) {
    std::lock_guard<std::mutex> lock(impl_->vaultMutex);
    std::ostringstream ss;
    ss << "=== Quarantine Inspection Report: " << quarantineId << " ===\n";

    if (impl_->db && impl_->prepare_v2) {
        const char* q = "SELECT original_path, sha256, threat_name, reasons, triggering_pid, triggering_process FROM quarantine_metadata WHERE quarantine_id = ?;";
        sqlite3_stmt* stmt = nullptr;
        if (impl_->prepare_v2(impl_->db, q, -1, &stmt, nullptr) == 0) {
            impl_->bind_text(stmt, 1, quarantineId.c_str(), -1, (void(*)(void*))-1);
            if (impl_->step_fn(stmt) == 100) {
                ss << "Original Path : " << impl_->column_text(stmt, 0) << "\n";
                ss << "SHA-256       : " << impl_->column_text(stmt, 1) << "\n";
                ss << "Threat Name   : " << impl_->column_text(stmt, 2) << "\n";
                ss << "Detection     : " << impl_->column_text(stmt, 3) << "\n";
                ss << "Trigger PID   : " << impl_->column_int(stmt, 4) << "\n";
                ss << "Trigger Exe   : " << impl_->column_text(stmt, 5) << "\n";
            }
            impl_->finalize_fn(stmt);
        }
    }

    ss << "Vault Blob    : Encrypted AES-256-GCM Envelope (Non-executable, mode 0000)\n";
    return ss.str();
}

std::vector<QuarantinedItem> QuarantineManager::listQuarantinedItems() {
    std::lock_guard<std::mutex> lock(impl_->vaultMutex);
    std::vector<QuarantinedItem> items;
    if (!impl_->db || !impl_->prepare_v2) return items;

    const char* q = "SELECT quarantine_id, original_path, file_name, sha256, timestamp, threat_name, reasons, state FROM quarantine_metadata WHERE state = 'QUARANTINED';";
    sqlite3_stmt* stmt = nullptr;
    if (impl_->prepare_v2(impl_->db, q, -1, &stmt, nullptr) == 0) {
        while (impl_->step_fn(stmt) == 100) {
            QuarantinedItem item;
            item.quarantineId = reinterpret_cast<const char*>(impl_->column_text(stmt, 0));
            item.originalPath = reinterpret_cast<const char*>(impl_->column_text(stmt, 1));
            item.fileName = reinterpret_cast<const char*>(impl_->column_text(stmt, 2));
            item.sha256 = reinterpret_cast<const char*>(impl_->column_text(stmt, 3));
            item.timestamp = reinterpret_cast<const char*>(impl_->column_text(stmt, 4));
            item.threatName = reinterpret_cast<const char*>(impl_->column_text(stmt, 5));
            item.reasons = reinterpret_cast<const char*>(impl_->column_text(stmt, 6));
            item.state = reinterpret_cast<const char*>(impl_->column_text(stmt, 7));
            items.push_back(item);
        }
        impl_->finalize_fn(stmt);
    }
    return items;
}

void QuarantineManager::reconcileVault() {
    // Startup reconciliation: purge interrupted .tmp partial files
    std::error_code ec;
    for (const auto& entry : std::filesystem::directory_iterator(impl_->vaultDir, ec)) {
        if (entry.path().extension() == ".tmp") {
            std::filesystem::remove(entry.path(), ec);
        }
    }
}

} // namespace kestrel
