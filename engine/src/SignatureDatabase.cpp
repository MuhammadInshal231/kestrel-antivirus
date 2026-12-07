#include "SignatureDatabase.hpp"
#include <iostream>
#include <dlfcn.h>
#include <mutex>
#include <algorithm>

namespace kestrel {

typedef struct sqlite3 sqlite3;
typedef struct sqlite3_stmt sqlite3_stmt;

typedef int (*fn_sqlite3_open_v2)(const char *filename, sqlite3 **ppDb, int flags, const char *zVfs);
typedef int (*fn_sqlite3_close)(sqlite3*);
typedef int (*fn_sqlite3_prepare_v2)(sqlite3 *db, const char *zSql, int nByte, sqlite3_stmt **ppStmt, const char **pzTail);
typedef int (*fn_sqlite3_step)(sqlite3_stmt*);
typedef int (*fn_sqlite3_finalize)(sqlite3_stmt *pStmt);
typedef int (*fn_sqlite3_bind_text)(sqlite3_stmt*, int, const char*, int, void(*)(void*));
typedef const unsigned char* (*fn_sqlite3_column_text)(sqlite3_stmt*, int);
typedef int (*fn_sqlite3_column_int)(sqlite3_stmt*, int);
typedef const char* (*fn_sqlite3_errmsg)(sqlite3*);
typedef int (*fn_sqlite3_exec)(sqlite3*, const char *sql, int (*callback)(void*,int,char**,char**), void *, char **errmsg);

#define SQLITE_OK              0
#define SQLITE_ROW             100
#define SQLITE_DONE            101
#define SQLITE_OPEN_READWRITE  0x00000002
#define SQLITE_OPEN_CREATE     0x00000004
#define SQLITE_TRANSIENT       ((void(*)(void *))-1)

class SignatureDatabase::Impl {
public:
    void* libHandle{nullptr};
    sqlite3* db{nullptr};
    std::mutex dbMutex;

    fn_sqlite3_open_v2 open_v2{nullptr};
    fn_sqlite3_close close_fn{nullptr};
    fn_sqlite3_prepare_v2 prepare_v2{nullptr};
    fn_sqlite3_step step_fn{nullptr};
    fn_sqlite3_finalize finalize_fn{nullptr};
    fn_sqlite3_bind_text bind_text{nullptr};
    fn_sqlite3_column_text column_text{nullptr};
    fn_sqlite3_column_int column_int{nullptr};
    fn_sqlite3_errmsg errmsg_fn{nullptr};
    fn_sqlite3_exec exec_fn{nullptr};

    Impl() {
        libHandle = dlopen("libsqlite3.so.0", RTLD_LAZY);
        if (!libHandle) libHandle = dlopen("libsqlite3.so", RTLD_LAZY);

        if (libHandle) {
            open_v2 = (fn_sqlite3_open_v2)dlsym(libHandle, "sqlite3_open_v2");
            close_fn = (fn_sqlite3_close)dlsym(libHandle, "sqlite3_close");
            prepare_v2 = (fn_sqlite3_prepare_v2)dlsym(libHandle, "sqlite3_prepare_v2");
            step_fn = (fn_sqlite3_step)dlsym(libHandle, "sqlite3_step");
            finalize_fn = (fn_sqlite3_finalize)dlsym(libHandle, "sqlite3_finalize");
            bind_text = (fn_sqlite3_bind_text)dlsym(libHandle, "sqlite3_bind_text");
            column_text = (fn_sqlite3_column_text)dlsym(libHandle, "sqlite3_column_text");
            column_int = (fn_sqlite3_column_int)dlsym(libHandle, "sqlite3_column_int");
            errmsg_fn = (fn_sqlite3_errmsg)dlsym(libHandle, "sqlite3_errmsg");
            exec_fn = (fn_sqlite3_exec)dlsym(libHandle, "sqlite3_exec");
        }
    }

    ~Impl() {
        close();
        if (libHandle) {
            dlclose(libHandle);
            libHandle = nullptr;
        }
    }

    bool isOpen() const { return db != nullptr && libHandle != nullptr; }

    void close() {
        if (db && close_fn) {
            close_fn(db);
            db = nullptr;
        }
    }

    void exec(const char* sql) {
        if (!db) return;
        if (exec_fn) {
            exec_fn(db, sql, nullptr, nullptr, nullptr);
        } else if (prepare_v2) {
            sqlite3_stmt* stmt = nullptr;
            if (prepare_v2(db, sql, -1, &stmt, nullptr) == SQLITE_OK) {
                step_fn(stmt);
                finalize_fn(stmt);
            }
        }
    }
};

SignatureDatabase::SignatureDatabase() : impl_(std::make_unique<Impl>()) {}
SignatureDatabase::~SignatureDatabase() = default;

bool SignatureDatabase::open(const std::string& dbPath) {
    std::lock_guard<std::mutex> lock(impl_->dbMutex);
    if (!impl_->libHandle || !impl_->open_v2) return false;

    impl_->close();

    int rc = impl_->open_v2(dbPath.c_str(), &impl_->db, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, nullptr);
    if (rc != SQLITE_OK) return false;

    // Check & Create tables for Signatures, Structural Signatures, Fuzzy Signatures, and ClamAV
    const char* schema =
        "CREATE TABLE IF NOT EXISTS signatures ("
        "  hash TEXT NOT NULL,"
        "  algorithm TEXT NOT NULL,"
        "  threat_name TEXT NOT NULL,"
        "  threat_type TEXT,"
        "  description TEXT,"
        "  PRIMARY KEY (hash, algorithm)"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_signatures_lookup ON signatures(hash, algorithm);"
        "CREATE INDEX IF NOT EXISTS idx_signatures_hash ON signatures(hash);"
        ""
        "CREATE TABLE IF NOT EXISTS structural_signatures ("
        "  hash_type TEXT NOT NULL,"
        "  hash TEXT NOT NULL,"
        "  family TEXT NOT NULL,"
        "  description TEXT,"
        "  PRIMARY KEY (hash_type, hash)"
        ");"
        "CREATE INDEX IF NOT EXISTS idx_struct_lookup ON structural_signatures(hash_type, hash);"
        ""
        "CREATE TABLE IF NOT EXISTS fuzzy_signatures ("
        "  hash_type TEXT NOT NULL,"
        "  hash TEXT NOT NULL,"
        "  family TEXT NOT NULL,"
        "  description TEXT,"
        "  PRIMARY KEY (hash_type, hash)"
        ");"
        ""
        "CREATE TABLE IF NOT EXISTS clamav_imported ("
        "  hash TEXT NOT NULL,"
        "  algorithm TEXT NOT NULL,"
        "  virus_name TEXT NOT NULL,"
        "  PRIMARY KEY (hash, algorithm)"
        ");";

    impl_->exec(schema);
    return true;
}

void SignatureDatabase::close() {
    std::lock_guard<std::mutex> lock(impl_->dbMutex);
    impl_->close();
}

std::optional<SignatureRecord> SignatureDatabase::lookupHash(const std::string& hash, const std::string& algorithm) {
    std::lock_guard<std::mutex> lock(impl_->dbMutex);
    if (!impl_->isOpen() || hash.empty()) return std::nullopt;

    const char* query = "SELECT algorithm, threat_name, threat_type, description FROM signatures "
                        "WHERE hash = ? AND algorithm = ? LIMIT 1;";
    sqlite3_stmt* stmt = nullptr;
    if (impl_->prepare_v2(impl_->db, query, -1, &stmt, nullptr) != SQLITE_OK) return std::nullopt;

    impl_->bind_text(stmt, 1, hash.c_str(), -1, SQLITE_TRANSIENT);
    impl_->bind_text(stmt, 2, algorithm.c_str(), -1, SQLITE_TRANSIENT);

    std::optional<SignatureRecord> result;
    if (impl_->step_fn(stmt) == SQLITE_ROW) {
        SignatureRecord rec;
        rec.hash = hash;
        const unsigned char* algo = impl_->column_text(stmt, 0);
        const unsigned char* tname = impl_->column_text(stmt, 1);
        const unsigned char* ttype = impl_->column_text(stmt, 2);
        const unsigned char* tdesc = impl_->column_text(stmt, 3);
        rec.algorithm = algo ? reinterpret_cast<const char*>(algo) : algorithm;
        rec.threatName = tname ? reinterpret_cast<const char*>(tname) : "";
        rec.threatType = ttype ? reinterpret_cast<const char*>(ttype) : "";
        rec.description = tdesc ? reinterpret_cast<const char*>(tdesc) : "";
        result = rec;
    }
    impl_->finalize_fn(stmt);
    return result;
}

std::optional<SignatureRecord> SignatureDatabase::lookupHashAny(const std::string& hash) {
    std::lock_guard<std::mutex> lock(impl_->dbMutex);
    if (!impl_->isOpen() || hash.empty()) return std::nullopt;

    const char* query = "SELECT algorithm, threat_name, threat_type, description FROM signatures "
                        "WHERE hash = ? LIMIT 1;";
    sqlite3_stmt* stmt = nullptr;
    if (impl_->prepare_v2(impl_->db, query, -1, &stmt, nullptr) != SQLITE_OK) return std::nullopt;

    impl_->bind_text(stmt, 1, hash.c_str(), -1, SQLITE_TRANSIENT);

    std::optional<SignatureRecord> result;
    if (impl_->step_fn(stmt) == SQLITE_ROW) {
        SignatureRecord rec;
        rec.hash = hash;
        const unsigned char* algo = impl_->column_text(stmt, 0);
        const unsigned char* tname = impl_->column_text(stmt, 1);
        const unsigned char* ttype = impl_->column_text(stmt, 2);
        const unsigned char* tdesc = impl_->column_text(stmt, 3);
        rec.algorithm = algo ? reinterpret_cast<const char*>(algo) : "";
        rec.threatName = tname ? reinterpret_cast<const char*>(tname) : "";
        rec.threatType = ttype ? reinterpret_cast<const char*>(ttype) : "";
        rec.description = tdesc ? reinterpret_cast<const char*>(tdesc) : "";
        result = rec;
    }
    impl_->finalize_fn(stmt);
    return result;
}

bool SignatureDatabase::insertSignature(const SignatureRecord& rec) {
    std::lock_guard<std::mutex> lock(impl_->dbMutex);
    if (!impl_->isOpen()) return false;

    const char* sql = "INSERT OR REPLACE INTO signatures (hash, algorithm, threat_name, threat_type, description) "
                      "VALUES (?, ?, ?, ?, ?);";
    sqlite3_stmt* stmt = nullptr;
    if (impl_->prepare_v2(impl_->db, sql, -1, &stmt, nullptr) != SQLITE_OK) return false;

    impl_->bind_text(stmt, 1, rec.hash.c_str(), -1, SQLITE_TRANSIENT);
    impl_->bind_text(stmt, 2, rec.algorithm.c_str(), -1, SQLITE_TRANSIENT);
    impl_->bind_text(stmt, 3, rec.threatName.c_str(), -1, SQLITE_TRANSIENT);
    impl_->bind_text(stmt, 4, rec.threatType.c_str(), -1, SQLITE_TRANSIENT);
    impl_->bind_text(stmt, 5, rec.description.c_str(), -1, SQLITE_TRANSIENT);

    int rc = impl_->step_fn(stmt);
    impl_->finalize_fn(stmt);
    return rc == SQLITE_DONE;
}

size_t SignatureDatabase::getSignatureCount() {
    std::lock_guard<std::mutex> lock(impl_->dbMutex);
    if (!impl_->isOpen()) return 0;

    const char* sql = "SELECT COUNT(*) FROM signatures;";
    sqlite3_stmt* stmt = nullptr;
    size_t count = 0;
    if (impl_->prepare_v2(impl_->db, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        if (impl_->step_fn(stmt) == SQLITE_ROW) {
            count = static_cast<size_t>(impl_->column_int(stmt, 0));
        }
        impl_->finalize_fn(stmt);
    }
    return count;
}

std::optional<StructuralSignature> SignatureDatabase::lookupStructural(const std::string& hashType, const std::string& hash) {
    std::lock_guard<std::mutex> lock(impl_->dbMutex);
    if (!impl_->isOpen() || hash.empty()) return std::nullopt;

    const char* sql = "SELECT family, description FROM structural_signatures WHERE hash_type = ? AND hash = ? LIMIT 1;";
    sqlite3_stmt* stmt = nullptr;
    if (impl_->prepare_v2(impl_->db, sql, -1, &stmt, nullptr) != SQLITE_OK) return std::nullopt;

    impl_->bind_text(stmt, 1, hashType.c_str(), -1, SQLITE_TRANSIENT);
    impl_->bind_text(stmt, 2, hash.c_str(), -1, SQLITE_TRANSIENT);

    std::optional<StructuralSignature> result;
    if (impl_->step_fn(stmt) == SQLITE_ROW) {
        StructuralSignature sig;
        sig.hashType = hashType;
        sig.hash = hash;
        const unsigned char* fam = impl_->column_text(stmt, 0);
        const unsigned char* d = impl_->column_text(stmt, 1);
        sig.family = fam ? reinterpret_cast<const char*>(fam) : "";
        sig.description = d ? reinterpret_cast<const char*>(d) : "";
        result = sig;
    }
    impl_->finalize_fn(stmt);
    return result;
}

bool SignatureDatabase::insertStructural(const StructuralSignature& sig) {
    std::lock_guard<std::mutex> lock(impl_->dbMutex);
    if (!impl_->isOpen()) return false;

    const char* sql = "INSERT OR REPLACE INTO structural_signatures (hash_type, hash, family, description) VALUES (?, ?, ?, ?);";
    sqlite3_stmt* stmt = nullptr;
    if (impl_->prepare_v2(impl_->db, sql, -1, &stmt, nullptr) != SQLITE_OK) return false;

    impl_->bind_text(stmt, 1, sig.hashType.c_str(), -1, SQLITE_TRANSIENT);
    impl_->bind_text(stmt, 2, sig.hash.c_str(), -1, SQLITE_TRANSIENT);
    impl_->bind_text(stmt, 3, sig.family.c_str(), -1, SQLITE_TRANSIENT);
    impl_->bind_text(stmt, 4, sig.description.c_str(), -1, SQLITE_TRANSIENT);

    int rc = impl_->step_fn(stmt);
    impl_->finalize_fn(stmt);
    return rc == SQLITE_DONE;
}

std::vector<FuzzySignature> SignatureDatabase::getAllFuzzySignatures() {
    std::lock_guard<std::mutex> lock(impl_->dbMutex);
    std::vector<FuzzySignature> list;
    if (!impl_->isOpen()) return list;

    const char* sql = "SELECT hash_type, hash, family, description FROM fuzzy_signatures;";
    sqlite3_stmt* stmt = nullptr;
    if (impl_->prepare_v2(impl_->db, sql, -1, &stmt, nullptr) == SQLITE_OK) {
        while (impl_->step_fn(stmt) == SQLITE_ROW) {
            FuzzySignature sig;
            const unsigned char* ht = impl_->column_text(stmt, 0);
            const unsigned char* h = impl_->column_text(stmt, 1);
            const unsigned char* fam = impl_->column_text(stmt, 2);
            const unsigned char* d = impl_->column_text(stmt, 3);
            sig.hashType = ht ? reinterpret_cast<const char*>(ht) : "";
            sig.hash = h ? reinterpret_cast<const char*>(h) : "";
            sig.family = fam ? reinterpret_cast<const char*>(fam) : "";
            sig.description = d ? reinterpret_cast<const char*>(d) : "";
            list.push_back(sig);
        }
        impl_->finalize_fn(stmt);
    }
    return list;
}

bool SignatureDatabase::insertFuzzy(const FuzzySignature& sig) {
    std::lock_guard<std::mutex> lock(impl_->dbMutex);
    if (!impl_->isOpen()) return false;

    const char* sql = "INSERT OR REPLACE INTO fuzzy_signatures (hash_type, hash, family, description) VALUES (?, ?, ?, ?);";
    sqlite3_stmt* stmt = nullptr;
    if (impl_->prepare_v2(impl_->db, sql, -1, &stmt, nullptr) != SQLITE_OK) return false;

    impl_->bind_text(stmt, 1, sig.hashType.c_str(), -1, SQLITE_TRANSIENT);
    impl_->bind_text(stmt, 2, sig.hash.c_str(), -1, SQLITE_TRANSIENT);
    impl_->bind_text(stmt, 3, sig.family.c_str(), -1, SQLITE_TRANSIENT);
    impl_->bind_text(stmt, 4, sig.description.c_str(), -1, SQLITE_TRANSIENT);

    int rc = impl_->step_fn(stmt);
    impl_->finalize_fn(stmt);
    return rc == SQLITE_DONE;
}

bool SignatureDatabase::insertClamAvRecord(const std::string& hash, const std::string& algo, const std::string& virusName) {
    std::lock_guard<std::mutex> lock(impl_->dbMutex);
    if (!impl_->isOpen()) return false;

    const char* sql = "INSERT OR REPLACE INTO clamav_imported (hash, algorithm, virus_name) VALUES (?, ?, ?);";
    sqlite3_stmt* stmt = nullptr;
    if (impl_->prepare_v2(impl_->db, sql, -1, &stmt, nullptr) != SQLITE_OK) return false;

    impl_->bind_text(stmt, 1, hash.c_str(), -1, SQLITE_TRANSIENT);
    impl_->bind_text(stmt, 2, algo.c_str(), -1, SQLITE_TRANSIENT);
    impl_->bind_text(stmt, 3, virusName.c_str(), -1, SQLITE_TRANSIENT);

    int rc = impl_->step_fn(stmt);
    impl_->finalize_fn(stmt);
    return rc == SQLITE_DONE;
}

} // namespace kestrel
