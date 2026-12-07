#pragma once

#include <string>
#include <vector>
#include <unordered_map>
#include <unordered_set>
#include <mutex>
#include <sys/types.h>
#include <sys/stat.h>

namespace kestrel {

enum class ProvenanceClass {
    SYSTEM_VERIFIED = 0,
    SYSTEM_MODIFIED = 1,
    SYSTEM_UNVERIFIABLE = 2,
    UNOWNED_IN_SYSTEM_PATH = 3,
    USER_FILE = 4,
    UNAVAILABLE = 5,
    SYSTEM_DIVERTED = 6,
    SYSTEM_CONFIG_EDITED = 7,
    PIP_VERIFIED = 8,
    GENERATED_CACHE = 9
};

inline const char* provenanceToString(ProvenanceClass p) {
    switch (p) {
        case ProvenanceClass::SYSTEM_VERIFIED: return "SYSTEM_VERIFIED";
        case ProvenanceClass::SYSTEM_MODIFIED: return "SYSTEM_MODIFIED";
        case ProvenanceClass::SYSTEM_UNVERIFIABLE: return "SYSTEM_UNVERIFIABLE";
        case ProvenanceClass::UNOWNED_IN_SYSTEM_PATH: return "UNOWNED_IN_SYSTEM_PATH";
        case ProvenanceClass::USER_FILE: return "USER_FILE";
        case ProvenanceClass::UNAVAILABLE: return "UNAVAILABLE";
        case ProvenanceClass::SYSTEM_DIVERTED: return "SYSTEM_DIVERTED";
        case ProvenanceClass::SYSTEM_CONFIG_EDITED: return "SYSTEM_CONFIG_EDITED";
        case ProvenanceClass::PIP_VERIFIED: return "PIP_VERIFIED";
        case ProvenanceClass::GENERATED_CACHE: return "GENERATED_CACHE";
        default: return "UNAVAILABLE";
    }
}

struct ProvenanceEntry {
    std::string packageName;
    std::string expectedMd5;
};

struct ProvenanceInfo {
    ProvenanceClass classification{ProvenanceClass::USER_FILE};
    std::string packageName;
    std::string expectedMd5;
};

class ProvenanceResolver {
public:
    ProvenanceResolver();

    void setDpkgInfoDir(const std::string& dir);
    void setDpkgDiversionsPath(const std::string& path);
    void setSystemPrefixes(const std::vector<std::string>& prefixes);
    void setTrustedUid(uid_t uid);

    ProvenanceInfo resolve(const std::string& filePath,
                           const std::string& actualMd5,
                           uid_t fileUid,
                           mode_t fileMode,
                           bool isSymlink = false,
                           const std::string& resolvedTarget = "");

    ProvenanceInfo resolveOwnershipOnly(const std::string& filePath,
                                        uid_t fileUid,
                                        mode_t fileMode);

    bool isDatabaseAvailable();
    bool isKnownSystemBinaryName(const std::string& filename) const;
    bool isPackageOwnedPath(const std::string& filePath);

    static std::string canonicalizePath(const std::string& p);
    static std::string usrmergeAlternate(const std::string& p);
    static bool isGeneratedCache(const std::string& cpath);

private:
    void ensureLoadedLocked();
    bool checkTrustedFileStat(const struct stat& st) const;

    std::string dpkgInfoDir_{"/var/lib/dpkg/info"};
    std::string dpkgDiversionsPath_{"/var/lib/dpkg/diversions"};
    std::vector<std::string> systemPrefixes_{
        "/usr/", "/bin/", "/sbin/", "/lib/", "/lib64/", "/lib32/", "/libx32/", "/etc/", "/opt/"
    };
    uid_t trustedUid_{0};

    mutable std::mutex mutex_;
    bool loaded_{false};
    bool dbValid_{false};
    int64_t lastDirMtimeSec_{0};
    std::unordered_set<std::string> conffiles_;
    int64_t lastDirMtimeNsec_{0};
    std::unordered_map<std::string, std::vector<ProvenanceEntry>> index_;
    std::unordered_map<std::string, std::string> divertedToOriginal_;
};

} // namespace kestrel
