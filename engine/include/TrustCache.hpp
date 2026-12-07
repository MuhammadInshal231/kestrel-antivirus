#pragma once

#include <string>
#include <unordered_map>
#include <mutex>
#include <vector>

namespace kestrel {

struct TrustRecord {
    std::string exePath;
    std::string packageName;
    std::string expectedMd5;
    std::string computedMd5;
    bool isTrusted{false};
    bool isPackageManager{false};
};

class TrustCache {
public:
    TrustCache();
    ~TrustCache();

    // Verifies whether an executable is owned by a valid debian/dpkg package
    // and that its on-disk hash matches the recorded package md5sums.
    bool verifyBinaryTrust(const std::string& exePath, TrustRecord& record);

    // Checks if the process is a verified system package manager (dpkg, apt, apt-get)
    bool isVerifiedPackageManager(const std::string& exePath);

    // Clears in-memory trust cache
    void clearCache();

private:
    std::mutex cacheMutex_;
    std::unordered_map<std::string, TrustRecord> cache_;
    std::string dpkgInfoDir_{"/var/lib/dpkg/info"};
};

} // namespace kestrel
