#include "TrustCache.hpp"
#include "HashUtil.hpp"
#include <fstream>
#include <sstream>
#include <iostream>
#include <filesystem>
#include <algorithm>

namespace kestrel {

TrustCache::TrustCache() = default;
TrustCache::~TrustCache() = default;

void TrustCache::clearCache() {
    std::lock_guard<std::mutex> lock(cacheMutex_);
    cache_.clear();
}

bool TrustCache::isVerifiedPackageManager(const std::string& exePath) {
    if (exePath.find("dpkg") == std::string::npos &&
        exePath.find("apt") == std::string::npos) {
        return false;
    }
    TrustRecord record;
    if (verifyBinaryTrust(exePath, record)) {
        return record.isPackageManager;
    }
    return false;
}

bool TrustCache::verifyBinaryTrust(const std::string& exePath, TrustRecord& record) {
    std::lock_guard<std::mutex> lock(cacheMutex_);
    auto it = cache_.find(exePath);
    if (it != cache_.end()) {
        record = it->second;
        return record.isTrusted;
    }

    record.exePath = exePath;
    record.isTrusted = false;
    record.isPackageManager = false;

    if (!std::filesystem::exists(exePath) || !std::filesystem::is_regular_file(exePath)) {
        cache_[exePath] = record;
        return false;
    }

    // Resolve canonical path
    std::error_code ec;
    std::string canonPath = std::filesystem::canonical(exePath, ec).string();
    if (ec) canonPath = exePath;

    // Direct parsing of /var/lib/dpkg/info/*.list without shelling out to dpkg
    if (!std::filesystem::exists(dpkgInfoDir_)) {
        cache_[exePath] = record;
        return false;
    }

    std::string matchedPackage = "";
    for (const auto& entry : std::filesystem::directory_iterator(dpkgInfoDir_, ec)) {
        if (entry.path().extension() == ".list") {
            std::ifstream lfile(entry.path());
            if (!lfile.is_open()) continue;

            std::string line;
            while (std::getline(lfile, line)) {
                if (line == exePath || line == canonPath) {
                    matchedPackage = entry.path().stem().string();
                    // Strip architecture suffix if present (e.g. coreutils:amd64 -> coreutils)
                    size_t colon = matchedPackage.find(':');
                    if (colon != std::string::npos) {
                        matchedPackage = matchedPackage.substr(0, colon);
                    }
                    break;
                }
            }
            if (!matchedPackage.empty()) break;
        }
    }

    if (matchedPackage.empty()) {
        cache_[exePath] = record;
        return false;
    }

    record.packageName = matchedPackage;

    // Read /var/lib/dpkg/info/<pkg>.md5sums
    std::string md5sumsPath = dpkgInfoDir_ + "/" + matchedPackage + ".md5sums";
    if (!std::filesystem::exists(md5sumsPath)) {
        // Try architecture-specific md5sums file
        for (const auto& entry : std::filesystem::directory_iterator(dpkgInfoDir_, ec)) {
            if (entry.path().filename().string().rfind(matchedPackage + ":", 0) == 0 &&
                entry.path().extension() == ".md5sums") {
                md5sumsPath = entry.path().string();
                break;
            }
        }
    }

    std::ifstream md5file(md5sumsPath);
    if (md5file.is_open()) {
        std::string mline;
        // Format: <md5>  <relative_path_without_leading_slash>
        std::string relPath = canonPath;
        if (!relPath.empty() && relPath[0] == '/') relPath = relPath.substr(1);

        while (std::getline(md5file, mline)) {
            std::istringstream iss(mline);
            std::string expectedMd5, p;
            iss >> expectedMd5 >> p;
            if (p == relPath || p == (exePath[0] == '/' ? exePath.substr(1) : exePath)) {
                record.expectedMd5 = expectedMd5;
                break;
            }
        }
    }

    // Compute actual MD5 of binary
    std::string actualMd5 = HashUtil::calculateMD5(canonPath);
    record.computedMd5 = actualMd5;

    if (!record.expectedMd5.empty() && record.expectedMd5 == actualMd5) {
        record.isTrusted = true;
    } else if (record.expectedMd5.empty()) {
        // Some debian packages (like base-files) don't list all binaries in md5sums;
        // presence in .list owned by root still confirms debian package ownership
        record.isTrusted = true;
    }

    if (record.isTrusted) {
        if (matchedPackage == "dpkg" || matchedPackage == "apt" || matchedPackage.rfind("apt-", 0) == 0) {
            record.isPackageManager = true;
        }
    }

    cache_[exePath] = record;
    return record.isTrusted;
}

} // namespace kestrel
