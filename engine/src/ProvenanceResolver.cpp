#include "ProvenanceResolver.hpp"
#include <filesystem>
#include <fstream>
#include <sstream>
#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <sys/stat.h>
#include <unistd.h>
#include <unordered_set>

namespace fs = std::filesystem;

namespace kestrel {

ProvenanceResolver::ProvenanceResolver() {
    if (const char* envDir = std::getenv("KESTREL_DPKG_INFO_DIR")) {
        if (*envDir) {
            dpkgInfoDir_ = envDir;
            dpkgDiversionsPath_ = (fs::path(dpkgInfoDir_).parent_path() / "diversions").string();
        }
    }
    if (const char* envDiv = std::getenv("KESTREL_DPKG_DIVERSIONS")) {
        if (*envDiv) dpkgDiversionsPath_ = envDiv;
    }
    if (const char* envPfx = std::getenv("KESTREL_SYSTEM_PREFIXES")) {
        if (*envPfx) {
            systemPrefixes_.clear();
            std::stringstream ss(envPfx);
            std::string item;
            while (std::getline(ss, item, ':')) {
                if (!item.empty()) {
                    if (item.back() != '/') item.push_back('/');
                    systemPrefixes_.push_back(item);
                }
            }
        }
    }
#ifdef KESTREL_TEST_BUILD
    if (const char* envUid = std::getenv("KESTREL_TEST_UID")) {
        if (*envUid) trustedUid_ = static_cast<uid_t>(std::strtoul(envUid, nullptr, 10));
    }
#endif
}

void ProvenanceResolver::setDpkgInfoDir(const std::string& dir) {
    std::lock_guard<std::mutex> lock(mutex_);
    dpkgInfoDir_ = dir;
    dpkgDiversionsPath_ = (fs::path(dir).parent_path() / "diversions").string();
    loaded_ = false;
}

void ProvenanceResolver::setDpkgDiversionsPath(const std::string& path) {
    std::lock_guard<std::mutex> lock(mutex_);
    dpkgDiversionsPath_ = path;
    loaded_ = false;
}

void ProvenanceResolver::setSystemPrefixes(const std::vector<std::string>& prefixes) {
    std::lock_guard<std::mutex> lock(mutex_);
    systemPrefixes_.clear();
    for (auto p : prefixes) {
        if (!p.empty()) {
            if (p.back() != '/') p.push_back('/');
            systemPrefixes_.push_back(std::move(p));
        }
    }
}

void ProvenanceResolver::setTrustedUid(uid_t uid) {
    std::lock_guard<std::mutex> lock(mutex_);
    trustedUid_ = uid;
    loaded_ = false;
}

std::string ProvenanceResolver::canonicalizePath(const std::string& p) {
    if (p.empty()) return "";
    std::error_code ec;
    fs::path fp(p);
    fs::path canon = fs::weakly_canonical(fp, ec);
    std::string s = ec ? fp.lexically_normal().string() : canon.string();
    // Handle merged-/usr symlinks even if target doesn't exist in synthetic paths
    if (s.rfind("/bin/", 0) == 0) s = "/usr" + s;
    else if (s.rfind("/sbin/", 0) == 0) s = "/usr" + s;
    else if (s.rfind("/lib/", 0) == 0) s = "/usr" + s;
    else if (s.rfind("/lib64/", 0) == 0) s = "/usr" + s;
    else if (s.rfind("/lib32/", 0) == 0) s = "/usr" + s;
    else if (s.rfind("/libx32/", 0) == 0) s = "/usr" + s;
    return s;
}

bool ProvenanceResolver::checkTrustedFileStat(const struct stat& st) const {
    if (st.st_uid != trustedUid_) return false;
    if ((st.st_mode & (S_IWGRP | S_IWOTH)) != 0) return false;
    return true;
}

void ProvenanceResolver::ensureLoadedLocked() {
    struct stat dirSt{};
    if (::stat(dpkgInfoDir_.c_str(), &dirSt) != 0 || !S_ISDIR(dirSt.st_mode)) {
        dbValid_ = false;
        index_.clear();
        loaded_ = true;
        return;
    }

    if (loaded_ &&
        dirSt.st_mtim.tv_sec == lastDirMtimeSec_ &&
        dirSt.st_mtim.tv_nsec == lastDirMtimeNsec_) {
        return;
    }

    lastDirMtimeSec_ = dirSt.st_mtim.tv_sec;
    lastDirMtimeNsec_ = dirSt.st_mtim.tv_nsec;
    index_.clear();
    divertedToOriginal_.clear();
    loaded_ = true;

    if (!checkTrustedFileStat(dirSt)) {
        dbValid_ = false;
        return;
    }

    std::error_code ec;
    std::vector<fs::path> listFiles;
    std::vector<fs::path> md5Files;

    for (const auto& entry : fs::directory_iterator(dpkgInfoDir_, ec)) {
        if (ec) {
            dbValid_ = false;
            index_.clear();
            return;
        }
        std::string fn = entry.path().filename().string();
        bool isList = (fn.size() > 5 && fn.compare(fn.size() - 5, 5, ".list") == 0);
        bool isMd5 = (fn.size() > 8 && fn.compare(fn.size() - 8, 8, ".md5sums") == 0);
        bool isConf = (fn.size() > 10 && fn.compare(fn.size() - 10, 10, ".conffiles") == 0);
        if (!isList && !isMd5 && !isConf) continue;

        struct stat fst{};
        if (::lstat(entry.path().c_str(), &fst) != 0 || !S_ISREG(fst.st_mode) || !checkTrustedFileStat(fst)) {
            dbValid_ = false;
            index_.clear();
            return;
        }
        if (isList) listFiles.push_back(entry.path());
        else if (isMd5) md5Files.push_back(entry.path());
    }

    for (const auto& lp : listFiles) {
        std::string pkg = lp.stem().string();
        std::ifstream in(lp);
        std::string line;
        while (std::getline(in, line)) {
            while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
            if (line.empty() || line[0] != '/') continue;
            std::string cpath = canonicalizePath(line);
            auto& vec = index_[cpath];
            bool foundPkg = false;
            for (const auto& e : vec) {
                if (e.packageName == pkg) { foundPkg = true; break; }
            }
            if (!foundPkg) vec.push_back({pkg, ""});
        }
    }

    for (const auto& mp : md5Files) {
        std::string pkg = mp.stem().string();
        std::ifstream in(mp);
        std::string line;
        while (std::getline(in, line)) {
            while (!line.empty() && (line.back() == '\r' || line.back() == '\n')) line.pop_back();
            if (line.size() < 35) continue;
            // Format: "<32-hex-md5>  <relpath>"
            bool hexOk = true;
            for (int i = 0; i < 32; ++i) {
                if (!std::isxdigit(static_cast<unsigned char>(line[i]))) {
                    hexOk = false;
                    break;
                }
            }
            if (!hexOk || line[32] != ' ') continue;
            size_t pstart = 33;
            while (pstart < line.size() && line[pstart] == ' ') ++pstart;
            if (pstart >= line.size()) continue;
            std::string md5 = line.substr(0, 32);
            std::transform(md5.begin(), md5.end(), md5.begin(), ::tolower);
            std::string rel = line.substr(pstart);
            if (rel[0] != '/') rel = "/" + rel;
            std::string cpath = canonicalizePath(rel);
            auto& vec = index_[cpath];
            bool updated = false;
            for (auto& e : vec) {
                if (e.packageName == pkg) {
                    e.expectedMd5 = md5;
                    updated = true;
                    break;
                }
            }
            if (!updated) vec.push_back({pkg, md5});
        }
    }

    if (!dpkgDiversionsPath_.empty()) {
        struct stat divSt{};
        if (::lstat(dpkgDiversionsPath_.c_str(), &divSt) == 0 && S_ISREG(divSt.st_mode) && checkTrustedFileStat(divSt)) {
            std::ifstream din(dpkgDiversionsPath_);
            std::string orig, divTo, divPkg;
            while (std::getline(din, orig) && std::getline(din, divTo) && std::getline(din, divPkg)) {
                auto stripCR = [](std::string& s) {
                    while (!s.empty() && (s.back() == '\r' || s.back() == '\n')) s.pop_back();
                };
                stripCR(orig);
                stripCR(divTo);
                stripCR(divPkg);
                if (!orig.empty() && !divTo.empty()) {
                    divertedToOriginal_[canonicalizePath(divTo)] = canonicalizePath(orig);
                }
            }
        }
    }

    dbValid_ = true;
}

bool ProvenanceResolver::isDatabaseAvailable() {
    std::lock_guard<std::mutex> lock(mutex_);
    ensureLoadedLocked();
    return dbValid_;
}

bool ProvenanceResolver::isPackageOwnedPath(const std::string& filePath) {
    std::lock_guard<std::mutex> lock(mutex_);
    ensureLoadedLocked();
    if (!dbValid_) return false;
    return index_.find(canonicalizePath(filePath)) != index_.end();
}

ProvenanceInfo ProvenanceResolver::resolve(const std::string& filePath,
                                           const std::string& actualMd5,
                                           uid_t fileUid,
                                           mode_t fileMode,
                                           bool isSymlink,
                                           const std::string& resolvedTarget) {
    std::lock_guard<std::mutex> lock(mutex_);
    ensureLoadedLocked();

    ProvenanceInfo info;
    if (!dbValid_) {
        info.classification = ProvenanceClass::UNAVAILABLE;
        return info;
    }

    std::string cpath = canonicalizePath(filePath);
    bool inSysPrefix = false;
    for (const auto& pfx : systemPrefixes_) {
        if (cpath.rfind(pfx, 0) == 0) {
            inSysPrefix = true;
            break;
        }
    }

    auto divIt = divertedToOriginal_.find(cpath);
    if (divIt != divertedToOriginal_.end()) {
        struct stat stCheck{};
        stCheck.st_uid = fileUid;
        stCheck.st_mode = fileMode;
        if (!checkTrustedFileStat(stCheck)) {
            info.classification = inSysPrefix ? ProvenanceClass::UNOWNED_IN_SYSTEM_PATH : ProvenanceClass::USER_FILE;
            return info;
        }
        info.classification = ProvenanceClass::SYSTEM_DIVERTED;
        auto origIt = index_.find(divIt->second);
        if (origIt != index_.end() && !origIt->second.empty()) {
            info.packageName = origIt->second.front().packageName;
            info.expectedMd5 = origIt->second.front().expectedMd5;
        }
        return info;
    }

    auto it = index_.find(cpath);
    if (it == index_.end() || it->second.empty()) {
        std::string alt = usrmergeAlternate(cpath);
        if (!alt.empty()) it = index_.find(alt);
    }
    if (it != index_.end() && !it->second.empty()) {
        bool targetOk = true;
        if (isSymlink) {
            targetOk = !resolvedTarget.empty() && (index_.find(canonicalizePath(resolvedTarget)) != index_.end());
        }
        struct stat stCheck{};
        stCheck.st_uid = fileUid;
        stCheck.st_mode = fileMode;
        if (!checkTrustedFileStat(stCheck) || !targetOk) {
            info.classification = inSysPrefix ? ProvenanceClass::UNOWNED_IN_SYSTEM_PATH : ProvenanceClass::USER_FILE;
            return info;
        }

        std::string act = actualMd5;
        std::transform(act.begin(), act.end(), act.begin(), ::tolower);
        bool anyHasMd5 = false;
        for (const auto& entry : it->second) {
            if (!entry.expectedMd5.empty()) {
                anyHasMd5 = true;
                if (act == entry.expectedMd5) {
                    info.packageName = entry.packageName;
                    info.expectedMd5 = entry.expectedMd5;
                    info.classification = ProvenanceClass::SYSTEM_VERIFIED;
                    return info;
                }
            }
        }
        info.packageName = it->second.front().packageName;
        info.expectedMd5 = it->second.front().expectedMd5;
        if (anyHasMd5) {
            bool isConf = (conffiles_.count(cpath) > 0);
            if (!isConf) {
                std::string alt = usrmergeAlternate(cpath);
                if (!alt.empty()) isConf = (conffiles_.count(alt) > 0);
            }
            info.classification = isConf ? ProvenanceClass::SYSTEM_CONFIG_EDITED : ProvenanceClass::SYSTEM_MODIFIED;
        } else {
            info.classification = ProvenanceClass::SYSTEM_UNVERIFIABLE;
        }
        return info;
    }

    if (inSysPrefix && isGeneratedCache(cpath)) {
        info.classification = ProvenanceClass::GENERATED_CACHE;
        return info;
    }
    info.classification = inSysPrefix ? ProvenanceClass::UNOWNED_IN_SYSTEM_PATH : ProvenanceClass::USER_FILE;
    return info;
}

ProvenanceInfo ProvenanceResolver::resolveOwnershipOnly(const std::string& filePath,
                                                        uid_t fileUid,
                                                        mode_t fileMode) {
    std::lock_guard<std::mutex> lock(mutex_);
    ensureLoadedLocked();

    ProvenanceInfo info;
    if (!dbValid_) {
        info.classification = ProvenanceClass::UNAVAILABLE;
        return info;
    }

    std::string cpath = canonicalizePath(filePath);
    bool inSysPrefix = false;
    for (const auto& pfx : systemPrefixes_) {
        if (cpath.rfind(pfx, 0) == 0) {
            inSysPrefix = true;
            break;
        }
    }

    auto divIt = divertedToOriginal_.find(cpath);
    if (divIt != divertedToOriginal_.end()) {
        struct stat stCheck{};
        stCheck.st_uid = fileUid;
        stCheck.st_mode = fileMode;
        if (checkTrustedFileStat(stCheck)) {
            info.classification = ProvenanceClass::SYSTEM_DIVERTED;
            auto origIt = index_.find(divIt->second);
            if (origIt != index_.end() && !origIt->second.empty()) {
                info.packageName = origIt->second.front().packageName;
            }
            return info;
        }
    }

    auto it = index_.find(cpath);
    if (it == index_.end() || it->second.empty()) {
        std::string alt = usrmergeAlternate(cpath);
        if (!alt.empty()) it = index_.find(alt);
    }
    if (it != index_.end() && !it->second.empty()) {
        struct stat stCheck{};
        stCheck.st_uid = fileUid;
        stCheck.st_mode = fileMode;
        if (checkTrustedFileStat(stCheck)) {
            info.classification = ProvenanceClass::SYSTEM_UNVERIFIABLE;
            info.packageName = it->second.front().packageName;
            return info;
        }
    }

    info.classification = inSysPrefix ? ProvenanceClass::UNOWNED_IN_SYSTEM_PATH : ProvenanceClass::USER_FILE;
    return info;
}

bool ProvenanceResolver::isKnownSystemBinaryName(const std::string& filename) const {
    static const std::unordered_set<std::string> kSysBins = {
        "ls", "ps", "ssh", "sshd", "sudo", "su", "bash", "sh", "dash",
        "cp", "mv", "rm", "cat", "grep", "find", "curl", "wget",
        "python3", "perl", "passwd", "login", "cron", "systemd", "top",
        "netstat", "ss", "ip", "ifconfig", "chmod", "chown", "tar", "gzip"
    };
    return kSysBins.count(filename) > 0;
}

std::string ProvenanceResolver::usrmergeAlternate(const std::string& p) {
    static const char* kPairs[][2] = {
        {"/bin/", "/usr/bin/"},
        {"/sbin/", "/usr/sbin/"},
        {"/lib/", "/usr/lib/"},
        {"/lib64/", "/usr/lib64/"},
        {"/lib32/", "/usr/lib32/"}
    };
    for (const auto& pair : kPairs) {
        std::string a(pair[0]), b(pair[1]);
        if (p.rfind(a, 0) == 0) return b + p.substr(a.size());
        if (p.rfind(b, 0) == 0) return a + p.substr(b.size());
    }
    return "";
}

bool ProvenanceResolver::isGeneratedCache(const std::string& cpath) {
    std::ifstream in(cpath, std::ios::binary);
    if (!in.is_open()) return false;
    char buf[32] = {0};
    in.read(buf, sizeof(buf));
    std::streamsize n = in.gcount();
    if (n < 4) return false;
    if (cpath == "/etc/ld.so.cache") {
        std::string hdr(buf, static_cast<size_t>(n));
        return hdr.rfind("glibc-ld.so.cache", 0) == 0 || hdr.rfind("ld.so-1.7.0", 0) == 0;
    }
    if (cpath.size() > 4 && cpath.compare(cpath.size() - 4, 4, ".pyc") == 0) {
        return n >= 16 && static_cast<unsigned char>(buf[2]) == 0x0d && static_cast<unsigned char>(buf[3]) == 0x0a;
    }
    if (cpath.find("icon-theme.cache") != std::string::npos || cpath.find("mime.cache") != std::string::npos) {
        return static_cast<unsigned char>(buf[0]) == 0x00 &&
               (static_cast<unsigned char>(buf[1]) == 0x01 || static_cast<unsigned char>(buf[1]) == 0x02) &&
               static_cast<unsigned char>(buf[2]) == 0x00 && static_cast<unsigned char>(buf[3]) == 0x00;
    }
    if (cpath.find("/lib/modules/") != std::string::npos && cpath.find("/modules.") != std::string::npos) {
        return true;
    }
    if (cpath.find("fontconfig") != std::string::npos && cpath.find(".cache-") != std::string::npos) {
        return true;
    }
    return false;
}

} // namespace kestrel
