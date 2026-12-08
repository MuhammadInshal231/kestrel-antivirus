#include "ScanEngine.hpp"
#include "HeuristicConfig.hpp"
#include "FuzzyHash.hpp"
#include "TrustCache.hpp"
#include "docmedia/DocMediaAnalyzer.hpp"
#include <chrono>
#include <iostream>
#include <algorithm>
#include <fstream>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <ctime>
#include <cerrno>
#include <cstring>

namespace kestrel {

ScanEngine::ScanEngine() = default;
ScanEngine::~ScanEngine() = default;

bool ScanEngine::initialize(const std::string& signaturesDbPath, const std::string& rulesDir) {
    bool ok = true;
    if (!signaturesDbPath.empty()) {
        ok = sigDb_.open(signaturesDbPath);
    }
    if (!rulesDir.empty()) {
        yara_.initialize(rulesDir);
    }
    return ok;
}

void ScanEngine::setTargetAlgorithm(const std::string& algo) {
    std::string lower = algo;
    std::transform(lower.begin(), lower.end(), lower.begin(), ::tolower);
    targetAlgorithm_ = lower;
}

void ScanEngine::addExclusion(const std::string& pattern) {
    std::lock_guard<std::mutex> lock(cacheMutex_);
    if (!pattern.empty() && std::find(exclusions_.begin(), exclusions_.end(), pattern) == exclusions_.end()) {
        exclusions_.push_back(pattern);
        {
            std::unique_lock<std::shared_mutex> lock(scanCacheMutex_);
            scanCache_.clear();
        }
    }
}

uint64_t ScanEngine::getConfigHash() const {
    uint64_t h = std::hash<std::string>{}(targetAlgorithm_) ^ (std::hash<bool>{}(enableFuzzy_) << 1) ^ (std::hash<uintmax_t>{}(maxFileSize_) << 2);
    for (const auto& ex : exclusions_) {
        h ^= std::hash<std::string>{}(ex) + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
    }
    return h;
}

std::vector<std::string> ScanEngine::getExclusions() const {
    std::lock_guard<std::mutex> lock(cacheMutex_);
    return exclusions_;
}

void ScanEngine::setVersions(const std::string& dbVer, const std::string& rulesVer) {
    std::lock_guard<std::mutex> lock(cacheMutex_);
    if (dbVersion_ != dbVer || rulesVersion_ != rulesVer) {
        dbVersion_ = dbVer;
        rulesVersion_ = rulesVer;
        {
            std::unique_lock<std::shared_mutex> lock(scanCacheMutex_);
            scanCache_.clear();
        }
    }
}

bool ScanEngine::isExcludedPath(const std::filesystem::path& p) const {
    std::string s = p.string();
    std::string fn = p.filename().string();
    std::lock_guard<std::mutex> lock(cacheMutex_);
    for (const auto& pat : exclusions_) {
        if (pat.empty()) continue;
        if (pat == "*.pyc") {
            if (fn.size() >= 4 && fn.compare(fn.size() - 4, 4, ".pyc") == 0 &&
                (s.find("/__pycache__/") != std::string::npos || s.rfind("__pycache__/", 0) == 0)) {
                return true;
            }
            continue;
        }
        if (pat.front() == '*') {
            std::string suf = pat.substr(1);
            if (fn.size() >= suf.size() && fn.compare(fn.size() - suf.size(), suf.size(), suf) == 0) return true;
        } else if (pat.back() == '/') {
            if (s.find("/" + pat) != std::string::npos || s.rfind(pat, 0) == 0) return true;
        } else {
            if (s == pat || fn == pat || s.find(pat) != std::string::npos) return true;
        }
    }
    return false;
}

static std::string classifyTrueType(const std::filesystem::path& path, const unsigned char* data, size_t len, const StructuralFeatures& feat) {
    std::string ext = path.extension().string();
    std::transform(ext.begin(), ext.end(), ext.begin(), ::tolower);
    if (len >= 4 && data[0] == 0x7F && data[1] == 'E' && data[2] == 'L' && data[3] == 'F') {
        if (ext == ".ko") return "KERNEL_MOD";
        if (len >= 18) {
            uint16_t etype = static_cast<uint16_t>(data[16] | (data[17] << 8));
            if (etype == 1) return "ELF_REL";
            if (etype == 3) {
                if (len >= 12 && data[8] == 'A' && data[9] == 'I') return "APPIMAGE";
                return (ext == ".so" || path.filename().string().find(".so.") != std::string::npos) ? "ELF_SO" : "ELF_EXE";
            }
        }
        return "ELF_EXE";
    }
    if (len >= 2 && data[0] == 'M' && data[1] == 'Z') {
        if (ext == ".sys") return "PE_SYS";
        if (ext == ".dll") return "PE_DLL";
        return "PE_EXE";
    }
    if (len >= 8 && std::memcmp(data, "!<arch>\n", 8) == 0) {
        return (ext == ".deb") ? "DEB" : "ARCHIVE";
    }
    if (len >= 4 && data[0] == 0xED && data[1] == 0xAB && data[2] == 0xEE && data[3] == 0xDB) return "RPM";
    if (len >= 2 && data[0] == '#' && data[1] == '!') return "SCRIPT_SHEBANG";
    if (feat.detectedFormat == "PDF") return "PDF";
    if (feat.detectedFormat == "OOXML" || feat.detectedFormat == "OLE2" || feat.detectedFormat == "RTF" || feat.detectedFormat == "ODF") return "OFFICE";
    if (feat.detectedFormat == "PNG" || feat.detectedFormat == "JPEG" || feat.detectedFormat == "GIF" || feat.detectedFormat == "WEBP" || feat.detectedFormat == "BMP" || feat.detectedFormat == "SVG") return "IMAGE";
    if (feat.detectedFormat == "ZIP") {
        if (ext == ".jar" || ext == ".war") return "JAR";
        return "ARCHIVE";
    }
    if (feat.detectedFormat == "TAR" || feat.detectedFormat == "GZIP" || feat.detectedFormat == "ARCHIVE_7Z" || feat.detectedFormat == "ARCHIVE_RAR") return "ARCHIVE";
    if (feat.detectedFormat == "SCRIPT") return "SCRIPT_EXT";
    if (ext == ".pyc" && len >= 4 && data[2] == 0x0D && data[3] == 0x0A) return "PY_BYTECODE";
    if (feat.detectedFormat == "TEXT") return "TEXT";
    return feat.detectedFormat.empty() ? "UNKNOWN" : "OTHER";
}

ScanResult ScanEngine::scanFile(const std::filesystem::path& path) {
    auto start = std::chrono::high_resolution_clock::now();
    ScanResult result;
    result.filePath = path.string();

    struct stat lst{};
    if (::lstat(path.c_str(), &lst) != 0) {
        result.isError = true;
        result.errNo = errno;
        result.verdict = ThreatVerdict::UNSCANNED;
        result.scanOutcome = (errno == EACCES) ? "UNREADABLE" : "ERROR";
        result.errorMessage = (errno == EACCES)
            ? "Unscanned: unreadable (permission, errno=" + std::to_string(errno) + ") — run the scan through the engine service for full access"
            : "skipped: special, missing, or non-regular file (errno=" + std::to_string(errno) + ")";
        result.details = result.errorMessage;
        auto end = std::chrono::high_resolution_clock::now();
        result.scanDurationMs = std::chrono::duration<double, std::milli>(end - start).count();
        return result;
    }

    if (S_ISLNK(lst.st_mode)) {
        result.trueType = "SYMLINK";
        result.scanOutcome = "SKIPPED";
        struct stat stTarget{};
        if (::stat(path.c_str(), &stTarget) != 0) {
            result.verdict = ThreatVerdict::CLEAN;
            result.score = 0;
            result.details = "broken symlink";
        } else {
            char linkBuf[4096];
            ssize_t ln = ::readlink(path.c_str(), linkBuf, sizeof(linkBuf) - 1);
            std::string targetStr = (ln > 0) ? std::string(linkBuf, ln) : "";
            result.verdict = ThreatVerdict::CLEAN;
            result.score = 0;
            result.details = "symlink -> " + targetStr + " (target scanned separately)";
        }
        auto end = std::chrono::high_resolution_clock::now();
        result.scanDurationMs = std::chrono::duration<double, std::milli>(end - start).count();
        return result;
    }

    struct stat st = lst;
    if (!S_ISREG(st.st_mode)) {
        result.trueType = "SPECIAL";
        result.scanOutcome = "SKIPPED";
        result.isError = true;
        result.verdict = ThreatVerdict::UNSCANNED;
        result.errorMessage = "skipped: special, missing, or non-regular file";
        result.details = result.errorMessage;
        auto end = std::chrono::high_resolution_clock::now();
        result.scanDurationMs = std::chrono::duration<double, std::milli>(end - start).count();
        return result;
    }

    result.fileSize = static_cast<uintmax_t>(st.st_size);
    if (result.fileSize == 0) {
        result.verdict = ThreatVerdict::CLEAN;
        result.score = 0;
        result.details = "Clean - Empty file (0 bytes)";
        auto end = std::chrono::high_resolution_clock::now();
        result.scanDurationMs = std::chrono::duration<double, std::milli>(end - start).count();
        return result;
    }
    if (result.fileSize > maxFileSize_) {
        result.hashes = HashUtil::computeAllHashes(path);
        result.sha256 = result.hashes.sha256;
        if (!result.sha256.empty()) {
            auto sig = sigDb_.lookupHash(result.sha256, "sha256");
            if (sig.has_value()) {
                result.verdict = ThreatVerdict::MALICIOUS;
                result.score = 100;
                result.threatName = sig->threatName;
                result.details = "[Score: 100] Known malicious signature match (sha256:" + result.sha256.substr(0, 8) + "...)";
                auto end = std::chrono::high_resolution_clock::now();
                result.scanDurationMs = std::chrono::duration<double, std::milli>(end - start).count();
                return result;
            }
        }
        result.verdict = ThreatVerdict::UNSCANNED;
        result.score = 5;
        result.details = "Unscanned: content analysis skipped (too large: " + std::to_string(result.fileSize) + " bytes)";
        auto end = std::chrono::high_resolution_clock::now();
        result.scanDurationMs = std::chrono::duration<double, std::milli>(end - start).count();
        return result;
    }

    if (isExcludedPath(path)) {
        std::ifstream hdrIn(path, std::ios::binary);
        unsigned char magic[8] = {0};
        hdrIn.read(reinterpret_cast<char*>(magic), 8);
        std::streamsize n = hdrIn.gcount();
        bool isExecOrArchiveMagic =
            (n >= 4 && magic[0] == 0x7F && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F') ||
            (n >= 2 && magic[0] == 'M' && magic[1] == 'Z') ||
            (n >= 2 && magic[0] == '#' && magic[1] == '!') ||
            (n >= 2 && magic[0] == 'P' && magic[1] == 'K') ||
            (n >= 2 && magic[0] == 0x1F && magic[1] == 0x8B) ||
            (n >= 8 && std::memcmp(magic, "!<arch>\n", 8) == 0);
        std::string fn = path.filename().string();
        bool isPyc = (fn.size() >= 4 && fn.compare(fn.size() - 4, 4, ".pyc") == 0);
        bool validPycMagic = !isPyc || (n >= 4 && magic[2] == 0x0D && magic[3] == 0x0A);
        if (!isExecOrArchiveMagic && validPycMagic) {
            ProvenanceInfo skProv = provenance_.resolveOwnershipOnly(path.string(), st.st_uid, st.st_mode);
            result.provenance = provenanceToString(skProv.classification);
            result.packageName = skProv.packageName;
            result.trueType = isPyc ? "PY_BYTECODE" : "OTHER";
            result.scanOutcome = "SKIPPED";
            result.verdict = ThreatVerdict::SKIPPED;
            result.score = 0;
            result.details = isPyc ? "SKIPPED (policy: __pycache__/*.pyc)" : "SKIPPED (excluded by policy)";
            auto end = std::chrono::high_resolution_clock::now();
            result.scanDurationMs = std::chrono::duration<double, std::milli>(end - start).count();
            return result;
        }
    }

    ScanCacheKey ckey{
        static_cast<uint64_t>(st.st_dev),
        static_cast<uint64_t>(st.st_ino),
        static_cast<int64_t>(st.st_mtim.tv_sec),
        static_cast<int64_t>(st.st_mtim.tv_nsec),
        static_cast<uint64_t>(st.st_size),
        dbVersion_,
        rulesVersion_,
        getConfigHash()
    };
    {
        std::shared_lock<std::shared_mutex> lock(scanCacheMutex_);
        auto it = scanCache_.find(ckey);
        if (it != scanCache_.end()) {
            cacheHits_++;
            return it->second;
        }
        cacheMisses_++;
    }

    // 1. Single-pass cryptographic hashing (MD5, SHA-1, SHA-256, SHA-512)
    if (::access(path.c_str(), R_OK) != 0 && errno == EACCES) {
        ProvenanceInfo unProv = provenance_.resolveOwnershipOnly(path.string(), st.st_uid, st.st_mode);
        result.provenance = provenanceToString(unProv.classification);
        result.packageName = unProv.packageName;
        result.errNo = errno;
        result.scanOutcome = "UNREADABLE";
        result.isError = true;
        result.verdict = ThreatVerdict::UNSCANNED;
        result.errorMessage = "Unscanned: unreadable (permission, errno=" + std::to_string(errno) + ") — run the scan through the engine service for full access";
        result.details = result.errorMessage;
        auto end = std::chrono::high_resolution_clock::now();
        result.scanDurationMs = std::chrono::duration<double, std::milli>(end - start).count();
        return result;
    }
    result.hashes = HashUtil::computeAllHashes(path);
    if (result.hashes.empty()) {
        ProvenanceInfo unProv = provenance_.resolveOwnershipOnly(path.string(), st.st_uid, st.st_mode);
        result.provenance = provenanceToString(unProv.classification);
        result.packageName = unProv.packageName;
        result.isError = true;
        result.verdict = ThreatVerdict::UNSCANNED;
        result.errorMessage = "Unscanned: unreadable (permission) — run the scan through the engine service for full access";
        result.details = result.errorMessage;
        auto end = std::chrono::high_resolution_clock::now();
        result.scanDurationMs = std::chrono::duration<double, std::milli>(end - start).count();
        return result;
    }
    result.sha256 = result.hashes.sha256;

    // 2. Check Database for direct hash matches
    std::vector<std::pair<std::string, std::string>> checks;
    if (targetAlgorithm_ == "all" || targetAlgorithm_.empty()) {
        checks.push_back({"sha256", result.hashes.sha256});
        checks.push_back({"sha512", result.hashes.sha512});
        checks.push_back({"sha1", result.hashes.sha1});
        checks.push_back({"md5", result.hashes.md5});
    } else if (targetAlgorithm_ == "md5") {
        checks.push_back({"md5", result.hashes.md5});
    } else if (targetAlgorithm_ == "sha1") {
        checks.push_back({"sha1", result.hashes.sha1});
    } else if (targetAlgorithm_ == "sha256") {
        checks.push_back({"sha256", result.hashes.sha256});
    } else if (targetAlgorithm_ == "sha512") {
        checks.push_back({"sha512", result.hashes.sha512});
    }

    bool hasKnownMaliciousHash = false;
    std::string matchedHashDetails = "";
    for (const auto& [algo, hashVal] : checks) {
        auto sig = sigDb_.lookupHash(hashVal, algo);
        if (sig.has_value()) {
            hasKnownMaliciousHash = true;
            result.matchedAlgorithm = algo;
            result.matchedHash = hashVal;
            result.threatName = sig->threatName;
            matchedHashDetails = algo + ":" + hashVal.substr(0, 8) + "... (" + sig->threatName + ")";
            break;
        }
    }

    // 3. Read up to 20MB for in-memory structural analysis, or chunked YARA for larger files
    std::ifstream fileStream(path, std::ios::binary);
    size_t readSize = std::min(result.fileSize, static_cast<uintmax_t>(20 * 1024 * 1024));
    std::vector<unsigned char> dataBuffer(readSize);
    if (readSize > 0 && fileStream.is_open()) {
        fileStream.read(reinterpret_cast<char*>(dataBuffer.data()), readSize);
    }

    // 4. Structural Analyzers (ELF, PE, and Document & Media)
    StructuralFeatures features;
    {
        int elfFd = ::open(path.c_str(), O_RDONLY);
        ElfAnalyzer::analyzeWithFd(elfFd, result.fileSize, dataBuffer.data(), dataBuffer.size(), features);
        if (elfFd >= 0) ::close(elfFd);
    }
    if (!features.isElf) {
        PeAnalyzer::analyze(dataBuffer.data(), dataBuffer.size(), features);
    }
    if (result.fileSize <= 20 * 1024 * 1024) {
        docmedia::DocMediaAnalyzer::analyze(path.string(), dataBuffer.data(), dataBuffer.size(), &yara_, features);
    }

    // 5. YARA Rule Scanning (whole-file via yr_rules_scan_fd so filesize/magic checks are real)
    if (yara_.isAvailable()) {
        if (!yara_.scanFile(path, features.yaraMatches) && result.fileSize <= 20 * 1024 * 1024) {
            yara_.scanBuffer(dataBuffer.data(), dataBuffer.size(), features.yaraMatches);
        }
    }

    // 6. Fuzzy Hashing (ssdeep / TLSH)
    std::string familyMatch = "";
    std::string packedSectionMatch = "";
    int bestFuzzySim = 0;

    if (enableFuzzy_ && dataBuffer.size() >= 50) {
        features.ssdeep = FuzzyHash::computeSsdeep(dataBuffer.data(), dataBuffer.size());
        features.tlsh = FuzzyHash::computeTlsh(dataBuffer.data(), dataBuffer.size());

        auto fuzzySigs = sigDb_.getAllFuzzySignatures();
        for (const auto& fs : fuzzySigs) {
            if (fs.hashType == "ssdeep" && !features.ssdeep.empty()) {
                int sim = FuzzyHash::compareSsdeep(features.ssdeep, fs.hash);
                if (sim > bestFuzzySim) {
                    bestFuzzySim = sim;
                    familyMatch = fs.family;
                }
            } else if (fs.hashType == "tlsh" && !features.tlsh.empty()) {
                int dist = FuzzyHash::compareTlsh(features.tlsh, fs.hash);
                if (dist <= 50) {
                    bestFuzzySim = std::max(bestFuzzySim, 85);
                    familyMatch = fs.family;
                } else if (dist <= 100) {
                    bestFuzzySim = std::max(bestFuzzySim, 55);
                    familyMatch = fs.family;
                }
            }
        }
    }

    // 7. Check Structural Signatures (imphash / symhash)
    if (!features.imphash.empty()) {
        auto impSig = sigDb_.lookupStructural("imphash", features.imphash);
        if (impSig.has_value()) {
            familyMatch = impSig->family;
        }
    }
    if (!features.symhash.empty()) {
        auto symSig = sigDb_.lookupStructural("symhash", features.symhash);
        if (symSig.has_value()) {
            familyMatch = symSig->family;
        }
    }

    // Check shared packed section hashes
    for (const auto& sec : features.sections) {
        if (!sec.sha256.empty()) {
            auto secSig = sigDb_.lookupStructural("section", sec.sha256);
            if (secSig.has_value()) {
                packedSectionMatch = secSig->family + " [" + sec.name + "]";
                break;
            }
        }
    }

    if (features.hasHighEntropySection) {
        std::string fname = path.filename().string();
        std::transform(fname.begin(), fname.end(), fname.begin(), ::tolower);
        if (fname.rfind("vmlinuz", 0) == 0 || fname.rfind("bzimage", 0) == 0 || fname.rfind("zimage", 0) == 0) {
            features.hasHighEntropySection = false;
        }
    }

    // 8. Heuristic Scoring Engine
    HeuristicEvaluation eval = HeuristicEngine::evaluate(
        features,
        hasKnownMaliciousHash,
        matchedHashDetails,
        familyMatch,
        packedSectionMatch,
        bestFuzzySim
    );

    result.verdict = eval.verdict;
    result.score = eval.totalScore;
    result.details = eval.formatReasons();

    // 9. Provenance Resolution & Context-Aware Scoring
    ProvenanceInfo prov = provenance_.resolve(path.string(), result.hashes.md5, st.st_uid, st.st_mode);
    result.provenance = provenanceToString(prov.classification);
    result.packageName = prov.packageName;

    bool hasDocExploitFinding = false;
    for (const auto& df : features.docFindings) {
        if (df.id.rfind("PDF_", 0) == 0 || df.id.rfind("OFFICE_", 0) == 0 ||
            df.id.rfind("RTF_", 0) == 0 || df.id.rfind("SVG_", 0) == 0 ||
            df.id == "IMAGE_EOF_PAYLOAD" || df.id == "ARCHIVE_BOMB" ||
            df.id == "DECOMPRESSION_BOMB" || df.id == "EXEC_DISGUISED_AS_DOC" ||
            df.id == "DOUBLE_EXTENSION_EXEC") {
            if (df.weight >= 40) {
                hasDocExploitFinding = true;
                break;
            }
        }
    }

    bool isExecFile = ((st.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0) ||
                      features.isElf || features.isPe || features.detectedFormat == "SCRIPT";

    if (prov.classification == ProvenanceClass::SYSTEM_VERIFIED ||
        prov.classification == ProvenanceClass::PIP_VERIFIED) {
        bool allYaraDowngradable = !features.yaraMatches.empty();
        for (const auto& ym : features.yaraMatches) {
            std::string mode = ym.metadata.count("kestrel_mode") ? ym.metadata.at("kestrel_mode") : "active";
            if (mode == "shadow") continue;
            bool hasWeight = ym.metadata.count("kestrel_weight") > 0;
            std::string conf = ym.metadata.count("confidence") ? ym.metadata.at("confidence") : "high";
            std::string du = ym.metadata.count("dual_use") ? ym.metadata.at("dual_use") : "false";
            bool canDowngradeRule = hasWeight && (conf == "low" || conf == "medium" || du == "true");
            if (!canDowngradeRule) {
                allYaraDowngradable = false;
                break;
            }
        }
        if (!hasKnownMaliciousHash && !hasDocExploitFinding) {
            if (features.yaraMatches.empty()) {
                if (result.verdict != ThreatVerdict::CLEAN && result.verdict != ThreatVerdict::UNSCANNED) {
                    result.verdict = ThreatVerdict::CLEAN;
                    result.score = 0;
                    result.threatName.clear();
                    result.details = "Trusted package file (findings noted): " + result.details;
                }
            } else if (allYaraDowngradable) {
                bool hasDualUse = false;
                for (const auto& ym : features.yaraMatches) {
                    if (ym.metadata.count("dual_use") && ym.metadata.at("dual_use") == "true") {
                        hasDualUse = true;
                        break;
                    }
                }
                if (hasDualUse && !features.isElf && !features.isPe) {
                    result.verdict = ThreatVerdict::NOTED;
                    result.score = 0;
                    result.threatName = "SECURITY_TOOL_CONTENT";
                    result.details = "Trusted package file (" + prov.packageName + ") dual-use security tool content noted: " + result.details;
                } else {
                    result.verdict = ThreatVerdict::CLEAN;
                    result.score = 0;
                    result.threatName.clear();
                    result.details = "Trusted package file (rule match noted): " + result.details;
                }
            }
        }
    } else if (prov.classification == ProvenanceClass::SYSTEM_CONFIG_EDITED) {
        if (!hasKnownMaliciousHash && result.verdict != ThreatVerdict::CLEAN && result.verdict != ThreatVerdict::UNSCANNED) {
            result.verdict = ThreatVerdict::CLEAN;
            result.score = 0;
            result.threatName.clear();
            result.details = "Edited package conffile (" + prov.packageName + "): " + result.details;
        }
    } else if (prov.classification == ProvenanceClass::SYSTEM_MODIFIED) {
        result.score += 60;
        std::string modMsg = "System file differs from its package (" + prov.packageName + ")";
        result.details = "[Score: " + std::to_string(result.score) + "] " + modMsg +
                         (result.details.empty() || result.details.rfind("Clean", 0) == 0 ? "" : " | " + result.details);
        if (result.score >= config::VERDICT_MALICIOUS_MIN) {
            result.verdict = ThreatVerdict::MALICIOUS;
        } else if (result.verdict == ThreatVerdict::CLEAN || result.verdict == ThreatVerdict::LOW_RISK) {
            result.verdict = ThreatVerdict::SUSPICIOUS;
        }
    } else {
        std::vector<std::string> extraReasons;
        bool hasStrongContext = false;

        if (prov.classification == ProvenanceClass::UNOWNED_IN_SYSTEM_PATH ||
            prov.classification == ProvenanceClass::SYSTEM_UNVERIFIABLE ||
            prov.classification == ProvenanceClass::GENERATED_CACHE) {
            time_t nowSec = std::time(nullptr);
            bool recentlyMod = (nowSec >= st.st_mtim.tv_sec) &&
                               ((nowSec - st.st_mtim.tv_sec) <= static_cast<time_t>(recentModifiedDays_) * 86400);
            if (isExecFile && recentlyMod && (result.score > 0 || !eval.reasons.empty())) {
                result.score += 10;
                extraReasons.push_back("Unowned recently-modified executable in system path (+10)");
            }
        } else if (prov.classification == ProvenanceClass::USER_FILE) {
            std::string pStr = path.string();
            std::string pLower = pStr;
            std::transform(pLower.begin(), pLower.end(), pLower.begin(), ::tolower);
            bool riskyLoc = (pStr.rfind("/tmp/", 0) == 0 || pStr.rfind("/var/tmp/", 0) == 0 ||
                             pLower.find("/downloads/") != std::string::npos || pStr.find("/.") != std::string::npos);
            if (riskyLoc && isExecFile) {
                result.score += 15;
                extraReasons.push_back("Executable in risky user/temp/download location (+15)");
            }
        }

        // Stronger non-system combinations
        bool hasPacking = features.hasHighEntropySection;
        for (const auto& os : features.oddSectionNames) {
            if (os.find("UPX") != std::string::npos || os == "<stripped_section_header_table>") {
                hasPacking = true;
                break;
            }
        }
        if (features.hasRwxStack && hasPacking) {
            result.score += 30;
            extraReasons.push_back("RWX stack combined with packing/high entropy (+30)");
            hasStrongContext = true;
        }
        bool strippedShdr = false;
        for (const auto& os : features.oddSectionNames) {
            if (os == "<stripped_section_header_table>") { strippedShdr = true; break; }
        }
        if (strippedShdr && features.hasHighEntropySection) {
            result.score += 35;
            extraReasons.push_back("Stripped ELF with high-entropy program segment (+35)");
            hasStrongContext = true;
        }

        // System-file lookalike check
        if (prov.classification != ProvenanceClass::UNAVAILABLE &&
            isExecFile && provenance_.isKnownSystemBinaryName(path.filename().string())) {
            result.score += 50;
            extraReasons.push_back("System binary lookalike outside package path (+50)");
            hasStrongContext = true;
        }

        if (!extraReasons.empty()) {
            std::string joined;
            for (size_t i = 0; i < extraReasons.size(); ++i) {
                if (i > 0) joined += "; ";
                joined += extraReasons[i];
            }
            if (result.details.rfind("Clean", 0) == 0) {
                result.details = "[Score: " + std::to_string(result.score) + "] " + joined;
            } else {
                result.details += "; " + joined;
            }
            if (!hasKnownMaliciousHash && features.yaraMatches.empty() && !hasDocExploitFinding && !hasStrongContext) {
                if (result.score >= config::VERDICT_SUSPICIOUS_MIN) {
                    result.verdict = ThreatVerdict::SUSPICIOUS;
                } else if (result.score >= 20 && result.verdict == ThreatVerdict::CLEAN) {
                    result.verdict = ThreatVerdict::LOW_RISK;
                }
            } else {
                if (result.score >= config::VERDICT_MALICIOUS_MIN) {
                    result.verdict = ThreatVerdict::MALICIOUS;
                } else if (result.score >= config::VERDICT_SUSPICIOUS_MIN &&
                           (result.verdict == ThreatVerdict::CLEAN || result.verdict == ThreatVerdict::LOW_RISK)) {
                    result.verdict = ThreatVerdict::SUSPICIOUS;
                } else if (result.score >= 20 && result.verdict == ThreatVerdict::CLEAN) {
                    result.verdict = ThreatVerdict::LOW_RISK;
                }
            }
        }
    }
    if (result.threatName.empty()) {
        if (!features.yaraMatches.empty()) {
            result.threatName = features.yaraMatches[0].ruleName;
        } else if (!familyMatch.empty()) {
            result.threatName = "Heuristic.Family." + familyMatch;
        } else if (result.verdict == ThreatVerdict::MALICIOUS) {
            result.threatName = "Heuristic.Malicious.HighThreatScore";
        } else if (result.verdict == ThreatVerdict::SUSPICIOUS) {
            result.threatName = "Heuristic.Suspicious.AnomalyDetected";
        } else if (result.verdict == ThreatVerdict::LOW_RISK) {
            result.threatName = "Heuristic.LowRisk.Indicators";
        } else if (result.verdict == ThreatVerdict::UNSCANNED) {
            result.threatName = "Unscanned.Incomplete";
        }
    }

    // Store features in result for detailed reporting
    result.features = features;
    result.trueType = classifyTrueType(path, dataBuffer.data(), dataBuffer.size(), features);
    result.analyzersRun = "Hash,YARA";
    if (features.isElf) result.analyzersRun += ",ELF";
    else if (features.isPe) result.analyzersRun += ",PE";
    if (result.fileSize <= 20 * 1024 * 1024) {
        result.analyzersRun += ",DocMedia";
        result.scanOutcome = (result.verdict == ThreatVerdict::UNSCANNED) ? "SCANNED_PARTIAL" : "SCANNED";
    } else {
        result.scanOutcome = "SCANNED_PARTIAL";
        result.partialRange = "0..20MB structural, full-file YARA/hash";
        if (result.verdict == ThreatVerdict::CLEAN) {
            result.details = "SCANNED_PARTIAL (" + result.partialRange + ")";
        }
    }
    if (enableFuzzy_ && dataBuffer.size() >= 50) result.analyzersRun += ",Fuzzy";

    auto end = std::chrono::high_resolution_clock::now();
    result.scanDurationMs = std::chrono::duration<double, std::milli>(end - start).count();
    {
        std::unique_lock<std::shared_mutex> lock(scanCacheMutex_);
        if (scanCache_.size() < 50000) {
            scanCache_[ckey] = result;
        }
    }
    return result;
}

ScanStatistics ScanEngine::scanPath(const std::filesystem::path& path, ProgressCallback onProgress) {
    ScanStatistics stats;
    auto start = std::chrono::high_resolution_clock::now();
    std::unordered_map<uint64_t, bool> seenInodes;

    walker_.walk(
        path,
        [&](const std::filesystem::path& filePath) {
            struct stat st{};
            if (::stat(filePath.c_str(), &st) == 0 && S_ISREG(st.st_mode)) {
                uint64_t key = (static_cast<uint64_t>(st.st_dev) << 32) ^ static_cast<uint64_t>(st.st_ino);
                if (!seenInodes.emplace(key, true).second) {
                    return;
                }
            }
            ScanResult res = scanFile(filePath);
            stats.totalFilesScanned++;
            stats.perTypeCounts[res.trueType]++;
            if (res.scanOutcome == "SCANNED_PARTIAL") stats.partialFiles++;

            if (res.scanOutcome == "UNREADABLE") {
                stats.unreadableFiles++;
                stats.errorFiles++;
            } else if (res.verdict == ThreatVerdict::SKIPPED) {
                stats.skippedFiles++;
            } else if (res.isError || res.verdict == ThreatVerdict::UNSCANNED) {
                stats.errorFiles++;
            } else if (res.verdict == ThreatVerdict::MALICIOUS) {
                stats.maliciousFiles++;
            } else if (res.verdict == ThreatVerdict::SUSPICIOUS) {
                stats.suspiciousFiles++;
            } else if (res.verdict == ThreatVerdict::LOW_RISK) {
                stats.lowRiskFiles++;
            } else {
                stats.cleanFiles++;
            }

            if (onProgress) {
                onProgress(res, stats.totalFilesScanned);
            }
        },
        [&](const std::filesystem::path& /*errPath*/, const std::string& /*err*/) {
            stats.skippedFiles++;
        }
    );

    auto end = std::chrono::high_resolution_clock::now();
    stats.totalTimeSeconds = std::chrono::duration<double>(end - start).count();
    return stats;
}

} // namespace kestrel
