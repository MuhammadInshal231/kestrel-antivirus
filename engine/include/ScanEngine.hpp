#pragma once

#include "ScanResult.hpp"
#include "StructuralFeatures.hpp"
#include "HashUtil.hpp"
#include "SignatureDatabase.hpp"
#include "FileWalker.hpp"
#include "YaraEngine.hpp"
#include "ElfAnalyzer.hpp"
#include "PeAnalyzer.hpp"
#include "HeuristicEngine.hpp"
#include "ProvenanceResolver.hpp"
#include <string>
#include <memory>
#include <functional>
#include <mutex>
#include <unordered_map>
#include <shared_mutex>

namespace kestrel {

struct ScanCacheKey {
    uint64_t dev{0};
    uint64_t ino{0};
    int64_t mtimeSec{0};
    int64_t mtimeNsec{0};
    uint64_t size{0};
    std::string dbVersion;
    std::string rulesVersion;
    uint64_t configHash{0};
    bool operator==(const ScanCacheKey& o) const {
        return dev == o.dev && ino == o.ino && mtimeSec == o.mtimeSec &&
               mtimeNsec == o.mtimeNsec && size == o.size &&
               dbVersion == o.dbVersion && rulesVersion == o.rulesVersion &&
               configHash == o.configHash;
    }
};

struct ScanCacheKeyHash {
    size_t operator()(const ScanCacheKey& k) const {
        size_t h = std::hash<uint64_t>{}(k.dev) ^ (std::hash<uint64_t>{}(k.ino) << 1);
        h ^= std::hash<int64_t>{}(k.mtimeSec) ^ (std::hash<uint64_t>{}(k.size) << 2);
        h ^= std::hash<std::string>{}(k.dbVersion) ^ (std::hash<std::string>{}(k.rulesVersion) << 1);
        return h;
    }
};

class ScanEngine {
public:
    ScanEngine();
    ~ScanEngine();

    bool initialize(const std::string& signaturesDbPath, const std::string& rulesDir = "");

    void setTargetAlgorithm(const std::string& algo);
    std::string getTargetAlgorithm() const { return targetAlgorithm_; }

    void setEnableFuzzy(bool enable) { enableFuzzy_ = enable; }
    bool isFuzzyEnabled() const { return enableFuzzy_; }
    
    // Scan a single file with all detection engines
    ScanResult scanFile(const std::filesystem::path& path);

    // Scan a directory or file recursively
    using ProgressCallback = std::function<void(const ScanResult& result, size_t scannedCount)>;
    ScanStatistics scanPath(const std::filesystem::path& path, 
                            ProgressCallback onProgress = nullptr);

    SignatureDatabase& getSignatureDatabase() { return sigDb_; }
    FileWalker& getFileWalker() { return walker_; }
    YaraEngine& getYaraEngine() { return yara_; }
    ProvenanceResolver& getProvenanceResolver() { return provenance_; }
    void setRecentModifiedDays(int days) { recentModifiedDays_ = days; }

    void addExclusion(const std::string& pattern);
    std::vector<std::string> getExclusions() const;
    void setMaxFileSize(uintmax_t maxBytes) { maxFileSize_ = maxBytes; }
    void setVersions(const std::string& dbVer, const std::string& rulesVer);
    size_t getCacheHits() const { return cacheHits_; }
    size_t getCacheMisses() const { return cacheMisses_; }
    uint64_t getConfigHash() const;

private:
    bool isExcludedPath(const std::filesystem::path& p) const;

    SignatureDatabase sigDb_;
    FileWalker walker_;
    YaraEngine yara_;
    ProvenanceResolver provenance_;
    int recentModifiedDays_{30};
    std::string targetAlgorithm_{"all"};
    bool enableFuzzy_{true};
    uintmax_t maxFileSize_{1024ULL * 1024ULL * 1024ULL};
    std::string dbVersion_{"1.0.0"};
    std::string rulesVersion_{"0.9.0"};
    std::vector<std::string> exclusions_{"__pycache__/", "*.pyc"};
    mutable std::mutex cacheMutex_;
    std::unordered_map<ScanCacheKey, ScanResult, ScanCacheKeyHash> scanCache_;
    mutable std::shared_mutex scanCacheMutex_;
    size_t cacheHits_{0};
    size_t cacheMisses_{0};
};

} // namespace kestrel
