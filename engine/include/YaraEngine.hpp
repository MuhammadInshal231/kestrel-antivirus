#pragma once

#include "StructuralFeatures.hpp"
#include <string>
#include <vector>
#include <memory>
#include <filesystem>

namespace kestrel {

class YaraEngine {
public:
    YaraEngine();
    ~YaraEngine();

    // Loads and compiles all .yar/.yara rules from the specified directory
    bool initialize(const std::filesystem::path& rulesDir);

    // Scans a file with enforced timeout and file size limits
    bool scanFile(const std::filesystem::path& path, std::vector<YaraMatch>& matches);
    bool scanFd(int fd, std::vector<YaraMatch>& matches);

    // Scans memory buffer
    bool scanBuffer(const unsigned char* data, size_t length, std::vector<YaraMatch>& matches);

    size_t getLoadedRuleCount() const { return ruleCount_; }
    bool isAvailable() const { return isLoaded_; }

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
    bool isLoaded_{false};
    size_t ruleCount_{0};
};

} // namespace kestrel
