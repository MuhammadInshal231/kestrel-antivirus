#pragma once

#include "ScanResult.hpp"
#include <filesystem>
#include <vector>
#include <functional>
#include <unordered_set>

namespace kestrel {

class FileWalker {
public:
    using FileCallback = std::function<void(const std::filesystem::path& path)>;
    using ErrorCallback = std::function<void(const std::filesystem::path& path, const std::string& err)>;

    FileWalker();

    // Configuration
    void setFollowSymlinks(bool follow);
    void setMaxFileSize(uintmax_t maxBytes);
    void addExcludedPath(const std::string& path);
    void addExcludedExtension(const std::string& ext);

    // Execution
    void walk(const std::filesystem::path& root, 
              FileCallback onFile,
              ErrorCallback onError = nullptr);

    bool shouldSkip(const std::filesystem::path& path, std::string& skipReason);

private:
    bool followSymlinks_{false};
    uintmax_t maxFileSize_{200 * 1024 * 1024}; // default 200 MB
    std::vector<std::string> excludedPaths_;
    std::unordered_set<std::string> excludedExtensions_;
};

} // namespace kestrel
