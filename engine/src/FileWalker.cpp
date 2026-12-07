#include "FileWalker.hpp"
#include <system_error>
#include <algorithm>

namespace kestrel {

FileWalker::FileWalker() {
    // Default virtual filesystem exclusions on Linux
    excludedPaths_ = {
        "/proc",
        "/sys",
        "/dev",
        "/run",
        "/tmp/.X11-unix"
    };
}

void FileWalker::setFollowSymlinks(bool follow) {
    followSymlinks_ = follow;
}

void FileWalker::setMaxFileSize(uintmax_t maxBytes) {
    maxFileSize_ = maxBytes;
}

void FileWalker::addExcludedPath(const std::string& path) {
    excludedPaths_.push_back(path);
}

void FileWalker::addExcludedExtension(const std::string& ext) {
    excludedExtensions_.insert(ext);
}

bool FileWalker::shouldSkip(const std::filesystem::path& path, std::string& skipReason) {
    std::string pathStr = path.string();

    // Check excluded directories
    for (const auto& excluded : excludedPaths_) {
        if (pathStr == excluded || pathStr.rfind(excluded + "/", 0) == 0) {
            skipReason = "Excluded system directory: " + excluded;
            return true;
        }
    }

    // Check extensions
    if (path.has_extension()) {
        std::string ext = path.extension().string();
        if (excludedExtensions_.find(ext) != excludedExtensions_.end()) {
            skipReason = "Excluded extension: " + ext;
            return true;
        }
    }

    return false;
}

void FileWalker::walk(const std::filesystem::path& root, 
                      FileCallback onFile,
                      ErrorCallback onError) {
    std::error_code ec;

    if (!std::filesystem::exists(root, ec)) {
        if (onError) onError(root, "Path does not exist: " + ec.message());
        return;
    }

    // If single regular file passed
    if (std::filesystem::is_regular_file(root, ec)) {
        std::string skipReason;
        if (!shouldSkip(root, skipReason)) {
            onFile(root);
        }
        return;
    }

    // If directory, recurse
    auto options = followSymlinks_ ? 
        std::filesystem::directory_options::follow_directory_symlink : 
        std::filesystem::directory_options::none;

    std::filesystem::recursive_directory_iterator iter(root, options, ec);
    std::filesystem::recursive_directory_iterator end;

    if (ec) {
        if (onError) onError(root, "Cannot access directory: " + ec.message());
        return;
    }

    while (iter != end) {
        const auto& entry = *iter;
        std::string skipReason;

        // If not following directory symlinks, still emit symlink file entries so coverage/scanFile can report them
        if (!followSymlinks_ && entry.is_symlink(ec)) {
            if (!shouldSkip(entry.path(), skipReason)) {
                onFile(entry.path());
            }
            iter.increment(ec);
            continue;
        }

        // Check excluded directory
        if (entry.is_directory(ec)) {
            if (shouldSkip(entry.path(), skipReason)) {
                iter.disable_recursion_pending();
                iter.increment(ec);
                continue;
            }
        } else if (entry.is_regular_file(ec)) {
            if (!shouldSkip(entry.path(), skipReason)) {
                // Check file size
                uintmax_t size = entry.file_size(ec);
                if (!ec && maxFileSize_ > 0 && size > maxFileSize_) {
                    // Skip too large files
                } else {
                    onFile(entry.path());
                }
            }
        }

        iter.increment(ec);
        if (ec) {
            if (onError) onError(iter != end ? iter->path() : root, ec.message());
            ec.clear();
        }
    }
}

} // namespace kestrel
