#pragma once

#include "ScanResult.hpp"
#include <string>
#include <filesystem>

namespace kestrel {

class HashUtil {
public:
    // Computes all 4 hashes (MD5, SHA-1, SHA-256, SHA-512) in a single stream pass
    // reading the file once in 64 KB chunks and feeding all 4 EVP contexts.
    static FileHashes computeAllHashes(const std::filesystem::path& path);

    // Computes all 4 hashes from an in-memory buffer in a single pass.
    static FileHashes computeAllHashesBytes(const unsigned char* data, size_t length);

    // Convenience functions for individual hashes
    static std::string calculateMD5(const std::filesystem::path& path);
    static std::string calculateSHA1(const std::filesystem::path& path);
    static std::string calculateSHA256(const std::filesystem::path& path);
    static std::string calculateSHA512(const std::filesystem::path& path);

    static std::string calculateMD5Bytes(const unsigned char* data, size_t length);
    static std::string calculateSHA1Bytes(const unsigned char* data, size_t length);
    static std::string calculateSHA256Bytes(const unsigned char* data, size_t length);
    static std::string calculateSHA512Bytes(const unsigned char* data, size_t length);

private:
    static std::string toHex(const unsigned char* bytes, unsigned int length);
};

} // namespace kestrel
