#pragma once

#include "StructuralFeatures.hpp"
#include <filesystem>
#include <vector>

namespace kestrel {

class ElfAnalyzer {
public:
    // Safely analyzes an ELF file without executing it.
    // Handles truncated/oversized/corrupt headers with strict bounds checking.
    static bool analyze(const unsigned char* data, size_t length, StructuralFeatures& features);
    static bool analyzeWithFd(int fd, uint64_t realFileSize, const unsigned char* prefixData, size_t prefixLen, StructuralFeatures& features);
    static bool analyzeFile(const std::filesystem::path& path, StructuralFeatures& features);

private:
    static bool parseElf32(const unsigned char* data, size_t length, StructuralFeatures& features, int fd = -1, uint64_t realFileSize = 0);
    static bool parseElf64(const unsigned char* data, size_t length, StructuralFeatures& features, int fd = -1, uint64_t realFileSize = 0);
};

} // namespace kestrel
