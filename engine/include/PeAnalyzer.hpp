#pragma once

#include "StructuralFeatures.hpp"
#include <filesystem>
#include <vector>

namespace kestrel {

class PeAnalyzer {
public:
    // Safely analyzes a Windows PE (Portable Executable) file with bounds checking.
    // Computes imphash (pefile compatible), section hashes, and checks characteristics.
    static bool analyze(const unsigned char* data, size_t length, StructuralFeatures& features);
    static bool analyzeFile(const std::filesystem::path& path, StructuralFeatures& features);

private:
    static std::string resolveOrdinal(const std::string& dllName, uint16_t ordinal);
};

} // namespace kestrel
