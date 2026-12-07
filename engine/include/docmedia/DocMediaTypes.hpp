#pragma once

#include <cstdint>
#include <cstddef>
#include <string>
#include <vector>

namespace kestrel::docmedia {

struct DocLimits {
    static constexpr size_t MAX_DECOMPRESSED_BYTES = 64ULL * 1024ULL * 1024ULL;
    static constexpr size_t MIN_BOMB_EXPANDED_BYTES = 16ULL * 1024ULL * 1024ULL;
    static constexpr size_t MAX_EXPANSION_RATIO = 100;
    static constexpr int MAX_ARCHIVE_DEPTH = 3;
    static constexpr size_t MAX_ARCHIVE_ENTRIES = 100000;
    static constexpr long long MAX_ARCHIVE_TIME_MS = 1500;
    static constexpr size_t MAX_DISPLAY_LEN = 160;
};

enum class DetectedFormat {
    UNKNOWN = 0,
    PNG,
    JPEG,
    GIF,
    WEBP,
    BMP,
    TIFF,
    ICO,
    SVG,
    PDF,
    OOXML,
    OLE2,
    RTF,
    ODF,
    ZIP,
    TAR,
    GZIP,
    ARCHIVE_7Z,
    ARCHIVE_RAR,
    AR,
    CONTAINER_UNSCANNABLE,
    ELF,
    PE,
    SCRIPT,
    LNK,
    DESKTOP,
    HTA
};

struct DocFinding {
    std::string id;
    int weight{0};
    std::string evidence;
    uint64_t offset{0};
    std::string innerPath;
};

struct ExtractedArtifact {
    std::string type;
    size_t size{0};
    std::string sha256;
    std::vector<std::string> findingIds;
};

std::string sanitize_for_display(const std::string& input, size_t maxLen = DocLimits::MAX_DISPLAY_LEN);
std::string json_escape(const std::string& input);
std::string formatToString(DetectedFormat fmt);

}
