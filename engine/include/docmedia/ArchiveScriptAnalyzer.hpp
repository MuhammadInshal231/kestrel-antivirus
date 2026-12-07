#pragma once

#include "docmedia/DocMediaTypes.hpp"
#include "YaraEngine.hpp"
#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace kestrel::docmedia {

struct ArchiveEntry {
    std::string name;
    uint16_t flags{0};
    uint16_t method{0};
    uint32_t compSize{0};
    uint32_t uncompSize{0};
    const uint8_t* compData{nullptr};
    bool encrypted{false};
    bool isSymlink{false};
};

class ArchiveScriptAnalyzer {
public:
    using InnerAnalyzeFn = std::function<void(const std::string&, const uint8_t*, size_t, int)>;

    static bool walkZipInMemory(const uint8_t* data,
                                size_t size,
                                std::vector<ArchiveEntry>& entries,
                                std::vector<DocFinding>& findings);

    static bool extractZipEntry(const ArchiveEntry& entry,
                                std::vector<uint8_t>& out,
                                bool& bombHit);

    static void analyzeArchive(DetectedFormat fmt,
                               const uint8_t* data,
                               size_t size,
                               int depth,
                               YaraEngine* yara,
                               std::vector<DocFinding>& findings,
                               std::vector<ExtractedArtifact>& artifacts,
                               const InnerAnalyzeFn& recurseFn);

    static void analyzeScriptOrLure(DetectedFormat fmt,
                                    const std::string& filename,
                                    const uint8_t* data,
                                    size_t size,
                                    std::vector<DocFinding>& findings);
};

}
