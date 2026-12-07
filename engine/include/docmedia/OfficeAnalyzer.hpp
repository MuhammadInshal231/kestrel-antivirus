#pragma once

#include "docmedia/DocMediaTypes.hpp"
#include "YaraEngine.hpp"
#include <cstddef>
#include <cstdint>
#include <vector>

namespace kestrel::docmedia {

class OfficeAnalyzer {
public:
    static void analyze(DetectedFormat fmt,
                        const uint8_t* data,
                        size_t size,
                        YaraEngine* yara,
                        std::vector<DocFinding>& findings,
                        std::vector<ExtractedArtifact>& artifacts);
};

}
