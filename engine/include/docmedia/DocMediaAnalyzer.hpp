#pragma once

#include "docmedia/DocMediaTypes.hpp"
#include "StructuralFeatures.hpp"
#include "YaraEngine.hpp"
#include <cstddef>
#include <cstdint>
#include <string>

namespace kestrel::docmedia {

class DocMediaAnalyzer {
public:
    static void analyze(const std::string& filename,
                        const uint8_t* data,
                        size_t size,
                        YaraEngine* yara,
                        StructuralFeatures& features,
                        int depth = 0,
                        const std::string& innerPrefix = "");
};

}
