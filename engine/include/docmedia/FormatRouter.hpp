#pragma once

#include "docmedia/DocMediaTypes.hpp"
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace kestrel::docmedia {

class FormatRouter {
public:
    static DetectedFormat sniffFormat(const uint8_t* data, size_t size);
    static void validateFilename(const std::string& filename, DetectedFormat trueFmt, std::vector<DocFinding>& out);
    static bool isValidatedElf(const uint8_t* data, size_t size);
    static bool isValidatedPe(const uint8_t* data, size_t size);
    static bool isValidatedZip(const uint8_t* data, size_t size);
    static bool isValidatedShebang(const uint8_t* data, size_t size);
    static void scanEmbeddedMagic(const uint8_t* data, size_t size, uint64_t baseOffset, std::vector<DocFinding>& out, const std::string& contextTag);
    static bool boundedInflate(const uint8_t* src, size_t srcLen, std::vector<uint8_t>& out, int windowBits, bool& bombHit);
};

}
