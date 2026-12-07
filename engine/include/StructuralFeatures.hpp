#pragma once

#include "docmedia/DocMediaTypes.hpp"
#include <string>
#include <vector>
#include <map>
#include <cstdint>

namespace kestrel {

struct SectionInfo {
    std::string name;
    uint64_t virtualAddress{0};
    uint64_t size{0};
    double entropy{0.0};
    std::string sha256;
    std::string md5;
    bool isExecutable{false};
    bool isWritable{false};
};

struct YaraMatch {
    std::string ruleName;
    std::vector<std::string> tags;
    std::map<std::string, std::string> metadata;
};

struct StructuralFeatures {
    bool isElf{false};
    bool isPe{false};
    std::string architecture;

    // Structural hashes
    std::string imphash; // PE import hash
    std::string symhash; // ELF dynamic symbol hash
    std::vector<SectionInfo> sections;

    // Flags & Indicators
    bool hasHighEntropySection{false};
    std::string highestEntropySectionName;
    double maxSectionEntropy{0.0};

    bool hasRwxStack{false};
    bool hasOddSections{false};
    std::vector<std::string> oddSectionNames;

    bool hasSuspiciousImports{false};
    std::vector<std::string> suspiciousImportsFound;

    // Fuzzy hashes
    std::string ssdeep;
    std::string tlsh;

    // YARA matches
    std::vector<YaraMatch> yaraMatches;

    // Document & Media module
    std::string detectedFormat;
    bool formatUnknownLimited{false};
    std::vector<docmedia::DocFinding> docFindings;
    std::vector<docmedia::ExtractedArtifact> extractedArtifacts;
};

} // namespace kestrel
