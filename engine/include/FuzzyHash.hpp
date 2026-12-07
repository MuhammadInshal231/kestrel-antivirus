#pragma once

#include "StructuralFeatures.hpp"
#include <string>
#include <vector>

namespace kestrel {

class EntropyUtil {
public:
    // Calculates Shannon Entropy: H = -sum(p_i * log2(p_i)), returns 0.0 to 8.0
    static double calculateShannonEntropy(const unsigned char* data, size_t length);
};

class FuzzyHash {
public:
    // Computes ssdeep-compatible piecewise fuzzy hash
    static std::string computeSsdeep(const unsigned char* data, size_t length);
    static int compareSsdeep(const std::string& hash1, const std::string& hash2);

    // Computes TLSH (Trend Micro Locality Sensitive Hash)
    static std::string computeTlsh(const unsigned char* data, size_t length);
    static int compareTlsh(const std::string& hash1, const std::string& hash2);
};

} // namespace kestrel
