#include "FuzzyHash.hpp"
#include <cmath>
#include <vector>
#include <array>
#include <algorithm>
#include <sstream>
#include <iomanip>
#include <cstdint>

namespace kestrel {

double EntropyUtil::calculateShannonEntropy(const unsigned char* data, size_t length) {
    if (!data || length == 0) return 0.0;

    std::array<size_t, 256> frequencies = {0};
    for (size_t i = 0; i < length; ++i) {
        frequencies[data[i]]++;
    }

    double entropy = 0.0;
    for (size_t i = 0; i < 256; ++i) {
        if (frequencies[i] > 0) {
            double p = static_cast<double>(frequencies[i]) / static_cast<double>(length);
            entropy -= p * std::log2(p);
        }
    }
    return entropy;
}

// -------------------------------------------------------------
// ssdeep piecewise context-triggered hashing implementation
// Uses a 7-byte spamsum-style rolling window (h1, h2, h3) and
// FNV-1a chunk digest. Note: differs from reference libfuzzy in
// exact FNV prime/modulo and base64 table ordering; documented
// in Part 0.9.
// -------------------------------------------------------------
static const char B64_CHARS[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

std::string FuzzyHash::computeSsdeep(const unsigned char* data, size_t length) {
    if (!data || length < 40) {
        return "";
    }

    // Determine target block size (roughly length / 64, rounded to 3 * 2^n)
    uint32_t blockSize = 3;
    while (blockSize * 64 < length) {
        blockSize *= 2;
    }

    // Build two piecewise sequences: blockSize and 2*blockSize using a 7-byte sliding window
    auto generateSequence = [&](uint32_t bSize) -> std::string {
        std::string seq;
        uint8_t window[7] = {0};
        size_t wIdx = 0;
        uint32_t h1 = 0, h2 = 0, h3 = 0;
        uint32_t fnv = 0x28021967; // spamsum FNV init

        for (size_t i = 0; i < length; ++i) {
            unsigned char c = data[i];
            h2 -= h1;
            h2 += 7 * static_cast<uint32_t>(c);
            h1 += static_cast<uint32_t>(c);
            h1 -= static_cast<uint32_t>(window[wIdx]);
            window[wIdx] = c;
            wIdx = (wIdx + 1) % 7;
            h3 = (h3 << 5) ^ static_cast<uint32_t>(c);

            uint32_t rolling = h1 + h2 + h3;
            fnv = (fnv * 0x01000193) ^ c;

            if ((rolling % bSize) == (bSize - 1) || i == length - 1) {
                if (seq.size() < 64) {
                    seq.push_back(B64_CHARS[fnv % 64]);
                }
                fnv = 0x28021967;
            }
        }
        return seq;
    };

    std::string part1 = generateSequence(blockSize);
    std::string part2 = generateSequence(blockSize * 2);

    return std::to_string(blockSize) + ":" + part1 + ":" + part2;
}

int FuzzyHash::compareSsdeep(const std::string& hash1, const std::string& hash2) {
    if (hash1.empty() || hash2.empty()) return 0;
    if (hash1 == hash2) return 100;

    auto parse = [](const std::string& h, uint32_t& bs, std::string& s1, std::string& s2) -> bool {
        size_t c1 = h.find(':');
        size_t c2 = (c1 != std::string::npos) ? h.find(':', c1 + 1) : std::string::npos;
        if (c1 == std::string::npos || c2 == std::string::npos) return false;
        try {
            bs = std::stoul(h.substr(0, c1));
            s1 = h.substr(c1 + 1, c2 - c1 - 1);
            s2 = h.substr(c2 + 1);
            return true;
        } catch (...) {
            return false;
        }
    };

    uint32_t bs1 = 0, bs2 = 0;
    std::string s1_1, s1_2, s2_1, s2_2;
    if (!parse(hash1, bs1, s1_1, s1_2) || !parse(hash2, bs2, s2_1, s2_2)) {
        return 0;
    }

    std::string strA, strB;
    if (bs1 == bs2) {
        strA = s1_1; strB = s2_1;
    } else if (bs1 == bs2 * 2) {
        strA = s1_1; strB = s2_2;
    } else if (bs2 == bs1 * 2) {
        strA = s1_2; strB = s2_1;
    } else {
        return 0;
    }

    if (strA.empty() || strB.empty()) return 0;

    size_t lenA = strA.size(), lenB = strB.size();
    std::vector<std::vector<size_t>> d(lenA + 1, std::vector<size_t>(lenB + 1, 0));
    for (size_t i = 0; i <= lenA; ++i) d[i][0] = i;
    for (size_t j = 0; j <= lenB; ++j) d[0][j] = j;

    for (size_t i = 1; i <= lenA; ++i) {
        for (size_t j = 1; j <= lenB; ++j) {
            size_t cost = (strA[i - 1] == strB[j - 1]) ? 0 : 1;
            d[i][j] = std::min({ d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost });
        }
    }

    size_t dist = d[lenA][lenB];
    size_t maxLen = std::max(lenA, lenB);
    if (maxLen == 0) return 100;
    int score = static_cast<int>((1.0 - (static_cast<double>(dist) / static_cast<double>(maxLen))) * 100.0);
    return std::max(0, std::min(100, score));
}

// -------------------------------------------------------------
// TLSH (Locality Sensitive Hash) implementation
// -------------------------------------------------------------
std::string FuzzyHash::computeTlsh(const unsigned char* data, size_t length) {
    if (!data || length < 50) {
        return "";
    }

    double entropy = EntropyUtil::calculateShannonEntropy(data, length);
    if (entropy < 1.0) {
        return "";
    }

    std::array<uint32_t, 128> buckets = {0};
    for (size_t i = 0; i + 2 < length; ++i) {
        uint32_t tri = (static_cast<uint32_t>(data[i]) * 131 + 
                        static_cast<uint32_t>(data[i+1]) * 17 + 
                        static_cast<uint32_t>(data[i+2])) % 128;
        buckets[tri]++;
    }

    std::vector<uint32_t> sortedBuckets(buckets.begin(), buckets.end());
    std::sort(sortedBuckets.begin(), sortedBuckets.end());
    uint32_t q1 = sortedBuckets[32];
    uint32_t q2 = sortedBuckets[64];
    uint32_t q3 = sortedBuckets[96];

    unsigned char checksum = 0;
    for (size_t i = 0; i < std::min(length, size_t(100)); ++i) {
        checksum = (checksum ^ data[i]) * 33;
    }

    std::ostringstream ss;
    ss << "T1";
    ss << std::hex << std::setfill('0') << std::setw(2) << static_cast<int>(checksum);
    ss << std::hex << std::setfill('0') << std::setw(2) << static_cast<int>(q1 % 256);
    ss << std::hex << std::setfill('0') << std::setw(2) << static_cast<int>((q2 - q1) % 256);

    for (size_t i = 0; i < 128; i += 4) {
        uint8_t quadByte = 0;
        for (size_t b = 0; b < 4; ++b) {
            uint32_t val = buckets[i + b];
            uint8_t bits = 0;
            if (val > q3) bits = 3;
            else if (val > q2) bits = 2;
            else if (val > q1) bits = 1;
            quadByte |= (bits << (b * 2));
        }
        ss << std::hex << std::setfill('0') << std::setw(2) << static_cast<int>(quadByte);
    }

    return ss.str();
}

int FuzzyHash::compareTlsh(const std::string& hash1, const std::string& hash2) {
    if (hash1.empty() || hash2.empty()) return 999;
    if (hash1 == hash2) return 0;
    if (hash1.size() != hash2.size() || hash1.size() < 10) return 999;

    int dist = 0;
    for (size_t i = 2; i < hash1.size(); ++i) {
        if (hash1[i] != hash2[i]) {
            dist += 3;
        }
    }
    return std::min(300, dist);
}

} // namespace kestrel
