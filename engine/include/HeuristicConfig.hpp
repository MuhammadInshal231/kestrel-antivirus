#pragma once

#include <cstdint>

namespace kestrel {
namespace config {

// Heuristic Point Thresholds
constexpr int VERDICT_CLEAN_MAX = 39;
constexpr int VERDICT_SUSPICIOUS_MIN = 40;
constexpr int VERDICT_MALICIOUS_MIN = 75;

// Scoring Weights
constexpr int WEIGHT_CRITICAL_MATCH = 100;     // Known Hash / Critical YARA match -> MALICIOUS immediately
constexpr int WEIGHT_HIGH_ENTROPY = 35;        // Section entropy > 7.2
constexpr int WEIGHT_RWX_STACK = 25;           // Executable stack (PT_GNU_STACK RWX) -> LOW_RISK alone
constexpr int WEIGHT_SUSPICIOUS_IMPORTS = 0;   // Informational import combination (never LOW_RISK)
constexpr int WEIGHT_ODD_SECTIONS = 20;        // Hidden path or odd section names (.upx, etc.)
constexpr int WEIGHT_FAMILY_HASH_MATCH = 40;   // Imphash or Symhash family match
constexpr int WEIGHT_PACKED_SECTION_MATCH = 30;// Shared packed section hash match
constexpr int WEIGHT_FUZZY_STRONG_MATCH = 40;  // Strong ssdeep / TLSH match
constexpr int WEIGHT_FUZZY_WEAK_MATCH = 20;    // Weak ssdeep / TLSH match

// Fuzzy Thresholds
constexpr int SSDEEP_STRONG_THRESHOLD = 70;    // >= 70 similarity
constexpr int SSDEEP_WEAK_THRESHOLD = 50;      // 50-69 similarity
constexpr int TLSH_STRONG_DISTANCE = 50;       // <= 50 distance
constexpr int TLSH_WEAK_DISTANCE = 100;        // <= 100 distance

// Analysis Thresholds & Limits
constexpr double HIGH_ENTROPY_THRESHOLD = 7.2;
constexpr uintmax_t MAX_ANALYSIS_FILE_SIZE = 100 * 1024 * 1024; // 100 MB max parse size
constexpr uint32_t MAX_ELF_SECTIONS = 512;
constexpr uint32_t MAX_ELF_SYMBOLS = 32768;
constexpr uint32_t MAX_PE_SECTIONS = 96;
constexpr uint32_t MAX_PE_IMPORTS = 4096;
constexpr int YARA_TIMEOUT_SECONDS = 10;

} // namespace config
} // namespace kestrel
