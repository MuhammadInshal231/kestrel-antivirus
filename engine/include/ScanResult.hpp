#pragma once

#include "StructuralFeatures.hpp"
#include <string>
#include <vector>
#include <chrono>

namespace kestrel {

enum class ThreatVerdict {
    CLEAN = 0,
    SUSPICIOUS = 1,
    MALICIOUS = 2,
    UNSCANNED = 3,
    SKIPPED = 4,
    LOW_RISK = 5,
    NOTED = 6
};

inline const char* verdictToString(ThreatVerdict v) {
    switch (v) {
        case ThreatVerdict::CLEAN: return "CLEAN";
        case ThreatVerdict::SUSPICIOUS: return "SUSPICIOUS";
        case ThreatVerdict::MALICIOUS: return "MALICIOUS";
        case ThreatVerdict::UNSCANNED: return "UNSCANNED";
        case ThreatVerdict::SKIPPED: return "SKIPPED (excluded)";
        case ThreatVerdict::LOW_RISK: return "LOW_RISK (findings)";
        case ThreatVerdict::NOTED: return "NOTED";
        default: return "UNKNOWN";
    }
}

// Chess-themed verdict display
inline const char* verdictToChessVerdict(ThreatVerdict v) {
    switch (v) {
        case ThreatVerdict::CLEAN: return "Safe";
        case ThreatVerdict::SUSPICIOUS: return "Check";
        case ThreatVerdict::MALICIOUS: return "Checkmate";
        case ThreatVerdict::UNSCANNED: return "Unscanned";
        case ThreatVerdict::SKIPPED: return "Skipped";
        case ThreatVerdict::LOW_RISK: return "Low risk";
        case ThreatVerdict::NOTED: return "Noted";
        default: return "Unknown";
    }
}

struct FileHashes {
    std::string md5;
    std::string sha1;
    std::string sha256;
    std::string sha512;

    bool empty() const {
        return md5.empty() && sha1.empty() && sha256.empty() && sha512.empty();
    }
};

struct ScanResult {
    std::string filePath;
    uintmax_t fileSize{0};
    std::string sha256;
    FileHashes hashes;
    ThreatVerdict verdict{ThreatVerdict::CLEAN};
    int score{0};
    std::string threatName;
    std::string matchedAlgorithm;
    std::string matchedHash;
    std::string details;
    std::string provenance{"USER_FILE"};
    std::string packageName;
    std::string trueType{"UNKNOWN"};
    std::string scanOutcome{"SCANNED"};
    std::string analyzersRun;
    std::string partialRange;
    int errNo{0};
    StructuralFeatures features;
    double scanDurationMs{0.0};
    bool isError{false};
    std::string errorMessage;
};

struct ScanStatistics {
    size_t totalFilesScanned{0};
    size_t cleanFiles{0};
    size_t lowRiskFiles{0};
    size_t suspiciousFiles{0};
    size_t maliciousFiles{0};
    size_t partialFiles{0};
    size_t skippedFiles{0};
    size_t unreadableFiles{0};
    size_t unsupportedFiles{0};
    size_t errorFiles{0};
    std::map<std::string, size_t> perTypeCounts;
    double totalTimeSeconds{0.0};
};

} // namespace kestrel
