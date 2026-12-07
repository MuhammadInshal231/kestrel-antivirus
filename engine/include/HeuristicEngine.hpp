#pragma once

#include "ScanResult.hpp"
#include "StructuralFeatures.hpp"
#include <string>
#include <vector>

namespace kestrel {

struct HeuristicEvaluation {
    int totalScore{0};
    ThreatVerdict verdict{ThreatVerdict::CLEAN};
    std::vector<std::string> reasons;
    bool hasImmediateMalicious{false};

    std::string formatReasons() const {
        if (reasons.empty()) return "Clean - No threats or anomalies detected";
        std::string out = "[Score: " + std::to_string(totalScore) + "] ";
        size_t limit = std::min(reasons.size(), size_t(5));
        for (size_t i = 0; i < limit; ++i) {
            out += reasons[i];
            if (i + 1 < limit) out += ", ";
        }
        if (reasons.size() > limit) {
            out += " (+" + std::to_string(reasons.size() - limit) + " more findings, total " + std::to_string(reasons.size()) + ")";
        }
        return out;
    }
};

class HeuristicEngine {
public:
    // Evaluates all collected traits (hashes, YARA matches, ELF/PE structural features, fuzzy matches)
    static HeuristicEvaluation evaluate(
        const StructuralFeatures& features,
        bool hasKnownMaliciousHash,
        const std::string& matchedHashDetails,
        const std::string& familyMatch = "",
        const std::string& packedSectionMatch = "",
        int fuzzySimilarity = 0
    );
};

} // namespace kestrel
