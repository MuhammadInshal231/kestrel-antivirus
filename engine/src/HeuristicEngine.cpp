#include "HeuristicEngine.hpp"
#include "HeuristicConfig.hpp"
#include <sstream>
#include <iomanip>
#include <unordered_map>
#include <unordered_set>
#include <algorithm>

namespace kestrel {

HeuristicEvaluation HeuristicEngine::evaluate(
    const StructuralFeatures& features,
    bool hasKnownMaliciousHash,
    const std::string& matchedHashDetails,
    const std::string& familyMatch,
    const std::string& packedSectionMatch,
    int fuzzySimilarity
) {
    HeuristicEvaluation eval;

    // 1. Known Hash Match -> Immediate MALICIOUS (+100)
    if (hasKnownMaliciousHash) {
        eval.totalScore += config::WEIGHT_CRITICAL_MATCH;
        eval.hasImmediateMalicious = true;
        eval.reasons.push_back("Known malicious signature match (" + matchedHashDetails + ")");
    }

    // 2. YARA Matches (each rule counted once per file; weighted rules capped at 100)
    std::unordered_set<std::string> seenYara;
    int weightedYaraTotal = 0;
    for (const auto& ym : features.yaraMatches) {
        if (!seenYara.insert(ym.ruleName).second) continue;
        std::string mode = ym.metadata.count("kestrel_mode") ? ym.metadata.at("kestrel_mode") : "active";
        auto kwIt = ym.metadata.find("kestrel_weight");
        if (kwIt != ym.metadata.end()) {
            int w = 40;
            try { w = std::max(0, std::stoi(kwIt->second)); } catch (...) { w = 40; }
            std::string conf = ym.metadata.count("confidence") ? ym.metadata.at("confidence") : "medium";
            std::string tech = ym.metadata.count("attack_technique") ? ym.metadata.at("attack_technique") : "";
            if (mode == "shadow") {
                std::string msg = "(shadow) " + ym.ruleName + " would add " + std::to_string(w) + " (confidence: " + conf;
                if (!tech.empty()) msg += ", technique: " + tech;
                msg += ")";
                eval.reasons.push_back(msg);
                continue;
            }
            int add = std::min(w, std::max(0, 100 - weightedYaraTotal));
            weightedYaraTotal += add;
            eval.totalScore += add;
            std::string msg = "YARA match: " + ym.ruleName + " (weight: " + std::to_string(w) + ", confidence: " + conf;
            if (!tech.empty()) msg += ", technique: " + tech;
            msg += ")";
            eval.reasons.push_back(msg);
        } else {
            if (mode == "shadow") {
                eval.reasons.push_back("(shadow) " + ym.ruleName + " would add 100");
                continue;
            }
            eval.totalScore += config::WEIGHT_CRITICAL_MATCH;
            eval.hasImmediateMalicious = true;
            eval.reasons.push_back("Critical YARA rule match: " + ym.ruleName);
        }
    }

    // 3. High Section Entropy (e.g. > 7.2)
    if (features.hasHighEntropySection) {
        eval.totalScore += config::WEIGHT_HIGH_ENTROPY;
        std::ostringstream ss;
        ss << std::fixed << std::setprecision(2) << features.maxSectionEntropy;
        eval.reasons.push_back("High section entropy (" + ss.str() + ") in " + features.highestEntropySectionName);
    }

    // 4. Executable Stack (RWX)
    if (features.hasRwxStack) {
        eval.totalScore += config::WEIGHT_RWX_STACK;
        eval.reasons.push_back("Executable stack detected (PT_GNU_STACK RWX)");
    }

    // 5. Suspicious Import Combination
    if (features.hasSuspiciousImports) {
        eval.totalScore += config::WEIGHT_SUSPICIOUS_IMPORTS;
        std::string impStr = "";
        for (size_t i = 0; i < features.suspiciousImportsFound.size(); ++i) {
            impStr += features.suspiciousImportsFound[i];
            if (i + 1 < features.suspiciousImportsFound.size()) impStr += "/";
        }
        eval.reasons.push_back("Suspicious import combination: " + impStr);
    }

    // 6. Hidden Path or Odd Section Names
    if (features.hasOddSections) {
        eval.totalScore += config::WEIGHT_ODD_SECTIONS;
        std::string oddStr = "";
        for (size_t i = 0; i < features.oddSectionNames.size(); ++i) {
            oddStr += features.oddSectionNames[i];
            if (i + 1 < features.oddSectionNames.size()) oddStr += "/";
        }
        if (oddStr.empty()) oddStr = "<unknown_section>";
        eval.reasons.push_back("Odd/obfuscated section detected: " + oddStr);
    }

    // 7. Structural Fingerprints (Imphash / Symhash Family Match)
    if (!familyMatch.empty()) {
        eval.totalScore += config::WEIGHT_FAMILY_HASH_MATCH;
        eval.reasons.push_back("Structural hash family match: " + familyMatch);
    }

    // 8. Shared Packed Section Match
    if (!packedSectionMatch.empty()) {
        eval.totalScore += config::WEIGHT_PACKED_SECTION_MATCH;
        eval.reasons.push_back("Shared packed section match: " + packedSectionMatch);
    }

    // 9. Fuzzy Matching (ssdeep / TLSH)
    if (fuzzySimilarity >= config::SSDEEP_STRONG_THRESHOLD) {
        eval.totalScore += config::WEIGHT_FUZZY_STRONG_MATCH;
        eval.reasons.push_back("Strong fuzzy match similarity (" + std::to_string(fuzzySimilarity) + "%)");
    } else if (fuzzySimilarity >= config::SSDEEP_WEAK_THRESHOLD) {
        eval.totalScore += config::WEIGHT_FUZZY_WEAK_MATCH;
        eval.reasons.push_back("Weak fuzzy match similarity (" + std::to_string(fuzzySimilarity) + "%)");
    }

    // 10. Document & Media Module Findings (aggregated once per finding ID, capped at 2x base weight)
    struct AggFinding {
        int baseWeight{0};
        int count{0};
        uint64_t firstOffset{0};
        std::string firstEvidence;
    };
    std::vector<std::string> aggOrder;
    std::unordered_map<std::string, AggFinding> aggMap;
    for (const auto& df : features.docFindings) {
        auto it = aggMap.find(df.id);
        if (it == aggMap.end()) {
            aggOrder.push_back(df.id);
            aggMap[df.id] = {df.weight, 1, df.offset, df.evidence};
        } else {
            it->second.count++;
            if (df.weight > it->second.baseWeight) {
                it->second.baseWeight = df.weight;
                it->second.firstEvidence = df.evidence;
            }
        }
    }
    bool allWeakDocFindings = !aggOrder.empty();
    for (const auto& fid : aggOrder) {
        const auto& ag = aggMap[fid];
        int capWeight = (ag.baseWeight >= 100) ? ag.baseWeight : std::min(ag.baseWeight * ag.count, ag.baseWeight * 2);
        if (ag.baseWeight >= 40) allWeakDocFindings = false;
        eval.totalScore += capWeight;
        if (ag.baseWeight >= 100) {
            eval.hasImmediateMalicious = true;
        }
        std::string countSuffix = (ag.count > 1) ? (" x" + std::to_string(ag.count)) : "";
        eval.reasons.push_back(fid + countSuffix + " (+" + std::to_string(capWeight) + " @ " + std::to_string(ag.firstOffset) + "): " + docmedia::sanitize_for_display(ag.firstEvidence));
    }
    if (features.formatUnknownLimited && eval.reasons.empty()) {
        eval.reasons.push_back("Clean (limited analysis)");
    }

    // Final Verdict Determination
    bool onlyFilenameFindings = !features.docFindings.empty() &&
                                !hasKnownMaliciousHash &&
                                features.yaraMatches.empty() &&
                                !features.hasHighEntropySection &&
                                !features.hasRwxStack &&
                                !features.hasSuspiciousImports &&
                                !features.hasOddSections;
    bool onlyScriptHeuristics = onlyFilenameFindings;
    if (onlyFilenameFindings) {
        for (const auto& df : features.docFindings) {
            if (df.id != "EXTENSION_SPOOF_RTLO" && df.id != "DOUBLE_EXTENSION_EXEC" && df.id != "EXTENSION_TYPE_MISMATCH") {
                onlyFilenameFindings = false;
            }
            if (df.id != "EXTENSION_SPOOF_RTLO" && df.id != "DOUBLE_EXTENSION_EXEC" && df.id != "EXTENSION_TYPE_MISMATCH" &&
                df.id != "SCRIPT_PERSISTENCE_DROP" && df.id != "SCRIPT_OBFUSCATED_EXEC" &&
                df.id != "DESKTOP_EXEC_LURE" && df.id != "LNK_SUSPICIOUS_TARGET") {
                onlyScriptHeuristics = false;
            }
        }
    }

    if (eval.totalScore > 100) {
        eval.totalScore = 100;
    }

    if (eval.totalScore >= config::VERDICT_MALICIOUS_MIN || eval.hasImmediateMalicious) {
        if (onlyFilenameFindings) {
            eval.verdict = ThreatVerdict::SUSPICIOUS;
            eval.reasons.push_back("(verdict capped: filename-only indicators)");
        } else if (onlyScriptHeuristics) {
            eval.verdict = ThreatVerdict::SUSPICIOUS;
            eval.reasons.push_back("(verdict capped: heuristic-only script findings)");
        } else if (allWeakDocFindings && !hasKnownMaliciousHash && features.yaraMatches.empty() && !eval.hasImmediateMalicious) {
            eval.verdict = ThreatVerdict::SUSPICIOUS;
            eval.reasons.push_back("(verdict capped: weak-only indicators)");
        } else {
            eval.verdict = ThreatVerdict::MALICIOUS;
        }
    } else if (eval.totalScore >= config::VERDICT_SUSPICIOUS_MIN) {
        eval.verdict = ThreatVerdict::SUSPICIOUS;
    } else if (eval.totalScore >= 10) {
        eval.verdict = ThreatVerdict::LOW_RISK;
    } else {
        bool hasUnscannable = false;
        for (const auto& df : features.docFindings) {
            if (df.id.find("_UNSCANNABLE") != std::string::npos) {
                hasUnscannable = true;
                break;
            }
        }
        eval.verdict = hasUnscannable ? ThreatVerdict::UNSCANNED : ThreatVerdict::CLEAN;
    }

    return eval;
}

} // namespace kestrel
