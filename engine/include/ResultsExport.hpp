#pragma once

#include "ScanResult.hpp"
#include "HashUtil.hpp"
#include "docmedia/DocMediaTypes.hpp"
#include <filesystem>
#include <fstream>
#include <sstream>
#include <iomanip>
#include <map>
#include <vector>
#include <ctime>
#include <cstdlib>
#include <sys/stat.h>

namespace kestrel {

struct RuleReportEntry {
    std::string mode{"active"};
    size_t count{0};
    std::vector<std::string> examples;
};

inline std::string getResultsDir() {
    if (const char* env = std::getenv("KESTREL_RESULTS_DIR")) {
        if (*env) return std::string(env);
    }
    const char* home = std::getenv("HOME");
    std::string base = (home && *home) ? std::string(home) : "/tmp";
    std::string cfgPath = base + "/.config/kestrel/config.json";
    std::ifstream cfgIn(cfgPath);
    if (cfgIn.is_open()) {
        std::string content((std::istreambuf_iterator<char>(cfgIn)), std::istreambuf_iterator<char>());
        size_t k = content.find("\"results_dir\"");
        if (k != std::string::npos) {
            size_t colon = content.find(':', k);
            size_t q1 = (colon != std::string::npos) ? content.find('"', colon) : std::string::npos;
            size_t q2 = (q1 != std::string::npos) ? content.find('"', q1 + 1) : std::string::npos;
            if (q1 != std::string::npos && q2 != std::string::npos && q2 > q1 + 1) {
                return content.substr(q1 + 1, q2 - q1 - 1);
            }
        }
    }
    return base + "/Documents/Kestrel_Results";
}

inline std::string sanitizeTargetForFilename(const std::string& targetPath) {
    std::string t = targetPath;
    if (t == "/") return "root";
    const char* home = std::getenv("HOME");
    if (home && *home) {
        std::string h(home);
        while (!h.empty() && h.back() == '/') h.pop_back();
        if (t == h || t.rfind(h + "/", 0) == 0) {
            t = "home" + t.substr(h.size());
        }
    }
    while (!t.empty() && t.front() == '/') t.erase(t.begin());
    std::string out;
    bool prevUnderscore = false;
    for (unsigned char c : t) {
        char mapped = c;
        if (c == '/') mapped = '_';
        else if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')) {
            mapped = '_';
        }
        if (mapped == '_') {
            if (!prevUnderscore && !out.empty()) out.push_back('_');
            prevUnderscore = true;
        } else {
            out.push_back(mapped);
            prevUnderscore = false;
        }
    }
    while (!out.empty() && out.back() == '_') out.pop_back();
    if (out.empty()) out = "scan";
    if (out.size() > 80) {
        std::string h = HashUtil::calculateSHA256Bytes(reinterpret_cast<const unsigned char*>(targetPath.data()), targetPath.size());
        out = out.substr(0, 80);
        while (!out.empty() && out.back() == '_') out.pop_back();
        out += "_" + h.substr(0, 8);
    }
    return out;
}

inline std::string buildSummaryText(
    const std::string& targetPath,
    const std::vector<ScanResult>& allResults,
    double durationSeconds,
    const std::map<std::string, RuleReportEntry>& ruleReport
) {
    size_t clean = 0, lowRisk = 0, noted = 0, suspicious = 0, malicious = 0, unscanned = 0, skipped = 0;
    std::map<std::string, size_t> provCounts = {
        {"SYSTEM_VERIFIED", 0}, {"SYSTEM_MODIFIED", 0}, {"SYSTEM_DIVERTED", 0},
        {"UNOWNED_IN_SYSTEM_PATH", 0}, {"USER_FILE", 0}
    };
    for (const auto& r : allResults) {
        switch (r.verdict) {
            case ThreatVerdict::CLEAN: clean++; break;
            case ThreatVerdict::LOW_RISK: lowRisk++; break;
            case ThreatVerdict::NOTED: noted++; break;
            case ThreatVerdict::SUSPICIOUS: suspicious++; break;
            case ThreatVerdict::MALICIOUS: malicious++; break;
            case ThreatVerdict::UNSCANNED: unscanned++; break;
            case ThreatVerdict::SKIPPED: skipped++; break;
        }
        if (provCounts.count(r.provenance)) provCounts[r.provenance]++;
    }
    size_t total = allResults.size();
    double pctClean = total > 0 ? (100.0 * clean / total) : 100.0;
    double fps = durationSeconds > 0.0 ? (total / durationSeconds) : 0.0;

    std::time_t now = std::time(nullptr);
    std::tm tmBuf{};
    ::localtime_r(&now, &tmBuf);
    char dtStr[32];
    std::strftime(dtStr, sizeof(dtStr), "%Y-%m-%d %H:%M:%S", &tmBuf);

    std::ostringstream ss;
    ss << std::fixed << std::setprecision(1);
    ss << "Kestrel Scan Summary\n"
       << "====================\n"
       << "Scanned Path      : " << targetPath << "\n"
       << "Date & Time       : " << dtStr << "\n"
       << "Kestrel Version   : 0.9.0\n"
       << "Rules Version     : 0.9.0\n"
       << "Signatures Version: 1.0.0\n"
       << "Total Files       : " << total << "\n"
       << "CLEAN             : " << clean << "\n"
       << "LOW_RISK          : " << lowRisk << "\n"
       << "NOTED             : " << noted << "\n"
       << "SUSPICIOUS        : " << suspicious << "\n"
       << "MALICIOUS         : " << malicious << "\n"
       << "UNSCANNED         : " << unscanned << "\n"
       << "SKIPPED           : " << skipped << "\n"
       << "Percent Clean     : " << pctClean << "%\n"
       << std::setprecision(3)
       << "Scan Duration     : " << durationSeconds << "s\n"
       << std::setprecision(1)
       << "Files Per Second  : " << fps << "\n\n"
       << "Provenance Counts:\n";
    for (const auto& [k, v] : provCounts) {
        ss << "  " << std::left << std::setw(24) << k << ": " << v << "\n";
    }
    ss << "\nYARA Rule Report:\n";
    if (ruleReport.empty()) {
        ss << "  (no YARA rule matches)\n";
    } else {
        for (const auto& [rname, info] : ruleReport) {
            ss << "  " << rname << " | mode=" << info.mode << " | hits=" << info.count << " | examples=";
            for (size_t i = 0; i < info.examples.size(); ++i) {
                if (i > 0) ss << ", ";
                ss << info.examples[i];
            }
            ss << "\n";
        }
    }
    return ss.str();
}

inline std::pair<std::string, std::string> saveResultsToFolder(
    const std::string& targetPath,
    const std::vector<ScanResult>& allResults,
    double durationSeconds,
    const std::map<std::string, RuleReportEntry>& ruleReport
) {
    namespace fs = std::filesystem;
    std::string dir = getResultsDir();
    std::error_code ec;
    fs::create_directories(dir, ec);
    ::chmod(dir.c_str(), 0700);

    std::time_t now = std::time(nullptr);
    std::tm tmBuf{};
    ::localtime_r(&now, &tmBuf);
    char stamp[32];
    std::strftime(stamp, sizeof(stamp), "%Y-%m-%d_%H%M", &tmBuf);

    std::string slug = sanitizeTargetForFilename(targetPath);
    std::string base = "kestrel_" + slug + "_" + stamp;
    std::string jsonPath = dir + "/" + base + ".json";
    std::string sumPath = dir + "/" + base + "_summary.txt";
    int idx = 2;
    while (fs::exists(jsonPath, ec) || fs::exists(sumPath, ec)) {
        std::string cand = base + "_" + std::to_string(idx++);
        jsonPath = dir + "/" + cand + ".json";
        sumPath = dir + "/" + cand + "_summary.txt";
    }

    std::ofstream jf(jsonPath);
    jf << "[\n";
    for (size_t i = 0; i < allResults.size(); ++i) {
        const auto& r = allResults[i];
        jf << "  {\n"
           << "    \"path\": \"" << docmedia::json_escape(r.filePath) << "\",\n"
           << "    \"verdict\": \"" << verdictToString(r.verdict) << "\",\n"
           << "    \"provenance\": \"" << docmedia::json_escape(r.provenance) << "\",\n"
           << "    \"score\": " << r.score << ",\n"
           << "    \"threat\": \"" << docmedia::json_escape(r.threatName) << "\",\n"
           << "    \"details\": \"" << docmedia::json_escape(r.details) << "\"\n"
           << "  }" << (i + 1 < allResults.size() ? "," : "") << "\n";
    }
    jf << "]\n";

    std::ofstream sf(sumPath);
    sf << buildSummaryText(targetPath, allResults, durationSeconds, ruleReport);

    return {jsonPath, sumPath};
}

} // namespace kestrel
