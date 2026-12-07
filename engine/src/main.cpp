#include "ResultsExport.hpp"
#include "ScanEngine.hpp"
#include <algorithm>
#include <filesystem>
#include <iomanip>
#include <iostream>
#include <vector>

namespace Color {
const char *RESET = "\033[0m";
const char *RED = "\033[1;31m";
const char *GREEN = "\033[1;32m";
const char *YELLOW = "\033[1;33m";
const char *BLUE = "\033[1;34m";
const char *CYAN = "\033[1;36m";
const char *BOLD = "\033[1m";
const char *DIM = "\033[2m";
} // namespace Color

void printBanner() {
  std::cout
      << Color::CYAN << Color::BOLD
      << "╔════════════════════════════════════════════════════════════╗\n"
      << "║                   KESTREL ANTIVIRUS                        ║\n"
      << "║            Linux Endpoint Protection System                ║\n"
      << "╚════════════════════════════════════════════════════════════╝\n"
      << Color::RESET << std::endl;
}

void printUsage(const char *prog) {
  std::cout
      << "Usage: " << prog << " [options] <target_path>\n"
      << "Options:\n"
      << "  -d, --db <path>         Specify path to signatures.db\n"
      << "  -r, --rules-dir <path>  Specify directory of YARA rules "
         "(rules/yara/)\n"
      << "  -a, --algo <algorithm>  Hash algorithm to match: md5, sha1, "
         "sha256, sha512, all (default: all)\n"
      << "      --show-hashes       Print all 4 hashes for each scanned file\n"
      << "      --detailed          Display in-depth forensic indicators, "
         "section entropy, and fingerprints\n"
      << "      --no-fuzzy          Disable ssdeep and TLSH fuzzy hash "
         "matching\n"
      << "      --json              Output machine-readable JSON format\n"
      << "  -v, --verbose           Show all scanned files (including clean)\n"
      << "  -h, --help              Show this help message\n\n";
}

int main(int argc, char *argv[]) {
  std::string targetPath = "";
  std::string dbPath = "";
  std::string rulesDir = "";
  std::string selectedAlgo = "all";
  bool showHashes = false;
  bool detailed = false;
  bool noFuzzy = false;
  bool jsonOutput = false;
  bool verbose = false;
  bool ruleReportFlag = false;
  bool saveFlag = false;
  bool coverageFlag = false;

  std::vector<std::string> defaultDbPaths = {
      "rules/signatures.db", "../rules/signatures.db",
      "/etc/kestrel/signatures.db", "/var/lib/kestrel/signatures.db"};

  std::vector<std::string> defaultRulesDirs = {"rules/yara", "../rules/yara",
                                               "/etc/kestrel/rules/yara"};

  for (int i = 1; i < argc; ++i) {
    std::string arg = argv[i];
    if (arg == "-h" || arg == "--help") {
      printUsage(argv[0]);
      return 0;
    } else if ((arg == "-d" || arg == "--db") && i + 1 < argc) {
      dbPath = argv[++i];
    } else if ((arg == "-r" || arg == "--rules-dir") && i + 1 < argc) {
      rulesDir = argv[++i];
    } else if ((arg == "-a" || arg == "--algo") && i + 1 < argc) {
      selectedAlgo = argv[++i];
    } else if (arg == "--show-hashes") {
      showHashes = true;
    } else if (arg == "--detailed") {
      detailed = true;
    } else if (arg == "--no-fuzzy") {
      noFuzzy = true;
    } else if (arg == "--json") {
      jsonOutput = true;
    } else if (arg == "--rule-report") {
      ruleReportFlag = true;
    } else if (arg == "--save") {
      saveFlag = true;
    } else if (arg == "--coverage") {
      coverageFlag = true;
    } else if (arg == "-v" || arg == "--verbose") {
      verbose = true;
    } else if (arg[0] != '-') {
      targetPath = arg;
    }
  }

  if (targetPath.empty()) {
    std::cerr << "Error: Target path to scan is required.\n\n";
    printUsage(argv[0]);
    return 1;
  }

  std::string algoLower = selectedAlgo;
  std::transform(algoLower.begin(), algoLower.end(), algoLower.begin(),
                 ::tolower);
  if (algoLower != "all" && algoLower != "md5" && algoLower != "sha1" &&
      algoLower != "sha256" && algoLower != "sha512") {
    std::cerr << "Error: Invalid algorithm '" << selectedAlgo
              << "'. Must be one of: md5, sha1, sha256, sha512, all.\n\n";
    return 1;
  }

  if (dbPath.empty()) {
    for (const auto &p : defaultDbPaths) {
      if (std::filesystem::exists(p)) {
        dbPath = p;
        break;
      }
    }
  }

  if (rulesDir.empty()) {
    for (const auto &r : defaultRulesDirs) {
      if (std::filesystem::exists(r)) {
        rulesDir = r;
        break;
      }
    }
  }

  if (!jsonOutput) {
    printBanner();
  }

  kestrel::ScanEngine engine;
  engine.setTargetAlgorithm(algoLower);
  engine.setEnableFuzzy(!noFuzzy);
  engine.initialize(dbPath, rulesDir);

  if (!jsonOutput) {
    std::cout << Color::BLUE << "[*] Scanning target: " << Color::BOLD
              << targetPath << Color::RESET << "\n";
    std::cout << Color::DIM
              << "------------------------------------------------------------"
              << Color::RESET << "\n";
  }

  std::vector<kestrel::ScanResult> detections;
  std::vector<kestrel::ScanResult> allResults;
  std::map<std::string, kestrel::RuleReportEntry> ruleReport;

  kestrel::ScanStatistics stats = engine.scanPath(
      targetPath, [&](const kestrel::ScanResult &res, size_t /*scannedCount*/) {
        allResults.push_back(res);
        for (const auto &ym : res.features.yaraMatches) {
          auto &ent = ruleReport[ym.ruleName];
          if (ym.metadata.count("kestrel_mode"))
            ent.mode = ym.metadata.at("kestrel_mode");
          ent.count++;
          if (ent.examples.size() < 3)
            ent.examples.push_back(res.filePath);
        }
        if (res.verdict == kestrel::ThreatVerdict::MALICIOUS) {
          detections.push_back(res);
          if (!jsonOutput) {
            std::cout << Color::RED << "[MALICIOUS] " << res.filePath << " => "
                      << res.threatName;
            if (!res.matchedAlgorithm.empty()) {
              std::cout << " [Matched: " << res.matchedAlgorithm << "]";
            }
            std::cout << "\n    Reason: " << res.details << Color::RESET
                      << "\n";

            if (detailed || showHashes) {
              std::cout << Color::DIM << "    Provenance: " << res.provenance
                        << (res.packageName.empty()
                                ? ""
                                : " (" + res.packageName + ")")
                        << "\n"
                        << "    MD5:     " << res.hashes.md5 << "\n"
                        << "    SHA1:    " << res.hashes.sha1 << "\n"
                        << "    SHA256:  " << res.hashes.sha256 << "\n"
                        << "    SHA512:  " << res.hashes.sha512 << "\n";
              if (!res.features.imphash.empty()) {
                std::cout << "    IMPHASH: " << res.features.imphash << "\n";
              }
              if (!res.features.symhash.empty()) {
                std::cout << "    SYMHASH: " << res.features.symhash << "\n";
              }
              if (!res.features.ssdeep.empty()) {
                std::cout << "    SSDEEP:  " << res.features.ssdeep << "\n";
              }
              if (!res.features.tlsh.empty()) {
                std::cout << "    TLSH:    " << res.features.tlsh << "\n";
              }
              for (const auto &ym : res.features.yaraMatches) {
                std::string w = ym.metadata.count("kestrel_weight")
                                    ? ym.metadata.at("kestrel_weight")
                                    : "100";
                std::string c = ym.metadata.count("confidence")
                                    ? ym.metadata.at("confidence")
                                    : "high";
                std::string t = ym.metadata.count("attack_technique")
                                    ? ym.metadata.at("attack_technique")
                                    : "";
                std::cout << "    YARA:    " << ym.ruleName << " (weight=" << w
                          << ", confidence=" << c
                          << (t.empty() ? "" : ", technique=" + t) << ")\n";
              }
              for (const auto &sec : res.features.sections) {
                std::cout << "    Section " << std::left << std::setw(10)
                          << sec.name << " | Entropy: " << std::fixed
                          << std::setprecision(2) << sec.entropy
                          << " | SHA256: " << sec.sha256.substr(0, 16)
                          << "...\n";
              }
              std::cout << Color::RESET;
            }
          }
        } else if (res.verdict == kestrel::ThreatVerdict::SUSPICIOUS) {
          detections.push_back(res);
          if (!jsonOutput) {
            std::cout << Color::YELLOW << "[SUSPICIOUS] " << res.filePath
                      << " => " << res.threatName
                      << "\n    Reason: " << res.details << Color::RESET
                      << "\n";
            if (detailed) {
              std::cout << Color::DIM << "    Provenance: " << res.provenance
                        << (res.packageName.empty()
                                ? ""
                                : " (" + res.packageName + ")")
                        << Color::RESET << "\n";
              for (const auto &ym : res.features.yaraMatches) {
                std::string w = ym.metadata.count("kestrel_weight")
                                    ? ym.metadata.at("kestrel_weight")
                                    : "100";
                std::string c = ym.metadata.count("confidence")
                                    ? ym.metadata.at("confidence")
                                    : "high";
                std::string t = ym.metadata.count("attack_technique")
                                    ? ym.metadata.at("attack_technique")
                                    : "";
                std::cout << Color::DIM << "    YARA:       " << ym.ruleName
                          << " (weight=" << w << ", confidence=" << c
                          << (t.empty() ? "" : ", technique=" + t) << ")"
                          << Color::RESET << "\n";
              }
              for (const auto &ym : res.features.yaraMatches) {
                std::string w = ym.metadata.count("kestrel_weight")
                                    ? ym.metadata.at("kestrel_weight")
                                    : "100";
                std::string c = ym.metadata.count("confidence")
                                    ? ym.metadata.at("confidence")
                                    : "high";
                std::string t = ym.metadata.count("attack_technique")
                                    ? ym.metadata.at("attack_technique")
                                    : "";
                std::cout << "    YARA:    " << ym.ruleName << " (weight=" << w
                          << ", confidence=" << c
                          << (t.empty() ? "" : ", technique=" + t) << ")\n";
              }
              for (const auto &sec : res.features.sections) {
                std::cout << Color::DIM << "    Section " << std::left
                          << std::setw(10) << sec.name
                          << " | Entropy: " << std::fixed
                          << std::setprecision(2) << sec.entropy << Color::RESET
                          << "\n";
              }
            }
          }
        } else if (res.verdict == kestrel::ThreatVerdict::LOW_RISK) {
          detections.push_back(res);
          if (!jsonOutput) {
            std::cout << Color::YELLOW << "[LOW_RISK] " << res.filePath
                      << " => " << res.threatName
                      << "\n    Reason: " << res.details << Color::RESET
                      << "\n";
          }
        } else if (res.verdict == kestrel::ThreatVerdict::SKIPPED ||
                   res.verdict == kestrel::ThreatVerdict::UNSCANNED ||
                   res.isError) {
          detections.push_back(res);
          if (!jsonOutput) {
            std::cout << Color::DIM << "["
                      << kestrel::verdictToString(res.verdict) << "] "
                      << res.filePath << " : " << res.details << Color::RESET
                      << "\n";
          }
        } else if (verbose || showHashes || detailed) {
          if (!jsonOutput) {
            std::cout << Color::GREEN << "[CLEAN] " << res.filePath
                      << Color::RESET << "\n";
            if (detailed) {
              std::cout << Color::DIM << "    Provenance: " << res.provenance
                        << (res.packageName.empty()
                                ? ""
                                : " (" + res.packageName + ")")
                        << Color::RESET << "\n";
              for (const auto &ym : res.features.yaraMatches) {
                std::string w = ym.metadata.count("kestrel_weight")
                                    ? ym.metadata.at("kestrel_weight")
                                    : "100";
                std::string c = ym.metadata.count("confidence")
                                    ? ym.metadata.at("confidence")
                                    : "high";
                std::string t = ym.metadata.count("attack_technique")
                                    ? ym.metadata.at("attack_technique")
                                    : "";
                std::cout << Color::DIM << "    YARA:       " << ym.ruleName
                          << " (weight=" << w << ", confidence=" << c
                          << (t.empty() ? "" : ", technique=" + t) << ")"
                          << Color::RESET << "\n";
              }
            }
            if (showHashes) {
              std::cout << Color::DIM << "    MD5:    " << res.hashes.md5
                        << "\n"
                        << "    SHA1:   " << res.hashes.sha1 << "\n"
                        << "    SHA256: " << res.hashes.sha256 << "\n"
                        << "    SHA512: " << res.hashes.sha512 << "\n"
                        << Color::RESET;
            }
          }
        }
      });

  if (coverageFlag) {
    std::map<std::string, size_t> byOutcome;
    for (const auto &r : allResults)
      byOutcome[r.scanOutcome]++;
    if (jsonOutput) {
      std::cout << "{\n"
                << "  \"total_files\": " << allResults.size() << ",\n"
                << "  \"by_outcome\": {";
      size_t oi = 0;
      for (const auto &[k, v] : byOutcome) {
        std::cout << "\"" << kestrel::docmedia::json_escape(k) << "\":" << v
                  << (++oi < byOutcome.size() ? "," : "");
      }
      std::cout << "},\n  \"by_type\": {";
      size_t ti = 0;
      for (const auto &[k, v] : stats.perTypeCounts) {
        std::cout << "\"" << kestrel::docmedia::json_escape(k) << "\":" << v
                  << (++ti < stats.perTypeCounts.size() ? "," : "");
      }
      std::cout << "},\n  \"files\": [\n";
      for (size_t i = 0; i < allResults.size(); ++i) {
        const auto &r = allResults[i];
        std::cout << "    {\"file\":\""
                  << kestrel::docmedia::json_escape(r.filePath)
                  << "\",\"true_type\":\""
                  << kestrel::docmedia::json_escape(r.trueType)
                  << "\",\"analyzers\":\""
                  << kestrel::docmedia::json_escape(r.analyzersRun)
                  << "\",\"outcome\":\""
                  << kestrel::docmedia::json_escape(r.scanOutcome)
                  << "\",\"verdict\":\"" << kestrel::verdictToString(r.verdict)
                  << "\",\"errno\":" << r.errNo << ",\"reason\":\""
                  << kestrel::docmedia::json_escape(r.details) << "\"}"
                  << (i + 1 < allResults.size() ? "," : "") << "\n";
      }
      std::cout << "  ]\n}\n";
    } else {
      std::cout << "Kestrel Coverage Report (" << targetPath << ")\n"
                << "Total Files: " << allResults.size() << "\n"
                << "By Outcome:\n";
      for (const auto &[k, v] : byOutcome)
        std::cout << "  " << std::left << std::setw(18) << k << ": " << v
                  << "\n";
      std::cout << "By True Type:\n";
      for (const auto &[k, v] : stats.perTypeCounts)
        std::cout << "  " << std::left << std::setw(18) << k << ": " << v
                  << "\n";
    }
    return 0;
  }

  std::string summaryTxt = kestrel::buildSummaryText(
      targetPath, allResults, stats.totalTimeSeconds, ruleReport);
  if (saveFlag) {
    auto [jp, sp] = kestrel::saveResultsToFolder(
        targetPath, allResults, stats.totalTimeSeconds, ruleReport);
    std::cerr << "[+] Saved results: " << jp << "\n[+] Saved summary: " << sp
              << "\n";
  }

  if (jsonOutput) {
    std::cout << "{\n"
              << "  \"total_scanned\": " << stats.totalFilesScanned << ",\n"
              << "  \"clean\": " << stats.cleanFiles << ",\n"
              << "  \"low_risk\": " << stats.lowRiskFiles << ",\n"
              << "  \"suspicious\": " << stats.suspiciousFiles << ",\n"
              << "  \"malicious\": " << stats.maliciousFiles << ",\n"
              << "  \"partial\": " << stats.partialFiles << ",\n"
              << "  \"skipped\": " << stats.skippedFiles << ",\n"
              << "  \"unreadable\": " << stats.unreadableFiles << ",\n"
              << "  \"unsupported\": " << stats.unsupportedFiles << ",\n"
              << "  \"errors\": " << stats.errorFiles << ",\n"
              << "  \"flagged\": "
              << (stats.maliciousFiles + stats.suspiciousFiles +
                  stats.lowRiskFiles)
              << ",\n"
              << "  \"scan_time_seconds\": " << stats.totalTimeSeconds << ",\n"
              << "  \"detections\": [\n";
    for (size_t i = 0; i < detections.size(); ++i) {
      const auto &d = detections[i];
      std::cout << "    {\n"
                << "      \"file\": \"" << d.filePath << "\",\n"
                << "      \"verdict\": \""
                << kestrel::verdictToString(d.verdict) << "\",\n"
                << "      \"provenance\": \"" << d.provenance << "\",\n"
                << "      \"package\": \"" << d.packageName << "\",\n"
                << "      \"threat\": \"" << d.threatName << "\",\n"
                << "      \"sha256\": \"" << d.sha256 << "\",\n"
                << "      \"details\": \"" << d.details << "\"\n"
                << "    }" << (i + 1 < detections.size() ? "," : "") << "\n";
    }
    std::cout << "  ]\n}\n";
    std::cerr << "\n" << summaryTxt;
    bool hasThreat = (stats.maliciousFiles + stats.suspiciousFiles) > 0;
    return hasThreat ? 2 : 0;
  }

  if (ruleReportFlag) {
    std::cout << "\nYARA Rule Report:\n";
    if (ruleReport.empty()) {
      std::cout << "  (no YARA rule matches)\n";
    } else {
      for (const auto &[rname, info] : ruleReport) {
        std::cout << "  " << rname << " | mode=" << info.mode
                  << " | hits=" << info.count << " | examples=";
        for (size_t i = 0; i < info.examples.size(); ++i) {
          if (i > 0)
            std::cout << ", ";
          std::cout << info.examples[i];
        }
        std::cout << "\n";
      }
    }
  }

  std::cout << Color::DIM
            << "------------------------------------------------------------"
            << Color::RESET << "\n";
  std::cout << Color::BOLD << "Scan Summary:" << Color::RESET << "\n";
  std::cout << "  Total Files Seen    : " << stats.totalFilesScanned << "\n";
  std::cout << "  Clean (SCANNED)     : " << Color::GREEN << stats.cleanFiles
            << Color::RESET << "\n";
  std::cout << "  Low Risk            : " << stats.lowRiskFiles << "\n";
  std::cout << "  Suspicious          : "
            << (stats.suspiciousFiles > 0 ? Color::YELLOW : "")
            << stats.suspiciousFiles << Color::RESET << "\n";
  std::cout << "  Malicious Threats   : "
            << (stats.maliciousFiles > 0 ? Color::RED : "")
            << stats.maliciousFiles << Color::RESET << "\n";
  std::cout << "  Partial             : " << stats.partialFiles << "\n";
  std::cout << "  Skipped             : " << stats.skippedFiles << "\n";
  std::cout << "  Unreadable          : " << stats.unreadableFiles << "\n";
  std::cout << "  Unsupported         : " << stats.unsupportedFiles << "\n";
  std::cout << "  Errors              : " << stats.errorFiles << "\n";
  std::cout << "  Flagged Total       : "
            << (stats.maliciousFiles + stats.suspiciousFiles +
                stats.lowRiskFiles)
            << "\n";
  std::cout << std::fixed << std::setprecision(3);
  std::cout << "  Total Scan Time     : " << stats.totalTimeSeconds
            << " seconds\n";

  if (!detections.empty()) {
    std::cout << "\n"
              << Color::RED << Color::BOLD << "[!] THREATS DETECTED ("
              << detections.size() << "):" << Color::RESET << "\n";
    for (const auto &d : detections) {
      std::cout << "  • " << d.filePath << "\n"
                << "    Verdict: " << kestrel::verdictToString(d.verdict)
                << " [" << d.threatName << "]\n"
                << "    Details: " << d.details << "\n";
    }
    return 2;
  }

  std::cout << "\n"
            << Color::GREEN << "[+] System check complete: No threats detected."
            << Color::RESET << "\n";
  return 0;
}
