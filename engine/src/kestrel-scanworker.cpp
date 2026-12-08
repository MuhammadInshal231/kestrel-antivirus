#include "ScanEngine.hpp"
#include "hardening/SecurityHardening.hpp"
#include <iostream>
#include <fstream>
#include <vector>
#include <unistd.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>

// Sandboxed Worker Process:
// 1. Drops capabilities
// 2. Applies PR_SET_NO_NEW_PRIVS
// 3. Limits memory and CPU execution
// 4. Installs strict seccomp-bpf allowlist blocking socket() and execve()
// 5. Receives file path or descriptor, parses hostile binary, and emits JSON

void dropPrivilegesAndSandbox() {
#ifdef KESTREL_TEST_BUILD
    const char* noRlimit = std::getenv("KESTREL_SANITIZER_NO_RLIMIT_AS");
    if (!noRlimit || std::string(noRlimit) != "1") {
#endif
    // 1. Set strict memory limit (512MB max)
    struct rlimit rl;
    rl.rlim_cur = 512 * 1024 * 1024;
    rl.rlim_max = 512 * 1024 * 1024;
    setrlimit(RLIMIT_AS, &rl);
#ifdef KESTREL_TEST_BUILD
    }
#endif

    // 2. Set CPU time limit per job (5 seconds)
    struct rlimit cpu_rl;
    cpu_rl.rlim_cur = 5;
    cpu_rl.rlim_max = 5;
    setrlimit(RLIMIT_CPU, &cpu_rl);

    // 3. Disallow gaining any new privileges
    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0);

    // 4. Disable core dumps
    prctl(PR_SET_DUMPABLE, 0);

    // 5. Apply seccomp-bpf allowlist (blocks socket & execve with SIGSYS)
    kestrel::hardening::SandboxWorker::applySeccompFilter();
}

int main(int argc, char* argv[]) {
    dropPrivilegesAndSandbox();

    if (argc < 2) {
        std::cerr << "Usage: kestrel-scanworker <file_to_scan> [db_path] [rules_dir]\n"
                  << "       kestrel-scanworker --test-socket\n"
                  << "       kestrel-scanworker --test-exec\n";
        return 1;
    }

    std::string arg1 = argv[1];

    // Verification flags for Part 0 test
    if (arg1 == "--test-socket") {
        // Attempt socket creation -> kernel should kill via seccomp filter
        int s = ::socket(AF_INET, SOCK_STREAM, 0);
        std::cout << "SOCKET_SURVIVED:" << s << "\n";
        return 0;
    }
    if (arg1 == "--test-exec") {
        // Attempt execve -> kernel should kill via seccomp filter
        char* args[] = { (char*)"/bin/true", nullptr };
        ::execve("/bin/true", args, nullptr);
        std::cout << "EXEC_SURVIVED\n";
        return 0;
    }

    std::string filePath = arg1;
    std::string dbPath = (argc >= 3) ? argv[2] : "";
    std::string rulesDir = (argc >= 4) ? argv[3] : "";

    if (dbPath.empty()) {
        for (const std::string p : {"rules/signatures.db", "../rules/signatures.db", "/etc/kestrel/signatures.db"}) {
            if (std::filesystem::exists(p)) { dbPath = p; break; }
        }
    }
    if (rulesDir.empty()) {
        for (const std::string r : {"rules/yara", "../rules/yara", "/etc/kestrel/rules/yara"}) {
            if (std::filesystem::exists(r)) { rulesDir = r; break; }
        }
    }

    kestrel::ScanEngine engine;
    engine.initialize(dbPath, rulesDir);

    kestrel::ScanResult res = engine.scanFile(filePath);

    auto escJson = [](const std::string& in) -> std::string {
        return kestrel::docmedia::json_escape(in);
    };

    std::cout << "{\n"
              << "  \"file\": \"" << escJson(res.filePath) << "\",\n"
              << "  \"verdict\": \"" << kestrel::verdictToString(res.verdict) << "\",\n"
              << "  \"provenance\": \"" << escJson(res.provenance) << "\",\n"
              << "  \"package\": \"" << escJson(res.packageName) << "\",\n"
              << "  \"score\": " << res.score << ",\n"
              << "  \"threat\": \"" << escJson(res.threatName) << "\",\n"
              << "  \"sha256\": \"" << res.sha256 << "\",\n"
              << "  \"details\": \"" << escJson(res.details) << "\",\n"
              << "  \"yara_matches\": [";
    for (size_t i = 0; i < res.features.yaraMatches.size(); ++i) {
        const auto& ym = res.features.yaraMatches[i];
        std::string w = ym.metadata.count("kestrel_weight") ? ym.metadata.at("kestrel_weight") : "100";
        std::string c = ym.metadata.count("confidence") ? ym.metadata.at("confidence") : "high";
        std::string t = ym.metadata.count("attack_technique") ? ym.metadata.at("attack_technique") : "";
        std::string du = ym.metadata.count("dual_use") ? ym.metadata.at("dual_use") : "false";
        std::cout << "{\"rule\":\"" << escJson(ym.ruleName) << "\",\"weight\":" << w
                  << ",\"confidence\":\"" << escJson(c) << "\",\"attack_technique\":\"" << escJson(t)
                  << "\",\"dual_use\":" << (du == "true" ? "true" : "false") << "}"
                  << (i + 1 < res.features.yaraMatches.size() ? "," : "");
    }
    std::cout << "],\n"
              << "  \"duration_ms\": " << res.scanDurationMs << "\n"
              << "}\n" << std::flush;

    return (res.verdict == kestrel::ThreatVerdict::MALICIOUS) ? 2 : 0;
}
