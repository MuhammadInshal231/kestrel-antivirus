#include "hardening/SecurityHardening.hpp"
#include <iostream>

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cout << "Usage: kestrel-verify-log <path_to_audit.log>\n";
        return 1;
    }

    std::string logPath = argv[1];
    size_t verifiedCount = 0;
    std::string errorDetail = "";

    bool ok = kestrel::hardening::AuditLog::verifyLog(logPath, verifiedCount, errorDetail);
    if (ok) {
        std::cout << "\033[1;32m[+] Audit Log Verification PASSED: " << verifiedCount 
                  << " records verified with intact cryptographic hash chain.\033[0m\n";
        return 0;
    } else {
        std::cerr << "\033[1;31m[!] Audit Log Verification FAILED: " << errorDetail << "\033[0m\n";
        return 2;
    }
}
