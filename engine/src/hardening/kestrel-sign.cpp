#include "hardening/SecurityHardening.hpp"
#include <iostream>

int main(int argc, char* argv[]) {
    if (argc < 2) {
        std::cout << "Usage:\n"
                  << "  kestrel-sign gen-keys <priv.pem> <pub.pem>\n"
                  << "  kestrel-sign sign <target_file> <priv.pem> <sig_out>\n"
                  << "  kestrel-sign verify <target_file> <pub.pem> <sig_in>\n"
                  << "  kestrel-sign sign-manifest <dir> <priv.pem> <manifest_out>\n"
                  << "  kestrel-sign verify-manifest <dir> <pub.pem> <manifest_in>\n";
        return 1;
    }

    std::string cmd = argv[1];
    if (cmd == "gen-keys" && argc == 4) {
        bool ok = kestrel::hardening::TamperEvidence::generateKeyPair(argv[2], argv[3]);
        std::cout << (ok ? "[+] Generated Ed25519 keypair successfully.\n" : "[-] Failed to generate keypair.\n");
        return ok ? 0 : 1;
    } else if (cmd == "sign" && argc == 5) {
        bool ok = kestrel::hardening::TamperEvidence::signFile(argv[2], argv[3], argv[4]);
        std::cout << (ok ? "[+] Signed successfully.\n" : "[-] Failed to sign file.\n");
        return ok ? 0 : 1;
    } else if (cmd == "verify" && argc == 5) {
        bool ok = kestrel::hardening::TamperEvidence::verifyFile(argv[2], argv[3], argv[4]);
        std::cout << (ok ? "[+] Signature VALID.\n" : "[-] Signature INVALID / Tampered!\n");
        return ok ? 0 : 1;
    } else if (cmd == "sign-manifest" && argc == 5) {
        bool ok = kestrel::hardening::TamperEvidence::createSignedManifest(argv[2], argv[3], argv[4]);
        std::cout << (ok ? "[+] Signed manifest created.\n" : "[-] Failed to create manifest.\n");
        return ok ? 0 : 1;
    } else if (cmd == "verify-manifest" && argc == 5) {
        bool ok = kestrel::hardening::TamperEvidence::verifySignedManifest(argv[2], argv[3], argv[4]);
        std::cout << (ok ? "[+] Manifest integrity VALID.\n" : "[-] Manifest integrity INVALID / Tampered!\n");
        return ok ? 0 : 1;
    }

    return 1;
}
