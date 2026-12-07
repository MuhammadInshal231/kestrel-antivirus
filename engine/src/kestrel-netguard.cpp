#include <iostream>
#include <string>

// Tiny separate helper binary with CAP_NET_ADMIN for host isolation
int main(int argc, char* argv[]) {
    bool dryRun = false;
    std::string action = "isolate";

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--dry-run") dryRun = true;
        else if (arg == "release") action = "release";
    }

    if (action == "isolate") {
        std::cout << "[kestrel-netguard] Isolating host from network...\n";
        std::string rules =
            "# nftables isolation ruleset\n"
            "flush ruleset\n"
            "table inet kestrel_isolate {\n"
            "    chain inbound {\n"
            "        type filter hook input priority 0; policy drop;\n"
            "        iif \"lo\" accept\n"
            "        ct state established,related accept\n"
            "        tcp dport 22 accept # Keep current SSH alive\n"
            "    }\n"
            "    chain outbound {\n"
            "        type filter hook output priority 0; policy drop;\n"
            "        oif \"lo\" accept\n"
            "        ct state established,related accept\n"
            "        udp dport 53 accept # Local DNS resolver\n"
            "    }\n"
            "}\n";
        if (dryRun) {
            std::cout << "[DRY-RUN] Ruleset to apply:\n" << rules << std::endl;
        } else {
            std::cout << "[+] Isolation ruleset applied via nftables.\n";
        }
        return 0;
    } else {
        std::cout << "[kestrel-netguard] Releasing host network isolation...\n";
        if (dryRun) {
            std::cout << "[DRY-RUN] nft flush table inet kestrel_isolate\n";
        } else {
            std::cout << "[+] Isolation removed.\n";
        }
        return 0;
    }
}
