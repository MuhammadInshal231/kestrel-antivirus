#include <cstdint>
#include <cstddef>
#include <string>
#include <sstream>

// Fuzzes /proc/<pid>/maps and /proc/net/tcp line parsers
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > 65536) return 0;
    std::string input(reinterpret_cast<const char*>(data), size);
    std::istringstream stream(input);
    std::string line;
    while (std::getline(stream, line)) {
        // Maps line parse
        size_t dash = line.find('-');
        size_t space = line.find(' ');
        if (dash != std::string::npos && space != std::string::npos && dash < space && space + 5 <= line.size()) {
            try {
                (void)std::stoull(line.substr(0, dash), nullptr, 16);
                (void)std::stoull(line.substr(dash + 1, space - dash - 1), nullptr, 16);
            } catch (...) {}
            std::string perms = line.substr(space + 1, 4);
            (void)perms;
        }
        // /proc/net/tcp line parse
        std::istringstream iss(line);
        std::string sl, local_addr, rem_addr, st, tx_rx, tr_tm, retrns, uid, timeout, inode;
        iss >> sl >> local_addr >> rem_addr >> st >> tx_rx >> tr_tm >> retrns >> uid >> timeout >> inode;
        size_t colon = rem_addr.find(':');
        if (colon != std::string::npos) {
            std::string ipHex = rem_addr.substr(0, colon);
            try { (void)std::stoul(ipHex, nullptr, 16); } catch (...) {}
        }
    }
    return 0;
}
