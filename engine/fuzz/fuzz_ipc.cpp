#include <cstdint>
#include <cstddef>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > 65536) return 0;
    std::string msg(reinterpret_cast<const char*>(data), size);

    // Mock IPC message parsing bounds check
    size_t cmdPos = msg.find("\"command\":\"");
    if (cmdPos != std::string::npos) {
        size_t end = msg.find("\"", cmdPos + 11);
        if (end != std::string::npos) {
            std::string cmd = msg.substr(cmdPos + 11, end - (cmdPos + 11));
            // validate allowlist: scan, status, quarantine, restore, delete, ping
            if (cmd == "scan" || cmd == "status" || cmd == "ping") {
                return 0;
            }
        }
    }
    return 0;
}

#ifndef LIBFUZZER_BUILD
int main() {
    const char msg[] = "{\"command\":\"scan\",\"target\":\"/tmp\"}";
    LLVMFuzzerTestOneInput(reinterpret_cast<const uint8_t*>(msg), sizeof(msg) - 1);
    return 0;
}
#endif
