#include <cstdint>
#include <cstddef>
#include <cstring>

// Fuzzes KVA2 vault header parser
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    // KVA2 header: 4B magic + 12B IV + 16B tag + 2B wlen + wrappedKey + cipher
    if (size < 34) return 0;
    if (std::memcmp(data, "KVA2", 4) != 0) return 0;
    uint16_t wlen = 0;
    std::memcpy(&wlen, data + 32, sizeof(wlen));
    if (34ULL + wlen > size) return 0;
    size_t cipherLen = size - (34 + wlen);
    (void)cipherLen;
    return 0;
}
