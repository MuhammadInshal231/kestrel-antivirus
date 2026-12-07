#include "ElfAnalyzer.hpp"
#include "StructuralFeatures.hpp"
#include <cstdint>
#include <cstddef>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > 10 * 1024 * 1024) return 0; // 10 MB limit
    kestrel::StructuralFeatures features;
    kestrel::ElfAnalyzer::analyze(data, size, features);
    return 0;
}

#ifndef LIBFUZZER_BUILD
int main() {
    // Standalone runner for fuzz testing
    const unsigned char dummy[] = { 0x7f, 'E', 'L', 'F', 2, 1, 1, 0 };
    kestrel::StructuralFeatures f;
    kestrel::ElfAnalyzer::analyze(dummy, sizeof(dummy), f);
    return 0;
}
#endif
