#include "PeAnalyzer.hpp"
#include "StructuralFeatures.hpp"
#include <cstdint>
#include <cstddef>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size > 10 * 1024 * 1024) return 0;
    kestrel::StructuralFeatures features;
    kestrel::PeAnalyzer::analyze(data, size, features);
    return 0;
}

#ifndef LIBFUZZER_BUILD
int main() {
    const unsigned char dummy[] = { 'M', 'Z', 0x90, 0, 3, 0, 0, 0, 4, 0, 0, 0, 0xFF, 0xFF };
    kestrel::StructuralFeatures f;
    kestrel::PeAnalyzer::analyze(dummy, sizeof(dummy), f);
    return 0;
}
#endif
