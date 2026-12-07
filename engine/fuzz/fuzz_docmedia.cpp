#include "docmedia/DocMediaAnalyzer.hpp"
#include "docmedia/FormatRouter.hpp"
#include "docmedia/ImageAnalyzer.hpp"
#include "docmedia/PdfAnalyzer.hpp"
#include "docmedia/OfficeAnalyzer.hpp"
#include "docmedia/ArchiveScriptAnalyzer.hpp"
#include <cstdint>
#include <cstddef>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    if (!data || size == 0 || size > 262144) return 0;
    kestrel::StructuralFeatures features;
    uint8_t mode = data[0] % 11;
    const uint8_t* payload = data + 1;
    size_t plen = size - 1;
    std::vector<kestrel::docmedia::DocFinding> findings;
    std::vector<kestrel::docmedia::ExtractedArtifact> artifacts;
    switch (mode) {
        case 0: kestrel::docmedia::ImageAnalyzer::analyze(kestrel::docmedia::DetectedFormat::PNG, payload, plen, nullptr, findings, artifacts); break;
        case 1: kestrel::docmedia::ImageAnalyzer::analyze(kestrel::docmedia::DetectedFormat::JPEG, payload, plen, nullptr, findings, artifacts); break;
        case 2: kestrel::docmedia::ImageAnalyzer::analyze(kestrel::docmedia::DetectedFormat::GIF, payload, plen, nullptr, findings, artifacts); break;
        case 3: kestrel::docmedia::ImageAnalyzer::analyze(kestrel::docmedia::DetectedFormat::WEBP, payload, plen, nullptr, findings, artifacts); break;
        case 4: kestrel::docmedia::PdfAnalyzer::analyze(payload, plen, nullptr, findings, artifacts); break;
        case 5: kestrel::docmedia::OfficeAnalyzer::analyze(kestrel::docmedia::DetectedFormat::OLE2, payload, plen, nullptr, findings, artifacts); break;
        case 6: kestrel::docmedia::OfficeAnalyzer::analyze(kestrel::docmedia::DetectedFormat::OOXML, payload, plen, nullptr, findings, artifacts); break;
        case 7: kestrel::docmedia::ArchiveScriptAnalyzer::analyzeArchive(kestrel::docmedia::DetectedFormat::TAR, payload, plen, 0, nullptr, findings, artifacts, nullptr); break;
        case 8: kestrel::docmedia::OfficeAnalyzer::analyze(kestrel::docmedia::DetectedFormat::RTF, payload, plen, nullptr, findings, artifacts); break;
        case 9: kestrel::docmedia::ImageAnalyzer::analyze(kestrel::docmedia::DetectedFormat::SVG, payload, plen, nullptr, findings, artifacts); break;
        case 10: {
            std::string fn(reinterpret_cast<const char*>(payload), plen);
            kestrel::docmedia::FormatRouter::validateFilename(fn, kestrel::docmedia::DetectedFormat::UNKNOWN, findings);
            kestrel::docmedia::sanitize_for_display(fn);
            break;
        }
    }
    return 0;
}
