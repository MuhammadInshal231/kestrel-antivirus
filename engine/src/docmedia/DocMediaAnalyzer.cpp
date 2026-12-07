#include "docmedia/DocMediaAnalyzer.hpp"
#include "docmedia/FormatRouter.hpp"
#include "docmedia/ImageAnalyzer.hpp"
#include "docmedia/PdfAnalyzer.hpp"
#include "docmedia/OfficeAnalyzer.hpp"
#include "docmedia/ArchiveScriptAnalyzer.hpp"

namespace kestrel::docmedia {

void DocMediaAnalyzer::analyze(const std::string& filename,
                               const uint8_t* data,
                               size_t size,
                               YaraEngine* yara,
                               StructuralFeatures& features,
                               int depth,
                               const std::string& innerPrefix) {
    if (!data || size == 0) return;

    if (depth > 0 && yara && yara->isAvailable()) {
        yara->scanBuffer(data, size, features.yaraMatches);
    }

    DetectedFormat fmt = FormatRouter::sniffFormat(data, size);
    if (depth == 0) {
        features.detectedFormat = formatToString(fmt);
    }

    std::vector<DocFinding> localFindings;
    std::vector<ExtractedArtifact> localArtifacts;

    FormatRouter::validateFilename(filename, fmt, localFindings);

    switch (fmt) {
        case DetectedFormat::PNG:
        case DetectedFormat::JPEG:
        case DetectedFormat::GIF:
        case DetectedFormat::WEBP:
        case DetectedFormat::BMP:
        case DetectedFormat::TIFF:
        case DetectedFormat::ICO:
        case DetectedFormat::SVG:
            ImageAnalyzer::analyze(fmt, data, size, yara, localFindings, localArtifacts);
            break;
        case DetectedFormat::PDF:
            PdfAnalyzer::analyze(data, size, yara, localFindings, localArtifacts);
            break;
        case DetectedFormat::OOXML:
        case DetectedFormat::OLE2:
        case DetectedFormat::RTF:
        case DetectedFormat::ODF:
            OfficeAnalyzer::analyze(fmt, data, size, yara, localFindings, localArtifacts);
            break;
        case DetectedFormat::ZIP:
        case DetectedFormat::TAR:
        case DetectedFormat::GZIP:
        case DetectedFormat::ARCHIVE_7Z:
        case DetectedFormat::ARCHIVE_RAR:
            ArchiveScriptAnalyzer::analyzeArchive(
                fmt,
                data,
                size,
                depth,
                yara,
                localFindings,
                localArtifacts,
                [&](const std::string& innerName, const uint8_t* buf, size_t len, int nextDepth) {
                    std::string nextPrefix = innerPrefix.empty() ? innerName : (innerPrefix + "/" + innerName);
                    analyze(innerName, buf, len, yara, features, nextDepth, nextPrefix);
                });
            break;
        case DetectedFormat::LNK:
        case DetectedFormat::DESKTOP:
        case DetectedFormat::HTA:
        case DetectedFormat::SCRIPT:
            ArchiveScriptAnalyzer::analyzeScriptOrLure(fmt, filename, data, size, localFindings);
            break;
        case DetectedFormat::AR: {
            size_t pos = 8;
            size_t cnt = 0;
            while (pos + 60 <= size && cnt < DocLimits::MAX_ARCHIVE_ENTRIES) {
                if (data[pos + 58] != '`' || data[pos + 59] != '\n') break;
                std::string szStr(reinterpret_cast<const char*>(data + pos + 48), 10);
                size_t msz = static_cast<size_t>(std::strtoull(szStr.c_str(), nullptr, 10));
                pos += 60;
                if (pos + msz > size) break;
                if (yara && yara->isAvailable() && msz > 0) {
                    yara->scanBuffer(data + pos, msz, features.yaraMatches);
                }
                pos += msz + (msz & 1);
                cnt++;
            }
            break;
        }
        case DetectedFormat::CONTAINER_UNSCANNABLE:
            localFindings.push_back({"ARCHIVE_ENCRYPTED_UNSCANNABLE", 5, "Unscanned: container/disk image", 0, ""});
            break;
        case DetectedFormat::UNKNOWN:
            if (depth == 0) {
                features.formatUnknownLimited = true;
            }
            break;
        default:
            break;
    }

    for (auto& f : localFindings) {
        if (!innerPrefix.empty()) {
            f.innerPath = sanitize_for_display(innerPrefix);
            f.evidence = "[" + f.innerPath + "] " + f.evidence;
        }
        features.docFindings.push_back(std::move(f));
    }
    for (auto& a : localArtifacts) {
        features.extractedArtifacts.push_back(std::move(a));
    }
}

}
