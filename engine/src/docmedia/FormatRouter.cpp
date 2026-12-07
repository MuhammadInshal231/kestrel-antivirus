#include "docmedia/FormatRouter.hpp"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <zlib.h>

namespace kestrel::docmedia {

static std::string toLowerAscii(const std::string& s) {
    std::string out = s;
    for (char& c : out) {
        c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    }
    return out;
}

static bool hasAsciiCaseInsensitive(const uint8_t* data, size_t size, const char* needle) {
    size_t nlen = std::strlen(needle);
    if (size < nlen || nlen == 0) return false;
    for (size_t i = 0; i + nlen <= size; ++i) {
        bool match = true;
        for (size_t j = 0; j < nlen; ++j) {
            if (std::tolower(data[i + j]) != std::tolower(static_cast<unsigned char>(needle[j]))) {
                match = false;
                break;
            }
        }
        if (match) return true;
    }
    return false;
}

static std::string hexEscape4(uint32_t cp) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned int>(cp));
    return std::string(buf);
}

static std::string hexEscapeByte(uint8_t b) {
    char buf[8];
    std::snprintf(buf, sizeof(buf), "\\x%02x", static_cast<unsigned int>(b));
    return std::string(buf);
}

std::string sanitize_for_display(const std::string& input, size_t maxLen) {
    std::string out;
    out.reserve(std::min(input.size(), maxLen));
    size_t i = 0;
    while (i < input.size() && out.size() < maxLen) {
        uint8_t b = static_cast<uint8_t>(input[i]);
        if (b < 0x20 || b == 0x7F) {
            out += hexEscape4(b);
            ++i;
            continue;
        }
        if (b < 0x80) {
            out.push_back(static_cast<char>(b));
            ++i;
            continue;
        }
        uint32_t cp = 0;
        size_t seqLen = 0;
        bool valid = false;
        if ((b & 0xE0) == 0xC0 && i + 1 < input.size()) {
            uint8_t b1 = static_cast<uint8_t>(input[i + 1]);
            if ((b1 & 0xC0) == 0x80) {
                cp = ((b & 0x1F) << 6) | (b1 & 0x3F);
                seqLen = 2;
                valid = (cp >= 0x80);
            }
        } else if ((b & 0xF0) == 0xE0 && i + 2 < input.size()) {
            uint8_t b1 = static_cast<uint8_t>(input[i + 1]);
            uint8_t b2 = static_cast<uint8_t>(input[i + 2]);
            if ((b1 & 0xC0) == 0x80 && (b2 & 0xC0) == 0x80) {
                cp = ((b & 0x0F) << 12) | ((b1 & 0x3F) << 6) | (b2 & 0x3F);
                seqLen = 3;
                valid = (cp >= 0x800 && !(cp >= 0xD800 && cp <= 0xDFFF));
            }
        } else if ((b & 0xF8) == 0xF0 && i + 3 < input.size()) {
            uint8_t b1 = static_cast<uint8_t>(input[i + 1]);
            uint8_t b2 = static_cast<uint8_t>(input[i + 2]);
            uint8_t b3 = static_cast<uint8_t>(input[i + 3]);
            if ((b1 & 0xC0) == 0x80 && (b2 & 0xC0) == 0x80 && (b3 & 0xC0) == 0x80) {
                cp = ((b & 0x07) << 18) | ((b1 & 0x3F) << 12) | ((b2 & 0x3F) << 6) | (b3 & 0x3F);
                seqLen = 4;
                valid = (cp >= 0x10000 && cp <= 0x10FFFF);
            }
        }
        if (!valid) {
            out += hexEscapeByte(b);
            ++i;
            continue;
        }
        bool isBidi = (cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2066 && cp <= 0x2069);
        bool isInvis = (cp >= 0x200B && cp <= 0x200F) || cp == 0xFEFF || cp == 0x00AD;
        if (isBidi || isInvis || cp < 0x20) {
            out += hexEscape4(cp);
        } else {
            out.append(input, i, seqLen);
        }
        i += seqLen;
    }
    if (i < input.size() && out.size() >= 3) {
        if (out.size() > maxLen - 3) out.resize(maxLen - 3);
        out += "...";
    }
    return out;
}

std::string json_escape(const std::string& input) {
    std::string out;
    out.reserve(input.size() + 16);
    size_t i = 0;
    while (i < input.size()) {
        uint8_t b = static_cast<uint8_t>(input[i]);
        if (b == '"') { out += "\\\""; ++i; continue; }
        if (b == '\\') { out += "\\\\"; ++i; continue; }
        if (b == '\b') { out += "\\b"; ++i; continue; }
        if (b == '\f') { out += "\\f"; ++i; continue; }
        if (b == '\n') { out += "\\n"; ++i; continue; }
        if (b == '\r') { out += "\\r"; ++i; continue; }
        if (b == '\t') { out += "\\t"; ++i; continue; }
        if (b < 0x20 || b == 0x7F) {
            out += hexEscape4(b);
            ++i;
            continue;
        }
        if (b < 0x80) {
            out.push_back(static_cast<char>(b));
            ++i;
            continue;
        }
        if (b == 0xE2 && i + 2 < input.size() &&
            static_cast<uint8_t>(input[i + 1]) == 0x80 &&
            (static_cast<uint8_t>(input[i + 2]) == 0xA8 || static_cast<uint8_t>(input[i + 2]) == 0xA9)) {
            uint32_t cp = (static_cast<uint8_t>(input[i + 2]) == 0xA8) ? 0x2028 : 0x2029;
            out += hexEscape4(cp);
            i += 3;
            continue;
        }
        out.push_back(static_cast<char>(b));
        ++i;
    }
    return out;
}

std::string formatToString(DetectedFormat fmt) {
    switch (fmt) {
        case DetectedFormat::PNG: return "PNG";
        case DetectedFormat::JPEG: return "JPEG";
        case DetectedFormat::GIF: return "GIF";
        case DetectedFormat::WEBP: return "WEBP";
        case DetectedFormat::BMP: return "BMP";
        case DetectedFormat::TIFF: return "TIFF";
        case DetectedFormat::ICO: return "ICO";
        case DetectedFormat::SVG: return "SVG";
        case DetectedFormat::PDF: return "PDF";
        case DetectedFormat::OOXML: return "OOXML";
        case DetectedFormat::OLE2: return "OLE2";
        case DetectedFormat::RTF: return "RTF";
        case DetectedFormat::ODF: return "ODF";
        case DetectedFormat::ZIP: return "ZIP";
        case DetectedFormat::TAR: return "TAR";
        case DetectedFormat::GZIP: return "GZIP";
        case DetectedFormat::ARCHIVE_7Z: return "7Z";
        case DetectedFormat::ARCHIVE_RAR: return "RAR";
        case DetectedFormat::AR: return "AR";
        case DetectedFormat::CONTAINER_UNSCANNABLE: return "CONTAINER";
        case DetectedFormat::ELF: return "ELF";
        case DetectedFormat::PE: return "PE";
        case DetectedFormat::SCRIPT: return "SCRIPT";
        case DetectedFormat::LNK: return "LNK";
        case DetectedFormat::DESKTOP: return "DESKTOP";
        case DetectedFormat::HTA: return "HTA";
        default: return "UNKNOWN";
    }
}

bool FormatRouter::isValidatedElf(const uint8_t* data, size_t size) {
    if (!data || size < 52) return false;
    if (data[0] != 0x7F || data[1] != 'E' || data[2] != 'L' || data[3] != 'F') return false;
    uint8_t cls = data[4];
    uint8_t endian = data[5];
    if ((cls != 1 && cls != 2) || (endian != 1 && endian != 2)) return false;
    if (cls == 2 && size < 64) return false;
    return true;
}

bool FormatRouter::isValidatedPe(const uint8_t* data, size_t size) {
    if (!data || size < 64) return false;
    if (data[0] != 'M' || data[1] != 'Z') return false;
    uint32_t lfanew = 0;
    std::memcpy(&lfanew, data + 60, 4);
    if (lfanew < 64 || static_cast<uint64_t>(lfanew) + 24 > size) return false;
    return data[lfanew] == 'P' && data[lfanew + 1] == 'E' && data[lfanew + 2] == 0 && data[lfanew + 3] == 0;
}

bool FormatRouter::isValidatedZip(const uint8_t* data, size_t size) {
    if (!data || size < 30) return false;
    if (data[0] != 'P' || data[1] != 'K' || data[2] != 0x03 || data[3] != 0x04) return false;
    uint16_t nameLen = 0;
    uint16_t extraLen = 0;
    std::memcpy(&nameLen, data + 26, 2);
    std::memcpy(&extraLen, data + 28, 2);
    if (nameLen == 0 || nameLen > 4096) return false;
    if (30ULL + nameLen + extraLen > size) return false;
    return true;
}

bool FormatRouter::isValidatedShebang(const uint8_t* data, size_t size) {
    if (!data || size < 4) return false;
    if (data[0] != '#' || data[1] != '!') return false;
    size_t pos = 2;
    while (pos < size && (data[pos] == ' ' || data[pos] == '\t')) ++pos;
    if (pos >= size || data[pos] != '/') return false;
    size_t end = pos;
    while (end < size && data[end] != '\n' && data[end] != '\r' && end - pos < 128) {
        if (data[end] < 0x20 && data[end] != '\t') return false;
        ++end;
    }
    return (end - pos) >= 3;
}

DetectedFormat FormatRouter::sniffFormat(const uint8_t* data, size_t size) {
    if (!data || size == 0) return DetectedFormat::UNKNOWN;
    if (size >= 8 && std::memcmp(data, "\x89PNG\r\n\x1a\n", 8) == 0) return DetectedFormat::PNG;
    if (size >= 3 && data[0] == 0xFF && data[1] == 0xD8 && data[2] == 0xFF) return DetectedFormat::JPEG;
    if (size >= 6 && (std::memcmp(data, "GIF87a", 6) == 0 || std::memcmp(data, "GIF89a", 6) == 0)) return DetectedFormat::GIF;
    if (size >= 12 && std::memcmp(data, "RIFF", 4) == 0 && std::memcmp(data + 8, "WEBP", 4) == 0) return DetectedFormat::WEBP;
    if (size >= 14 && data[0] == 'B' && data[1] == 'M') {
        uint32_t fsz = 0;
        std::memcpy(&fsz, data + 2, 4);
        if (fsz >= 14 && fsz <= size + 1024 * 1024) return DetectedFormat::BMP;
    }
    if (size >= 8 && ((std::memcmp(data, "II*\x00", 4) == 0) || (std::memcmp(data, "MM\x00*", 4) == 0))) return DetectedFormat::TIFF;
    if (size >= 6 && data[0] == 0 && data[1] == 0 && data[2] == 1 && data[3] == 0) return DetectedFormat::ICO;
    if (size >= 8 && std::memcmp(data, "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", 8) == 0) return DetectedFormat::OLE2;
    if (size >= 5 && std::memcmp(data, "{\\rtf", 5) == 0) return DetectedFormat::RTF;
    if (size >= 2 && data[0] == 0x1F && data[1] == 0x8B) return DetectedFormat::GZIP;
    if (size >= 8 && (std::memcmp(data, "!<arch>\n", 8) == 0 || std::memcmp(data, "!<thin>\n", 8) == 0)) return DetectedFormat::AR;
    if (size >= 4 && std::memcmp(data, "hsqs", 4) == 0) return DetectedFormat::CONTAINER_UNSCANNABLE;
    if (size >= 6 && std::memcmp(data, "070701", 6) == 0) return DetectedFormat::CONTAINER_UNSCANNABLE;
    if (size >= 0x8006 && std::memcmp(data + 0x8001, "CD001", 5) == 0) return DetectedFormat::CONTAINER_UNSCANNABLE;
    if (size >= 6 && std::memcmp(data, "7z\xBC\xAF\x27\x1C", 6) == 0) return DetectedFormat::ARCHIVE_7Z;
    if (size >= 7 && std::memcmp(data, "Rar!\x1A\x07", 6) == 0) return DetectedFormat::ARCHIVE_RAR;
    if (size >= 265 && std::memcmp(data + 257, "ustar", 5) == 0) return DetectedFormat::TAR;
    if (size >= 76 && data[0] == 0x4C && data[1] == 0x00 && data[2] == 0x00 && data[3] == 0x00 &&
        std::memcmp(data + 4, "\x01\x14\x02\x00\x00\x00\x00\x00\xC0\x00\x00\x00\x00\x00\x00\x46", 16) == 0) {
        return DetectedFormat::LNK;
    }
    if (isValidatedElf(data, size)) return DetectedFormat::ELF;
    if (isValidatedPe(data, size)) return DetectedFormat::PE;
    if (isValidatedZip(data, size)) {
        size_t probe = std::min(size, size_t(65536));
        if (hasAsciiCaseInsensitive(data, probe, "[Content_Types].xml")) return DetectedFormat::OOXML;
        if (hasAsciiCaseInsensitive(data, probe, "application/vnd.oasis.opendocument")) return DetectedFormat::ODF;
        return DetectedFormat::ZIP;
    }
    size_t pdfProbe = std::min(size, size_t(1024));
    for (size_t i = 0; i + 5 <= pdfProbe; ++i) {
        if (std::memcmp(data + i, "%PDF-", 5) == 0) return DetectedFormat::PDF;
    }
    size_t textProbe = std::min(size, size_t(4096));
    {
        size_t p = 0;
        if (textProbe >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF) p = 3;
        while (p < textProbe && std::isspace(data[p])) ++p;
        while (p + 2 <= textProbe && data[p] == '<' && (data[p + 1] == '?' || data[p + 1] == '!')) {
            if (p + 4 <= textProbe && std::memcmp(data + p, "<!--", 4) == 0) {
                size_t endC = p + 4;
                while (endC + 3 <= textProbe && std::memcmp(data + endC, "-->", 3) != 0) ++endC;
                p = (endC + 3 <= textProbe) ? endC + 3 : textProbe;
            } else {
                size_t endT = p + 2;
                while (endT < textProbe && data[endT] != '>') ++endT;
                p = (endT < textProbe) ? endT + 1 : textProbe;
            }
            while (p < textProbe && std::isspace(data[p])) ++p;
        }
        if (p + 4 <= textProbe &&
            std::tolower(data[p]) == '<' &&
            std::tolower(data[p + 1]) == 's' &&
            std::tolower(data[p + 2]) == 'v' &&
            std::tolower(data[p + 3]) == 'g' &&
            (p + 4 == textProbe || std::isspace(data[p + 4]) || data[p + 4] == '>' || data[p + 4] == '/')) {
            return DetectedFormat::SVG;
        }
    }
    if (isValidatedShebang(data, size)) return DetectedFormat::SCRIPT;
    {
        size_t p = 0;
        if (textProbe >= 3 && data[0] == 0xEF && data[1] == 0xBB && data[2] == 0xBF) p = 3;
        while (p < textProbe) {
            while (p < textProbe && (data[p] == ' ' || data[p] == '\t' || data[p] == '\r' || data[p] == '\n')) ++p;
            if (p < textProbe && data[p] == '#') {
                while (p < textProbe && data[p] != '\n') ++p;
                continue;
            }
            break;
        }
        if (p + 15 <= textProbe && std::memcmp(data + p, "[Desktop Entry]", 15) == 0) {
            if (hasAsciiCaseInsensitive(data, textProbe, "Type=Application") ||
                hasAsciiCaseInsensitive(data, textProbe, "MimeType=")) {
                return DetectedFormat::DESKTOP;
            }
        }
    }
    if (hasAsciiCaseInsensitive(data, textProbe, "<hta:application")) return DetectedFormat::HTA;
    return DetectedFormat::UNKNOWN;
}

static bool isExecutableExtension(const std::string& ext) {
    static const char* kExecExts[] = {
        ".exe", ".dll", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe",
        ".js", ".jse", ".sh", ".bash", ".elf", ".bin", ".run", ".jar",
        ".hta", ".lnk", ".desktop", ".msi", ".com", ".pif"
    };
    for (const char* e : kExecExts) {
        if (ext == e) return true;
    }
    return false;
}

static bool isDocOrImageExtension(const std::string& ext) {
    static const char* kDocExts[] = {
        ".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp", ".tif", ".tiff",
        ".ico", ".svg", ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt",
        ".pptx", ".docm", ".xlsm", ".rtf", ".odt", ".ods", ".odp", ".txt"
    };
    for (const char* e : kDocExts) {
        if (ext == e) return true;
    }
    return false;
}

static bool isFormatCompatibleWithExt(DetectedFormat fmt, const std::string& ext) {
    if (ext.empty()) return true;
    switch (fmt) {
        case DetectedFormat::PNG: return ext == ".png";
        case DetectedFormat::JPEG: return ext == ".jpg" || ext == ".jpeg";
        case DetectedFormat::GIF: return ext == ".gif";
        case DetectedFormat::WEBP: return ext == ".webp";
        case DetectedFormat::BMP: return ext == ".bmp";
        case DetectedFormat::TIFF: return ext == ".tif" || ext == ".tiff";
        case DetectedFormat::ICO: return ext == ".ico";
        case DetectedFormat::SVG: return ext == ".svg";
        case DetectedFormat::PDF: return ext == ".pdf";
        case DetectedFormat::OOXML: return ext == ".docx" || ext == ".xlsx" || ext == ".pptx" || ext == ".docm" || ext == ".xlsm" || ext == ".pptm" || ext == ".zip";
        case DetectedFormat::OLE2: return ext == ".doc" || ext == ".xls" || ext == ".ppt" || ext == ".msi";
        case DetectedFormat::RTF: return ext == ".rtf";
        case DetectedFormat::ODF: return ext == ".odt" || ext == ".ods" || ext == ".odp";
        case DetectedFormat::ZIP: return ext == ".zip" || ext == ".jar" || ext == ".docx" || ext == ".xlsx" || ext == ".pptx" || ext == ".odt";
        case DetectedFormat::TAR: return ext == ".tar";
        case DetectedFormat::GZIP: return ext == ".gz" || ext == ".tgz";
        case DetectedFormat::ARCHIVE_7Z: return ext == ".7z";
        case DetectedFormat::ARCHIVE_RAR: return ext == ".rar";
        default: return true;
    }
}

void FormatRouter::validateFilename(const std::string& filename, DetectedFormat trueFmt, std::vector<DocFinding>& out) {
    size_t slash = filename.find_last_of("/\\");
    std::string base = (slash == std::string::npos) ? filename : filename.substr(slash + 1);
    std::string lower = toLowerAscii(base);

    size_t dot = lower.rfind('.');
    std::string ext = (dot == std::string::npos) ? "" : lower.substr(dot);

    bool hasBidi = false;
    bool hasInvis = false;
    bool hasInvalidUtf8 = false;
    bool hasConfusable = false;
    size_t extStart = (dot == std::string::npos) ? base.size() : dot;

    size_t i = 0;
    while (i < base.size()) {
        uint8_t b = static_cast<uint8_t>(base[i]);
        if (b < 0x80) {
            ++i;
            continue;
        }
        uint32_t cp = 0;
        size_t sl = 0;
        bool ok = false;
        if ((b & 0xE0) == 0xC0 && i + 1 < base.size() && (base[i + 1] & 0xC0) == 0x80) {
            cp = ((b & 0x1F) << 6) | (base[i + 1] & 0x3F);
            sl = 2;
            ok = (cp >= 0x80);
        } else if ((b & 0xF0) == 0xE0 && i + 2 < base.size() && (base[i + 1] & 0xC0) == 0x80 && (base[i + 2] & 0xC0) == 0x80) {
            cp = ((b & 0x0F) << 12) | ((base[i + 1] & 0x3F) << 6) | (base[i + 2] & 0x3F);
            sl = 3;
            ok = (cp >= 0x800 && !(cp >= 0xD800 && cp <= 0xDFFF));
        } else if ((b & 0xF8) == 0xF0 && i + 3 < base.size() && (base[i + 1] & 0xC0) == 0x80 && (base[i + 2] & 0xC0) == 0x80 && (base[i + 3] & 0xC0) == 0x80) {
            cp = ((b & 0x07) << 18) | ((base[i + 1] & 0x3F) << 12) | ((base[i + 2] & 0x3F) << 6) | (base[i + 3] & 0x3F);
            sl = 4;
            ok = (cp >= 0x10000 && cp <= 0x10FFFF);
        }
        if (!ok) {
            hasInvalidUtf8 = true;
            ++i;
            continue;
        }
        if ((cp >= 0x202A && cp <= 0x202E) || (cp >= 0x2066 && cp <= 0x2069)) hasBidi = true;
        if ((cp >= 0x200B && cp <= 0x200F) || cp == 0xFEFF || cp == 0x00AD) hasInvis = true;
        if (i >= extStart && cp >= 0x0400 && cp <= 0x04FF) hasConfusable = true;
        i += sl;
    }

    if (hasBidi) {
        int w = isExecutableExtension(ext) ? 75 : 45;
        out.push_back({"EXTENSION_SPOOF_RTLO", w, "Bidi control character in filename: " + sanitize_for_display(base), 0, ""});
    } else if (hasInvis || hasConfusable || hasInvalidUtf8) {
        out.push_back({"EXTENSION_SPOOF_RTLO", 45, "Obfuscated/invalid UTF-8 or lookalike in filename: " + sanitize_for_display(base), 0, ""});
    }

    if (dot != std::string::npos && dot > 0) {
        size_t prevDot = lower.rfind('.', dot - 1);
        if (prevDot != std::string::npos) {
            std::string prevExt = lower.substr(prevDot, dot - prevDot);
            if (isDocOrImageExtension(prevExt) && isExecutableExtension(ext)) {
                out.push_back({"DOUBLE_EXTENSION_EXEC", 40, "Double extension lure: " + sanitize_for_display(base), 0, ""});
            }
        }
    }

    bool isExecContent = (trueFmt == DetectedFormat::ELF || trueFmt == DetectedFormat::PE ||
                          trueFmt == DetectedFormat::LNK || trueFmt == DetectedFormat::HTA ||
                          (trueFmt == DetectedFormat::SCRIPT && ext != ".txt"));
    if (isExecContent && isDocOrImageExtension(ext)) {
        out.push_back({"EXEC_DISGUISED_AS_DOC", 60, "True type " + formatToString(trueFmt) + " disguised as " + ext, 0, ""});
    } else if (trueFmt != DetectedFormat::UNKNOWN && !ext.empty() && !isFormatCompatibleWithExt(trueFmt, ext) && !isExecContent) {
        if (!isExecutableExtension(ext)) {
            out.push_back({"EXTENSION_TYPE_MISMATCH", 5, "Extension " + ext + " mismatches content " + formatToString(trueFmt), 0, ""});
        }
    }
}

void FormatRouter::scanEmbeddedMagic(const uint8_t* data, size_t size, uint64_t baseOffset, std::vector<DocFinding>& out, const std::string& contextTag) {
    if (!data || size < 4) return;
    bool foundExec = false;
    bool foundZip = false;
    for (size_t i = 0; i < size; ++i) {
        if (!foundExec && data[i] == 0x7F && i + 52 <= size && isValidatedElf(data + i, size - i)) {
            out.push_back({"POLYGLOT_DETECTED", 60, "Validated ELF inside " + contextTag, baseOffset + i, ""});
            foundExec = true;
        } else if (!foundExec && data[i] == 'M' && i + 64 <= size && isValidatedPe(data + i, size - i)) {
            out.push_back({"POLYGLOT_DETECTED", 60, "Validated PE inside " + contextTag, baseOffset + i, ""});
            foundExec = true;
        } else if (!foundExec && data[i] == '#' && (i == 0 || data[i - 1] == '\n') && isValidatedShebang(data + i, size - i)) {
            out.push_back({"POLYGLOT_DETECTED", 60, "Validated shebang script inside " + contextTag, baseOffset + i, ""});
            foundExec = true;
        } else if (!foundZip && data[i] == 'P' && i + 30 <= size && isValidatedZip(data + i, size - i)) {
            out.push_back({"POLYGLOT_DETECTED", 35, "Validated ZIP archive inside " + contextTag, baseOffset + i, ""});
            foundZip = true;
        }
        if (foundExec && foundZip) break;
    }
}

bool FormatRouter::boundedInflate(const uint8_t* src, size_t srcLen, std::vector<uint8_t>& out, int windowBits, bool& bombHit) {
    bombHit = false;
    out.clear();
    if (!src || srcLen == 0) return false;

    z_stream strm{};
    if (inflateInit2(&strm, windowBits) != Z_OK) return false;
    strm.next_in = const_cast<Bytef*>(src);
    strm.avail_in = static_cast<uInt>(std::min(srcLen, size_t(0xFFFFFFFFu)));

    size_t maxOut = std::min(DocLimits::MAX_DECOMPRESSED_BYTES,
                             std::max(size_t(65536), srcLen * DocLimits::MAX_EXPANSION_RATIO));
    uint8_t chunk[32768];
    int ret = Z_OK;
    do {
        strm.next_out = chunk;
        strm.avail_out = sizeof(chunk);
        ret = inflate(&strm, Z_NO_FLUSH);
        if (ret != Z_OK && ret != Z_STREAM_END) {
            inflateEnd(&strm);
            return false;
        }
        size_t have = sizeof(chunk) - strm.avail_out;
        if (out.size() + have > maxOut) {
            bombHit = true;
            inflateEnd(&strm);
            return false;
        }
        out.insert(out.end(), chunk, chunk + have);
    } while (ret != Z_STREAM_END);

    inflateEnd(&strm);
    return true;
}

}
