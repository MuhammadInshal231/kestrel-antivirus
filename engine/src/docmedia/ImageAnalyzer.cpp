#include "docmedia/ImageAnalyzer.hpp"
#include "docmedia/FormatRouter.hpp"
#include "HashUtil.hpp"
#include "FuzzyHash.hpp"
#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstring>
#include <zlib.h>

namespace kestrel::docmedia {

static uint16_t readBE16(const uint8_t* p) {
    return static_cast<uint16_t>((p[0] << 8) | p[1]);
}

static uint32_t readBE32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

static uint16_t readLE16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}

static uint32_t readLE32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

static std::string lowerCopy(const std::string& s) {
    std::string r = s;
    for (char& c : r) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return r;
}

static bool containsCi(const std::string& hay, const char* needle) {
    std::string hl = lowerCopy(hay);
    std::string nl = lowerCopy(needle);
    return hl.find(nl) != std::string::npos;
}

static std::vector<uint8_t> decodeBase64Candidate(const std::string& s) {
    static const int8_t T[256] = {
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,-1,-1,63,
        52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-1,-1,-1,
        -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
        15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,-1,
        -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
        41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1
    };
    std::vector<uint8_t> out;
    uint32_t val = 0;
    int valb = -8;
    for (unsigned char c : s) {
        if (std::isspace(c) || c == '=') continue;
        int d = T[c];
        if (d == -1) return {};
        val = (val << 6) + d;
        valb += 6;
        if (valb >= 0) {
            out.push_back(static_cast<uint8_t>((val >> valb) & 0xFF));
            valb -= 8;
        }
    }
    return out;
}

static bool hasShellPattern(const std::string& text) {
    return containsCi(text, "powershell") ||
           containsCi(text, "-encodedcommand") ||
           containsCi(text, "invoke-expression") ||
           (containsCi(text, "curl ") && containsCi(text, "| sh")) ||
           (containsCi(text, "wget ") && containsCi(text, "| bash")) ||
           containsCi(text, "/bin/sh -c") ||
           containsCi(text, "cmd.exe /c") ||
           containsCi(text, "mshta ");
}

static void inspectMetadataBlob(const uint8_t* data,
                                size_t size,
                                uint64_t offset,
                                const std::string& tag,
                                YaraEngine* yara,
                                std::vector<DocFinding>& findings,
                                std::vector<ExtractedArtifact>& artifacts) {
    if (!data || size == 0) return;
    std::string text(reinterpret_cast<const char*>(data), std::min(size, size_t(262144)));

    if (yara && yara->isAvailable()) {
        std::vector<YaraMatch> ym;
        yara->scanBuffer(data, size, ym);
        if (!ym.empty()) {
            findings.push_back({"IMAGE_METADATA_PAYLOAD", 60, "YARA match (" + ym[0].ruleName + ") in " + tag, offset, ""});
            artifacts.push_back({tag, size, HashUtil::calculateSHA256Bytes(data, size), {"IMAGE_METADATA_PAYLOAD"}});
            return;
        }
    }

    if (hasShellPattern(text)) {
        findings.push_back({"IMAGE_METADATA_PAYLOAD", 30, "Suspicious command pattern in " + tag, offset, ""});
        artifacts.push_back({tag, size, HashUtil::calculateSHA256Bytes(data, size), {"IMAGE_METADATA_PAYLOAD"}});
        return;
    }

    size_t runStart = 0;
    for (size_t i = 0; i <= text.size(); ++i) {
        bool isB64 = (i < text.size()) &&
                     (std::isalnum(static_cast<unsigned char>(text[i])) || text[i] == '+' || text[i] == '/' || text[i] == '=');
        if (!isB64) {
            if (i - runStart >= 36) {
                std::string cand = text.substr(runStart, std::min(i - runStart, size_t(65536)));
                auto decoded = decodeBase64Candidate(cand);
                if (!decoded.empty()) {
                    std::string decStr(reinterpret_cast<const char*>(decoded.data()), decoded.size());
                    bool hasExec = FormatRouter::isValidatedElf(decoded.data(), decoded.size()) ||
                                   FormatRouter::isValidatedPe(decoded.data(), decoded.size()) ||
                                   FormatRouter::isValidatedShebang(decoded.data(), decoded.size());
                    bool hasCmd = hasShellPattern(decStr);
                    bool yaraHit = false;
                    if (yara && yara->isAvailable()) {
                        std::vector<YaraMatch> ym;
                        yara->scanBuffer(decoded.data(), decoded.size(), ym);
                        yaraHit = !ym.empty();
                    }
                    if (yaraHit) {
                        findings.push_back({"IMAGE_METADATA_PAYLOAD", 60, "Decoded base64 YARA hit in " + tag, offset, ""});
                        artifacts.push_back({tag + ":b64", decoded.size(), HashUtil::calculateSHA256Bytes(decoded.data(), decoded.size()), {"IMAGE_METADATA_PAYLOAD"}});
                        return;
                    }
                    if (hasExec || hasCmd) {
                        findings.push_back({"IMAGE_METADATA_PAYLOAD", 30, "Base64 command/executable payload in " + tag, offset, ""});
                        artifacts.push_back({tag + ":b64", decoded.size(), HashUtil::calculateSHA256Bytes(decoded.data(), decoded.size()), {"IMAGE_METADATA_PAYLOAD"}});
                        return;
                    }
                }
            }
            runStart = i + 1;
        }
    }

    if (size > 256 * 1024) {
        findings.push_back({"IMAGE_METADATA_PAYLOAD", 30, "Oversized metadata field (" + std::to_string(size) + " bytes) in " + tag, offset, ""});
    }
}

static bool isBenignTrailingPayload(const uint8_t* tail, size_t tailLen) {
    if (tailLen == 0) return true;
    if (tailLen <= 64) {
        bool allPad = true;
        for (size_t i = 0; i < tailLen; ++i) {
            if (tail[i] != 0x00 && tail[i] != 0xFF && tail[i] != '\n' && tail[i] != '\r') {
                allPad = false;
                break;
            }
        }
        if (allPad) return true;
    }
    size_t probe = std::min(tailLen, size_t(128));
    for (size_t i = 0; i + 4 <= probe; ++i) {
        if (std::memcmp(tail + i, "MPF\0", 4) == 0 ||
            std::memcmp(tail + i, "ftyp", 4) == 0 ||
            std::memcmp(tail + i, "SEFT", 4) == 0) {
            return true;
        }
    }
    return false;
}

static void analyzeTrailingData(const uint8_t* data,
                                size_t eofOffset,
                                size_t totalSize,
                                YaraEngine* yara,
                                std::vector<DocFinding>& findings,
                                std::vector<ExtractedArtifact>& artifacts) {
    if (eofOffset >= totalSize) return;
    const uint8_t* tail = data + eofOffset;
    size_t tailLen = totalSize - eofOffset;

    if (isBenignTrailingPayload(tail, tailLen)) return;

    bool yaraHit = false;
    std::string yaraRule;
    if (yara && yara->isAvailable()) {
        std::vector<YaraMatch> ym;
        yara->scanBuffer(tail, tailLen, ym);
        if (!ym.empty()) {
            yaraHit = true;
            yaraRule = ym[0].ruleName;
        }
    }

    std::vector<DocFinding> embedded;
    FormatRouter::scanEmbeddedMagic(tail, tailLen, eofOffset, embedded, "trailing data");
    bool hasExecOrArchive = !embedded.empty();

    double ent = 0.0;
    if (tailLen >= 1024) {
        ent = EntropyUtil::calculateShannonEntropy(tail, tailLen);
    }

    if (yaraHit) {
        findings.push_back({"IMAGE_EOF_PAYLOAD", 100, "YARA match (" + yaraRule + ") in trailing EOF data", eofOffset, ""});
    } else if (hasExecOrArchive) {
        findings.push_back({"IMAGE_EOF_PAYLOAD", 50, "Validated executable/archive in trailing EOF data", eofOffset, ""});
        for (const auto& ef : embedded) {
            findings.push_back(ef);
        }
    } else if (tailLen >= 1024 && ent > 7.5) {
        findings.push_back({"IMAGE_EOF_PAYLOAD", 0, "High-entropy trailing EOF data (" + std::to_string(tailLen) + " bytes, informational)", eofOffset, ""});
    } else {
        findings.push_back({"IMAGE_EOF_PAYLOAD", 0, "Trailing bytes after image EOF (" + std::to_string(tailLen) + " bytes, informational)", eofOffset, ""});
    }

    artifacts.push_back({"eof_payload", tailLen, HashUtil::calculateSHA256Bytes(tail, tailLen), {"IMAGE_EOF_PAYLOAD"}});
}

static bool testLsbChiSquare(const uint8_t* bytes, size_t len) {
    if (!bytes || len < 4096 * 3) return false;
    size_t counts[256] = {0};
    size_t sample = std::min(len, size_t(256 * 1024));
    for (size_t i = 0; i < sample; ++i) {
        counts[bytes[i]]++;
    }
    double chi = 0.0;
    int pairs = 0;
    for (int k = 0; k < 128; ++k) {
        double c0 = static_cast<double>(counts[2 * k]);
        double c1 = static_cast<double>(counts[2 * k + 1]);
        double exp = (c0 + c1) / 2.0;
        if (exp >= 5.0) {
            chi += ((c0 - exp) * (c0 - exp)) / exp;
            pairs++;
        }
    }
    if (pairs < 20) return false;
    double ratio = chi / pairs;
    return ratio < 0.25;
}

static void addStructAnomaly(std::vector<DocFinding>& findings, int& structScoreSum, const std::string& msg, uint64_t off) {
    if (structScoreSum >= 30) return;
    int w = std::min(15, 30 - structScoreSum);
    structScoreSum += w;
    findings.push_back({"IMAGE_STRUCT_ANOMALY", w, msg, off, ""});
}

static void analyzePng(const uint8_t* data,
                       size_t size,
                       YaraEngine* yara,
                       std::vector<DocFinding>& findings,
                       std::vector<ExtractedArtifact>& artifacts) {
    if (size < 8) return;
    size_t pos = 8;
    bool seenIhdr = false;
    bool seenIend = false;
    int structSum = 0;
    std::vector<uint8_t> idatCompressed;
    uint32_t width = 0, height = 0;
    uint8_t bitDepth = 0, colorType = 0;

    while (pos + 12 <= size) {
        uint32_t len = readBE32(data + pos);
        const char* type = reinterpret_cast<const char*>(data + pos + 4);
        std::string chunkType(type, 4);
        if (static_cast<uint64_t>(pos) + 12ULL + len > size) {
            addStructAnomaly(findings, structSum, "PNG chunk length past EOF: " + sanitize_for_display(chunkType), pos);
            break;
        }
        const uint8_t* payload = data + pos + 8;
        uint32_t fileCrc = readBE32(data + pos + 8 + len);
        uLong calcCrc = crc32(0L, Z_NULL, 0);
        calcCrc = crc32(calcCrc, data + pos + 4, 4 + len);
        if (static_cast<uint32_t>(calcCrc) != fileCrc) {
            addStructAnomaly(findings, structSum, "PNG CRC mismatch in chunk " + sanitize_for_display(chunkType), pos);
        }

        if (chunkType == "IHDR") {
            if (seenIhdr || pos != 8 || len < 13) {
                addStructAnomaly(findings, structSum, "Invalid or duplicate PNG IHDR", pos);
            } else {
                seenIhdr = true;
                width = readBE32(payload);
                height = readBE32(payload + 4);
                bitDepth = payload[8];
                colorType = payload[9];
                uint64_t channels = (colorType == 6) ? 4 : (colorType == 2 ? 3 : 1);
                uint64_t bytesPerPx = std::max<uint64_t>(1, (bitDepth * channels + 7) / 8);
                if (width == 0 || height == 0 || width > 65535 || height > 65535 ||
                    static_cast<uint64_t>(width) * height * bytesPerPx > DocLimits::MAX_DECOMPRESSED_BYTES) {
                    findings.push_back({"DECOMPRESSION_BOMB", 40, "PNG IHDR dimension bomb (" + std::to_string(width) + "x" + std::to_string(height) + ")", pos, ""});
                    return;
                }
            }
        } else if (chunkType == "IDAT") {
            if (!seenIhdr) addStructAnomaly(findings, structSum, "PNG IDAT before IHDR", pos);
            if (idatCompressed.size() + len <= 8 * 1024 * 1024) {
                idatCompressed.insert(idatCompressed.end(), payload, payload + len);
            }
        } else if (chunkType == "tEXt" || chunkType == "iTXt") {
            inspectMetadataBlob(payload, len, pos, "PNG_" + chunkType, yara, findings, artifacts);
        } else if (chunkType == "zTXt" && len > 2) {
            size_t nul = 0;
            while (nul < len && payload[nul] != 0) ++nul;
            if (nul + 2 < len) {
                std::vector<uint8_t> dec;
                bool bomb = false;
                if (FormatRouter::boundedInflate(payload + nul + 2, len - nul - 2, dec, 15, bomb)) {
                    inspectMetadataBlob(dec.data(), dec.size(), pos, "PNG_zTXt", yara, findings, artifacts);
                } else if (bomb) {
                    findings.push_back({"DECOMPRESSION_BOMB", 40, "PNG zTXt decompression bomb", pos, ""});
                }
            }
        } else if (chunkType == "IEND") {
            seenIend = true;
            pos += 12 + len;
            break;
        }

        pos += 12 + len;
    }

    if (!seenIhdr || !seenIend) {
        addStructAnomaly(findings, structSum, "PNG missing IHDR or IEND", pos);
    }

    if (!idatCompressed.empty() && width >= 64 && height >= 64 && (colorType == 2 || colorType == 6) && bitDepth == 8) {
        uint64_t channels = (colorType == 6) ? 4 : 3;
        uint64_t expectedSize = static_cast<uint64_t>(width) * height * channels + height;
        constexpr uint64_t kHardCap = 256ULL * 1024 * 1024;
        if (expectedSize > kHardCap) {
            findings.push_back({"DECOMPRESSION_BOMB", 40, "PNG IDAT expected size exceeds hard cap", 0, ""});
        } else {
            std::vector<uint8_t> rawPixels;
            bool bomb = false;
            if (FormatRouter::boundedInflate(idatCompressed.data(), idatCompressed.size(), rawPixels, 15, bomb)) {
                if (rawPixels.size() > expectedSize * 2) {
                    findings.push_back({"DECOMPRESSION_BOMB", 40, "PNG IDAT decompression bomb (exceeds 2x expected pixel size)", 0, ""});
                } else if (testLsbChiSquare(rawPixels.data(), rawPixels.size())) {
                    findings.push_back({"STEGO_STATISTICAL_ANOMALY", 10, "PNG LSB chi-square uniformity anomaly", 0, ""});
                }
            }
        }
    }

    if (seenIend && pos < size) {
        analyzeTrailingData(data, pos, size, yara, findings, artifacts);
    }
}

static void inspectExifBlock(const uint8_t* data,
                             size_t size,
                             uint64_t baseOffset,
                             YaraEngine* yara,
                             std::vector<DocFinding>& findings,
                             std::vector<ExtractedArtifact>& artifacts,
                             int& structSum) {
    if (!data || size < 8) return;
    bool le = (data[0] == 'I' && data[1] == 'I');
    bool be = (data[0] == 'M' && data[1] == 'M');
    if (!le && !be) return;

    auto r16 = [&](const uint8_t* p) { return le ? readLE16(p) : readBE16(p); };
    auto r32 = [&](const uint8_t* p) { return le ? readLE32(p) : readBE32(p); };
    if (r16(data + 2) != 42) return;
    uint32_t ifdOff = r32(data + 4);
    int steps = 0;
    while (ifdOff != 0 && steps < 16) {
        ++steps;
        if (ifdOff + 2 > size) {
            addStructAnomaly(findings, structSum, "EXIF IFD offset out of bounds", baseOffset + ifdOff);
            return;
        }
        uint16_t count = r16(data + ifdOff);
        if (ifdOff + 2ULL + count * 12ULL + 4ULL > size) {
            addStructAnomaly(findings, structSum, "EXIF IFD entries exceed segment", baseOffset + ifdOff);
            return;
        }
        for (uint16_t i = 0; i < count; ++i) {
            const uint8_t* ent = data + ifdOff + 2 + i * 12;
            uint16_t type = r16(ent + 2);
            uint32_t cnt = r32(ent + 4);
            uint32_t valOff = r32(ent + 8);
            if (type == 2 && cnt > 4) {
                if (static_cast<uint64_t>(valOff) + cnt > size) {
                    addStructAnomaly(findings, structSum, "EXIF ASCII tag offset out of bounds", baseOffset + ifdOff);
                } else {
                    inspectMetadataBlob(data + valOff, cnt, baseOffset + valOff, "EXIF_ASCII", yara, findings, artifacts);
                }
            }
        }
        ifdOff = r32(data + ifdOff + 2 + count * 12);
    }
}

static void analyzeJpeg(const uint8_t* data,
                        size_t size,
                        YaraEngine* yara,
                        std::vector<DocFinding>& findings,
                        std::vector<ExtractedArtifact>& artifacts) {
    if (size < 4 || data[0] != 0xFF || data[1] != 0xD8) return;
    size_t pos = 2;
    int structSum = 0;
    bool seenEoi = false;

    while (pos + 1 < size) {
        if (data[pos] != 0xFF) {
            addStructAnomaly(findings, structSum, "JPEG unexpected byte before marker", pos);
            break;
        }
        while (pos < size && data[pos] == 0xFF) ++pos;
        if (pos >= size) break;
        uint8_t marker = data[pos++];

        if (marker == 0x00 || (marker >= 0xD0 && marker <= 0xD7)) continue;
        if (marker == 0xD9) {
            seenEoi = true;
            break;
        }
        if (pos + 2 > size) {
            addStructAnomaly(findings, structSum, "JPEG truncated segment length", pos);
            break;
        }
        uint16_t segLen = readBE16(data + pos);
        if (segLen < 2 || pos + segLen > size) {
            addStructAnomaly(findings, structSum, "JPEG segment length out of bounds", pos);
            break;
        }
        const uint8_t* segData = data + pos + 2;
        size_t segPayloadLen = segLen - 2;

        if (marker == 0xFE) {
            inspectMetadataBlob(segData, segPayloadLen, pos, "JPEG_COM", yara, findings, artifacts);
        } else if (marker >= 0xE0 && marker <= 0xEF) {
            if (marker == 0xE1 && segPayloadLen >= 6 && std::memcmp(segData, "Exif\0\0", 6) == 0) {
                inspectExifBlock(segData + 6, segPayloadLen - 6, pos + 8, yara, findings, artifacts, structSum);
            } else {
                inspectMetadataBlob(segData, segPayloadLen, pos, "JPEG_APPn", yara, findings, artifacts);
            }
        }
        pos += segLen;

        if (marker == 0xDA) {
            while (pos + 1 < size) {
                if (data[pos] == 0xFF) {
                    uint8_t next = data[pos + 1];
                    if (next == 0x00) {
                        pos += 2;
                        continue;
                    }
                    if (next >= 0xD0 && next <= 0xD7) {
                        pos += 2;
                        continue;
                    }
                    if (next == 0xFF) {
                        ++pos;
                        continue;
                    }
                    break;
                }
                ++pos;
            }
        }
    }

    if (!seenEoi) {
        addStructAnomaly(findings, structSum, "JPEG missing EOI marker", pos);
    } else if (pos < size) {
        analyzeTrailingData(data, pos, size, yara, findings, artifacts);
    }
}

static void analyzeGif(const uint8_t* data,
                       size_t size,
                       YaraEngine* yara,
                       std::vector<DocFinding>& findings,
                       std::vector<ExtractedArtifact>& artifacts) {
    if (size < 13) return;
    uint8_t packed = data[10];
    size_t pos = 13;
    if (packed & 0x80) {
        size_t gctSize = 3ULL * (1ULL << ((packed & 0x07) + 1));
        if (pos + gctSize > size) return;
        pos += gctSize;
    }

    int structSum = 0;
    bool seenTrailer = false;
    while (pos < size) {
        uint8_t intro = data[pos++];
        if (intro == 0x3B) {
            seenTrailer = true;
            break;
        } else if (intro == 0x2C) {
            if (pos + 9 > size) {
                addStructAnomaly(findings, structSum, "GIF truncated image descriptor", pos);
                break;
            }
            uint8_t lpacked = data[pos + 8];
            pos += 9;
            if (lpacked & 0x80) {
                size_t lctSize = 3ULL * (1ULL << ((lpacked & 0x07) + 1));
                if (pos + lctSize > size) break;
                pos += lctSize;
            }
            if (pos >= size) break;
            pos++;
            while (pos < size) {
                uint8_t blk = data[pos++];
                if (blk == 0) break;
                if (pos + blk > size) {
                    addStructAnomaly(findings, structSum, "GIF sub-block past EOF", pos);
                    pos = size;
                    break;
                }
                pos += blk;
            }
        } else if (intro == 0x21) {
            if (pos >= size) break;
            uint8_t label = data[pos++];
            std::vector<uint8_t> extBuf;
            while (pos < size) {
                uint8_t blk = data[pos++];
                if (blk == 0) break;
                if (pos + blk > size) {
                    addStructAnomaly(findings, structSum, "GIF extension sub-block past EOF", pos);
                    pos = size;
                    break;
                }
                if (label == 0xFE && extBuf.size() + blk <= 262144) {
                    extBuf.insert(extBuf.end(), data + pos, data + pos + blk);
                }
                pos += blk;
            }
            if (label == 0xFE && !extBuf.empty()) {
                inspectMetadataBlob(extBuf.data(), extBuf.size(), pos, "GIF_COMMENT", yara, findings, artifacts);
            }
        } else {
            addStructAnomaly(findings, structSum, "GIF unexpected block introducer", pos - 1);
            break;
        }
    }

    if (seenTrailer && pos < size) {
        analyzeTrailingData(data, pos, size, yara, findings, artifacts);
    }
}

static void analyzeWebp(const uint8_t* data,
                        size_t size,
                        YaraEngine* yara,
                        std::vector<DocFinding>& findings,
                        std::vector<ExtractedArtifact>& artifacts) {
    if (size < 12) return;
    uint32_t riffSize = readLE32(data + 4);
    uint64_t declaredEnd = 8ULL + riffSize;
    int structSum = 0;
    if (declaredEnd > size) {
        addStructAnomaly(findings, structSum, "WebP RIFF size exceeds file size", 4);
        declaredEnd = size;
    }

    size_t pos = 12;
    while (pos + 8 <= declaredEnd) {
        std::string fourcc(reinterpret_cast<const char*>(data + pos), 4);
        uint32_t csize = readLE32(data + pos + 4);
        uint64_t padded = csize + (csize & 1);
        if (pos + 8ULL + padded > declaredEnd) {
            addStructAnomaly(findings, structSum, "WebP chunk exceeds RIFF container", pos);
            break;
        }
        if (fourcc == "EXIF") {
            inspectExifBlock(data + pos + 8, csize, pos + 8, yara, findings, artifacts, structSum);
        } else if (fourcc == "XMP ") {
            inspectMetadataBlob(data + pos + 8, csize, pos + 8, "WEBP_XMP", yara, findings, artifacts);
        }
        pos += 8 + padded;
    }

    if (declaredEnd < size) {
        analyzeTrailingData(data, static_cast<size_t>(declaredEnd), size, yara, findings, artifacts);
    }
}

static void analyzeBmp(const uint8_t* data,
                       size_t size,
                       YaraEngine* yara,
                       std::vector<DocFinding>& findings,
                       std::vector<ExtractedArtifact>& artifacts) {
    if (size < 26) return;
    uint32_t fileSize = readLE32(data + 2);
    uint32_t pixelOffset = readLE32(data + 10);
    int structSum = 0;
    if (fileSize > size || pixelOffset > size || pixelOffset < 14) {
        addStructAnomaly(findings, structSum, "BMP header size/offset out of bounds", 0);
    }
    if (pixelOffset < size && size - pixelOffset >= 4096 * 3) {
        if (testLsbChiSquare(data + pixelOffset, size - pixelOffset)) {
            findings.push_back({"STEGO_STATISTICAL_ANOMALY", 10, "BMP LSB chi-square uniformity anomaly", pixelOffset, ""});
        }
    }
    if (fileSize >= 26 && fileSize < size) {
        analyzeTrailingData(data, fileSize, size, yara, findings, artifacts);
    }
}

static void analyzeTiff(const uint8_t* data, size_t size, std::vector<DocFinding>& findings) {
    if (size < 8) return;
    bool le = (data[0] == 'I');
    auto r16 = [&](const uint8_t* p) { return le ? readLE16(p) : readBE16(p); };
    auto r32 = [&](const uint8_t* p) { return le ? readLE32(p) : readBE32(p); };
    uint32_t ifd = r32(data + 4);
    int structSum = 0;
    std::vector<uint32_t> visited;
    while (ifd != 0) {
        if (std::find(visited.begin(), visited.end(), ifd) != visited.end()) {
            addStructAnomaly(findings, structSum, "TIFF IFD loop detected", ifd);
            return;
        }
        visited.push_back(ifd);
        if (visited.size() > 64 || ifd + 2 > size) {
            addStructAnomaly(findings, structSum, "TIFF IFD out of bounds", ifd);
            return;
        }
        uint16_t cnt = r16(data + ifd);
        if (ifd + 2ULL + cnt * 12ULL + 4ULL > size) {
            addStructAnomaly(findings, structSum, "TIFF IFD entries past EOF", ifd);
            return;
        }
        ifd = r32(data + ifd + 2 + cnt * 12);
    }
}

static void analyzeIco(const uint8_t* data, size_t size, std::vector<DocFinding>& findings) {
    if (size < 6) return;
    uint16_t count = readLE16(data + 4);
    int structSum = 0;
    if (6ULL + count * 16ULL > size) {
        addStructAnomaly(findings, structSum, "ICO directory exceeds file size", 4);
        return;
    }
    for (uint16_t i = 0; i < count; ++i) {
        uint32_t imgSz = readLE32(data + 6 + i * 16 + 8);
        uint32_t imgOff = readLE32(data + 6 + i * 16 + 12);
        if (static_cast<uint64_t>(imgOff) + imgSz > size) {
            addStructAnomaly(findings, structSum, "ICO entry offset/size out of bounds", 6 + i * 16);
        }
    }
}

static void analyzeSvg(const uint8_t* data, size_t size, std::vector<DocFinding>& findings) {
    size_t scanLen = std::min(size, size_t(2 * 1024 * 1024));
    std::string raw(reinterpret_cast<const char*>(data), scanLen);
    std::string lower = lowerCopy(raw);

    if (lower.find("<script") != std::string::npos ||
        lower.find("javascript:") != std::string::npos) {
        findings.push_back({"SVG_SCRIPT", 45, "Active script element in SVG", 0, ""});
    } else {
        static const char* kEvents[] = {
            "onload=", "onerror=", "onclick=", "onmouseover=", "onfocus=", "onbegin=", "onactivate="
        };
        for (const char* ev : kEvents) {
            if (lower.find(ev) != std::string::npos) {
                findings.push_back({"SVG_SCRIPT", 45, std::string("SVG event handler attribute: ") + ev, 0, ""});
                break;
            }
        }
    }

    auto hasExternalAttr = [&](const std::string& attr) {
        size_t pos = 0;
        while ((pos = lower.find(attr, pos)) != std::string::npos) {
            size_t end = lower.find_first_of("\"' >", pos + attr.size() + 1);
            std::string val = lower.substr(pos, (end == std::string::npos ? lower.size() : end) - pos);
            if (val.find("http://") != std::string::npos || val.find("https://") != std::string::npos) {
                return true;
            }
            pos += attr.size();
        }
        return false;
    };
    if (hasExternalAttr("href=") || hasExternalAttr("src=") || hasExternalAttr("xlink:href=")) {
        findings.push_back({"SVG_EXTERNAL_REF", 10, "External HTTP(S) reference in SVG", 0, ""});
    } else if (lower.find("data:text/html") != std::string::npos ||
               lower.find("data:application/") != std::string::npos) {
        findings.push_back({"SVG_EXTERNAL_REF", 0, "Embedded data: URI in SVG (informational)", 0, ""});
    }
}

void ImageAnalyzer::analyze(DetectedFormat fmt,
                            const uint8_t* data,
                            size_t size,
                            YaraEngine* yara,
                            std::vector<DocFinding>& findings,
                            std::vector<ExtractedArtifact>& artifacts) {
    if (!data || size == 0) return;
    switch (fmt) {
        case DetectedFormat::PNG: analyzePng(data, size, yara, findings, artifacts); break;
        case DetectedFormat::JPEG: analyzeJpeg(data, size, yara, findings, artifacts); break;
        case DetectedFormat::GIF: analyzeGif(data, size, yara, findings, artifacts); break;
        case DetectedFormat::WEBP: analyzeWebp(data, size, yara, findings, artifacts); break;
        case DetectedFormat::BMP: analyzeBmp(data, size, yara, findings, artifacts); break;
        case DetectedFormat::TIFF: analyzeTiff(data, size, findings); break;
        case DetectedFormat::ICO: analyzeIco(data, size, findings); break;
        case DetectedFormat::SVG: analyzeSvg(data, size, findings); break;
        default: break;
    }
}

}
