#include "docmedia/PdfAnalyzer.hpp"
#include "docmedia/FormatRouter.hpp"
#include "HashUtil.hpp"
#include <algorithm>
#include <cctype>
#include <cstring>
#include <unordered_map>

namespace kestrel::docmedia {

struct PdfObject {
    int objNum{0};
    int genNum{0};
    uint64_t offset{0};
    std::string dictText;
    const uint8_t* streamPtr{nullptr};
    size_t streamLen{0};
};

static bool isPdfWs(uint8_t c) {
    return c == 0 || c == '\t' || c == '\n' || c == '\f' || c == '\r' || c == ' ';
}

static bool isPdfDelim(uint8_t c) {
    return c == '(' || c == ')' || c == '<' || c == '>' || c == '[' || c == ']' ||
           c == '{' || c == '}' || c == '/' || c == '%';
}

static std::string unescapePdfNames(const std::string& raw, bool& foundObfuscatedKey) {
    std::string out;
    out.reserve(raw.size());
    size_t i = 0;
    while (i < raw.size()) {
        if (raw[i] == '/') {
            out.push_back('/');
            ++i;
            std::string name;
            bool hadHex = false;
            while (i < raw.size() && !isPdfWs(static_cast<uint8_t>(raw[i])) && !isPdfDelim(static_cast<uint8_t>(raw[i]))) {
                if (raw[i] == '#' && i + 2 < raw.size() &&
                    std::isxdigit(static_cast<unsigned char>(raw[i + 1])) &&
                    std::isxdigit(static_cast<unsigned char>(raw[i + 2]))) {
                    int hi = std::isdigit(raw[i + 1]) ? raw[i + 1] - '0' : std::tolower(raw[i + 1]) - 'a' + 10;
                    int lo = std::isdigit(raw[i + 2]) ? raw[i + 2] - '0' : std::tolower(raw[i + 2]) - 'a' + 10;
                    name.push_back(static_cast<char>((hi << 4) | lo));
                    hadHex = true;
                    i += 3;
                } else {
                    name.push_back(raw[i++]);
                }
            }
            if (hadHex) {
                std::string nl = name;
                for (char& ch : nl) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
                if (nl == "javascript" || nl == "js" || nl == "openaction" || nl == "aa" ||
                    nl == "launch" || nl == "embeddedfile" || nl == "objstm" || nl == "flatedecode") {
                    foundObfuscatedKey = true;
                }
            }
            out += name;
        } else {
            out.push_back(raw[i++]);
        }
    }
    return out;
}

static std::vector<uint8_t> decodeAsciiHex(const uint8_t* src, size_t len) {
    std::vector<uint8_t> out;
    int hi = -1;
    for (size_t i = 0; i < len; ++i) {
        uint8_t c = src[i];
        if (c == '>') break;
        if (isPdfWs(c)) continue;
        if (!std::isxdigit(c)) break;
        int v = std::isdigit(c) ? c - '0' : std::tolower(c) - 'a' + 10;
        if (hi < 0) {
            hi = v;
        } else {
            out.push_back(static_cast<uint8_t>((hi << 4) | v));
            hi = -1;
        }
        if (out.size() >= DocLimits::MAX_DECOMPRESSED_BYTES) break;
    }
    if (hi >= 0) out.push_back(static_cast<uint8_t>(hi << 4));
    return out;
}

static std::vector<uint8_t> decodeAscii85(const uint8_t* src, size_t len) {
    std::vector<uint8_t> out;
    uint32_t tuple = 0;
    int count = 0;
    size_t i = 0;
    if (len >= 2 && src[0] == '<' && src[1] == '~') i = 2;
    for (; i < len; ++i) {
        uint8_t c = src[i];
        if (c == '~' && i + 1 < len && src[i + 1] == '>') break;
        if (isPdfWs(c)) continue;
        if (c == 'z' && count == 0) {
            out.insert(out.end(), 4, 0);
            continue;
        }
        if (c < '!' || c > 'u') break;
        tuple = tuple * 85 + (c - '!');
        count++;
        if (count == 5) {
            out.push_back(static_cast<uint8_t>(tuple >> 24));
            out.push_back(static_cast<uint8_t>(tuple >> 16));
            out.push_back(static_cast<uint8_t>(tuple >> 8));
            out.push_back(static_cast<uint8_t>(tuple));
            tuple = 0;
            count = 0;
        }
        if (out.size() >= DocLimits::MAX_DECOMPRESSED_BYTES) break;
    }
    if (count > 1) {
        for (int k = count; k < 5; ++k) tuple = tuple * 85 + 84;
        for (int k = 0; k < count - 1; ++k) {
            out.push_back(static_cast<uint8_t>(tuple >> (24 - 8 * k)));
        }
    }
    return out;
}

static std::vector<uint8_t> decodeRunLength(const uint8_t* src, size_t len) {
    std::vector<uint8_t> out;
    size_t i = 0;
    while (i < len && out.size() < DocLimits::MAX_DECOMPRESSED_BYTES) {
        uint8_t b = src[i++];
        if (b == 128) break;
        if (b < 128) {
            size_t cnt = b + 1;
            if (i + cnt > len) break;
            out.insert(out.end(), src + i, src + i + cnt);
            i += cnt;
        } else {
            size_t cnt = 257 - b;
            if (i >= len) break;
            out.insert(out.end(), cnt, src[i++]);
        }
    }
    return out;
}

static std::vector<uint8_t> decodeLzw(const uint8_t* src, size_t len) {
    std::vector<uint8_t> out;
    if (!src || len == 0) return out;
    std::vector<std::vector<uint8_t>> dict(4096);
    for (int i = 0; i < 256; ++i) dict[i] = {static_cast<uint8_t>(i)};
    int nextCode = 258;
    int codeBits = 9;
    uint32_t bitBuf = 0;
    int bitCnt = 0;
    size_t pos = 0;
    int prev = -1;

    auto readCode = [&]() -> int {
        while (bitCnt < codeBits && pos < len) {
            bitBuf = (bitBuf << 8) | src[pos++];
            bitCnt += 8;
        }
        if (bitCnt < codeBits) return -1;
        int code = static_cast<int>((bitBuf >> (bitCnt - codeBits)) & ((1U << codeBits) - 1U));
        bitCnt -= codeBits;
        return code;
    };

    while (out.size() < DocLimits::MAX_DECOMPRESSED_BYTES) {
        int code = readCode();
        if (code < 0 || code == 257) break;
        if (code == 256) {
            nextCode = 258;
            codeBits = 9;
            prev = -1;
            continue;
        }
        std::vector<uint8_t> entry;
        if (code < nextCode) {
            entry = dict[code];
        } else if (code == nextCode && prev >= 0) {
            entry = dict[prev];
            entry.push_back(entry[0]);
        } else {
            break;
        }
        out.insert(out.end(), entry.begin(), entry.end());
        if (prev >= 0 && nextCode < 4096) {
            dict[nextCode] = dict[prev];
            dict[nextCode].push_back(entry[0]);
            nextCode++;
            if (nextCode == 511) codeBits = 10;
            else if (nextCode == 1023) codeBits = 11;
            else if (nextCode == 2047) codeBits = 12;
        }
        prev = code;
    }
    return out;
}

static bool applyPdfFilters(const std::string& dict,
                            const uint8_t* raw,
                            size_t rawLen,
                            std::vector<uint8_t>& out,
                            bool& bombHit) {
    bombHit = false;
    out.assign(raw, raw + rawLen);

    std::vector<std::string> filters;
    size_t fpos = dict.find("/Filter");
    if (fpos != std::string::npos) {
        size_t end = dict.find('\n', fpos);
        std::string sub = dict.substr(fpos, (end == std::string::npos ? dict.size() : end) - fpos);
        if (sub.find("ASCIIHexDecode") != std::string::npos) filters.push_back("ASCIIHexDecode");
        if (sub.find("ASCII85Decode") != std::string::npos) filters.push_back("ASCII85Decode");
        if (sub.find("RunLengthDecode") != std::string::npos) filters.push_back("RunLengthDecode");
        if (sub.find("LZWDecode") != std::string::npos) filters.push_back("LZWDecode");
        if (sub.find("FlateDecode") != std::string::npos) filters.push_back("FlateDecode");
    }

    for (const auto& f : filters) {
        if (f == "ASCIIHexDecode") {
            out = decodeAsciiHex(out.data(), out.size());
        } else if (f == "ASCII85Decode") {
            out = decodeAscii85(out.data(), out.size());
        } else if (f == "RunLengthDecode") {
            out = decodeRunLength(out.data(), out.size());
        } else if (f == "LZWDecode") {
            out = decodeLzw(out.data(), out.size());
        } else if (f == "FlateDecode") {
            std::vector<uint8_t> dec;
            if (!FormatRouter::boundedInflate(out.data(), out.size(), dec, 15, bombHit)) {
                return false;
            }
            out.swap(dec);
        }
    }
    return true;
}

static bool hasJsObfuscation(const std::string& js) {
    int hits = 0;
    if (js.find("eval(") != std::string::npos) hits++;
    if (js.find("unescape(") != std::string::npos) hits++;
    if (js.find("fromCharCode") != std::string::npos) hits++;
    if (js.find("%u") != std::string::npos && js.size() > 200) hits++;
    if (js.find("\\x") != std::string::npos && js.size() > 200) hits++;
    if (hits >= 2) return true;
    size_t nops = 0;
    for (size_t i = 0; i + 4 <= js.size(); i += 2) {
        if (js[i] == '%' && js[i + 1] == 'u') nops++;
    }
    return nops >= 40;
}

static int parseTargetObjRef(const std::string& dict, const char* key) {
    size_t pos = dict.find(key);
    if (pos == std::string::npos) return -1;
    pos += std::strlen(key);
    while (pos < dict.size() && isPdfWs(static_cast<uint8_t>(dict[pos]))) ++pos;
    if (pos >= dict.size() || !std::isdigit(static_cast<unsigned char>(dict[pos]))) return -1;
    int num = 0;
    while (pos < dict.size() && std::isdigit(static_cast<unsigned char>(dict[pos]))) {
        num = num * 10 + (dict[pos] - '0');
        ++pos;
    }
    return num;
}

void PdfAnalyzer::analyze(const uint8_t* data,
                          size_t size,
                          YaraEngine* yara,
                          std::vector<DocFinding>& findings,
                          std::vector<ExtractedArtifact>& artifacts) {
    if (!data || size < 8) return;

    size_t pdfStart = 0;
    bool foundHdr = false;
    size_t hdrLimit = std::min(size, size_t(1024));
    for (size_t i = 0; i + 5 <= hdrLimit; ++i) {
        if (std::memcmp(data + i, "%PDF-", 5) == 0) {
            pdfStart = i;
            foundHdr = true;
            break;
        }
    }
    if (!foundHdr) return;
    if (pdfStart > 16) {
        findings.push_back({"PDF_MALFORMED_EVASION", 10, "Junk bytes (" + std::to_string(pdfStart) + ") before %PDF- header", 0, ""});
    }

    std::vector<PdfObject> objects;
    std::unordered_map<int, size_t> objIndex;
    bool foundObfuscatedNames = false;
    bool encrypted = false;
    bool hasJbig2OrRich = false;
    bool hasUri = false;
    bool hasSubmitForm = false;
    bool hasLaunch = false;
    bool hasJs = false;
    bool hasAutoLaunchJs = false;
    bool hasEmbeddedFile = false;
    bool hasEmbeddedExec = false;

    std::string fullText(reinterpret_cast<const char*>(data + pdfStart), std::min(size - pdfStart, size_t(16 * 1024 * 1024)));

    size_t pos = 0;
    int parsedCount = 0;
    while (pos < fullText.size() && parsedCount < 4000) {
        size_t objKw = fullText.find(" obj", pos);
        if (objKw == std::string::npos) break;

        size_t lineStart = objKw;
        while (lineStart > 0 && fullText[lineStart - 1] != '\n' && fullText[lineStart - 1] != '\r') {
            --lineStart;
            if (objKw - lineStart > 32) break;
        }
        int objNum = 0, genNum = 0;
        bool validHdr = false;
        {
            size_t p = lineStart;
            while (p < objKw && isPdfWs(static_cast<uint8_t>(fullText[p]))) ++p;
            if (p < objKw && std::isdigit(static_cast<unsigned char>(fullText[p]))) {
                while (p < objKw && std::isdigit(static_cast<unsigned char>(fullText[p]))) objNum = objNum * 10 + (fullText[p++] - '0');
                while (p < objKw && isPdfWs(static_cast<uint8_t>(fullText[p]))) ++p;
                if (p < objKw && std::isdigit(static_cast<unsigned char>(fullText[p]))) {
                    while (p < objKw && std::isdigit(static_cast<unsigned char>(fullText[p]))) genNum = genNum * 10 + (fullText[p++] - '0');
                    while (p < objKw && isPdfWs(static_cast<uint8_t>(fullText[p]))) ++p;
                    if (p == objKw) validHdr = true;
                }
            }
        }
        if (!validHdr) {
            pos = objKw + 4;
            continue;
        }

        size_t bodyStart = objKw + 4;
        size_t endObj = fullText.find("endobj", bodyStart);
        if (endObj == std::string::npos) endObj = fullText.size();

        size_t streamKw = fullText.find("stream", bodyStart);
        PdfObject obj;
        obj.objNum = objNum;
        obj.genNum = genNum;
        obj.offset = pdfStart + lineStart;

        if (streamKw != std::string::npos && streamKw < endObj) {
            obj.dictText = unescapePdfNames(fullText.substr(bodyStart, streamKw - bodyStart), foundObfuscatedNames);
            size_t sStart = streamKw + 6;
            if (sStart < endObj && fullText[sStart] == '\r') ++sStart;
            if (sStart < endObj && fullText[sStart] == '\n') ++sStart;
            size_t endStream = fullText.find("endstream", sStart);
            if (endStream != std::string::npos && endStream <= endObj) {
                if (endStream > sStart && fullText[endStream - 1] == '\n') --endStream;
                if (endStream > sStart && fullText[endStream - 1] == '\r') --endStream;
                obj.streamPtr = data + pdfStart + sStart;
                obj.streamLen = (endStream > sStart) ? (endStream - sStart) : 0;
            }
        } else {
            obj.dictText = unescapePdfNames(fullText.substr(bodyStart, endObj - bodyStart), foundObfuscatedNames);
        }

        objIndex[objNum] = objects.size();
        objects.push_back(std::move(obj));
        parsedCount++;
        pos = (endObj < fullText.size()) ? endObj + 6 : fullText.size();
    }

    size_t trailerPos = 0;
    while ((trailerPos = fullText.find("trailer", trailerPos)) != std::string::npos) {
        size_t endTr = fullText.find("startxref", trailerPos);
        if (endTr == std::string::npos) endTr = std::min(fullText.size(), trailerPos + 2048);
        std::string td = unescapePdfNames(fullText.substr(trailerPos, endTr - trailerPos), foundObfuscatedNames);
        if (td.find("/Encrypt") != std::string::npos) encrypted = true;
        trailerPos = endTr;
    }

    size_t lastEof = fullText.rfind("%%EOF");
    if (lastEof != std::string::npos) {
        size_t afterEof = lastEof + 5;
        while (afterEof < fullText.size() && isPdfWs(static_cast<uint8_t>(fullText[afterEof]))) ++afterEof;
        if (fullText.size() - afterEof > 64) {
            findings.push_back({"PDF_MALFORMED_EVASION", 10, "Trailing payload after %%EOF (" + std::to_string(fullText.size() - afterEof) + " bytes)", pdfStart + afterEof, ""});
            FormatRouter::scanEmbeddedMagic(data + pdfStart + afterEof, fullText.size() - afterEof, pdfStart + afterEof, findings, "PDF post-EOF");
        }
    }

    for (size_t idx = 0; idx < objects.size() && idx < 4000; ++idx) {
        const auto& obj = objects[idx];
        const std::string& d = obj.dictText;

        if (d.find("/Encrypt") != std::string::npos) encrypted = true;
        if (d.find("/JBIG2Decode") != std::string::npos || d.find("/RichMedia") != std::string::npos) hasJbig2OrRich = true;
        if (d.find("/URI") != std::string::npos) hasUri = true;
        if (d.find("/SubmitForm") != std::string::npos) hasSubmitForm = true;
        if (d.find("/Launch") != std::string::npos) hasLaunch = true;
        if (d.find("/EmbeddedFile") != std::string::npos) hasEmbeddedFile = true;

        bool objHasJs = (d.find("/JavaScript") != std::string::npos || d.find("/JS") != std::string::npos);
        if (objHasJs) hasJs = true;

        bool hasOpenOrAa = (d.find("/OpenAction") != std::string::npos || d.find("/AA") != std::string::npos);
        if (hasOpenOrAa) {
            if (objHasJs) {
                hasAutoLaunchJs = true;
            } else {
                int ref1 = parseTargetObjRef(d, "/OpenAction");
                int ref2 = parseTargetObjRef(d, "/AA");
                for (int r : {ref1, ref2}) {
                    if (r > 0 && objIndex.count(r)) {
                        const std::string& td = objects[objIndex[r]].dictText;
                        if (td.find("/JavaScript") != std::string::npos || td.find("/JS") != std::string::npos) {
                            hasAutoLaunchJs = true;
                        }
                        if (td.find("/Launch") != std::string::npos) {
                            hasLaunch = true;
                        }
                    }
                }
            }
        }

        if (obj.streamPtr && obj.streamLen > 0) {
            std::vector<uint8_t> dec;
            bool bomb = false;
            if (!applyPdfFilters(d, obj.streamPtr, obj.streamLen, dec, bomb)) {
                if (bomb) {
                    findings.push_back({"DECOMPRESSION_BOMB", 40, "PDF stream decompression bomb in obj " + std::to_string(obj.objNum), obj.offset, ""});
                }
                continue;
            }

            if (d.find("/ObjStm") != std::string::npos && !dec.empty()) {
                std::string stmStr(reinterpret_cast<const char*>(dec.data()), std::min(dec.size(), size_t(2 * 1024 * 1024)));
                std::string unesc = unescapePdfNames(stmStr, foundObfuscatedNames);
                if (unesc.find("/JavaScript") != std::string::npos || unesc.find("/JS") != std::string::npos) {
                    hasJs = true;
                    if (unesc.find("/OpenAction") != std::string::npos || unesc.find("/AA") != std::string::npos) {
                        hasAutoLaunchJs = true;
                    }
                }
                if (unesc.find("/Launch") != std::string::npos) hasLaunch = true;
                if (unesc.find("/EmbeddedFile") != std::string::npos) hasEmbeddedFile = true;
            }

            if (d.find("/EmbeddedFile") != std::string::npos && !dec.empty()) {
                bool isExec = FormatRouter::isValidatedElf(dec.data(), dec.size()) ||
                              FormatRouter::isValidatedPe(dec.data(), dec.size()) ||
                              FormatRouter::isValidatedZip(dec.data(), dec.size()) ||
                              FormatRouter::isValidatedShebang(dec.data(), dec.size());
                bool yaraHit = false;
                if (yara && yara->isAvailable()) {
                    std::vector<YaraMatch> ym;
                    yara->scanBuffer(dec.data(), dec.size(), ym);
                    yaraHit = !ym.empty();
                }
                if (yaraHit) {
                    hasEmbeddedExec = true;
                    findings.push_back({"PDF_EMBEDDED_EXEC", 100, "YARA match in PDF EmbeddedFile stream (obj " + std::to_string(obj.objNum) + ")", obj.offset, ""});
                } else if (isExec) {
                    hasEmbeddedExec = true;
                }
                artifacts.push_back({"PDF_EmbeddedFile", dec.size(), HashUtil::calculateSHA256Bytes(dec.data(), dec.size()), {"PDF_EMBEDDED_FILE"}});
            }

            if (!dec.empty() && dec.size() <= 1024 * 1024) {
                std::string decText(reinterpret_cast<const char*>(dec.data()), dec.size());
                if (hasJsObfuscation(decText)) {
                    findings.push_back({"PDF_JS_PRESENT", 15, "Obfuscated JavaScript patterns in PDF stream (obj " + std::to_string(obj.objNum) + ")", obj.offset, ""});
                }
                if (yara && yara->isAvailable()) {
                    std::vector<YaraMatch> ym;
                    yara->scanBuffer(dec.data(), dec.size(), ym);
                    if (!ym.empty() && d.find("/EmbeddedFile") == std::string::npos) {
                        findings.push_back({"PDF_EMBEDDED_EXEC", 100, "YARA match (" + ym[0].ruleName + ") in decoded PDF stream", obj.offset, ""});
                    }
                }
            }
        }
    }

    if (encrypted) findings.push_back({"PDF_ENCRYPTED_UNSCANNABLE", 5, "Encrypted PDF stream cannot be fully inspected", pdfStart, ""});
    if (foundObfuscatedNames) findings.push_back({"PDF_OBFUSCATED_NAMES", 20, "Hex-escaped PDF key names (#XX) detected", pdfStart, ""});
    if (hasAutoLaunchJs) findings.push_back({"PDF_AUTO_LAUNCH_JS", 55, "PDF OpenAction/AA triggers JavaScript", pdfStart, ""});
    else if (hasJs) findings.push_back({"PDF_JS_PRESENT", 15, "JavaScript present in PDF", pdfStart, ""});
    if (hasLaunch) findings.push_back({"PDF_LAUNCH_ACTION", 50, "PDF /Launch action detected", pdfStart, ""});
    if (hasEmbeddedExec) findings.push_back({"PDF_EMBEDDED_EXEC", 45, "Executable or archive inside PDF /EmbeddedFile", pdfStart, ""});
    else if (hasEmbeddedFile) findings.push_back({"PDF_EMBEDDED_FILE", 10, "Embedded file inside PDF", pdfStart, ""});
    if (hasUri) findings.push_back({"PDF_URI", 3, "External /URI link in PDF", pdfStart, ""});
    if (hasSubmitForm) findings.push_back({"PDF_SUBMITFORM_EXTERNAL", 10, "External /SubmitForm action in PDF", pdfStart, ""});
    if (hasJbig2OrRich) {
        int w = findings.empty() ? 10 : 20;
        findings.push_back({"PDF_JBIG2_OR_RICHMEDIA", w, "JBIG2Decode or RichMedia stream in PDF", pdfStart, ""});
    }
}

}
