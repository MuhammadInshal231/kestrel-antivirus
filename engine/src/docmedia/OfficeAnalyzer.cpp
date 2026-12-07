#include "docmedia/OfficeAnalyzer.hpp"
#include "docmedia/ArchiveScriptAnalyzer.hpp"
#include "docmedia/FormatRouter.hpp"
#include "HashUtil.hpp"
#include <algorithm>
#include <cctype>
#include <cstring>

namespace kestrel::docmedia {

static std::string toLowerOff(const std::string& s) {
    std::string r = s;
    for (char& c : r) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return r;
}

static uint32_t le32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

static uint16_t le16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}

static void inspectVbaText(const std::string& vbaText,
                           uint64_t offset,
                           std::vector<DocFinding>& findings) {
    std::string lower = toLowerOff(vbaText);
    bool hasAutoExec = (lower.find("autoopen") != std::string::npos ||
                        lower.find("autoexec") != std::string::npos ||
                        lower.find("document_open") != std::string::npos ||
                        lower.find("workbook_open") != std::string::npos ||
                        lower.find("auto_open") != std::string::npos);

    bool hasSusApi = (lower.find("wscript.shell") != std::string::npos ||
                      lower.find("createobject") != std::string::npos ||
                      lower.find("powershell") != std::string::npos ||
                      lower.find("urldownloadtofile") != std::string::npos ||
                      lower.find("xmlhttp") != std::string::npos ||
                      lower.find("environ(") != std::string::npos ||
                      lower.find("shell(") != std::string::npos ||
                      lower.find("shell ") != std::string::npos ||
                      lower.find("chr(") != std::string::npos);

    if (hasAutoExec && hasSusApi) {
        findings.push_back({"OFFICE_AUTOEXEC_MACRO", 65, "VBA auto-exec macro with suspicious API calls", offset, ""});
    } else if (hasAutoExec) {
        findings.push_back({"OFFICE_AUTOEXEC_MACRO", 40, "VBA auto-exec macro entry point", offset, ""});
    } else {
        findings.push_back({"OFFICE_VBA_MACRO", 20, "VBA macro storage present", offset, ""});
    }
}

static void analyzeOoxmlOrOdf(DetectedFormat fmt,
                              const uint8_t* data,
                              size_t size,
                              YaraEngine* yara,
                              std::vector<DocFinding>& findings,
                              std::vector<ExtractedArtifact>& artifacts) {
    std::vector<ArchiveEntry> entries;
    if (!ArchiveScriptAnalyzer::walkZipInMemory(data, size, entries, findings)) return;

    for (const auto& ent : entries) {
        std::string nl = toLowerOff(ent.name);
        if (ent.encrypted) {
            findings.push_back({"OFFICE_ENCRYPTED_UNSCANNABLE", 5, "Encrypted Office entry: " + sanitize_for_display(ent.name), 0, ent.name});
            continue;
        }
        std::vector<uint8_t> dec;
        bool bomb = false;
        if (!ArchiveScriptAnalyzer::extractZipEntry(ent, dec, bomb)) {
            if (bomb) {
                findings.push_back({"DECOMPRESSION_BOMB", 40, "Office XML decompression bomb in " + sanitize_for_display(ent.name), 0, ent.name});
                return;
            }
            continue;
        }

        if (nl.find("vbaproject.bin") != std::string::npos) {
            std::string raw(reinterpret_cast<const char*>(dec.data()), dec.size());
            inspectVbaText(raw, 0, findings);
            artifacts.push_back({"vbaProject.bin", dec.size(), HashUtil::calculateSHA256Bytes(dec.data(), dec.size()), {"OFFICE_VBA_MACRO"}});
        } else if (fmt == DetectedFormat::ODF && (nl.find("scripts/") == 0 || nl.find("basic/") == 0)) {
            findings.push_back({"OFFICE_VBA_MACRO", 20, "ODF script/macro entry: " + sanitize_for_display(ent.name), 0, ent.name});
        } else if (nl.size() > 5 && nl.substr(nl.size() - 5) == ".rels") {
            std::string rels(reinterpret_cast<const char*>(dec.data()), std::min(dec.size(), size_t(512 * 1024)));
            std::string rl = toLowerOff(rels);
            if (rl.find("targetmode=\"external\"") != std::string::npos &&
                (rl.find("http://") != std::string::npos || rl.find("https://") != std::string::npos || rl.find("\\\\") != std::string::npos)) {
                if (rl.find("attachedtemplate") != std::string::npos ||
                    rl.find("oleobject") != std::string::npos ||
                    rl.find("frame") != std::string::npos ||
                    rl.find("externallink") != std::string::npos) {
                    findings.push_back({"OFFICE_REMOTE_TEMPLATE", 50, "Remote external template/OLE relationship in " + sanitize_for_display(ent.name), 0, ent.name});
                }
            }
        } else if (nl.find(".xml") != std::string::npos) {
            std::string xml(reinterpret_cast<const char*>(dec.data()), std::min(dec.size(), size_t(512 * 1024)));
            std::string xl = toLowerOff(xml);
            if (xl.find("ddeauto") != std::string::npos || xl.find("dde ") != std::string::npos) {
                findings.push_back({"OFFICE_DDE", 45, "DDE field command in " + sanitize_for_display(ent.name), 0, ent.name});
            }
        } else if (nl.find("embeddings/") != std::string::npos || nl.find("activex/") != std::string::npos) {
            DetectedFormat innerFmt = FormatRouter::sniffFormat(dec.data(), dec.size());
            if (innerFmt == DetectedFormat::ELF || innerFmt == DetectedFormat::PE || innerFmt == DetectedFormat::SCRIPT) {
                findings.push_back({"OFFICE_OLE_EMBEDDED_EXEC", 50, "Executable embedded in Office: " + sanitize_for_display(ent.name), 0, ent.name});
            }
            if (yara && yara->isAvailable()) {
                std::vector<YaraMatch> ym;
                yara->scanBuffer(dec.data(), dec.size(), ym);
                if (!ym.empty()) {
                    findings.push_back({"OFFICE_OLE_EMBEDDED_EXEC", 100, "YARA match in Office embedded object: " + sanitize_for_display(ent.name), 0, ent.name});
                }
            }
        }
    }
}

static void analyzeOle2(const uint8_t* data,
                        size_t size,
                        YaraEngine* yara,
                        std::vector<DocFinding>& findings,
                        std::vector<ExtractedArtifact>& artifacts) {
    if (size < 512) return;
    uint16_t secShift = le16(data + 30);
    if (secShift < 7 || secShift > 16) return;
    size_t secSize = size_t(1) << secShift;
    uint32_t dirStart = le32(data + 48);

    std::vector<uint32_t> fat;
    for (int i = 0; i < 109; ++i) {
        uint32_t fatSec = le32(data + 76 + i * 4);
        if (fatSec == 0xFFFFFFFFu) break;
        uint64_t off = 512ULL + static_cast<uint64_t>(fatSec) * secSize;
        if (off + secSize > size) break;
        for (size_t j = 0; j + 4 <= secSize; j += 4) {
            fat.push_back(le32(data + off + j));
        }
    }

    bool hasVba = false;
    bool hasEncrypted = false;
    bool hasXlm = false;
    uint32_t curDir = dirStart;
    std::vector<uint32_t> visited;
    while (curDir != 0xFFFFFFFEu && curDir != 0xFFFFFFFFu && visited.size() < 256) {
        if (std::find(visited.begin(), visited.end(), curDir) != visited.end()) break;
        visited.push_back(curDir);
        uint64_t off = 512ULL + static_cast<uint64_t>(curDir) * secSize;
        if (off + secSize > size) break;
        for (size_t e = 0; e + 128 <= secSize; e += 128) {
            uint16_t nameBytes = le16(data + off + e + 64);
            if (nameBytes == 0 || nameBytes > 64) continue;
            std::string entryName;
            for (uint16_t k = 0; k + 1 < nameBytes; k += 2) {
                char ch = static_cast<char>(data[off + e + k]);
                if (ch >= 0x20 && ch < 0x7F) entryName.push_back(ch);
            }
            std::string el = toLowerOff(entryName);
            if (el == "vba" || el == "_vba_project" || el == "macros") hasVba = true;
            if (el == "encryptedpackage" || el == "encryptioninfo") hasEncrypted = true;
            if (el == "workbook" || el == "book") {
                std::string raw(reinterpret_cast<const char*>(data), std::min(size, size_t(2 * 1024 * 1024)));
                if (toLowerOff(raw).find("exec(") != std::string::npos || raw.find("CALL(") != std::string::npos) {
                    hasXlm = true;
                }
            }
        }
        if (curDir < fat.size()) curDir = fat[curDir];
        else break;
    }

    if (hasEncrypted) {
        findings.push_back({"OFFICE_ENCRYPTED_UNSCANNABLE", 5, "Encrypted OLE2 package cannot be inspected", 0, ""});
    }
    if (hasXlm) {
        findings.push_back({"OFFICE_XLM_MACRO", 40, "Excel 4.0 XLM macro indicators in OLE2", 0, ""});
    }
    if (hasVba) {
        std::string raw(reinterpret_cast<const char*>(data), std::min(size, size_t(4 * 1024 * 1024)));
        inspectVbaText(raw, 0, findings);
        artifacts.push_back({"OLE2_VBA", size, HashUtil::calculateSHA256Bytes(data, size), {"OFFICE_VBA_MACRO"}});
    }
    if (yara && yara->isAvailable()) {
        std::vector<YaraMatch> ym;
        yara->scanBuffer(data, size, ym);
        if (!ym.empty()) {
            findings.push_back({"OFFICE_OLE_EMBEDDED_EXEC", 100, "YARA match (" + ym[0].ruleName + ") in OLE2", 0, ""});
        }
    }
}

static std::vector<uint8_t> decodeHexBlob(const std::string& hex) {
    std::vector<uint8_t> out;
    int hi = -1;
    for (unsigned char c : hex) {
        if (std::isspace(c)) continue;
        if (!std::isxdigit(c)) break;
        int v = std::isdigit(c) ? c - '0' : std::tolower(c) - 'a' + 10;
        if (hi < 0) hi = v;
        else {
            out.push_back(static_cast<uint8_t>((hi << 4) | v));
            hi = -1;
        }
        if (out.size() >= 8 * 1024 * 1024) break;
    }
    return out;
}

static void analyzeRtf(const uint8_t* data,
                       size_t size,
                       YaraEngine* yara,
                       std::vector<DocFinding>& findings,
                       std::vector<ExtractedArtifact>& artifacts) {
    std::string rtf(reinterpret_cast<const char*>(data), std::min(size, size_t(8 * 1024 * 1024)));
    std::string rl = toLowerOff(rtf);

    int depth = 0;
    int maxDepth = 0;
    int emptyGroups = 0;
    for (size_t i = 0; i < rtf.size(); ++i) {
        if (rtf[i] == '{') {
            depth++;
            if (depth > maxDepth) maxDepth = depth;
            if (i + 1 < rtf.size() && rtf[i + 1] == '}') emptyGroups++;
        } else if (rtf[i] == '}') {
            if (depth > 0) depth--;
        }
    }
    if (maxDepth > 128 || emptyGroups > 200) {
        findings.push_back({"RTF_OBFUSCATION", 20, "RTF excessive group nesting/junk obfuscation", 0, ""});
    }

    if (rl.find("0002ce02-0000-0000-c000-000000000046") != std::string::npos ||
        rl.find("equation.3") != std::string::npos) {
        findings.push_back({"RTF_EQUATION_EXPLOIT_CLSID", 70, "RTF Equation Editor CLSID (CVE-2017-11882 family)", 0, ""});
    }

    size_t objPos = 0;
    int objCount = 0;
    int maxObjWeight = 0;
    uint64_t firstObjOffset = 0;
    std::string objEvidence;
    while ((objPos = rl.find("\\objdata", objPos)) != std::string::npos) {
        if (objCount == 0) firstObjOffset = objPos;
        objCount++;
        size_t hexStart = objPos + 8;
        while (hexStart < rtf.size() && (std::isspace(static_cast<unsigned char>(rtf[hexStart])) || rtf[hexStart] == '\\')) {
            if (rtf[hexStart] == '\\') {
                while (hexStart < rtf.size() && !std::isspace(static_cast<unsigned char>(rtf[hexStart])) && rtf[hexStart] != '{') ++hexStart;
            } else {
                ++hexStart;
            }
        }
        size_t hexEnd = rtf.find('}', hexStart);
        if (hexEnd == std::string::npos) hexEnd = rtf.size();
        auto decoded = decodeHexBlob(rtf.substr(hexStart, hexEnd - hexStart));
        if (!decoded.empty()) {
            bool isExecOrOle = FormatRouter::isValidatedElf(decoded.data(), decoded.size()) ||
                               FormatRouter::isValidatedPe(decoded.data(), decoded.size()) ||
                               (decoded.size() >= 8 && std::memcmp(decoded.data(), "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1", 8) == 0);
            std::string decStr(reinterpret_cast<const char*>(decoded.data()), decoded.size());
            std::string decLow = toLowerOff(decStr);
            bool hasDangerousType = (decLow.find("equation.3") != std::string::npos ||
                                     decLow.find("package") != std::string::npos ||
                                     decLow.find("word.document") != std::string::npos ||
                                     decLow.find("excel.sheet") != std::string::npos);
            if (hasDangerousType) {
                maxObjWeight = std::max(maxObjWeight, 55);
                objEvidence = "Dangerous OLE/Package/Macro object inside RTF \\objdata";
            } else if (isExecOrOle) {
                maxObjWeight = std::max(maxObjWeight, 50);
                objEvidence = "Decoded OLE/executable inside RTF \\objdata";
            } else {
                maxObjWeight = std::max(maxObjWeight, 40);
                if (objEvidence.empty()) objEvidence = "Embedded \\objdata blob in RTF";
            }
            if (yara && yara->isAvailable()) {
                std::vector<YaraMatch> ym;
                yara->scanBuffer(decoded.data(), decoded.size(), ym);
                if (!ym.empty()) {
                    maxObjWeight = 100;
                    objEvidence = "YARA match in decoded RTF \\objdata";
                }
            }
            artifacts.push_back({"RTF_OBJDATA", decoded.size(), HashUtil::calculateSHA256Bytes(decoded.data(), decoded.size()), {"RTF_OBJDATA"}});
        } else {
            maxObjWeight = std::max(maxObjWeight, 40);
            if (objEvidence.empty()) objEvidence = "RTF \\objdata tag present";
        }
        objPos = hexEnd;
    }
    if (objCount > 0) {
        findings.push_back({"RTF_OBJDATA", maxObjWeight, objEvidence + " (count: " + std::to_string(objCount) + ")", firstObjOffset, ""});
    }
}

void OfficeAnalyzer::analyze(DetectedFormat fmt,
                             const uint8_t* data,
                             size_t size,
                             YaraEngine* yara,
                             std::vector<DocFinding>& findings,
                             std::vector<ExtractedArtifact>& artifacts) {
    if (!data || size == 0) return;
    switch (fmt) {
        case DetectedFormat::OOXML:
        case DetectedFormat::ODF:
            analyzeOoxmlOrOdf(fmt, data, size, yara, findings, artifacts);
            break;
        case DetectedFormat::OLE2:
            analyzeOle2(data, size, yara, findings, artifacts);
            break;
        case DetectedFormat::RTF:
            analyzeRtf(data, size, yara, findings, artifacts);
            break;
        default:
            break;
    }
}

}
