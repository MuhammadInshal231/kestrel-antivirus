#include "docmedia/ArchiveScriptAnalyzer.hpp"
#include "docmedia/FormatRouter.hpp"
#include "HashUtil.hpp"
#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstring>
#include <sstream>

namespace kestrel::docmedia {

static uint16_t rLE16(const uint8_t* p) {
    return static_cast<uint16_t>(p[0] | (p[1] << 8));
}

static uint32_t rLE32(const uint8_t* p) {
    return static_cast<uint32_t>(p[0]) |
           (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) |
           (static_cast<uint32_t>(p[3]) << 24);
}

static std::string toLowerS(const std::string& s) {
    std::string r = s;
    for (char& c : r) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return r;
}

static bool isPathTraversal(const std::string& name) {
    if (name.empty()) return false;
    if (name[0] == '/' || name[0] == '\\') return true;
    if (name.size() >= 2 && std::isalpha(static_cast<unsigned char>(name[0])) && name[1] == ':') return true;
    if (name.find("..") != std::string::npos) {
        size_t pos = 0;
        while ((pos = name.find("..", pos)) != std::string::npos) {
            bool leftOk = (pos == 0 || name[pos - 1] == '/' || name[pos - 1] == '\\');
            bool rightOk = (pos + 2 == name.size() || name[pos + 2] == '/' || name[pos + 2] == '\\');
            if (leftOk && rightOk) return true;
            pos += 2;
        }
    }
    return false;
}

bool ArchiveScriptAnalyzer::walkZipInMemory(const uint8_t* data,
                                            size_t size,
                                            std::vector<ArchiveEntry>& entries,
                                            std::vector<DocFinding>& findings) {
    entries.clear();
    if (!data || size < 30) return false;
    auto tStart = std::chrono::steady_clock::now();
    uint64_t totalUncomp = 0;

    // Try Central Directory via EOCD (PK\x05\x06) at end of buffer
    size_t eocdLimit = size > 65557 ? size - 65557 : 0;
    size_t eocdPos = std::string::npos;
    for (size_t i = size - 22; i >= eocdLimit; --i) {
        if (data[i] == 'P' && data[i + 1] == 'K' && data[i + 2] == 0x05 && data[i + 3] == 0x06) {
            eocdPos = i;
            break;
        }
        if (i == 0) break;
    }

    if (eocdPos != std::string::npos && eocdPos + 22 <= size) {
        uint32_t cdSize = rLE32(data + eocdPos + 12);
        uint32_t cdOffset = rLE32(data + eocdPos + 16);
        if (static_cast<uint64_t>(cdOffset) + cdSize <= eocdPos && cdSize > 0) {
            size_t pos = cdOffset;
            size_t cdEnd = cdOffset + cdSize;
            while (pos + 46 <= cdEnd) {
                if (data[pos] != 'P' || data[pos + 1] != 'K' || data[pos + 2] != 0x01 || data[pos + 3] != 0x02) break;
                if (entries.size() >= DocLimits::MAX_ARCHIVE_ENTRIES) {
                    findings.push_back({"ARCHIVE_ENTRY_LIMIT_UNSCANNABLE", 5, "Unscanned: partial (entry limit " + std::to_string(DocLimits::MAX_ARCHIVE_ENTRIES) + ")", pos, ""});
                    return true;
                }
                auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - tStart).count();
                if (elapsed > DocLimits::MAX_ARCHIVE_TIME_MS) {
                    findings.push_back({"ARCHIVE_ENTRY_LIMIT_UNSCANNABLE", 5, "Unscanned: partial (time budget exceeded)", pos, ""});
                    return true;
                }
                uint16_t flags = rLE16(data + pos + 8);
                uint16_t method = rLE16(data + pos + 10);
                uint32_t compSz = rLE32(data + pos + 20);
                uint32_t uncompSz = rLE32(data + pos + 24);
                uint16_t nameLen = rLE16(data + pos + 28);
                uint16_t extraLen = rLE16(data + pos + 30);
                uint16_t commentLen = rLE16(data + pos + 32);
                uint32_t localOff = rLE32(data + pos + 42);
                if (pos + 46ULL + nameLen + extraLen + commentLen > cdEnd) break;
                std::string name(reinterpret_cast<const char*>(data + pos + 46), nameLen);
                pos += 46 + nameLen + extraLen + commentLen;

                totalUncomp += uncompSz;
                bool extremeRatio = (compSz > 0 && uncompSz / compSz > DocLimits::MAX_EXPANSION_RATIO &&
                                     uncompSz >= DocLimits::MIN_BOMB_EXPANDED_BYTES);
                if (extremeRatio) {
                    findings.push_back({"ARCHIVE_BOMB", 40, "ZIP entry ratio bomb: " + sanitize_for_display(name), localOff, name});
                    return false;
                }
                if (uncompSz > DocLimits::MAX_DECOMPRESSED_BYTES ||
                    totalUncomp > DocLimits::MAX_DECOMPRESSED_BYTES * 4ULL) {
                    findings.push_back({"ARCHIVE_SIZE_LIMIT_UNSCANNABLE", 5, "Unscanned: partial (size limit)", localOff, name});
                    return true;
                }
                if (localOff + 30ULL <= size && data[localOff] == 'P' && data[localOff + 1] == 'K' && data[localOff + 2] == 0x03 && data[localOff + 3] == 0x04) {
                    uint16_t lNameLen = rLE16(data + localOff + 26);
                    uint16_t lExtraLen = rLE16(data + localOff + 28);
                    size_t dataStart = static_cast<size_t>(localOff) + 30 + lNameLen + lExtraLen;
                    if (dataStart + compSz <= size) {
                        ArchiveEntry ent;
                        ent.name = name;
                        ent.flags = flags;
                        ent.method = method;
                        ent.compSize = compSz;
                        ent.uncompSize = uncompSz;
                        ent.compData = data + dataStart;
                        ent.encrypted = (flags & 0x01) != 0;
                        entries.push_back(ent);
                    }
                }
            }
            if (!entries.empty()) return true;
        }
    }

    size_t pos = 0;
    while (pos + 30 <= size) {
        if (data[pos] != 'P' || data[pos + 1] != 'K' || data[pos + 2] != 0x03 || data[pos + 3] != 0x04) {
            break;
        }
        if (entries.size() >= DocLimits::MAX_ARCHIVE_ENTRIES) {
            findings.push_back({"ARCHIVE_ENTRY_LIMIT_UNSCANNABLE", 5, "Unscanned: partial (entry limit " + std::to_string(DocLimits::MAX_ARCHIVE_ENTRIES) + ")", pos, ""});
            return true;
        }
        auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - tStart).count();
        if (elapsed > DocLimits::MAX_ARCHIVE_TIME_MS) {
            findings.push_back({"ARCHIVE_ENTRY_LIMIT_UNSCANNABLE", 5, "Unscanned: partial (time budget exceeded)", pos, ""});
            return true;
        }
        uint16_t flags = rLE16(data + pos + 6);
        uint16_t method = rLE16(data + pos + 8);
        uint32_t compSz = rLE32(data + pos + 18);
        uint32_t uncompSz = rLE32(data + pos + 22);
        uint16_t nameLen = rLE16(data + pos + 26);
        uint16_t extraLen = rLE16(data + pos + 28);

        if (pos + 30ULL + nameLen + extraLen > size) break;
        std::string name(reinterpret_cast<const char*>(data + pos + 30), nameLen);
        size_t dataStart = pos + 30 + nameLen + extraLen;

        bool extremeRatio = (compSz > 0 && uncompSz / compSz > DocLimits::MAX_EXPANSION_RATIO &&
                             uncompSz >= DocLimits::MIN_BOMB_EXPANDED_BYTES);
        if (extremeRatio) {
            findings.push_back({"ARCHIVE_BOMB", 40, "ZIP entry ratio bomb: " + sanitize_for_display(name), pos, name});
            return false;
        }
        if (uncompSz > DocLimits::MAX_DECOMPRESSED_BYTES) {
            findings.push_back({"ARCHIVE_SIZE_LIMIT_UNSCANNABLE", 5, "Unscanned: partial (size limit)", pos, name});
            return true;
        }

        if (compSz == 0 && (flags & 0x08)) {
            size_t search = dataStart;
            while (search + 4 <= size) {
                if (data[search] == 'P' && data[search + 1] == 'K' &&
                    ((data[search + 2] == 0x07 && data[search + 3] == 0x08) ||
                     (data[search + 2] == 0x03 && data[search + 3] == 0x04) ||
                     (data[search + 2] == 0x01 && data[search + 3] == 0x02))) {
                    compSz = static_cast<uint32_t>(search - dataStart);
                    break;
                }
                ++search;
            }
        }

        if (dataStart + compSz > size) break;

        ArchiveEntry ent;
        ent.name = name;
        ent.flags = flags;
        ent.method = method;
        ent.compSize = compSz;
        ent.uncompSize = uncompSz;
        ent.compData = data + dataStart;
        ent.encrypted = (flags & 0x01) != 0;
        entries.push_back(ent);

        pos = dataStart + compSz;
        if ((flags & 0x08) && pos + 16 <= size &&
            data[pos] == 'P' && data[pos + 1] == 'K' && data[pos + 2] == 0x07 && data[pos + 3] == 0x08) {
            pos += 16;
        }
    }
    return !entries.empty();
}

bool ArchiveScriptAnalyzer::extractZipEntry(const ArchiveEntry& entry,
                                            std::vector<uint8_t>& out,
                                            bool& bombHit) {
    bombHit = false;
    out.clear();
    if (entry.encrypted) return false;
    if (entry.method == 0) {
        if (entry.compSize > DocLimits::MAX_DECOMPRESSED_BYTES) {
            bombHit = true;
            return false;
        }
        out.assign(entry.compData, entry.compData + entry.compSize);
        return true;
    }
    if (entry.method == 8) {
        return FormatRouter::boundedInflate(entry.compData, entry.compSize, out, -15, bombHit);
    }
    return false;
}

static uint64_t parseOctal(const uint8_t* p, size_t n) {
    uint64_t v = 0;
    for (size_t i = 0; i < n; ++i) {
        if (p[i] == 0 || p[i] == ' ') continue;
        if (p[i] < '0' || p[i] > '7') break;
        v = (v << 3) | static_cast<uint64_t>(p[i] - '0');
    }
    return v;
}

static void walkTarInMemory(const uint8_t* data,
                            size_t size,
                            int depth,
                            std::vector<DocFinding>& findings,
                            std::vector<ExtractedArtifact>& artifacts,
                            const ArchiveScriptAnalyzer::InnerAnalyzeFn& recurseFn) {
    size_t pos = 0;
    size_t count = 0;
    while (pos + 512 <= size) {
        bool allZero = true;
        for (size_t i = 0; i < 512; ++i) {
            if (data[pos + i] != 0) { allZero = false; break; }
        }
        if (allZero) break;
        if (++count > DocLimits::MAX_ARCHIVE_ENTRIES) {
            findings.push_back({"ARCHIVE_BOMB", 40, "TAR entry count exceeds limit", pos, ""});
            break;
        }
        std::string name(reinterpret_cast<const char*>(data + pos), strnlen(reinterpret_cast<const char*>(data + pos), 100));
        uint64_t fsize = parseOctal(data + pos + 124, 12);
        uint8_t typeflag = data[pos + 156];
        pos += 512;
        if (fsize > DocLimits::MAX_DECOMPRESSED_BYTES || pos + fsize > size) {
            findings.push_back({"ARCHIVE_BOMB", 40, "TAR entry size out of bounds: " + sanitize_for_display(name), pos, name});
            break;
        }
        if (isPathTraversal(name) || typeflag == '2') {
            std::string target(reinterpret_cast<const char*>(data + pos - 512 + 157),
                               strnlen(reinterpret_cast<const char*>(data + pos - 512 + 157), 100));
            if (isPathTraversal(name) || (typeflag == '2' && isPathTraversal(target))) {
                findings.push_back({"ARCHIVE_PATH_TRAVERSAL", 45, "TAR path traversal/symlink escape: " + sanitize_for_display(name), pos, name});
            }
        }
        if ((typeflag == '0' || typeflag == 0) && fsize > 0) {
            if (recurseFn) recurseFn(name, data + pos, static_cast<size_t>(fsize), depth + 1);
            artifacts.push_back({"TAR_ENTRY:" + sanitize_for_display(name, 48), static_cast<size_t>(fsize),
                                 HashUtil::calculateSHA256Bytes(data + pos, static_cast<size_t>(fsize)), {}});
        }
        size_t padded = static_cast<size_t>((fsize + 511) & ~511ULL);
        if (pos + padded > size) break;
        pos += padded;
    }
}

void ArchiveScriptAnalyzer::analyzeArchive(DetectedFormat fmt,
                                           const uint8_t* data,
                                           size_t size,
                                           int depth,
                                           YaraEngine* yara,
                                           std::vector<DocFinding>& findings,
                                           std::vector<ExtractedArtifact>& artifacts,
                                           const InnerAnalyzeFn& recurseFn) {
    (void)yara;
    if (fmt == DetectedFormat::ARCHIVE_7Z || fmt == DetectedFormat::ARCHIVE_RAR) {
        findings.push_back({"ARCHIVE_ENCRYPTED_UNSCANNABLE", 5, formatToString(fmt) + " container contents not scanned", 0, ""});
        return;
    }
    if (depth >= DocLimits::MAX_ARCHIVE_DEPTH) {
        findings.push_back({"ARCHIVE_NESTED_DEPTH", 15, "Archive nesting depth limit (" + std::to_string(DocLimits::MAX_ARCHIVE_DEPTH) + ") reached", 0, ""});
        return;
    }

    if (fmt == DetectedFormat::GZIP) {
        std::vector<uint8_t> dec;
        bool bomb = false;
        if (!FormatRouter::boundedInflate(data, size, dec, 16 + 15, bomb)) {
            if (bomb) findings.push_back({"ARCHIVE_BOMB", 40, "GZIP decompression bomb exceeded limit", 0, ""});
            else findings.push_back({"ARCHIVE_ENCRYPTED_UNSCANNABLE", 5, "Corrupted or unsupported GZIP stream", 0, ""});
            return;
        }
        DetectedFormat innerFmt = FormatRouter::sniffFormat(dec.data(), dec.size());
        if (innerFmt == DetectedFormat::TAR) {
            walkTarInMemory(dec.data(), dec.size(), depth, findings, artifacts, recurseFn);
        } else if (recurseFn) {
            recurseFn("gzip_payload", dec.data(), dec.size(), depth + 1);
        }
        return;
    }

    if (fmt == DetectedFormat::TAR) {
        walkTarInMemory(data, size, depth, findings, artifacts, recurseFn);
        return;
    }

    if (fmt == DetectedFormat::ZIP) {
        std::vector<ArchiveEntry> entries;
        if (!walkZipInMemory(data, size, entries, findings)) return;
        size_t totalUncomp = 0;
        for (const auto& ent : entries) {
            if (isPathTraversal(ent.name)) {
                findings.push_back({"ARCHIVE_PATH_TRAVERSAL", 45, "ZIP-slip traversal path: " + sanitize_for_display(ent.name), 0, ent.name});
            }
            if (ent.encrypted) {
                findings.push_back({"ARCHIVE_ENCRYPTED_UNSCANNABLE", 5, "Encrypted ZIP entry: " + sanitize_for_display(ent.name), 0, ent.name});
                continue;
            }
            std::vector<uint8_t> dec;
            bool bomb = false;
            if (!extractZipEntry(ent, dec, bomb)) {
                if (bomb) {
                    if (ent.compSize > 0 && (DocLimits::MAX_DECOMPRESSED_BYTES / ent.compSize) > DocLimits::MAX_EXPANSION_RATIO) {
                        findings.push_back({"ARCHIVE_BOMB", 40, "ZIP decompression bomb in entry: " + sanitize_for_display(ent.name), 0, ent.name});
                    } else {
                        findings.push_back({"ARCHIVE_SIZE_LIMIT_UNSCANNABLE", 5, "Unscanned: partial (size limit)", 0, ent.name});
                    }
                    return;
                }
                continue;
            }
            totalUncomp += dec.size();
            if (totalUncomp > DocLimits::MAX_DECOMPRESSED_BYTES) {
                bool extremeTotalRatio = (size > 0 && totalUncomp / size > DocLimits::MAX_EXPANSION_RATIO &&
                                          totalUncomp >= DocLimits::MIN_BOMB_EXPANDED_BYTES);
                if (extremeTotalRatio) {
                    findings.push_back({"ARCHIVE_BOMB", 40, "Total decompressed archive ratio bomb", 0, ent.name});
                } else {
                    findings.push_back({"ARCHIVE_SIZE_LIMIT_UNSCANNABLE", 5, "Unscanned: partial (size limit)", 0, ent.name});
                }
                return;
            }
            DetectedFormat innerFmt = FormatRouter::sniffFormat(dec.data(), dec.size());
            if (innerFmt == DetectedFormat::ELF || innerFmt == DetectedFormat::PE) {
                findings.push_back({"ARCHIVE_EXEC_INSIDE", 15, "Executable inside archive: " + sanitize_for_display(ent.name), 0, ent.name});
            }
            if (!dec.empty() && recurseFn) {
                recurseFn(ent.name, dec.data(), dec.size(), depth + 1);
            }
            artifacts.push_back({"ZIP_ENTRY:" + sanitize_for_display(ent.name, 48), dec.size(),
                                 HashUtil::calculateSHA256Bytes(dec.data(), dec.size()), {}});
        }
    }
}

void ArchiveScriptAnalyzer::analyzeScriptOrLure(DetectedFormat fmt,
                                                const std::string& filename,
                                                const uint8_t* data,
                                                size_t size,
                                                std::vector<DocFinding>& findings) {
    (void)filename;
    if (!data || size == 0) return;
    std::string raw(reinterpret_cast<const char*>(data), std::min(size, size_t(512 * 1024)));
    std::string lower = toLowerS(raw);

    if (fmt == DetectedFormat::DESKTOP) {
        if (lower.find("exec=") != std::string::npos &&
            (lower.find("/bin/sh") != std::string::npos || lower.find("bash -c") != std::string::npos ||
             lower.find("curl") != std::string::npos || lower.find("wget") != std::string::npos ||
             lower.find("/tmp/") != std::string::npos || lower.find("terminal=false") != std::string::npos)) {
            findings.push_back({"DESKTOP_EXEC_LURE", 40, "Suspicious .desktop Exec= lure", 0, ""});
        }
    } else if (fmt == DetectedFormat::LNK) {
        if (lower.find("powershell") != std::string::npos || lower.find("cmd.exe") != std::string::npos ||
            lower.find("mshta") != std::string::npos || lower.find("\\appdata\\") != std::string::npos ||
            lower.find("\\temp\\") != std::string::npos) {
            findings.push_back({"LNK_SUSPICIOUS_TARGET", 40, "Suspicious .lnk shortcut target/arguments", 0, ""});
        }
    } else if (fmt == DetectedFormat::HTA || fmt == DetectedFormat::SCRIPT) {
        std::string persistMatch;
        std::string obfMatch;
        bool hasHiddenDrop = false;
        bool hasChmodExec = false;
        bool hasDownloadToFile = false;
        std::string hiddenMatch;
        size_t pos = 0;
        size_t lineNum = 0;
        auto isPersistPath = [](const std::string& s) {
            return (s.find("authorized_keys") != std::string::npos ||
                    s.find("/etc/cron") != std::string::npos ||
                    s.find("/etc/systemd/system") != std::string::npos ||
                    s.find(".config/autostart") != std::string::npos ||
                    s.find(".bashrc") != std::string::npos ||
                    s.find(".zshrc") != std::string::npos);
        };
        auto checkCopyDest = [&](const std::string& ln) -> bool {
            std::istringstream iss(ln);
            std::string tok;
            std::vector<std::string> args;
            while (iss >> tok) {
                if (!tok.empty() && tok[0] == '-') {
                    if (tok == "-t" && (iss >> tok)) {
                        if (isPersistPath(tok)) return true;
                    }
                    continue;
                }
                if (tok == ">" || tok == ">>" || tok == "2>" || tok == "2>&1" || tok == "|" || tok == "&&" || tok == ";") break;
                args.push_back(tok);
            }
            if (args.size() >= 3 && (args[0] == "cp" || args[0] == "mv" || args[0] == "install" || args[0] == "ln")) {
                return isPersistPath(args.back());
            }
            return false;
        };
        while (pos < lower.size()) {
            ++lineNum;
            size_t nl = lower.find('\n', pos);
            if (nl == std::string::npos) nl = lower.size();
            std::string line = lower.substr(pos, nl - pos);
            std::string rawLine = raw.substr(pos, nl - pos);
            pos = nl + 1;
            size_t first = line.find_first_not_of(" \t\r");
            if (first == std::string::npos || line[first] == '#') continue;

            bool isReadOrRemove = (line.find("rm ", first) == first || line.find("grep ", first) == first ||
                                   line.find("cat ", first) == first || line.find("ls ", first) == first ||
                                   line.find("test ", first) == first || line.find("[ ", first) == first);
            if (!isReadOrRemove) {
                size_t redirPos = line.find(">>");
                if (redirPos == std::string::npos) redirPos = line.find(" > ");
                size_t teePos = line.find("tee ");
                bool redirWrite = (redirPos != std::string::npos && isPersistPath(line.substr(redirPos))) ||
                                  (teePos != std::string::npos && isPersistPath(line.substr(teePos)));
                bool copyWrite = checkCopyDest(line.substr(first));
                bool pyWrite = (line.find("open(") != std::string::npos &&
                                (line.find("'w'") != std::string::npos || line.find("\"w\"") != std::string::npos ||
                                 line.find("'a'") != std::string::npos || line.find("\"a\"") != std::string::npos) &&
                                isPersistPath(line));
                if ((redirWrite || copyWrite || pyWrite) && persistMatch.empty()) {
                    persistMatch = "L" + std::to_string(lineNum) + ": " + sanitize_for_display(rawLine.substr(first), 80);
                }
                if ((redirPos != std::string::npos && line.find("/.", redirPos) != std::string::npos) ||
                    (line.find("curl ", first) != std::string::npos && line.find(" -o /.", first) != std::string::npos)) {
                    hasHiddenDrop = true;
                    if (hiddenMatch.empty()) hiddenMatch = "L" + std::to_string(lineNum) + ": " + sanitize_for_display(rawLine.substr(first), 80);
                }
            }

            if (line.find("chmod +x") != std::string::npos || line.find("chmod 7") != std::string::npos) {
                hasChmodExec = true;
            }
            if ((line.find("curl ") != std::string::npos && (line.find(" -o ") != std::string::npos || line.find(" > ") != std::string::npos)) ||
                (line.find("wget ") != std::string::npos && (line.find(" -o ") != std::string::npos || line.find(" > ") != std::string::npos))) {
                hasDownloadToFile = true;
            }

            bool hasPipeToShell = (line.find("| sh") != std::string::npos || line.find("| bash") != std::string::npos ||
                                   line.find("|bash") != std::string::npos || line.find("|sh") != std::string::npos ||
                                   line.find("| /bin/sh") != std::string::npos || line.find("| /bin/bash") != std::string::npos ||
                                   line.find("| eval") != std::string::npos || line.find("| source") != std::string::npos ||
                                   line.find("| python") != std::string::npos || line.find("| perl") != std::string::npos);
            bool hasDownload = (line.find("curl ") != std::string::npos || line.find("wget ") != std::string::npos);
            bool hasDecode = (line.find("base64 -d") != std::string::npos || line.find("base64 --decode") != std::string::npos ||
                              line.find("xxd -r -p") != std::string::npos);
            bool hasEvalDecode = ((line.find("eval ") != std::string::npos || line.find("source ") != std::string::npos) && hasDecode);
            if ((line.find("-encodedcommand") != std::string::npos ||
                (hasDownload && hasPipeToShell) ||
                (hasDecode && hasPipeToShell) ||
                hasEvalDecode) && obfMatch.empty()) {
                obfMatch = "L" + std::to_string(lineNum) + ": " + sanitize_for_display(rawLine.substr(first), 80);
            }
        }
        if (obfMatch.empty() && hasDownloadToFile && hasChmodExec) {
            obfMatch = "download + chmod +x chain";
        }
        if (!persistMatch.empty()) {
            findings.push_back({"SCRIPT_PERSISTENCE_DROP", 45, "Script writes to persistence location (" + persistMatch + ")", 0, ""});
        }
        if (!obfMatch.empty()) {
            findings.push_back({"SCRIPT_OBFUSCATED_EXEC", 40, "Obfuscated/download-and-execute script pattern (" + obfMatch + ")", 0, ""});
        }
        if (hasHiddenDrop && hasChmodExec) {
            findings.push_back({"SCRIPT_HIDDEN_DROP_EXEC", 35, "Script drops hidden file and marks executable (" + hiddenMatch + ")", 0, ""});
        }
    }
}

}
