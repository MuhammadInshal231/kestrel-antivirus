#include "PeAnalyzer.hpp"
#include "FuzzyHash.hpp"
#include "HashUtil.hpp"
#include "HeuristicConfig.hpp"
#include <fstream>
#include <algorithm>
#include <cstring>
#include <map>
#include <sstream>

namespace kestrel {

// Standard Windows Ordinal Lookups for ws2_32 / wsock32 / oleaut32
static const std::map<uint16_t, std::string> WS2_32_ORDINALS = {
    {1, "accept"}, {2, "bind"}, {3, "closesocket"}, {4, "connect"},
    {9, "htons"}, {10, "inet_addr"}, {11, "inet_ntoa"}, {12, "ioctlsocket"},
    {13, "listen"}, {15, "recv"}, {16, "recvfrom"}, {17, "select"},
    {18, "send"}, {19, "sendto"}, {20, "setsockopt"}, {21, "shutdown"},
    {22, "socket"}, {23, "gethostbyaddr"}, {51, "gethostname"},
    {52, "getprotobyname"}, {115, "WSAStartup"}, {116, "WSACleanup"}
};

static const std::map<uint16_t, std::string> OLEAUT32_ORDINALS = {
    {2, "SysAllocString"}, {3, "SysReAllocString"}, {4, "SysAllocStringLen"},
    {6, "SysFreeString"}, {7, "SysStringLen"}, {8, "VariantInit"},
    {9, "VariantClear"}, {10, "VariantCopy"}
};

std::string PeAnalyzer::resolveOrdinal(const std::string& dllName, uint16_t ordinal) {
    if (dllName == "ws2_32" || dllName == "wsock32") {
        auto it = WS2_32_ORDINALS.find(ordinal);
        if (it != WS2_32_ORDINALS.end()) return it->second;
    } else if (dllName == "oleaut32") {
        auto it = OLEAUT32_ORDINALS.find(ordinal);
        if (it != OLEAUT32_ORDINALS.end()) return it->second;
    }
    return "ord" + std::to_string(ordinal);
}

#pragma pack(push, 1)
struct DosHeader {
    uint16_t e_magic;    // 0x5A4D ("MZ")
    uint16_t e_cblp;
    uint16_t e_cp;
    uint16_t e_crlc;
    uint16_t e_cparhdr;
    uint16_t e_minalloc;
    uint16_t e_maxalloc;
    uint16_t e_ss;
    uint16_t e_sp;
    uint16_t e_csum;
    uint16_t e_ip;
    uint16_t e_cs;
    uint16_t e_lfarlc;
    uint16_t e_ovno;
    uint16_t e_res[4];
    uint16_t e_oemid;
    uint16_t e_oeminfo;
    uint16_t e_res2[10];
    int32_t  e_lfanew;   // Offset to NT Header
};

struct FileHeader {
    uint16_t Machine;
    uint16_t NumberOfSections;
    uint32_t TimeDateStamp;
    uint32_t PointerToSymbolTable;
    uint32_t NumberOfSymbols;
    uint16_t SizeOfOptionalHeader;
    uint16_t Characteristics;
};

struct ImageDataDirectory {
    uint32_t VirtualAddress;
    uint32_t Size;
};

struct ImageSectionHeader {
    char     Name[8];
    uint32_t VirtualSize;
    uint32_t VirtualAddress;
    uint32_t SizeOfRawData;
    uint32_t PointerToRawData;
    uint32_t PointerToRelocations;
    uint32_t PointerToLinenumbers;
    uint16_t NumberOfRelocations;
    uint16_t NumberOfLinenumbers;
    uint32_t Characteristics;
};

struct ImageImportDescriptor {
    uint32_t OriginalFirstThunk; // RVA to INT
    uint32_t TimeDateStamp;
    uint32_t ForwarderChain;
    uint32_t Name;               // RVA to DLL name
    uint32_t FirstThunk;         // RVA to IAT
};
#pragma pack(pop)

bool PeAnalyzer::analyzeFile(const std::filesystem::path& path, StructuralFeatures& features) {
    std::ifstream file(path, std::ios::binary);
    if (!file.is_open()) return false;

    file.seekg(0, std::ios::end);
    size_t fileSize = file.tellg();
    file.seekg(0, std::ios::beg);

    if (fileSize > config::MAX_ANALYSIS_FILE_SIZE || fileSize < sizeof(DosHeader)) {
        return false;
    }

    std::vector<unsigned char> buffer(fileSize);
    if (!file.read(reinterpret_cast<char*>(buffer.data()), fileSize)) {
        return false;
    }

    return analyze(buffer.data(), buffer.size(), features);
}

bool PeAnalyzer::analyze(const unsigned char* data, size_t length, StructuralFeatures& features) {
    if (!data || length < sizeof(DosHeader)) return false;

    const DosHeader* dos = reinterpret_cast<const DosHeader*>(data);
    if (dos->e_magic != 0x5A4D) { // "MZ"
        return false;
    }

    // Verify e_lfanew offset bounds
    if (dos->e_lfanew < 0 || static_cast<size_t>(dos->e_lfanew + 4 + sizeof(FileHeader)) > length) {
        return false;
    }

    const unsigned char* ntHeader = data + dos->e_lfanew;
    if (std::memcmp(ntHeader, "PE\0\0", 4) != 0) {
        return false;
    }

    features.isPe = true;
    const FileHeader* fileHdr = reinterpret_cast<const FileHeader*>(ntHeader + 4);
    features.architecture = (fileHdr->Machine == 0x8664) ? "x86_64 (PE32+)" :
                            (fileHdr->Machine == 0x014c) ? "x86 (PE32)" : "PE";

    uint16_t numSections = fileHdr->NumberOfSections;
    if (numSections > config::MAX_PE_SECTIONS) {
        features.hasOddSections = true;
        return true;
    }

    const unsigned char* optHdr = ntHeader + 4 + sizeof(FileHeader);
    size_t optHdrOffset = (ntHeader - data) + 4 + sizeof(FileHeader);
    if (optHdrOffset + fileHdr->SizeOfOptionalHeader > length) {
        return true;
    }

    uint16_t magic = *reinterpret_cast<const uint16_t*>(optHdr);
    bool is64Bit = (magic == 0x020B);

    // Read Data Directory for Imports
    uint32_t importRva = 0;
    uint32_t importSize = 0;
    if (is64Bit && fileHdr->SizeOfOptionalHeader >= 240) {
        const ImageDataDirectory* dataDirs = reinterpret_cast<const ImageDataDirectory*>(optHdr + 112);
        importRva = dataDirs[1].VirtualAddress;
        importSize = dataDirs[1].Size;
    } else if (!is64Bit && fileHdr->SizeOfOptionalHeader >= 224) {
        const ImageDataDirectory* dataDirs = reinterpret_cast<const ImageDataDirectory*>(optHdr + 96);
        importRva = dataDirs[1].VirtualAddress;
        importSize = dataDirs[1].Size;
    }

    // Read Sections
    const unsigned char* secPtr = optHdr + fileHdr->SizeOfOptionalHeader;
    size_t secTableOffset = secPtr - data;
    if (secTableOffset + (numSections * sizeof(ImageSectionHeader)) > length) {
        return true;
    }

    auto rvaToOffset = [&](uint32_t rva) -> size_t {
        for (uint16_t i = 0; i < numSections; ++i) {
            const ImageSectionHeader* sec = reinterpret_cast<const ImageSectionHeader*>(secPtr + (i * sizeof(ImageSectionHeader)));
            if (rva >= sec->VirtualAddress && rva < sec->VirtualAddress + sec->VirtualSize) {
                uint32_t delta = rva - sec->VirtualAddress;
                return sec->PointerToRawData + delta;
            }
        }
        return 0;
    };

    for (uint16_t i = 0; i < numSections; ++i) {
        const ImageSectionHeader* sec = reinterpret_cast<const ImageSectionHeader*>(secPtr + (i * sizeof(ImageSectionHeader)));

        char nameBuf[9] = {0};
        std::memcpy(nameBuf, sec->Name, 8);
        std::string sName = nameBuf;

        // Check odd section names
        std::string sNameLower = sName;
        std::transform(sNameLower.begin(), sNameLower.end(), sNameLower.begin(), ::tolower);
        if (sNameLower.find("upx") != std::string::npos || sNameLower.find("pack") != std::string::npos) {
            features.hasOddSections = true;
            features.oddSectionNames.push_back(sName);
        }

        if (sec->PointerToRawData + sec->SizeOfRawData <= length && sec->SizeOfRawData > 0) {
            const unsigned char* secData = data + sec->PointerToRawData;
            double entropy = EntropyUtil::calculateShannonEntropy(secData, sec->SizeOfRawData);

            SectionInfo sInfo;
            sInfo.name = sName;
            sInfo.virtualAddress = sec->VirtualAddress;
            sInfo.size = sec->SizeOfRawData;
            sInfo.entropy = entropy;
            sInfo.sha256 = HashUtil::calculateSHA256Bytes(secData, sec->SizeOfRawData);
            sInfo.md5 = HashUtil::calculateMD5Bytes(secData, sec->SizeOfRawData);
            features.sections.push_back(sInfo);

            if (entropy > features.maxSectionEntropy) {
                features.maxSectionEntropy = entropy;
                features.highestEntropySectionName = sName;
            }

            if (entropy > config::HIGH_ENTROPY_THRESHOLD && sInfo.size > 512) {
                features.hasHighEntropySection = true;
            }
        }
    }

    // Compute IMPHASH according to pefile algorithm
    // 1. For each imported DLL, build "dllname.funcname" lowercase (strip .dll/.ocx/.sys from dll name)
    // 2. Resolve ordinals for ws2_32/wsock32/oleaut32, otherwise "ord<N>"
    // 3. Join with commas, then MD5 the string
    std::vector<std::string> imphashItems;
    if (importRva > 0 && importSize > 0) {
        size_t importOffset = rvaToOffset(importRva);
        if (importOffset > 0 && importOffset < length) {
            const ImageImportDescriptor* desc = reinterpret_cast<const ImageImportDescriptor*>(data + importOffset);
            while (desc->Name != 0 && (reinterpret_cast<const unsigned char*>(desc) + sizeof(ImageImportDescriptor) <= data + length)) {
                size_t nameOffset = rvaToOffset(desc->Name);
                if (nameOffset > 0 && nameOffset < length) {
                    std::string dllName = reinterpret_cast<const char*>(data + nameOffset);
                    std::transform(dllName.begin(), dllName.end(), dllName.begin(), ::tolower);
                    // Strip extension: .dll, .sys, .ocx
                    for (const std::string ext : {".dll", ".sys", ".ocx"}) {
                        if (dllName.size() > ext.size() && dllName.rfind(ext) == dllName.size() - ext.size()) {
                            dllName = dllName.substr(0, dllName.size() - ext.size());
                            break;
                        }
                    }

                    uint32_t thunkRva = desc->OriginalFirstThunk ? desc->OriginalFirstThunk : desc->FirstThunk;
                    size_t thunkOffset = rvaToOffset(thunkRva);
                    if (thunkOffset > 0 && thunkOffset < length) {
                        size_t curThunk = thunkOffset;
                        uint32_t impCount = 0;
                        while (curThunk + (is64Bit ? 8 : 4) <= length && impCount++ < config::MAX_PE_IMPORTS) {
                            uint64_t val = is64Bit ? *reinterpret_cast<const uint64_t*>(data + curThunk) :
                                                     *reinterpret_cast<const uint32_t*>(data + curThunk);
                            if (val == 0) break;

                            uint64_t ordinalFlag = is64Bit ? 0x8000000000000000ULL : 0x80000000UL;
                            std::string funcName;
                            if (val & ordinalFlag) {
                                uint16_t ord = static_cast<uint16_t>(val & 0xFFFF);
                                funcName = resolveOrdinal(dllName, ord);
                            } else {
                                size_t ibtOffset = rvaToOffset(static_cast<uint32_t>(val));
                                if (ibtOffset + 2 < length) {
                                    funcName = reinterpret_cast<const char*>(data + ibtOffset + 2);
                                    std::transform(funcName.begin(), funcName.end(), funcName.begin(), ::tolower);
                                }
                            }

                            if (!funcName.empty()) {
                                imphashItems.push_back(dllName + "." + funcName);
                            }

                            curThunk += (is64Bit ? 8 : 4);
                        }
                    }
                }
                desc++;
            }
        }
    }

    if (!imphashItems.empty()) {
        std::string joined = "";
        for (size_t i = 0; i < imphashItems.size(); ++i) {
            joined += imphashItems[i];
            if (i + 1 < imphashItems.size()) joined += ",";
        }
        features.imphash = HashUtil::calculateMD5Bytes(reinterpret_cast<const unsigned char*>(joined.data()), joined.size());
    }

    return true;
}

} // namespace kestrel
