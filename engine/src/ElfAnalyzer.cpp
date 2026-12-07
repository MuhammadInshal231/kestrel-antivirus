#include "ElfAnalyzer.hpp"
#include "FuzzyHash.hpp"
#include "HashUtil.hpp"
#include "HeuristicConfig.hpp"
#include <elf.h>
#include <fstream>
#include <algorithm>
#include <cstring>
#include <set>
#include <unistd.h>

namespace kestrel {

// Suspicious functions commonly associated with rootkits, process injection, anti-debugging
static const std::set<std::string> SUSPICIOUS_ELF_SYMBOLS = {
    "ptrace",
    "process_vm_writev",
    "process_vm_readv",
    "mprotect",
    "dlopen",
    "dlsym",
    "memfd_create",
    "socket",
    "connect",
    "execve",
    "system"
};

// Obfuscated or packer section names
static const std::vector<std::string> SUSPICIOUS_SECTION_NAMES = {
    ".upx",
    "upx0",
    "upx1",
    "upx2",
    ".packed",
    ".crypter",
    ".evil",
    ".stub"
};

bool ElfAnalyzer::analyzeFile(const std::filesystem::path& path, StructuralFeatures& features) {
    std::ifstream file(path, std::ios::binary);
    if (!file.is_open()) return false;

    // Check file size limit
    file.seekg(0, std::ios::end);
    size_t fileSize = file.tellg();
    file.seekg(0, std::ios::beg);

    if (fileSize > config::MAX_ANALYSIS_FILE_SIZE || fileSize < sizeof(Elf32_Ehdr)) {
        return false;
    }

    std::vector<unsigned char> buffer(fileSize);
    if (!file.read(reinterpret_cast<char*>(buffer.data()), fileSize)) {
        return false;
    }

    return analyze(buffer.data(), buffer.size(), features);
}

bool ElfAnalyzer::analyze(const unsigned char* data, size_t length, StructuralFeatures& features) {
    return analyzeWithFd(-1, length, data, length, features);
}

bool ElfAnalyzer::analyzeWithFd(int fd, uint64_t realFileSize, const unsigned char* prefixData, size_t prefixLen, StructuralFeatures& features) {
    if (!prefixData || prefixLen < EI_NIDENT) return false;

    // Verify ELF Magic: 0x7F, 'E', 'L', 'F'
    if (prefixData[0] != ELFMAG0 || prefixData[1] != ELFMAG1 || prefixData[2] != ELFMAG2 || prefixData[3] != ELFMAG3) {
        return false;
    }

    features.isElf = true;
    unsigned char elfClass = prefixData[EI_CLASS];

    if (elfClass == ELFCLASS32) {
        return parseElf32(prefixData, prefixLen, features, fd, realFileSize);
    } else if (elfClass == ELFCLASS64) {
        return parseElf64(prefixData, prefixLen, features, fd, realFileSize);
    }

    return false;
}

bool ElfAnalyzer::parseElf64(const unsigned char* data, size_t length, StructuralFeatures& features, int fd, uint64_t realFileSize) {
    if (length < sizeof(Elf64_Ehdr)) return false;
    if (realFileSize == 0) realFileSize = length;

    const Elf64_Ehdr* ehdr = reinterpret_cast<const Elf64_Ehdr*>(data);
    features.architecture = (ehdr->e_machine == EM_X86_64) ? "x86_64" :
                            (ehdr->e_machine == EM_AARCH64) ? "AArch64" : "ELF64";

    // 1. Check Program Headers for PT_GNU_STACK (Executable Stack check)
    if (ehdr->e_phoff > 0 && ehdr->e_phentsize == sizeof(Elf64_Phdr) && ehdr->e_phnum > 0) {
        size_t phBytes = static_cast<size_t>(ehdr->e_phnum) * sizeof(Elf64_Phdr);
        if (ehdr->e_phoff <= length && phBytes <= length - ehdr->e_phoff) {
            for (uint16_t i = 0; i < ehdr->e_phnum; ++i) {
                const Elf64_Phdr* ph = reinterpret_cast<const Elf64_Phdr*>(data + ehdr->e_phoff + (i * sizeof(Elf64_Phdr)));
                if (ph->p_type == PT_GNU_STACK) {
                    if ((ph->p_flags & PF_X) && (ph->p_flags & PF_W)) {
                        features.hasRwxStack = true;
                    }
                }
            }
        }
    }

    // 2. Bounds check section header table
    if (ehdr->e_shoff == 0 || ehdr->e_shentsize != sizeof(Elf64_Shdr) || ehdr->e_shnum == 0) {
        // Obfuscated or stripped section table
        features.hasOddSections = true;
        bool hasUpx = false;
        for (size_t ui = 0; ui + 4 <= length && ui < 65536; ++ui) {
            if (std::memcmp(data + ui, "UPX!", 4) == 0 ||
                std::memcmp(data + ui, "UPX0", 4) == 0 ||
                std::memcmp(data + ui, "UPX1", 4) == 0) {
                hasUpx = true;
                break;
            }
        }
        features.oddSectionNames.push_back(hasUpx ? "UPX packed executable" : "<stripped_section_header_table>");
        // Check program header (PT_LOAD) entropy when section headers are absent (and not already labelled UPX)
        if (!hasUpx && ehdr->e_phoff > 0 && ehdr->e_phentsize == sizeof(Elf64_Phdr) && ehdr->e_phnum > 0) {
            size_t phBytes = static_cast<size_t>(ehdr->e_phnum) * sizeof(Elf64_Phdr);
            if (ehdr->e_phoff <= length && phBytes <= length - ehdr->e_phoff) {
                for (uint16_t pi = 0; pi < ehdr->e_phnum; ++pi) {
                    const Elf64_Phdr* ph = reinterpret_cast<const Elf64_Phdr*>(data + ehdr->e_phoff + (pi * sizeof(Elf64_Phdr)));
                    if (ph->p_type == PT_LOAD && ph->p_filesz > 512 && ph->p_offset <= length && ph->p_filesz <= length - ph->p_offset) {
                        double ent = EntropyUtil::calculateShannonEntropy(data + ph->p_offset, ph->p_filesz);
                        if (ent > features.maxSectionEntropy) {
                            features.maxSectionEntropy = ent;
                            features.highestEntropySectionName = "PT_LOAD (no shdr)";
                        }
                        if (ent > config::HIGH_ENTROPY_THRESHOLD) {
                            features.hasHighEntropySection = true;
                        }
                    }
                }
            }
        }
        return true;
    }

    if (ehdr->e_shnum > config::MAX_ELF_SECTIONS) {
        features.hasOddSections = true;
        features.oddSectionNames.push_back("<excessive_sections>");
        return true;
    }

    size_t shBytes = static_cast<size_t>(ehdr->e_shnum) * sizeof(Elf64_Shdr);
    if (ehdr->e_shoff > realFileSize || shBytes > realFileSize - ehdr->e_shoff) {
        features.hasOddSections = true;
        features.oddSectionNames.push_back("<truncated_section_header_table>");
        return true; // Truly truncated or overflowing section header table
    }

    if (ehdr->e_shstrndx >= ehdr->e_shnum) {
        features.hasOddSections = true;
        features.oddSectionNames.push_back("<invalid_shstrndx>");
        return true;
    }

    // If section header table is beyond prefixData, pread it using fd
    std::vector<unsigned char> shTableBuf;
    const unsigned char* shTablePtr = nullptr;
    if (ehdr->e_shoff + shBytes <= length) {
        shTablePtr = data + ehdr->e_shoff;
    } else if (fd >= 0) {
        shTableBuf.resize(shBytes);
        ssize_t nread = ::pread(fd, shTableBuf.data(), shBytes, static_cast<off_t>(ehdr->e_shoff));
        if (nread != static_cast<ssize_t>(shBytes)) {
            features.hasOddSections = true;
            features.oddSectionNames.push_back("<truncated_section_header_table>");
            return true;
        }
        shTablePtr = shTableBuf.data();
    } else {
        features.hasOddSections = true;
        features.oddSectionNames.push_back("<truncated_section_header_table>");
        return true;
    }

    const Elf64_Shdr* shstrtab = reinterpret_cast<const Elf64_Shdr*>(shTablePtr + (ehdr->e_shstrndx * sizeof(Elf64_Shdr)));
    if (shstrtab->sh_offset > realFileSize || shstrtab->sh_size > realFileSize - shstrtab->sh_offset) {
        return true;
    }
    std::vector<unsigned char> strtabBuf;
    const char* strtab = nullptr;
    size_t strtabSize = shstrtab->sh_size;
    if (shstrtab->sh_offset + strtabSize <= length) {
        strtab = reinterpret_cast<const char*>(data + shstrtab->sh_offset);
    } else if (fd >= 0 && strtabSize <= 16ULL * 1024 * 1024) {
        strtabBuf.resize(strtabSize);
        ssize_t nread = ::pread(fd, strtabBuf.data(), strtabSize, static_cast<off_t>(shstrtab->sh_offset));
        if (nread == static_cast<ssize_t>(strtabSize)) {
            strtab = reinterpret_cast<const char*>(strtabBuf.data());
        } else {
            return true;
        }
    } else {
        return true;
    }

    std::vector<std::string> dynSymbols;

    // 3. Iterate sections
    for (uint16_t i = 0; i < ehdr->e_shnum; ++i) {
        const Elf64_Shdr* sh = reinterpret_cast<const Elf64_Shdr*>(shTablePtr + (i * sizeof(Elf64_Shdr)));
        if (i == 0 || sh->sh_type == SHT_NULL) {
            continue;
        }
        
        // Bounds check section offset and size against real file size
        if (sh->sh_offset > realFileSize || sh->sh_size > realFileSize - sh->sh_offset) {
            continue;
        }

        std::string sName = "";
        if (sh->sh_name < strtabSize) {
            size_t maxLen = strtabSize - sh->sh_name;
            size_t actualLen = ::strnlen(strtab + sh->sh_name, maxLen);
            sName = std::string(strtab + sh->sh_name, actualLen);
        }

        // Check odd section names
        std::string sNameLower = sName;
        std::transform(sNameLower.begin(), sNameLower.end(), sNameLower.begin(), ::tolower);
        for (const auto& sus : SUSPICIOUS_SECTION_NAMES) {
            if (sNameLower.find(sus) != std::string::npos) {
                features.hasOddSections = true;
                std::string label = sName.empty() ? "<blank>" : sName;
                features.oddSectionNames.push_back(label + " (index " + std::to_string(i) + ")");
                break;
            }
        }

        bool skipEntropy = (sNameLower == ".rodata" || sNameLower.rfind(".rodata.", 0) == 0 ||
                            sNameLower == ".rsrc" || sNameLower.rfind(".debug_", 0) == 0 ||
                            sNameLower.rfind(".zdebug_", 0) == 0 || sNameLower == ".gnu_debugdata" ||
                            sNameLower == ".qtmetadata");

        if (sh->sh_type != SHT_NOBITS && sh->sh_size > 0 && !skipEntropy &&
            sh->sh_offset <= length && sh->sh_size <= length - sh->sh_offset) {
            const unsigned char* secData = data + sh->sh_offset;
            double entropy = EntropyUtil::calculateShannonEntropy(secData, sh->sh_size);

            SectionInfo sInfo;
            sInfo.name = sName;
            sInfo.virtualAddress = sh->sh_addr;
            sInfo.size = sh->sh_size;
            sInfo.entropy = entropy;
            sInfo.sha256 = HashUtil::calculateSHA256Bytes(secData, sh->sh_size);
            sInfo.md5 = HashUtil::calculateMD5Bytes(secData, sh->sh_size);
            sInfo.isExecutable = (sh->sh_flags & SHF_EXECINSTR);
            sInfo.isWritable = (sh->sh_flags & SHF_WRITE);

            if (entropy > features.maxSectionEntropy) {
                features.maxSectionEntropy = entropy;
                features.highestEntropySectionName = sName;
            }

            bool isResourceSec = (sName.rfind(".gresource", 0) == 0 || sName.rfind(".rodata", 0) == 0 ||
                                  sName.rfind(".note", 0) == 0 || sName == ".comment" ||
                                  sName.rfind(".debug", 0) == 0);
            bool isPackerSec = (sName.find("upx") != std::string::npos || sName.find("UPX") != std::string::npos ||
                                sName.find("packed") != std::string::npos);

            if (!isResourceSec && (sInfo.isExecutable || isPackerSec) &&
                entropy > config::HIGH_ENTROPY_THRESHOLD && sInfo.size > 512) {
                features.hasHighEntropySection = true;
            }

            features.sections.push_back(sInfo);
        }

        // Collect Dynamic Symbols for symhash calculation
        if (sh->sh_type == SHT_DYNSYM && sh->sh_size > 0 && sh->sh_entsize == sizeof(Elf64_Sym) &&
            sh->sh_offset <= length && sh->sh_size <= length - sh->sh_offset) {
            uint32_t symCount = sh->sh_size / sizeof(Elf64_Sym);
            if (symCount <= config::MAX_ELF_SYMBOLS && sh->sh_link < ehdr->e_shnum) {
                const Elf64_Shdr* dynstrSh = reinterpret_cast<const Elf64_Shdr*>(shTablePtr + (sh->sh_link * sizeof(Elf64_Shdr)));
                if (dynstrSh->sh_offset <= length && dynstrSh->sh_size <= length - dynstrSh->sh_offset) {
                    const char* dynstr = reinterpret_cast<const char*>(data + dynstrSh->sh_offset);
                    size_t dynstrSize = dynstrSh->sh_size;

                    for (uint32_t s = 0; s < symCount; ++s) {
                        const Elf64_Sym* sym = reinterpret_cast<const Elf64_Sym*>(data + sh->sh_offset + (s * sizeof(Elf64_Sym)));
                        if (sym->st_name < dynstrSize) {
                            size_t maxSym = dynstrSize - sym->st_name;
                            std::string symName(dynstr + sym->st_name, ::strnlen(dynstr + sym->st_name, maxSym));
                            if (!symName.empty()) {
                                std::string symLower = symName;
                                std::transform(symLower.begin(), symLower.end(), symLower.begin(), ::tolower);
                                dynSymbols.push_back(symLower);

                                if (SUSPICIOUS_ELF_SYMBOLS.count(symName)) {
                                    features.suspiciousImportsFound.push_back(symName);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // Ignore normal import pairs (connect/socket, dlopen/dlsym, system/socket)
    if (features.suspiciousImportsFound.size() >= 2) {
        std::set<std::string> uniq(features.suspiciousImportsFound.begin(), features.suspiciousImportsFound.end());
        auto isNormalPair = [&](const std::set<std::string>& s) {
            if (s.size() != 2) return false;
            if (s.count("connect") && s.count("socket")) return true;
            if (s.count("dlopen") && s.count("dlsym")) return true;
            if (s.count("system") && s.count("socket")) return true;
            return false;
        };
        if (!isNormalPair(uniq)) {
            features.hasSuspiciousImports = true;
        }
    }

    // 4. Compute symhash: SHA-256 of sorted, lowercase dynamic symbols
    if (!dynSymbols.empty()) {
        std::sort(dynSymbols.begin(), dynSymbols.end());
        std::string joined = "";
        for (size_t i = 0; i < dynSymbols.size(); ++i) {
            joined += dynSymbols[i];
            if (i + 1 < dynSymbols.size()) joined += ",";
        }
        features.symhash = HashUtil::calculateSHA256Bytes(reinterpret_cast<const unsigned char*>(joined.data()), joined.size());
    }

    return true;
}

bool ElfAnalyzer::parseElf32(const unsigned char* data, size_t length, StructuralFeatures& features, int fd, uint64_t realFileSize) {
    if (length < sizeof(Elf32_Ehdr)) return false;
    if (realFileSize == 0) realFileSize = length;

    const Elf32_Ehdr* ehdr = reinterpret_cast<const Elf32_Ehdr*>(data);
    features.architecture = "x86 (32-bit)";

    if (ehdr->e_phoff > 0 && ehdr->e_phentsize == sizeof(Elf32_Phdr) && ehdr->e_phnum > 0) {
        size_t phBytes = static_cast<size_t>(ehdr->e_phnum) * sizeof(Elf32_Phdr);
        if (ehdr->e_phoff <= length && phBytes <= length - ehdr->e_phoff) {
            for (uint16_t i = 0; i < ehdr->e_phnum; ++i) {
                const Elf32_Phdr* ph = reinterpret_cast<const Elf32_Phdr*>(data + ehdr->e_phoff + (i * sizeof(Elf32_Phdr)));
                if (ph->p_type == PT_GNU_STACK && (ph->p_flags & PF_X) && (ph->p_flags & PF_W)) {
                    features.hasRwxStack = true;
                }
            }
        }
    }

    if (ehdr->e_shoff == 0 || ehdr->e_shentsize != sizeof(Elf32_Shdr) || ehdr->e_shnum == 0) {
        features.hasOddSections = true;
        features.oddSectionNames.push_back("<stripped_section_header_table>");
        return true;
    }

    size_t shBytes = static_cast<size_t>(ehdr->e_shnum) * sizeof(Elf32_Shdr);
    if (ehdr->e_shoff > realFileSize || shBytes > realFileSize - ehdr->e_shoff) {
        features.hasOddSections = true;
        features.oddSectionNames.push_back("<truncated_section_header_table>");
        return true;
    }
    if (ehdr->e_shstrndx >= ehdr->e_shnum) {
        features.hasOddSections = true;
        features.oddSectionNames.push_back("<invalid_shstrndx>");
        return true;
    }

    std::vector<unsigned char> shTableBuf;
    const unsigned char* shTablePtr = nullptr;
    if (ehdr->e_shoff + shBytes <= length) {
        shTablePtr = data + ehdr->e_shoff;
    } else if (fd >= 0) {
        shTableBuf.resize(shBytes);
        ssize_t nread = ::pread(fd, shTableBuf.data(), shBytes, static_cast<off_t>(ehdr->e_shoff));
        if (nread != static_cast<ssize_t>(shBytes)) {
            features.hasOddSections = true;
            features.oddSectionNames.push_back("<truncated_section_header_table>");
            return true;
        }
        shTablePtr = shTableBuf.data();
    } else {
        features.hasOddSections = true;
        features.oddSectionNames.push_back("<truncated_section_header_table>");
        return true;
    }

    const Elf32_Shdr* shstrtab = reinterpret_cast<const Elf32_Shdr*>(shTablePtr + (ehdr->e_shstrndx * sizeof(Elf32_Shdr)));
    if (shstrtab->sh_offset > realFileSize || shstrtab->sh_size > realFileSize - shstrtab->sh_offset) return true;
    std::vector<unsigned char> strtabBuf;
    const char* strtab = nullptr;
    size_t strtabSize = shstrtab->sh_size;
    if (shstrtab->sh_offset + strtabSize <= length) {
        strtab = reinterpret_cast<const char*>(data + shstrtab->sh_offset);
    } else if (fd >= 0 && strtabSize <= 16ULL * 1024 * 1024) {
        strtabBuf.resize(strtabSize);
        if (::pread(fd, strtabBuf.data(), strtabSize, static_cast<off_t>(shstrtab->sh_offset)) == static_cast<ssize_t>(strtabSize)) {
            strtab = reinterpret_cast<const char*>(strtabBuf.data());
        } else {
            return true;
        }
    } else {
        return true;
    }

    std::vector<std::string> dynSymbols;

    for (uint16_t i = 0; i < ehdr->e_shnum; ++i) {
        const Elf32_Shdr* sh = reinterpret_cast<const Elf32_Shdr*>(shTablePtr + (i * sizeof(Elf32_Shdr)));
        if (i == 0 || sh->sh_type == SHT_NULL) continue;
        if (sh->sh_offset > length || sh->sh_size > length - sh->sh_offset) continue;

        std::string sName = "";
        if (sh->sh_name < strtabSize) {
            sName = std::string(strtab + sh->sh_name, ::strnlen(strtab + sh->sh_name, strtabSize - sh->sh_name));
        }

        if (sh->sh_type != SHT_NOBITS && sh->sh_size > 0) {
            const unsigned char* secData = data + sh->sh_offset;
            double entropy = EntropyUtil::calculateShannonEntropy(secData, sh->sh_size);

            SectionInfo sInfo;
            sInfo.name = sName;
            sInfo.size = sh->sh_size;
            sInfo.entropy = entropy;
            sInfo.sha256 = HashUtil::calculateSHA256Bytes(secData, sh->sh_size);
            sInfo.md5 = HashUtil::calculateMD5Bytes(secData, sh->sh_size);
            features.sections.push_back(sInfo);

            bool isResourceSec = (sName.rfind(".gresource", 0) == 0 || sName.rfind(".rodata", 0) == 0 ||
                                  sName.rfind(".note", 0) == 0 || sName == ".comment" ||
                                  sName.rfind(".debug", 0) == 0);
            bool isPackerSec = (sName.find("upx") != std::string::npos || sName.find("UPX") != std::string::npos ||
                                sName.find("packed") != std::string::npos);

            if (!isResourceSec && (sInfo.isExecutable || isPackerSec) &&
                entropy > config::HIGH_ENTROPY_THRESHOLD && sInfo.size > 512) {
                features.hasHighEntropySection = true;
            }
        }
    }

    return true;
}

} // namespace kestrel
