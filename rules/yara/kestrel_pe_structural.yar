import "pe"
import "math"

rule KSTL_PE_Packed_Executable_Section
{
    meta:
        author = "Muhammad Inshal (Kestrel project)"
        description = "Windows PE with an executable section of near-random data and very few imported libraries, typical of packed or encrypted payloads"
        version = "1.0"
        date = "2026-12-01"
        attack_technique = "T1027.002"
        kestrel_weight = 25
        confidence = "low"
        dual_use = true
        kestrel_mode = "shadow"
        notes = "Legitimate installers, games and protected commercial software are packed too. Shadow until measured. ELF entropy is already handled by ElfAnalyzer."

    condition:
        filesize < 30MB
        and uint16(0) == 0x5A4D
        and uint32(uint32(0x3C)) == 0x00004550
        and pe.number_of_imports < 6
        and for any s in pe.sections : (
            (s.characteristics & pe.SECTION_MEM_EXECUTE) != 0
            and s.raw_data_size >= 4096
            and math.entropy(s.raw_data_offset, s.raw_data_size) >= 7.3
        )
}

rule KSTL_PE_Reflective_Loader_Export
{
    meta:
        author = "Muhammad Inshal (Kestrel project)"
        description = "Windows DLL that exports the conventional name used by reflective DLL injection loaders"
        version = "1.0"
        date = "2026-12-01"
        attack_technique = "T1055.001"
        kestrel_weight = 65
        confidence = "medium"
        dual_use = true
        kestrel_mode = "active"
        notes = "Security-testing frameworks ship such DLLs. A strong context signal in non-security software."

    condition:
        filesize < 20MB
        and uint16(0) == 0x5A4D
        and uint32(uint32(0x3C)) == 0x00004550
        and pe.exports(/^_?ReflectiveLoader(@[0-9]+)?$/)
}

rule KSTL_PE_Crypto_Tables_Sparse_Imports
{
    meta:
        author = "Muhammad Inshal (Kestrel project)"
        description = "Small high-entropy Windows PE that carries standard cipher or hash tables while importing almost nothing"
        version = "1.0"
        date = "2026-12-01"
        attack_technique = "T1027"
        kestrel_weight = 20
        confidence = "low"
        dual_use = true
        kestrel_mode = "shadow"
        notes = "Crypto tables are normal in many programs. Requires near-random content and under four imported libraries. Shadow until measured."

    strings:
        $aes_fwd = { 63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76 }
        $aes_inv = { 52 09 6A D5 30 36 A5 38 BF 40 A3 9E 81 F3 D7 FB }
        $sha256_k = { 98 2F 8A 42 91 44 37 71 CF FB C0 B5 A5 DB B5 E9 }
        $chacha = "expand 32-byte k" ascii

    condition:
        filesize < 5MB
        and uint16(0) == 0x5A4D
        and uint32(uint32(0x3C)) == 0x00004550
        and pe.number_of_imports < 4
        and math.entropy(0, filesize) >= 6.5
        and any of them
}
