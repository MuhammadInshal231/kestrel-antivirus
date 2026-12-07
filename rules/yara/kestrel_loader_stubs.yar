rule KSTL_Shellcode_Ror13_Hash_Walker
{
    meta:
        author = "Muhammad Inshal (Kestrel project)"
        description = "Small file containing a code loop that rotates and adds name characters, a common way for shellcode to find system functions by hash"
        version = "1.0"
        date = "2026-12-01"
        attack_technique = "T1027.007"
        kestrel_weight = 50
        confidence = "low"
        dual_use = true
        kestrel_mode = "shadow"
        notes = "Byte patterns of compiled code can match by chance. Experimental: shadow until measured. Only meaningful for small payload files."

    strings:
        $hash32 = { AC C1 ?? 0D 01 ?? 38 E0 75 ?? }
        $hash64 = { 41 C1 C9 0D 41 01 C1 }

    condition:
        filesize < 8MB
        and any of them
}
