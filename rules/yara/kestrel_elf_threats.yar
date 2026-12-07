rule KSTL_ELF_Memfd_Execve_Loader
{
    meta:
        description = "ELF binary referencing memfd_create together with execveat or fexecve for fileless execution"
        author = "Muhammad Inshal (Kestrel project)"
        created = "2026-12-01"
        version = "1.0"
        mitre = "T1620"
        kestrel_weight = 60
        confidence = "medium"
        dual_use = false
        shadow = false
        kestrel_mode = "active"
        category = "elf_loader"
        platform = "linux"
        evidence_basis = "POSIX memfd_create + fexecve/execveat syscall pattern"
        provenance = "original: written from technique description (Reflective/Fileless ELF Loading)"

    strings:
        $m1 = "memfd_create" ascii
        $e1 = "fexecve" ascii
        $e2 = "execveat" ascii
        $e3 = "/proc/self/fd/" ascii

    condition:
        filesize < 20MB
        and uint32(0) == 0x464C457F
        and $m1
        and any of ($e*)
}

rule KSTL_ELF_Ptrace_Process_Injector
{
    meta:
        description = "ELF binary combining ptrace attach/poke with process_vm_writev or /proc/pid/mem"
        author = "Muhammad Inshal (Kestrel project)"
        created = "2026-12-01"
        version = "1.0"
        mitre = "T1055.008"
        kestrel_weight = 55
        confidence = "medium"
        dual_use = true
        shadow = false
        kestrel_mode = "active"
        category = "elf_injection"
        platform = "linux"
        evidence_basis = "Linux ptrace + process_vm_writev / proc mem injection APIs"
        provenance = "original: written from technique description (Ptrace Process Injection)"

    strings:
        $p1 = "ptrace" ascii
        $w1 = "process_vm_writev" ascii
        $w2 = "/proc/%d/mem" ascii
        $w3 = "PTRACE_POKETEXT" ascii
        $w4 = "PTRACE_SETREGS" ascii

    condition:
        filesize < 20MB
        and uint32(0) == 0x464C457F
        and $p1
        and 2 of ($w*)
}

rule KSTL_ELF_LD_Preload_Rootkit_Hooks
{
    meta:
        description = "ELF shared object hooking libc directory or process enumeration symbols with ld.so.preload reference"
        author = "Muhammad Inshal (Kestrel project)"
        created = "2026-12-01"
        version = "1.0"
        mitre = "T1574.006"
        kestrel_weight = 65
        confidence = "medium"
        dual_use = false
        shadow = false
        kestrel_mode = "active"
        category = "persistence"
        platform = "linux"
        evidence_basis = "LD_PRELOAD userland rootkit hooking readdir/getdents/dlsym"
        provenance = "original: written from technique description (Dynamic Linker Hijacking)"

    strings:
        $ld1 = "/etc/ld.so.preload" ascii
        $ld2 = "LD_PRELOAD" ascii
        $h1 = "readdir" ascii
        $h2 = "readdir64" ascii
        $h3 = "dlsym" ascii
        $h4 = "RTLD_NEXT" ascii

    condition:
        filesize < 10MB
        and uint32(0) == 0x464C457F
        and uint16(16) == 3
        and any of ($ld*)
        and $h4
        and any of ($h1, $h2, $h3)
}

rule KSTL_ELF_Cryptominer_Stratum_Protocol
{
    meta:
        description = "ELF binary containing Stratum mining JSON-RPC method strings and mining algorithm identifiers"
        author = "Muhammad Inshal (Kestrel project)"
        created = "2026-12-01"
        version = "1.0"
        mitre = "T1496"
        kestrel_weight = 75
        confidence = "high"
        dual_use = true
        shadow = false
        kestrel_mode = "active"
        category = "cryptominer"
        platform = "linux"
        evidence_basis = "Stratum mining protocol JSON-RPC methods"
        provenance = "original: written from technique description (Resource Hijacking / Stratum)"

    strings:
        $s1 = "mining.subscribe" ascii
        $s2 = "mining.authorize" ascii
        $s3 = "mining.submit" ascii
        $s4 = "stratum+tcp://" ascii
        $s5 = "stratum+ssl://" ascii
        $a1 = "randomx" nocase ascii
        $a2 = "cryptonight" nocase ascii

    condition:
        filesize < 30MB
        and uint32(0) == 0x464C457F
        and 2 of ($s*)
        and any of ($a*)
}

rule KSTL_ELF_AntiDebug_SelfDelete
{
    meta:
        description = "ELF binary combining TracerPid anti-debug check with /proc/self/exe unlink pattern"
        author = "Muhammad Inshal (Kestrel project)"
        created = "2026-12-01"
        version = "1.0"
        mitre = "T1070.004"
        kestrel_weight = 50
        confidence = "low"
        dual_use = false
        shadow = true
        kestrel_mode = "shadow"
        category = "defense_evasion"
        platform = "linux"
        evidence_basis = "TracerPid inspection + self-unlink"
        provenance = "original: written from technique description (Indicator Removal / Anti-Debug)"

    strings:
        $t1 = "TracerPid:" ascii
        $t2 = "/proc/self/status" ascii
        $d1 = "/proc/self/exe" ascii
        $d2 = "unlink" ascii

    condition:
        filesize < 15MB
        and uint32(0) == 0x464C457F
        and $t1 and $t2 and $d1 and $d2
}
