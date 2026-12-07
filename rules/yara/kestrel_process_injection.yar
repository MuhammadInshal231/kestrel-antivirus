rule KSTL_PE_Remote_Injection_Imports
{
    meta:
        author = "Muhammad Inshal (Kestrel project)"
        description = "Windows PE that references an allocate step, a write step and a start-execution step used to run code inside another process"
        version = "1.0"
        date = "2026-11-30"
        attack_technique = "T1055"
        kestrel_weight = 40
        confidence = "medium"
        dual_use = true
        notes = "Debuggers, anti-cheat, remote-admin and some security tools use the same APIs. Treat as context, not proof."

    strings:
        $alloc1 = "VirtualAllocEx" ascii
        $alloc2 = "NtAllocateVirtualMemory" ascii
        $write1 = "WriteProcessMemory" ascii
        $write2 = "NtWriteVirtualMemory" ascii
        $run1 = "CreateRemoteThread" ascii
        $run2 = "NtCreateThreadEx" ascii
        $run3 = "RtlCreateUserThread" ascii
        $run4 = "QueueUserAPC" ascii
        $run5 = "NtQueueApcThread" ascii
        $run6 = "SetThreadContext" ascii

    condition:
        filesize < 40MB
        and uint16(0) == 0x5A4D
        and uint32(uint32(0x3C)) == 0x00004550
        and any of ($alloc*)
        and any of ($write*)
        and any of ($run*)
}

rule KSTL_PE_Process_Hollowing_Imports
{
    meta:
        author = "Muhammad Inshal (Kestrel project)"
        description = "Windows PE with the import set typical for creating a process, removing its image, writing a new one and resuming it"
        version = "1.0"
        date = "2026-11-30"
        attack_technique = "T1055.012"
        kestrel_weight = 55
        confidence = "medium"
        dual_use = true
        notes = "Some packers, debuggers and installers share parts of this set. Needs all five parts."

    strings:
        $create = "CreateProcess" ascii
        $unmap1 = "NtUnmapViewOfSection" ascii
        $unmap2 = "ZwUnmapViewOfSection" ascii
        $write1 = "WriteProcessMemory" ascii
        $write2 = "NtWriteVirtualMemory" ascii
        $setctx = "SetThreadContext" ascii
        $resume1 = "ResumeThread" ascii
        $resume2 = "NtResumeThread" ascii

    condition:
        filesize < 40MB
        and uint16(0) == 0x5A4D
        and uint32(uint32(0x3C)) == 0x00004550
        and $create
        and any of ($unmap*)
        and any of ($write*)
        and $setctx
        and any of ($resume*)
}
