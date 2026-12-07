rule KSTL_OLE_Macro_AutoExec_Shell
{
    meta:
        author = "Muhammad Inshal (Kestrel project)"
        description = "Legacy Office (OLE2) file with a macro project, an automatic-run procedure name and a shell or download primitive"
        version = "1.0"
        date = "2026-12-01"
        attack_technique = "T1204.002"
        kestrel_weight = 55
        confidence = "medium"
        dual_use = false
        kestrel_mode = "active"
        notes = "Legacy OLE only. Modern OOXML stores macro data compressed inside the zip; OfficeAnalyzer handles those."

    strings:
        $vba1 = "VBA" wide
        $vba2 = "_VBA_PROJECT" wide
        $auto1 = "AutoOpen" nocase ascii wide
        $auto2 = "Auto_Open" nocase ascii wide
        $auto3 = "Document_Open" nocase ascii wide
        $auto4 = "Workbook_Open" nocase ascii wide
        $sh1 = "WScript.Shell" nocase ascii wide
        $sh2 = "powershell" nocase ascii wide
        $sh3 = "URLDownloadToFile" nocase ascii wide
        $sh4 = "cmd.exe /c" nocase ascii wide

    condition:
        filesize < 10MB
        and uint32be(0) == 0xD0CF11E0
        and uint32be(4) == 0xA1B11AE1
        and any of ($vba*)
        and any of ($auto*)
        and any of ($sh*)
}

rule KSTL_Script_WScript_Run_With_Download
{
    meta:
        author = "Muhammad Inshal (Kestrel project)"
        description = "Script text that creates a Windows shell object, runs a command and either downloads content or launches an encoded or hidden PowerShell"
        version = "1.0"
        date = "2026-12-01"
        attack_technique = "T1059.005"
        kestrel_weight = 70
        confidence = "medium"
        dual_use = true
        kestrel_mode = "active"
        notes = "Admin scripts can do this legitimately. Needs the shell object, a run call and a download or encoded-PowerShell part."

    strings:
        $ws = "WScript.Shell" nocase ascii
        $run = /\.Run\s*\(/ nocase ascii
        $dl1 = "MSXML2.XMLHTTP" nocase ascii
        $dl2 = "URLDownloadToFile" nocase ascii
        $dl3 = "Net.WebClient" nocase ascii
        $ps = /powershell(\.exe)?\s+[^\n]{0,60}-(enc|encodedcommand|nop|w\s+hidden)/ nocase ascii

    condition:
        filesize < 1MB
        and $ws
        and $run
        and ( any of ($dl*) or $ps )
}
