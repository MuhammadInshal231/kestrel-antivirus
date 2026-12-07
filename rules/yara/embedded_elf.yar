/*
   Kestrel Antivirus - Embedded ELF Detection
*/

rule Kestrel_Embedded_ELF_In_Script {
    meta:
        description = "Detects ELF executable binary magic header embedded inside a script or text container"
        author = "Kestrel Defensive Security"
        severity = "High"
        threat_type = "TrojanDropper"
    strings:
        $elf_magic = { 7F 45 4C 46 }
        $script_tag = "#!/"
    condition:
        $script_tag at 0 and $elf_magic in (10..102400)
}
