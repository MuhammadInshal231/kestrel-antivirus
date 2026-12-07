/*
   Kestrel Antivirus - Original YARA Ruleset
*/

rule Kestrel_EICAR_Standard_Test {
    meta:
        description = "Identifies the standard EICAR antivirus test string"
        author = "Kestrel Defensive Security"
        severity = "Critical"
        threat_type = "TestFile"
    strings:
        $eicar = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"
    condition:
        $eicar
}
