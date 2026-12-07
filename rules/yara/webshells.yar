/*
   Kestrel Antivirus - Linux Webshell Detection Rules
*/

rule Kestrel_PHP_Command_Execution_Webshell {
    meta:
        description = "Detects PHP webshell patterns executing shell commands"
        author = "Kestrel Defensive Security"
        severity = "High"
        threat_type = "Webshell"
    strings:
        $tag = "<?php" nocase
        $eval = "eval(" nocase
        $assert = "assert(" nocase
        $passthru = "passthru(" nocase
        $shell_exec = "shell_exec(" nocase
        $system = "system(" nocase
        $b64 = "base64_decode(" nocase
        $req1 = "$_GET["
        $req2 = "$_POST["
        $req3 = "$_REQUEST["
    condition:
        $tag in (0..2048) and (($eval or $assert or $passthru or $shell_exec or $system) and ($req1 or $req2 or $req3 or $b64))
}

rule Kestrel_Perl_Webshell {
    meta:
        description = "Detects Perl cgi / perl webshell execution"
        author = "Kestrel Defensive Security"
        severity = "High"
        threat_type = "Webshell"
    strings:
        $shebang = "#!/usr/bin/perl"
        $param = "param("
        $system = "system("
        $exec = "exec("
        $pipe = "open(PIPE"
    condition:
        $shebang at 0 and ($param and ($system or $exec or $pipe))
}
