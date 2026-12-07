/*
   Kestrel Antivirus - Suspicious Script Detection
*/

rule Kestrel_Bash_Reverse_Shell {
    meta:
        description = "Detects Linux bash interactive reverse shell one-liners"
        author = "Kestrel Defensive Security"
        severity = "High"
        threat_type = "ReverseShell"
    strings:
        $sh1 = "bash -i >& /dev/tcp/"
        $sh2 = "/bin/bash -i >& /dev/tcp/"
        $sh3 = "bash -i >& /dev/udp/"
        $sh4 = "0<&196;exec 196<>/dev/tcp/"
        $sh5 = "exec 5<>/dev/tcp/"
    condition:
        any of ($sh*)
}

rule Kestrel_Obfuscated_Base64_Payload {
    meta:
        description = "Detects piped base64 decoder execution (e.g., echo ... | base64 -d | sh)"
        author = "Kestrel Defensive Security"
        severity = "Medium"
        threat_type = "SuspiciousScript"
    strings:
        $pipe_sh1 = "base64 -d | bash"
        $pipe_sh2 = "base64 -d | sh"
        $pipe_sh3 = "base64 --decode | bash"
        $pipe_sh4 = "base64 --decode | sh"
        $py_rev = "import socket,subprocess,os;s=socket.socket"
    condition:
        any of them
}
