rule KSTL_Script_Python_Reverse_Shell
{
    meta:
        description = "Python script connecting a socket and redirecting file descriptors to an interactive shell"
        author = "Muhammad Inshal (Kestrel project)"
        created = "2026-12-01"
        version = "1.0"
        mitre = "T1059.006"
        kestrel_weight = 85
        confidence = "high"
        dual_use = false
        shadow = false
        kestrel_mode = "active"
        category = "reverse_shell"
        platform = "linux"
        evidence_basis = "Python socket + dup2 + pty.spawn/subprocess shell pattern"
        provenance = "original: written from technique description (Python Reverse Shell)"

    strings:
        $sock = "socket.socket" ascii
        $conn = ".connect((" ascii
        $dup = "os.dup2(" ascii
        $sh1 = "pty.spawn" ascii
        $sh2 = "subprocess.call" ascii
        $sh3 = "subprocess.Popen" ascii

    condition:
        filesize < 500KB
        and $sock and $conn and $dup and any of ($sh*)
}

rule KSTL_Script_Perl_Reverse_Shell
{
    meta:
        description = "Perl script opening a TCP socket and binding STDIN/STDOUT/STDERR to /bin/sh"
        author = "Muhammad Inshal (Kestrel project)"
        created = "2026-12-01"
        version = "1.0"
        mitre = "T1059"
        kestrel_weight = 85
        confidence = "high"
        dual_use = false
        shadow = false
        kestrel_mode = "active"
        category = "reverse_shell"
        platform = "linux"
        evidence_basis = "Perl IO::Socket::INET + FD redirection + exec /bin/sh"
        provenance = "original: written from technique description (Perl Reverse Shell)"

    strings:
        $s1 = "IO::Socket::INET" ascii
        $s2 = "socket(S," ascii
        $fd1 = "open(STDIN,\">&S\")" ascii
        $fd2 = "open(STDOUT,\">&S\")" ascii
        $sh = "exec(\"/bin/sh" ascii

    condition:
        filesize < 500KB
        and any of ($s*)
        and ($fd1 or $fd2)
        and $sh
}

rule KSTL_Script_Log_Wiping_Commands
{
    meta:
        description = "Script clearing multiple Linux audit/auth logs or bash history"
        author = "Muhammad Inshal (Kestrel project)"
        created = "2026-12-01"
        version = "1.0"
        mitre = "T1070.002"
        kestrel_weight = 65
        confidence = "medium"
        dual_use = false
        shadow = false
        kestrel_mode = "active"
        category = "defense_evasion"
        platform = "linux"
        evidence_basis = "Truncation or removal of /var/log/auth.log, wtmp, btmp, bash_history"
        provenance = "original: written from technique description (Clear Linux Logs)"

    strings:
        $l1 = "/var/log/auth.log" ascii
        $l2 = "/var/log/wtmp" ascii
        $l3 = "/var/log/btmp" ascii
        $l4 = "/var/log/syslog" ascii
        $l5 = ".bash_history" ascii
        $w1 = "HISTFILE=/dev/null" ascii
        $w2 = "shred " ascii
        $w3 = "truncate -s 0" ascii
        $w4 = "> /var/log/" ascii

    condition:
        filesize < 500KB
        and 2 of ($l*)
        and any of ($w*)
}

rule KSTL_Script_SSH_Key_Harvester_Or_Dropper
{
    meta:
        description = "Script reading private SSH keys or exfiltrating/appending authorized_keys over HTTP"
        author = "Muhammad Inshal (Kestrel project)"
        created = "2026-12-01"
        version = "1.0"
        mitre = "T1552.004"
        kestrel_weight = 60
        confidence = "medium"
        dual_use = false
        shadow = false
        kestrel_mode = "active"
        category = "credential_theft"
        platform = "linux"
        evidence_basis = "Access to id_rsa/id_ed25519 combined with curl/wget upload"
        provenance = "original: written from technique description (Private Keys Harvesting)"

    strings:
        $k1 = "/.ssh/id_rsa" ascii
        $k2 = "/.ssh/id_ed25519" ascii
        $ex1 = "curl " ascii
        $ex2 = "wget --post" ascii
        $ex3 = "nc " ascii
        $sh = "#!/" ascii

    condition:
        filesize < 500KB
        and $sh at 0
        and any of ($k*)
        and any of ($ex*)
}

rule KSTL_Script_Fake_Sudo_Credential_Trap
{
    meta:
        description = "Script mimicking sudo prompt with read -s to capture user passwords"
        author = "Muhammad Inshal (Kestrel project)"
        created = "2026-12-01"
        version = "1.0"
        mitre = "T1056.002"
        kestrel_weight = 70
        confidence = "medium"
        dual_use = false
        shadow = false
        kestrel_mode = "active"
        category = "credential_theft"
        platform = "linux"
        evidence_basis = "[sudo] password prompt + silent read + /usr/bin/sudo forward"
        provenance = "original: written from technique description (GUI/CLI Input Capture)"

    strings:
        $p1 = "[sudo] password for" ascii
        $p2 = "read -s" ascii
        $p3 = "/usr/bin/sudo" ascii

    condition:
        filesize < 200KB
        and $p1 and $p2 and $p3
}
