rule KSTL_Ransom_Note_Text
{
    meta:
        author = "Muhammad Inshal (Kestrel project)"
        description = "Text that claims files were encrypted, asks for payment and adds a contact, deadline, warning or victim ID"
        version = "1.0"
        date = "2026-11-30"
        attack_technique = "T1486"
        kestrel_weight = 60
        confidence = "medium"
        dual_use = false
        notes = "A note file means a system may already be affected. Does not prove the file itself is a program."

    strings:
        $enc1 = /your (important )?(files|data|documents|databases) (are|were|have been|got) (now )?(encrypted|locked)/ nocase
        $enc2 = /(encrypted|locked) (with|using) (a )?(strong )?(AES|RSA|chacha)/ nocase
        $pay1 = /send [^\n]{0,40}(bitcoin|monero)/ nocase
        $pay2 = /(bitcoin|monero|btc) (wallet|address)/ nocase
        $pay3 = /ransom[^\n]{0,30}(usd|btc|bitcoin|\$)/ nocase
        $ctc1 = /[a-z2-7]{16,56}\.onion/ nocase
        $ctc2 = /(qtox|tox id|session id|onionmail)/ nocase
        $thr1 = /within (24|48|72|96) hours/ nocase
        $thr2 = /price will (double|increase)/ nocase
        $thr3 = /(leak|publish)[^\n]{0,30}(your|the) (data|files)/ nocase
        $wrn1 = /do not (try to )?(rename|modify|delete|recover)/ nocase
        $wrn2 = /free decrypt[^\n]{0,30}files?/ nocase
        $vid = /(personal|victim|unique) (id|key)[ :=]{1,3}[a-z0-9]{8,}/ nocase

    condition:
        filesize < 100KB
        and any of ($enc*)
        and any of ($pay*)
        and any of ($ctc*, $thr*, $wrn*, $vid)
}

rule KSTL_Ransomware_Binary_Traits
{
    meta:
        author = "Muhammad Inshal (Kestrel project)"
        description = "PE or ELF that carries a file-extension target list, encryption routines and either an embedded notice or recovery-inhibition commands"
        version = "1.0"
        date = "2026-11-30"
        attack_technique = "T1486"
        kestrel_weight = 85
        confidence = "medium"
        dual_use = false
        notes = "Requires several independent groups of traits. Backup and admin software may share individual groups, rarely all of them."

    strings:
        $x1 = ".docx" ascii wide
        $x2 = ".xlsx" ascii wide
        $x3 = ".pptx" ascii wide
        $x4 = ".sql" ascii wide
        $x5 = ".sqlite" ascii wide
        $x6 = ".vmdk" ascii wide
        $x7 = ".kdbx" ascii wide
        $x8 = ".psd" ascii wide
        $x9 = ".bak" ascii wide
        $x10 = ".mdb" ascii wide
        $c1 = "chacha" nocase ascii wide
        $c2 = "salsa20" nocase ascii wide
        $c3 = "EVP_EncryptInit" ascii
        $c4 = "CryptEncrypt" ascii
        $c5 = "BCryptEncrypt" ascii
        $c6 = "crypto/aes" ascii
        $n1 = /files? (are|were|have been) (now )?encrypted/ nocase ascii wide
        $r1 = "vssadmin" nocase ascii wide
        $r2 = "bcdedit" nocase ascii wide
        $r3 = "wbadmin" nocase ascii wide
        $r4 = "esxcli vm process kill" ascii
        $r5 = "vim-cmd vmsvc" ascii

    condition:
        filesize < 30MB
        and (uint16(0) == 0x5A4D or uint32(0) == 0x464C457F)
        and 6 of ($x*)
        and any of ($c*)
        and ( $n1 or 2 of ($r*) )
}
