rule KSTL_PHP_Webshell_Input_To_Exec
{
    meta:
        author = "Muhammad Inshal (Kestrel project)"
        description = "PHP file where request data goes straight into a command or code execution function"
        version = "1.0"
        date = "2026-11-30"
        attack_technique = "T1505.003"
        kestrel_weight = 90
        confidence = "high"
        dual_use = true
        notes = "Offensive-security packages ship real webshell samples; those are marked dual-use when package-verified."

    strings:
        $open1 = "<?php" nocase
        $open2 = "<?="
        $flow = /(eval|assert|system|passthru|shell_exec|exec|popen)\s*\(\s*(base64_decode\s*\(\s*)?\$_(GET|POST|REQUEST|COOKIE)/ nocase

    condition:
        filesize < 400KB
        and any of ($open*)
        and $flow
}

rule KSTL_PHP_Webshell_Layered_Decoder
{
    meta:
        author = "Muhammad Inshal (Kestrel project)"
        description = "PHP file with stacked decoders feeding eval, the legacy replace-with-code modifier, or a variable function called with request data"
        version = "1.0"
        date = "2026-11-30"
        attack_technique = "T1505.003"
        kestrel_weight = 70
        confidence = "medium"
        dual_use = true
        notes = "Some old obfuscated libraries use stacked decoders. Medium confidence."

    strings:
        $open1 = "<?php" nocase
        $open2 = "<?="
        $dec = /(eval|assert)\s*\(\s*(gzinflate|gzuncompress|str_rot13|strrev|base64_decode)\s*\(\s*(gzinflate|gzuncompress|str_rot13|strrev|base64_decode)/ nocase
        $legacy = /preg_replace\s*\(\s*['"][^'"]{1,60}\/[a-z]*e[a-z]*['"]/ nocase
        $varcall = /\$[a-z_][a-z0-9_]{0,24}\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)/ nocase

    condition:
        filesize < 400KB
        and any of ($open*)
        and ( $dec or $legacy or $varcall )
}

rule KSTL_ASP_JSP_Request_To_Process
{
    meta:
        author = "Muhammad Inshal (Kestrel project)"
        description = "ASP/ASPX or JSP file that starts an operating-system process using request parameters"
        version = "1.0"
        date = "2026-11-30"
        attack_technique = "T1505.003"
        kestrel_weight = 80
        confidence = "medium"
        dual_use = true
        notes = "Admin consoles may start processes by design; requiring request input keeps the rule narrow."

    strings:
        $asp_in = /Request(\.Form|\.QueryString|\.Params)?\s*[\[\(]/
        $asp_exec1 = "ProcessStartInfo" ascii
        $asp_exec2 = /Process\.Start\s*\(/
        $asp_exec3 = "WScript.Shell" nocase ascii
        $jsp_in = /request\s*\.\s*getParameter\s*\(/
        $jsp_exec1 = /Runtime\s*\.\s*getRuntime\s*\(\s*\)\s*\.\s*exec\s*\(/
        $jsp_exec2 = /new\s+ProcessBuilder\s*\(/

    condition:
        filesize < 300KB
        and (
            ( $asp_in and any of ($asp_exec*) )
            or ( $jsp_in and any of ($jsp_exec*) )
        )
}
