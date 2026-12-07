# Kestrel YARA Rules

These rules were written from scratch for Kestrel by Muhammad Inshal. Technique categories come from public knowledge (MITRE ATT&CK). No third-party rule text is included.

| Rule Name | Purpose | Weight | Confidence | Dual-Use | ATT&CK ID | Known False-Positive Risks |
|---|---|---|---|---|---|---|
| `KSTL_PE_Remote_Injection_Imports` | Detects Windows PEs referencing memory allocation, remote write, and execution-start APIs | 40 | medium | true | T1055 | Debuggers, anti-cheat engines, remote-admin tools, and security utilities |
| `KSTL_PE_Process_Hollowing_Imports` | Detects Windows PEs importing the 5-step process hollowing API set | 55 | medium | true | T1055.012 | Certain packers, debuggers, and custom installers |
| `KSTL_Ransom_Note_Text` | Detects ransom notes claiming encryption with payment demand and contact/deadline/ID | 60 | medium | false | T1486 | Security research samples or incident-response test fixtures |
| `KSTL_Ransomware_Binary_Traits` | Detects PE/ELF binaries combining extension target lists, crypto routines, and ransom notice or recovery inhibition | 85 | medium | false | T1486 | Backup/admin tools only if combined with embedded ransom notices or shadow-copy deletion |
| `KSTL_PHP_Webshell_Input_To_Exec` | Detects PHP files passing request superglobals directly into execution sinks | 90 | high | true | T1505.003 | Package-shipped offensive-security toolkits (handled via `dual_use` + `SYSTEM_VERIFIED`) |
| `KSTL_PHP_Webshell_Layered_Decoder` | Detects PHP files with stacked decoders feeding `eval`/`assert`, legacy `/e` modifier, or variable functions on request data | 70 | medium | true | T1505.003 | Legacy obfuscated PHP libraries |
| `KSTL_ASP_JSP_Request_To_Process` | Detects ASP/ASPX or JSP files starting OS processes from request parameters | 80 | medium | true | T1505.003 | Web-based admin consoles that intentionally spawn system processes |
