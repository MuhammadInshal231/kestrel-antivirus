# Kestrel YARA Rules Provenance

All Kestrel rules in `rules/yara/` are authored originally for the Kestrel project from public technique descriptions (MITRE ATT&CK behaviors, file-format specifications, and OS API/syscall contracts). No third-party rule text is copied or adapted.

| Rule File | Origin & Technique Basis |
|---|---|
| `eicar.yar` | Standard EICAR anti-malware test string (public industry test pattern) |
| `embedded_elf.yar` | Original: `#!` script containing ELF `\x7fELF` header within initial 100 KB |
| `suspicious_scripts.yar` | Original: Linux `/dev/tcp` interactive bash shell and base64-to-shell pipe patterns |
| `webshells.yar` | Original: PHP request superglobal to command-exec sink patterns |
| `kestrel_process_injection.yar` | Original (Muhammad Inshal): Windows PE import sets for T1055 / T1055.012 |
| `kestrel_ransomware.yar` | Original (Muhammad Inshal): T1486 ransom note structure and PE/ELF encryption + recovery-inhibition traits |
| `kestrel_webshells_v2.yar` | Original (Muhammad Inshal): T1505.003 PHP/ASP/JSP request-to-execution patterns |
| `kestrel_pe_structural.yar` | Original (Muhammad Inshal): T1027.002 / T1055.001 / T1027 packed PE, ReflectiveLoader export, sparse-import crypto tables |
| `kestrel_loader_stubs.yar` | Original (Muhammad Inshal): T1027.007 ROR-13 API hash walker byte patterns |
| `kestrel_docs_scripts.yar` | Original (Muhammad Inshal): T1204.002 / T1059.005 OLE2 VBA AutoOpen + WScript.Shell |
| `kestrel_elf_threats.yar` | Original (Muhammad Inshal): T1620 memfd loader, T1055.008 ptrace injector, T1574.006 ld.so.preload, T1496 Stratum miner, T1070.004 anti-debug self-delete |
| `kestrel_scripts_evasion.yar` | Original (Muhammad Inshal): T1059.006 Python/Perl reverse shells, T1070.002 log wiping, T1552.004 SSH key harvesting, T1056.002 fake sudo |
