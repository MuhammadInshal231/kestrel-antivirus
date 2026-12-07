# Kestrel File Coverage & Outcomes

`kestrel coverage <path>` inspects every file by content magic (never trusting extension alone) and classifies:
- **True Types**: `ELF_EXE`, `ELF_SO`, `ELF_REL`, `KERNEL_MOD`, `PE_EXE`, `PE_DLL`, `PE_SYS`, `SCRIPT_SHEBANG`, `SCRIPT_EXT`, `JAR`, `DEB`, `RPM`, `APPIMAGE`, `ARCHIVE`, `OFFICE`, `PDF`, `IMAGE`, `PY_BYTECODE`, `TEXT`, `SYMLINK`, `SPECIAL`, `OTHER`, `UNKNOWN`.
- **Outcomes**: `SCANNED`, `SCANNED_PARTIAL` (files > 20 MB: structural 0..20 MB + full-file YARA/hash), `SKIPPED` (policy: `__pycache__/*.pyc` with valid Python bytecode magic, symlinks, special files), `UNREADABLE` (with `errno`), `ERROR`.
- **Exclusion Policy**: Narrowly limited to `__pycache__/*.pyc` (valid bytecode magic only). Files sniffing as ELF, PE, script, or archive are never excluded.
