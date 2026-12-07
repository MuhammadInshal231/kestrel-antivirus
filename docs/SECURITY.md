# Kestrel Threat Model & Security Specification

## Overview
Kestrel is designed with defensive architecture: every input file, rule file, IPC message, and scan target is treated as potentially hostile.

## Threat Vectors & Defenses

### 1. Hostile File Parsers (ELF and PE)
- **Threat**: Attackers craft malformed ELF headers, out-of-bounds section offsets, infinite loops in import thunks, or huge section counts to trigger buffer overflows or denial of service in the scanner.
- **Defenses**:
  - Bound checking on every offset, RVA, size, and index prior to dereferencing.
  - Strict caps on maximum sections (`MAX_ELF_SECTIONS = 512`, `MAX_PE_SECTIONS = 96`), maximum symbols (`MAX_ELF_SYMBOLS = 32768`), and file size (`100 MB`).
  - Zero raw string buffers; `std::string` and bounds-checked iterators throughout.
  - Continuous fuzzing via `engine/fuzz/` covering truncated and mutated binaries.

### 2. Time-of-Check to Time-of-Use (TOCTOU) & Symlink Attacks
- **Threat**: An adversary replaces a clean scanned file with a symlink to `/etc/shadow` or a root-only file before quarantine or analysis.
- **Defenses**:
  - All file openings employ `O_NOFOLLOW` with `O_CLOEXEC`.
  - Immediate `fstat()` verification on the resulting file descriptor ensuring `S_ISREG()` is satisfied.
  - Path canonicalization verifying scan targets never escape the intended boundary.

### 3. Rule and Signature Tampering
- **Threat**: Local actors modify `signatures.db` or `.yar` rules to blind the AV engine.
- **Defenses**:
  - Ed25519 asymmetric cryptographic signatures.
  - Engine embeds only public keys; refuses unsigned or altered rules.
  - Admin CLI `kestrel-sign` generates signed manifests with file hashes.

### 4. Tamper-Proof Audit Logging
- **Threat**: Attackers erase or modify detection log entries in `/var/log/kestrel/`.
- **Defenses**:
  - Cryptographic hash chaining: each JSON line records the SHA-256 hash of the preceding entry.
  - Verification tool `kestrel-verify-log` detects broken chains, altered timestamps, or removed records.

### 5. Memory Safety & Compiler Protections
- Compiled with:
  `-fstack-protector-strong -D_FORTIFY_SOURCE=2 -fPIE -pie -Wl,-z,relro,-z,now -fstack-clash-protection -fcf-protection`
- Verified under AddressSanitizer (ASan) and UndefinedBehaviorSanitizer (UBSan).
