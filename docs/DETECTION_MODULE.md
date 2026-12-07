# Kestrel Document & Media Detection Module

## 1. Architecture & Isolation

- **Execution Boundary:** All document, image, archive, and script parsers execute inside `kestrel-scanworker` under `PR_SET_NO_NEW_PRIVS`, `RLIMIT_AS=256MB`, `RLIMIT_CPU=5s`, and the `seccomp-bpf` filter (`execve`, `execveat`, `socket`, `connect`, `bind`, `listen` -> `SIGSYS`).
- **In-Memory Only:** Decompression and inner-file recursion happen strictly in memory (`zlib` + handwritten bounded parsers). Nothing is extracted to disk outside the encrypted `KVA2` quarantine vault.
- **No External Parser Stacks:** Zero linkage to `poppler`, `libreoffice`, `ImageMagick`, or `libarchive`.
- **Seccomp Allowlist:** No new syscalls were added; the existing `seccomp-bpf` filter remains unchanged and continues to kill `socket()` and `execve()` attempts.

---

## 2. Resource Limits

| Limit | Default | Behavior on Hit |
|---|---|---|
| `MAX_DECOMPRESSED_BYTES` | `64 MB` (`67,108,864` bytes) | Stop decompression, emit `DECOMPRESSION_BOMB` / `ARCHIVE_BOMB` (40) |
| `MAX_EXPANSION_RATIO` | `100:1` | Stop decompression, emit `DECOMPRESSION_BOMB` / `ARCHIVE_BOMB` (40) |
| `MAX_ARCHIVE_DEPTH` | `3` | Stop recursion, emit `ARCHIVE_NESTED_DEPTH` (15) |
| `MAX_ARCHIVE_ENTRIES` | `2000` | Stop archive walk, emit `ARCHIVE_BOMB` (40) |
| Per-file CPU budget | `RLIMIT_CPU = 5s` | Kernel terminates runaway worker |

---

## 3. Supported Formats & Analysis

- **FormatRouter:** Sniffs true content magic (PNG, JPEG, GIF, WebP, BMP, TIFF, ICO, SVG, PDF, OOXML, OLE2/CFB, RTF, ODF, ZIP, TAR, GZIP, 7z, RAR, ELF, PE, Script, LNK, `.desktop`, `.hta`). Unknown types fall back to generic hash, YARA, filename, and validated embedded-magic checks (`"type unknown, limited analysis"`).
- **Filename & Polyglot Checks:** UTF-8 validation, bidi RTLO controls (`U+202A..202E`, `U+2066..2069`), zero-width/confusable characters, double extensions, magic-vs-extension mismatch, and validated second-format offsets.
- **Images & SVG:**
  - PNG (`IHDR` dimension bomb check, CRC32 validation, `tEXt`/`zTXt`/`iTXt` metadata, `IEND` trailing payload, lossless LSB chi-square stego test).
  - JPEG (sequential marker walk, `FF00` stuffing, `RSTn`, `COM`/`APPn`/EXIF IFD walk, benign MPF/motion-photo trailer whitelist, `EOI` trailing payload).
  - GIF (block/extension walk to `0x3B`), WebP (RIFF chunk walk + EXIF/XMP), BMP (header + LSB chi-square), TIFF (IFD loop/bounds), ICO (directory bounds).
  - SVG (bounded non-expanding scanner for `<script>`, `on*`, `javascript:`, `<foreignObject>`, external/data URIs — immune to XXE/billion-laughs).
- **PDF:** Tokenizer/object parser across all incremental `%%EOF` revisions, `/ObjStm` unpacking, `#XX` name unescaping, `ASCIIHex`/`ASCII85`/`RunLength`/`LZW`/`Flate` filter chains, `/Encrypt` detection, `/OpenAction`/`/AA` -> `/JS`/`/Launch` context rules, `/EmbeddedFile` extraction + YARA, JS obfuscation heuristics.
- **Office, RTF & ODF:**
  - OOXML/ODF: In-memory ZIP walk, `vbaProject.bin`, `Scripts/`/`Basic/`, `.rels` remote `TargetMode="External"` templates/OLE, `DDEAUTO`/`DDE`, embedded executables.
  - OLE2/CFB: Bounded FAT/directory walk, VBA auto-exec (`AutoOpen`, `Document_Open`, etc.) + suspicious APIs (`Shell`, `WScript.Shell`, `CreateObject`, `PowerShell`, `URLDownloadToFile`, `XMLHTTP`, `Environ`, `Chr(`), Excel 4.0 XLM indicators, encrypted OLE2.
  - RTF: Bounded group-depth parser, `\objdata` hex decode, Equation Editor CLSID `{0002CE02-0000-0000-C000-000000000046}`, obfuscation detection.
- **Archives & Scripts:** ZIP and TAR (+GZIP) recursive in-memory walk with ZIP-slip traversal checks; 7z/RAR flagged as `ARCHIVE_ENCRYPTED_UNSCANNABLE`; `.lnk`, `.desktop`, `.hta`, and obfuscated script heuristics.

---

## 4. Finding IDs & Weights

| Finding ID | Weight | Notes |
|---|---|---|
| `EXEC_DISGUISED_AS_DOC` | 60 | Executable/script under document/image extension |
| `EXTENSION_SPOOF_RTLO` | 45 / 75 | 75 when final extension is executable |
| `DOUBLE_EXTENSION_EXEC` | 40 | Double extension or suspicious `.lnk`/`.desktop`/script lure |
| `EXTENSION_TYPE_MISMATCH` | 5 | Benign family mismatch |
| `POLYGLOT_DETECTED` | 35 / 60 | 60 when inner validated format is executable |
| `IMAGE_EOF_PAYLOAD` | 10 / 25 / 50 / 100 | 10 trailing, 25 high-entropy, 50 exec/archive, 100 YARA/EICAR |
| `IMAGE_METADATA_PAYLOAD` | 30 / 60 | 60 on YARA hit |
| `IMAGE_STRUCT_ANOMALY` | 15 (cap 30) | Malformed headers/CRCs/IFDs |
| `STEGO_STATISTICAL_ANOMALY` | 10 | Informational LSB chi-square (PNG/BMP only) |
| `SVG_SCRIPT` / `SVG_EXTERNAL_REF` | 45 / 10 | Active script vs external URI |
| `PDF_AUTO_LAUNCH_JS` | 55 | `/OpenAction` or `/AA` reaching `/JS` |
| `PDF_LAUNCH_ACTION` | 50 | `/Launch` action |
| `PDF_EMBEDDED_EXEC` / `PDF_EMBEDDED_FILE` | 45 (100 YARA) / 10 | Embedded executable vs benign attachment |
| `PDF_JS_PRESENT` | 15 | Standalone JS (e.g. form calculations) |
| `PDF_JBIG2_OR_RICHMEDIA` | 10 / 20 | 20 when combined with another finding |
| `PDF_URI` / `PDF_SUBMITFORM_EXTERNAL` | 3 / 10 | Low-weight link/form indicators |
| `PDF_OBFUSCATED_NAMES` | 20 | Hex-escaped PDF key names (`#XX`) |
| `PDF_MALFORMED_EVASION` | 10 | Pre-header junk or post-`%%EOF` payload |
| `OFFICE_VBA_MACRO` | 20 | VBA macro storage without auto-exec |
| `OFFICE_AUTOEXEC_MACRO` | 40 / 65 | 65 with suspicious APIs |
| `OFFICE_REMOTE_TEMPLATE` | 50 | External remote template/OLE relationship |
| `OFFICE_DDE` / `OFFICE_XLM_MACRO` | 45 / 40 | DDE fields / Excel 4.0 XLM |
| `OFFICE_OLE_EMBEDDED_EXEC` | 50 (100 YARA) | Embedded executable in Office |
| `RTF_EQUATION_EXPLOIT_CLSID` | 70 | CVE-2017-11882 Equation Editor CLSID |
| `RTF_OBJDATA` / `RTF_OBFUSCATION` | 15 (50 exec, 100 YARA) / 20 | `\objdata` / excessive nesting |
| `ARCHIVE_BOMB` / `DECOMPRESSION_BOMB` | 40 | Resource limit exceeded |
| `ARCHIVE_PATH_TRAVERSAL` | 45 | `..`, absolute path, or symlink escape |
| `ARCHIVE_NESTED_DEPTH` / `ARCHIVE_EXEC_INSIDE` | 15 / 15 | Depth cap / executable inside archive |
| `*_UNSCANNABLE` | 5 | Encrypted PDF, Office, or archive (7z/RAR/encrypted ZIP) |

**Auto-action Policy:** A user's own documents are only auto-quarantined at **Checkmate** (`75+`). **Check** (`40–74`) is alert-only, and system paths are never auto-quarantined.

---

## 5. Display Sanitization

All untrusted filenames, metadata strings, and evidence snippets pass through `sanitize_for_display()`, which escapes control characters, bidi controls (`\u202e`, etc.), zero-width characters, and invalid UTF-8 bytes as `\uXXXX`/`\xXX` and caps length before logging, IPC JSON serialization, or plain-text GUI rendering.

---

## 6. Known Limitations

- **Encrypted Payloads & Password-Protected Files:** Encrypted PDFs, encrypted Office documents, and encrypted ZIP entries cannot be decrypted and are reported as `*_UNSCANNABLE`.
- **JPEG DCT-Domain Steganography:** Out of scope; statistical LSB checks apply only to lossless PNG and BMP.
- **7z & RAR Archive Contents:** Detected by magic and reported as `ARCHIVE_ENCRYPTED_UNSCANNABLE`; inner entries are not extracted.
- **Decoder-Specific Bugs & Zero-Day Exploits:** Structural anomaly checks flag suspicious malformed headers/offsets, not every viewer decoder bug or zero-day exploit.
