# Kestrel

A Linux antivirus and endpoint detection research project with a C++17 scanning engine and a chess-themed Python (PyQt6) GUI.

![Version](https://img.shields.io/badge/version-0.9-blue)
![Platform](https://img.shields.io/badge/platform-Linux%20%2F%20Kali-informational)
![C++](https://img.shields.io/badge/C%2B%2B-17-00599C)
![Python](https://img.shields.io/badge/Python-PyQt6-3776AB)
![License](https://img.shields.io/badge/license-Inshal%20Software%20License-lightgrey)

## Screenshots & Diagrams

<!-- Expected images in docs/images/:
  - docs/images/architecture.png (architecture flowchart)
  - docs/images/dashboard.png (Dashboard page)
  - docs/images/scan_page.png (Scan page)
  - docs/images/quarantine_page.png (Quarantine page)
  - docs/images/live_graph.png (Live activity graph)
-->
<!-- TODO: add screenshot (docs/images/architecture.png) -->
<!-- TODO: add screenshot (docs/images/dashboard.png) -->
<!-- TODO: add screenshot (docs/images/scan_page.png) -->
<!-- TODO: add screenshot (docs/images/quarantine_page.png) -->
![Live Activity Graph](docs/screenshots/live_graph.png)

## What is Kestrel?

Kestrel is a local Linux antivirus and host-monitoring research project built and tested on Kali Linux. It pairs a multi-threaded C++17 detection engine (`kestrel-engine`, `kestrel-scan`, `kestrel-scanworker`) with a chess-themed PyQt6 desktop interface. It is designed to tell apart verified OS packages, dual-use security tools, and suspicious user files using provenance-aware verdict ceilings. Kestrel is a research and learning project, not a replacement for ClamAV or a commercial antivirus.

## Key Features

### Detection
- **Multi-Hash Signatures**: Computes and matches MD5, SHA-1, SHA-256, and SHA-512 against a local SQLite signature database (`signatures.db`).
- **YARA Rules**: Scans files with libyara using original Kestrel rules in `rules/yara/` with metadata-driven weights (`kestrel_weight`, `confidence`, `dual_use`, `attack_technique`).
- **Static Binary Analysis**: Inspects ELF (`ElfAnalyzer`) and PE (`PeAnalyzer`) headers, sections, entropy, RWX stacks, imports, imphash, and symbol hashes.
- **Fuzzy Hashing**: Custom ssdeep-inspired and TLSH-inspired fuzzy hashing (`FuzzyHash`) for similarity matching (custom implementation, not binary-compatible with upstream `libfuzzy` / `tlsh`).
- **Document & Media Analyzers**: Format-routed inspection (`docmedia/`) for PDF, Office (OOXML/OLE2), RTF, images (PNG/JPEG/GIF/WebP/ICO), SVG, archives, and scripts.
- **Weighted Heuristic Scoring & Provenance Ceilings**: Combines signals up to a capped score of 100 with itemized reasons, bounded by package provenance (`SYSTEM_VERIFIED`, `PIP_VERIFIED`, `SYSTEM_CONFIG_EDITED`, `SYSTEM_UNVERIFIABLE`, `GENERATED_CACHE`, `UNOWNED_IN_SYSTEM_PATH`, `SYSTEM_MODIFIED`, `USER_FILE`).
- **NOTED Verdict**: Package-verified non-executable files matching `dual_use=true` rules are classified `NOTED` (`SECURITY_TOOL_CONTENT`) and never auto-quarantined.
- **Optional ClamAV Importer**: `ClamAvImporter` is available in the engine and off by default.

### Verdicts

| Verdict | Chess Label | Meaning | Example |
|---|---|---|---|
| `CLEAN` | Safe | No threat indicators or benign package file | Standard `/usr/bin/ls` |
| `NOTED` | Noted | Package-verified non-executable dual-use content | Packaged security tool script |
| `LOW_RISK` | Low risk | Minor heuristic findings below suspicious threshold | Single low-weight anomaly |
| `SUSPICIOUS` | Check | Moderate/unverified anomalies; capped for unowned system files | Unowned script with obfuscation |
| `MALICIOUS` | Checkmate | Known-bad hash/EICAR or >=2 independent strong signal families | EICAR test file |
| `UNSCANNED` | Unscanned | File could not be scanned (e.g., timeout or unreadable) | Permission denied / timeout |
| `SKIPPED` | Skipped | Excluded by path/policy | `/proc`, `/sys`, `/dev` |

### Protection
- **Real-Time Monitoring**: `inotify`-based file watching (`Watchers`) with optional `fanotify` support, feeding `RealtimePipeline` with bounded scan timeouts (timeouts yield `UNSCANNED`, never `CLEAN`).
- **Behavior Monitoring**: Tracks ransomware-style file-burst activity (`RansomwareDetector`), canary files, and persistence zones (`PersistenceWatcher`).

### Quarantine
- **Encrypted Vault**: `QuarantineManager` encrypts quarantined files using AES-256-GCM (OpenSSL EVP), supports immutable file attributes, metadata tracking, and restore/delete operations.

### Security Design
- Hardened design with fuzzing and sandboxing: seccomp-sandboxed `kestrel-scanworker`, privilege separation (`kestrel-procguard`), `SO_PEERCRED`-authenticated and rate-limited Unix domain socket IPC (`IpcServer`), Ed25519-signed rules/DB (`kestrel-sign`), hash-chained audit log (`kestrel-verify-log`), and a hardened systemd unit (`packaging/kestrel.service`). See [docs/SECURITY.md](docs/SECURITY.md) and [docs/VERDICT_POLICY.md](docs/VERDICT_POLICY.md).

### GUI
- **PyQt6 Chess-Themed Interface**: Includes Dashboard, Scan, Protection, Quarantine, and Settings pages (`gui/pages/`).
- **Live Activity Graph**: `QPainter`-based `LiveGraph` widget (`gui/widgets/live_graph.py`) subscribing to `metrics_subscribe` over Unix socket.
- **Desktop Launcher**: `kestrel-launch` preflight script and `Kestrel.desktop`.

## Architecture

- **GUI / CLI**: `gui/main.py` (PyQt6) and `engine/kestrel-scan` (CLI).
- **Engine Daemon**: `engine/kestrel-engine` manages `IpcServer`, `RealtimePipeline`, `Watchers`, `RansomwareDetector`, and `PersistenceWatcher`.
- **Scan Worker**: `engine/kestrel-scanworker` runs isolated file scanning under seccomp.
- **Guards**: `engine/kestrel-procguard` and `engine/kestrel-netguard`.

```mermaid
flowchart LR
    User["GUI / CLI (kestrel-scan)"] -->|Unix Socket JSON-RPC| Engine["kestrel-engine (IpcServer)"]
    Watchers["inotify / fanotify Watchers"] --> Pipeline["RealtimePipeline"]
    Engine --> Pipeline
    Pipeline --> Worker["kestrel-scanworker (seccomp)"]
    Worker -->|"Verdict + Provenance"| Engine
    Engine -->|"MALICIOUS (non-package)"| Vault["QuarantineManager (AES-256-GCM)"]
```

A file event from either an on-demand scan or `Watchers` enters `RealtimePipeline`, is evaluated by `ScanEngine` (provenance lookup, hashes, YARA, static/docmedia analyzers, heuristic ceiling), and returns a verdict; non-package `MALICIOUS` files can be isolated into the encrypted quarantine vault.

## Requirements and Installation

- **OS**: Linux (built and tested on Kali Linux)
- **Dependencies**: `g++` (C++17), `make`, `libssl-dev` (OpenSSL), `zlib1g-dev`, `libyara-dev`, `libsqlite3-dev`, `python3`, `python3-pyqt6`, `pytest`

### Build & Test
```bash
make -C engine -j4
cd engine && ./test-suite
python3 -m pytest -q
```

### Systemd Service & Packaging (Root Required)
```bash
sudo cp packaging/kestrel.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now kestrel.service
```

### Launching the GUI
```bash
./kestrel-launch
```

## Usage

### CLI (`kestrel-scan`)
```bash
./engine/kestrel-scan [options] <target_path>
```
Options from `--help`:
- `-d, --db <path>`: Specify path to `signatures.db`
- `-r, --rules-dir <path>`: Specify directory of YARA rules (`rules/yara/`)
- `-a, --algo <algorithm>`: Hash algorithm (`md5`, `sha1`, `sha256`, `sha512`, `all`; default `all`)
- `--show-hashes`: Print all 4 hashes for each scanned file
- `--detailed`: Display forensic indicators, section entropy, and fingerprints
- `--no-fuzzy`: Disable fuzzy hash matching
- `--json`: Output machine-readable JSON
- `-v, --verbose`: Show all scanned files (including clean)
- `-h, --help`: Show help message

Exit codes: `0` (clean), `2` (threats detected), `1` (error).

## Safe Testing

Test only with harmless synthetic samples such as EICAR or the testkit generator:
```bash
bash tests/make_testkit.sh
```
Never download or execute live malware on a main machine; use an isolated VM for any malware research.

## Results

| Metric | Value |
|---|---|
| Files scanned in `/usr/bin` | `[FILL: files scanned in /usr/bin]` |
| Files scanned in `/usr/lib` | `[FILL: files scanned in /usr/lib]` |
| Verdict counts (`CLEAN`/`NOTED`/`SUSPICIOUS`/`MALICIOUS`) | `[FILL: verdict counts]` |
| False-positive rate | `[FILL: false-positive rate]` |
| C++ test suite (`./engine/test-suite`) | `17/17 passed` |
| Python test suite (`pytest -q`) | `51 passed, 23 failed` (scanworker stdout issue under investigation) |
| LiveGraph tests (`pytest tests/python/test_live_graph.py`) | `3/3 passed` |
| EICAR detection latency | `[FILL: EICAR detection latency]` |
| Idle CPU / RSS | `[FILL: idle CPU / RSS]` |

## Limitations and "Not yet verified"

- Signature coverage is small unless ClamAV databases are imported (off by default).
- Heuristics can still produce false positives on unusual or unowned binaries.
- No cloud or external reputation lookups; Linux only, tested mainly on Kali.
- **Not yet verified**: real-time latency under load, root-level checks (immutable flag, `SO_PEERCRED`, `systemd-analyze`, AppArmor), ClamAV import, ASan/UBSan 17/17, fuzz harnesses, and `.deb` clean-directory build.

## Project Layout

```text
.
├── engine/       # C++17 core engine, analyzers, IPC server, and binaries
├── gui/          # PyQt6 desktop interface and LiveGraph widget
├── rules/        # YARA rules (rules/yara/) and signature assets
├── docs/         # Architecture, security, verdict policy, and screenshots
├── packaging/    # systemd units, AppArmor profile, .deb packaging, .desktop
├── scripts/      # False-positive gate and helper scripts
├── tests/        # C++ tests, pytest suite, and synthetic testkit
└── Kestrel.desktop / kestrel-launch
```

## Roadmap

- Complete `kestrel rules gate` / `kestrel rules promote` CLI subcommands.
- Embed `LiveGraph` into `DashboardPage` and `ScanPage` with live-daemon integration tests.
- Add `kestrel allowlist add` and `kestrel report-fp` CLI workflows.
- Resolve `kestrel-scanworker` empty-stdout failures in `pytest` and run full ASan/UBSan + fuzzing passes.

## License and Credit

Kestrel is released under the **Inshal Software License** — see [Inshal_Software_License_Kestrel.pdf](Inshal_Software_License_Kestrel.pdf) for the legally binding text (this README is only a summary).

Summary of the 9 conditions:
1. Credit the creator.
2. Lawful use only.
3. No false presentation of authorship or endorsement.
4. No fake or deceptive security software.
5. No malicious modifications.
6. Keep the safety and security design intact.
7. No covert monitoring.
8. Include the detection-limits notice.
9. Breaking the terms ends permission.

Created by **Muhammad Inshal** — https://github.com/MuhammadInshal231/kestrel-antivirus

## Disclaimer

Kestrel is a research and learning project provided **as is**, without warranty. It can miss threats and produce false detections. Test only with harmless synthetic samples and use only on systems you own or are authorized to administer.

## Author

Muhammad Inshal — BS Cybersecurity, Karachi  
GitHub: [@MuhammadInshal231](https://github.com/MuhammadInshal231)
