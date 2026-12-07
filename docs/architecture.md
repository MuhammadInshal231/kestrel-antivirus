# Kestrel Antivirus - Documentation

## Architecture Overview

Kestrel is a Linux Endpoint Protection / Antivirus system composed of:
1. **C++ Engine**: High-performance backend scanning engine, signature lookup, static ELF analysis, YARA engine, inotify real-time protection, and IPC daemon.
2. **PySide6 GUI**: Desktop management interface providing live scanning, real-time protection toggles, quarantine manager, and event logs.
3. **IPC Channel**: Unix Domain Socket (`/run/kestrel/engine.sock`) transmitting structured JSON messages.

```mermaid
graph TD
    GUI[PySide6 Desktop GUI] <-->|Unix Domain Socket JSON| Daemon[Kestrel Background Engine]
    Daemon --> ScanCore[Scan Core & FileWalker]
    ScanCore --> HashUtil[OpenSSL SHA-256 Engine]
    ScanCore --> SigDB[(SQLite3 Signatures DB)]
    ScanCore --> YaraEngine[YARA Rule Engine]
    ScanCore --> ElfAnalysis[ELF Static Analyzer]
    Daemon --> RealTime[Inotify Watcher]
    RealTime --> Quarantine[Quarantine Storage]
```

## Directory Structure
- `engine/`: C++ scanning engine and command line tool (`kestrel-scan`).
- `gui/`: PySide6 frontend desktop application and styling.
- `rules/`: Signature database (`signatures.db`) and YARA rule definitions (`yara/`).
- `tests/`: Automated C++ unit tests, Python integration tests, and benign test samples (`tests/samples/`).
- `packaging/`: Systemd service units and Debian package scripts.
- `docs/`: Technical specifications and architecture documents.
