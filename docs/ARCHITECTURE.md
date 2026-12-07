# Kestrel Architecture

Kestrel is a privilege-separated Linux Endpoint Antivirus, Ransomware Defense, and Behavior Monitoring suite built with a C++17 core engine, a Python unified CLI, and an unprivileged Qt6 desktop GUI.

---

## 1. Privilege-Separation & Process Architecture

```mermaid
flowchart TD
    GUI["Desktop GUI (Qt6 / unprivileged)"] -->|Unix Domain Socket + SO_PEERCRED| Engine["kestrel-engine (Daemon)"]
    CLI["Unified CLI (cli/kestrel)"] -->|Unix Domain Socket + SO_PEERCRED| Engine
    Engine -->|socketpair / fork-exec| ScanWorker["kestrel-scanworker (seccomp-bpf, no net/exec)"]
    Engine -->|socketpair / fork-exec| ProcGuard["kestrel-procguard (pidfd_open + pidfd_send_signal)"]
    Engine -->|fork-exec| NetGuard["kestrel-netguard (CAP_NET_ADMIN only)"]
    Engine --> Vault["Quarantine Vault (KVA2: Argon2id + AES-256-KW + AES-256-GCM)"]
    Engine --> Audit["Tamper-Evident Audit Log (Hash-chained JSONL)"]
```

### Component & Capability Map

| Binary | Role | Capabilities Kept | Isolation & Hardening |
|---|---|---|---|
| `kestrel-engine` | Main daemon (watchers, IPC, vault, audit chain, behavior scoring) | `CAP_DAC_READ_SEARCH`, `CAP_SYS_ADMIN` (startup fanotify init only, dropped via `prctl`/`capset` afterward), `CAP_LINUX_IMMUTABLE`, `CAP_FOWNER`, `CAP_CHOWN` | No network code (`RestrictAddressFamilies=AF_UNIX`), `NoNewPrivileges`, `ProtectSystem=strict`, `MemoryDenyWriteExecute=yes` |
| `kestrel-scanworker` | Sandboxed per-job file parser (YARA, ELF, PE, fuzzy/structural hashes) | None (all dropped) | Strict seccomp-bpf allowlist; `socket()`, `connect()`, `bind()`, `execve()`, `execveat()` kill the process (`SIGSYS`) |
| `kestrel-procguard` | Process freeze / resume / kill / dump responder | `CAP_KILL`, `CAP_DAC_READ_SEARCH` | `pidfd_open` + `pidfd_send_signal` only (no plain `kill()` fallback); re-verifies exe path and start time; restricted staging dump directory |
| `kestrel-netguard` | Host network isolation helper | `CAP_NET_ADMIN` | Sole holder of `CAP_NET_ADMIN`; engine never manipulates network rules directly |
| `kestrel-scan` | Standalone CLI file/directory scanner | Caller's privileges | Local scan pipeline |
| `kestrel-sign` | Offline Ed25519 keygen, signing, and verification tool | Caller's privileges | OpenSSL Ed25519 |
| `kestrel-verify-log` | Offline audit log hash-chain verifier | Caller's privileges | Verifies SHA-256 chain and rotation anchors |

---

## 2. Chess-Themed Verdict & UI Model

- **Verdicts:**
  - **Safe** (Score `< 40`) — Benign file or behavior.
  - **Check** (Score `40–74`) — Suspicious; alert raised for user/admin decision.
  - **Checkmate** (Score `75+`) — High-confidence threat; automatic quarantine (except protected system paths `/usr`, `/bin`, `/sbin`, `/lib*`, `/etc`, `/boot`, which are alert-only).
- **GUI Pages:**
  - **King** — Dashboard (`dashboard_page.py`)
  - **Knight** — On-demand Scan (`scan_page.py`)
  - **Rook** — Quarantine Vault (`quarantine_page.py`)
  - **Queen** — Behavior & Ransomware Defense (`behavior_page.py`)
  - **Bishop** — Real-Time Protection & Allowlists (`protection_page.py`)
  - **Pawn** — Audit Logs & Integrity (`logs_page.py`)
  - **Settings** — Theme (Light/Dark), Notifications, About (`settings_page.py`)

---

## 3. IPC JSON-RPC API

Transport: Unix Domain Socket (`/run/kestrel/engine.sock` when root, `/tmp/kestrel_engine.sock` in `KESTREL_TEST_BUILD` dev mode) with `SO_PEERCRED` peer authentication.

| Method | Access | Description |
|---|---|---|
| `ping` | Viewer | Health check (`pong`) |
| `status` | Viewer | Daemon status, active watchers, protection mode, integrity alarm state |
| `scan` | Viewer | Scan a file or directory path |
| `quarantine_list` | Viewer | List quarantined entries |
| `quarantine_inspect` | Viewer | Inspect metadata of a quarantined item |
| `quarantine_restore` | Admin | Restore a quarantined item to original path |
| `quarantine_delete` | Admin | Crypto-erase a quarantined item (destroys wrapped key + file) |
| `behavior_status` | Viewer | Behavior mode (`Interactive`/`Paranoid`), alert count, frozen PIDs, active canaries |
| `behavior_alerts` | Viewer | List behavior/ransomware/persistence alerts |
| `behavior_subscribe` | Viewer | Streaming NDJSON subscription for live behavior alerts |
| `behavior_process_action` | Admin | `resume` or `kill` a Kestrel-frozen PID (refuses PIDs not frozen by Kestrel) |
| `behavior_mode_set` | Admin | Switch between `Interactive` and `Paranoid` mode |
| `behavior_dump` | Admin | Paranoid-mode-only process memory dump to `/var/lib/kestrel/dumps` |
| `canary_deploy` | Admin | Add directory watch and deploy `.kestrel_canary_*` decoy file |
| `canary_remove` | Admin | Remove canary decoy file from directory |
| `log_integrity_ack` | Admin | Acknowledge broken audit-chain alarm and write logged ACK entry |

---

## 4. Quarantine Vault Format (`KVA2`)

- **Master Key Wrapping:** 32-byte vault key (`/etc/kestrel/vault.key`, `0400`) + Argon2id KDF (OpenSSL 3 `EVP_KDF`) + AES-256 Key Wrap (RFC 3394).
- **File Payload:** `KVA2` (4B magic) + 12B IV + 16B GCM tag + 2B wrapped key length + wrapped per-file key + AES-256-GCM ciphertext.
- **Commit Safety:** Two-phase commit (`fsync` temp file → atomic `rename` → `fsync` directory → `ioctl(FS_IMMUTABLE_FL)`), with startup reconciliation for interrupted transactions.

---

## 5. Tamper-Evident Audit Log

- **Format:** JSON Lines (`/var/log/kestrel/events.log`), where each entry includes `entry_hash` chained to the previous entry's hash.
- **Rotation & Restart:** `rotateLog()` records an `ANCHOR` entry linking the previous log's closing hash to the new segment.
- **Verification:** Verified at daemon startup and offline via `kestrel-verify-log`. Any broken chain triggers a persistent integrity alarm flag and critical syslog/journald entry until acknowledged via `log_integrity_ack`.

---

## 6. Offline Update Bundles

- **Format:** `.tar.gz` bundle containing `manifest.json` (version, file SHA-256 map) and an Ed25519 signature (`manifest.sig` generated by `kestrel-sign`).
- **Verification Order (`cli/kestrel update import`):**
  1. Path traversal guard on archive members.
  2. Ed25519 signature verification of `manifest.json` **first**.
  3. SHA-256 verification of every extracted payload file against `manifest.json`.
  4. Anti-rollback version check (refuses `version <= current`).
  5. Atomic swap with backup enabling `kestrel update rollback`.
