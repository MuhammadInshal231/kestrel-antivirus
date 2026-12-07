#!/usr/bin/env bash
set -euo pipefail

if [ "$(id -u)" -ne 0 ]; then
    echo "ERROR: Run this script with sudo: sudo bash tests/root_checks.sh"
    exit 1
fi

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
echo "=== Kestrel Root-Level Security Checks ==="

# 1. lsattr immutable flag on vault files
VAULT_DIR="/var/lib/kestrel/quarantine"
mkdir -p "$VAULT_DIR"
TEST_VAULT_FILE="$VAULT_DIR/test_imm.vault"
printf 'KVA2TEST' > "$TEST_VAULT_FILE"
chattr +i "$TEST_VAULT_FILE" 2>/dev/null || true
LSATTR_OUT="$(lsattr "$TEST_VAULT_FILE" 2>&1 || true)"
if echo "$LSATTR_OUT" | grep -q "i"; then
    if rm -f "$TEST_VAULT_FILE" 2>/dev/null; then
        echo "[FAIL] lsattr immutable: rm succeeded unexpectedly"
    else
        echo "[PASS] lsattr immutable: $LSATTR_OUT (rm blocked)"
    fi
    chattr -i "$TEST_VAULT_FILE" 2>/dev/null || true
    rm -f "$TEST_VAULT_FILE"
else
    echo "[SKIP/INFO] lsattr immutable not supported on this filesystem: $LSATTR_OUT"
    rm -f "$TEST_VAULT_FILE"
fi

# 2. SO_PEERCRED non-root UID rejection
if [ -S /run/kestrel/engine.sock ]; then
    OUT="$(su -s /bin/sh nobody -c "python3 -c 'import socket,json; s=socket.socket(socket.AF_UNIX); s.connect(\"/run/kestrel/engine.sock\"); s.sendall(b\"{\\\"jsonrpc\\\":\\\"2.0\\\",\\\"method\\\":\\\"config_set\\\",\\\"key\\\":\\\"protection_active\\\",\\\"value\\\":\\\"false\\\",\\\"id\\\":1}\\n\"); print(s.recv(4096).decode())'" 2>&1 || true)"
    if echo "$OUT" | grep -qi "Unauthorized\|Permission denied"; then
        echo "[PASS] SO_PEERCRED non-root admin call rejected: $OUT"
    else
        echo "[FAIL] SO_PEERCRED check unexpected output: $OUT"
    fi
else
    echo "[SKIP] /run/kestrel/engine.sock not running"
fi

# 3. systemd-analyze security
if command -v systemd-analyze >/dev/null 2>&1 && systemctl list-unit-files kestrel.service >/dev/null 2>&1; then
    systemd-analyze security kestrel.service | tail -n 5
else
    echo "[SKIP] kestrel.service not installed in systemd"
fi

# 4. AppArmor complain -> enforce
if command -v apparmor_parser >/dev/null 2>&1 && [ -f "$ROOT/packaging/apparmor/usr.local.bin.kestrel-engine" ]; then
    apparmor_parser -C -r "$ROOT/packaging/apparmor/usr.local.bin.kestrel-engine" && echo "[PASS] AppArmor complain loaded"
    apparmor_parser -r "$ROOT/packaging/apparmor/usr.local.bin.kestrel-engine" && echo "[PASS] AppArmor enforce loaded"
else
    echo "[SKIP] apparmor_parser not available"
fi

# 5. ClamAV import + comparison
if ! command -v clamscan >/dev/null 2>&1; then
    echo "[INFO] clamav not installed; attempting apt-get install..."
    apt-get update -qq && apt-get install -y -qq clamav || echo "[FAIL] Offline or apt install failed"
fi
if command -v freshclam >/dev/null 2>&1 && command -v clamscan >/dev/null 2>&1; then
    freshclam || echo "[WARN] freshclam failed (offline?)"
    clamscan -r /tmp/kestrel_testkit || true
fi
