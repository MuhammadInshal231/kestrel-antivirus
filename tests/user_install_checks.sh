#!/usr/bin/env bash
set -euo pipefail

# Kestrel User Install & Systemd Verification Script (run manually with sudo)
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
UNIT_SRC="$ROOT/packaging/kestrel.service"
UNIT_DST="/etc/systemd/system/kestrel.service"

run_cmd() {
    echo "+ $*"
    "$@"
}

if [ "$(id -u)" -ne 0 ]; then
    echo "Please run with sudo after reviewing this script."
    exit 1
fi

run_cmd cp "$UNIT_SRC" "$UNIT_DST"
run_cmd systemctl daemon-reload

echo "[*] Verifying unit syntax and security score..."
if run_cmd systemd-analyze verify "$UNIT_DST"; then
    echo "[PASS] systemd-analyze verify"
else
    echo "[FAIL] systemd-analyze verify"
    exit 1
fi

run_cmd systemd-analyze security kestrel.service || true

echo "[*] Testing restart-on-kill..."
run_cmd systemctl start kestrel.service
PID1="$(systemctl show -p MainPID --value kestrel.service)"
echo "Initial MainPID=$PID1"
run_cmd kill -9 "$PID1"
sleep 6
PID2="$(systemctl show -p MainPID --value kestrel.service)"
echo "Post-kill MainPID=$PID2"
if [ -n "$PID2" ] && [ "$PID2" != "0" ] && [ "$PID2" != "$PID1" ]; then
    echo "[PASS] Service restarted on kill (PID $PID1 -> $PID2)"
else
    echo "[FAIL] Service did not restart"
    exit 1
fi
