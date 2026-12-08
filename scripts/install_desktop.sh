#!/usr/bin/env bash
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR="${HOME}/.local/share/applications"
mkdir -p "$APP_DIR"
cp "$ROOT/Kestrel.desktop" "$APP_DIR/Kestrel.desktop"
chmod +x "$APP_DIR/Kestrel.desktop" "$ROOT/kestrel-launch"
if command -v gio >/dev/null 2>&1; then
    gio set "$APP_DIR/Kestrel.desktop" metadata::trusted true || true
fi
echo "Installed $APP_DIR/Kestrel.desktop"
