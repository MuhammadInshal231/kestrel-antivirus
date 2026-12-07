#!/usr/bin/env bash
set -euo pipefail

ROOT="/home/znshal/Documents/Kestrel"
STAGE="$ROOT/packaging/deb/kestrel_0.9.0_amd64"
rm -rf "$STAGE"

mkdir -p "$STAGE/DEBIAN" \
         "$STAGE/usr/bin" \
         "$STAGE/usr/lib/kestrel" \
         "$STAGE/usr/share/kestrel/gui" \
         "$STAGE/usr/share/applications" \
         "$STAGE/usr/share/icons/hicolor/256x256/apps" \
         "$STAGE/usr/share/icons/hicolor/scalable/apps" \
         "$STAGE/usr/share/man/man1" \
         "$STAGE/usr/share/bash-completion/completions" \
         "$STAGE/usr/share/zsh/vendor-completions" \
         "$STAGE/lib/systemd/system" \
         "$STAGE/etc/apparmor.d" \
         "$STAGE/etc/kestrel/rules/yara"

# Release binaries
cp "$ROOT/engine/kestrel-scan" "$STAGE/usr/bin/kestrel-scan"
for b in kestrel-engine kestrel-scanworker kestrel-netguard kestrel-procguard kestrel-sign kestrel-verify-log; do
    cp "$ROOT/engine/$b" "$STAGE/usr/lib/kestrel/$b"
done

# Unified CLI and GUI launcher
cp "$ROOT/cli/kestrel" "$STAGE/usr/bin/kestrel"
chmod 0755 "$STAGE/usr/bin/kestrel"
cp -r "$ROOT/gui/"* "$STAGE/usr/share/kestrel/gui/"
cat > "$STAGE/usr/bin/kestrel-gui" << 'EOF'
#!/usr/bin/env bash
exec python3 /usr/share/kestrel/gui/main.py "$@"
EOF
chmod 0755 "$STAGE/usr/bin/kestrel-gui"

# Desktop entry & icon
cp "$ROOT/gui/assets/logo.png" "$STAGE/usr/share/icons/hicolor/256x256/apps/kestrel.png"
cp "$ROOT/gui/assets/king.svg" "$STAGE/usr/share/icons/hicolor/scalable/apps/kestrel.svg"
cat > "$STAGE/usr/share/applications/kestrel.desktop" << 'EOF'
[Desktop Entry]
Name=Kestrel Antivirus
Comment=Linux Endpoint Protection & Ransomware Defense
Exec=/usr/bin/kestrel-gui
Icon=kestrel
Terminal=false
Type=Application
Categories=System;Security;
EOF

# Units, AppArmor, rules, man, completions
cp "$ROOT/packaging/kestrel.service" "$STAGE/lib/systemd/system/"
cp "$ROOT/packaging/kestrel-scan.service" "$STAGE/lib/systemd/system/"
cp "$ROOT/packaging/kestrel-scan.timer" "$STAGE/lib/systemd/system/"
cp "$ROOT/packaging/apparmor/usr.local.bin.kestrel-engine" "$STAGE/etc/apparmor.d/usr.lib.kestrel.kestrel-engine"
cp "$ROOT/rules/yara/"*.yar "$STAGE/etc/kestrel/rules/yara/"
cp "$ROOT/rules/signatures.db" "$STAGE/etc/kestrel/signatures.db"
cp "$ROOT/packaging/man/kestrel.1" "$STAGE/usr/share/man/man1/kestrel.1"
gzip -9n "$STAGE/usr/share/man/man1/kestrel.1"
cp "$ROOT/packaging/completions/kestrel.bash" "$STAGE/usr/share/bash-completion/completions/kestrel"
cp "$ROOT/packaging/completions/_kestrel" "$STAGE/usr/share/zsh/vendor-completions/_kestrel"

cat > "$STAGE/DEBIAN/control" << 'EOF'
Package: kestrel
Version: 0.9.0
Section: utils
Priority: optional
Architecture: amd64
Maintainer: Kestrel Local Dev <kestrel@localhost>
Depends: libc6 (>= 2.34), libstdc++6 (>= 12), libssl3t64 | libssl3, libyara10, libsqlite3-0, python3, python3-pyqt6 | python3-pyside6.qtwidgets
Description: Kestrel Linux Endpoint Antivirus
 Privilege-separated C++17 endpoint antivirus, ransomware burst detector,
 tamper-evident audit logger, and unprivileged Qt6 desktop GUI.
EOF

cat > "$STAGE/DEBIAN/postinst" << 'EOF'
#!/bin/sh
set -e
case "$1" in
    configure)
        getent group kestrel >/dev/null || groupadd --system kestrel
        getent group kestrel-admin >/dev/null || groupadd --system kestrel-admin
        id -u kestrel >/dev/null 2>&1 || useradd --system --gid kestrel --home-dir /var/lib/kestrel --shell /usr/sbin/nologin kestrel
        install -d -m 0750 -o kestrel -g kestrel /run/kestrel
        install -d -m 0700 -o kestrel -g kestrel /var/lib/kestrel /var/lib/kestrel/quarantine /var/lib/kestrel/dumps /var/lib/kestrel/updates
        install -d -m 0750 -o kestrel -g kestrel-admin /var/log/kestrel
        if [ ! -f /etc/kestrel/vault.key ]; then
            head -c 32 /dev/urandom > /etc/kestrel/vault.key
            chown kestrel:kestrel /etc/kestrel/vault.key
            chmod 0400 /etc/kestrel/vault.key
        fi
        if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
            systemctl daemon-reload || true
            systemctl enable kestrel.service || true
            systemctl start kestrel.service || true
        fi
    ;;
esac
exit 0
EOF
chmod 0755 "$STAGE/DEBIAN/postinst"

cat > "$STAGE/DEBIAN/prerm" << 'EOF'
#!/bin/sh
set -e
if [ "$1" = "remove" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
    systemctl stop kestrel.service || true
    systemctl disable kestrel.service || true
fi
exit 0
EOF
chmod 0755 "$STAGE/DEBIAN/prerm"

cat > "$STAGE/DEBIAN/postrm" << 'EOF'
#!/bin/sh
set -e
if [ "$1" = "purge" ]; then
    rm -rf /var/lib/kestrel /var/log/kestrel /run/kestrel /etc/kestrel/vault.key
fi
exit 0
EOF
chmod 0755 "$STAGE/DEBIAN/postrm"
chmod 0755 "$STAGE" "$STAGE/DEBIAN"

dpkg-deb --build --root-owner-group "$STAGE" "$ROOT/packaging/deb/kestrel_0.9.0_amd64.deb"
rm -rf "$STAGE"
echo "Built $ROOT/packaging/deb/kestrel_0.9.0_amd64.deb"
