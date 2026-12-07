#!/bin/sh
# Trimmed xdg-desktop-icon-like pattern: shell script containing [Desktop Entry]
cat << 'EOF' > /tmp/example.desktop
[Desktop Entry]
Type=Application
Name=Example
Exec=/bin/sh -c "echo hi"
EOF
