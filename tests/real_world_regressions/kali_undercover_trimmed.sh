#!/bin/sh
# Trimmed kali-undercover-like pattern: echo/read referencing autostart
echo "Checking ~/.config/autostart for desktop entries"
ls -la ~/.config/autostart > /dev/null 2>&1
