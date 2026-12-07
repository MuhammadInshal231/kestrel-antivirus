#!/bin/sh
# Trimmed snap-mgmt-like pattern: rm/grep on systemd/cron paths
rm -f /etc/systemd/system/snap.test.service > /dev/null 2>&1
grep -q "snap" /etc/cron.d/snap > /tmp/snap.out
