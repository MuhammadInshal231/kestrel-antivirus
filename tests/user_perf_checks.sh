#!/usr/bin/env bash
set -euo pipefail

# Kestrel User Performance Check Script (run manually, NOT during build)
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
ENGINE="$ROOT/engine/kestrel-engine"
SCAN="$ROOT/engine/kestrel-scan"
TMP_WORK="$(mktemp -d /tmp/kestrel_perf_XXXXXX)"
trap 'rm -rf "$TMP_WORK"' EXIT

echo "[*] Kestrel Perf Check Workspace: $TMP_WORK"

# 1. EICAR detection latency over 20 runs
min_ms=999999
max_ms=0
sum_ms=0
eicar_file="$TMP_WORK/eicar.com"
printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' > "$eicar_file"

for i in $(seq 1 20); do
    t0=$(date +%s%N)
    "$SCAN" --db "$ROOT/rules/signatures.db" --rules-dir "$ROOT/rules/yara" "$eicar_file" >/dev/null 2>&1 || true
    t1=$(date +%s%N)
    ms=$(( (t1 - t0) / 1000000 ))
    sum_ms=$((sum_ms + ms))
    [ "$ms" -lt "$min_ms" ] && min_ms=$ms
    [ "$ms" -gt "$max_ms" ] && max_ms=$ms
done
avg_ms=$((sum_ms / 20))
echo "[RESULT] EICAR scan latency (20 runs): min=${min_ms}ms avg=${avg_ms}ms max=${max_ms}ms"

# 2. 5,000-small-file burst
burst_dir="$TMP_WORK/burst_5000"
mkdir -p "$burst_dir"
for i in $(seq 1 5000); do
    printf 'clean_%s\n' "$i" > "$burst_dir/f_${i}.txt"
done

"$ENGINE" >/tmp/kestrel_perf_engine.log 2>&1 &
EPID=$!
sleep 1
echo "[*] Idle engine stats:"
ps -p "$EPID" -o pid,%cpu,rss,comm || true

t0=$(date +%s%N)
"$SCAN" --db "$ROOT/rules/signatures.db" --rules-dir "$ROOT/rules/yara" "$burst_dir" >/dev/null 2>&1 || true
t1=$(date +%s%N)
burst_ms=$(( (t1 - t0) / 1000000 ))
echo "[*] Post-burst engine stats:"
ps -p "$EPID" -o pid,%cpu,rss,comm || true
kill "$EPID" 2>/dev/null || true
wait "$EPID" 2>/dev/null || true

echo "[RESULT] 5,000-file burst scan time: ${burst_ms}ms"
