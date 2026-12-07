#!/usr/bin/env python3
import json
import os
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CLI = os.path.join(ROOT, "engine", "kestrel-scan")
DB = os.path.join(ROOT, "signatures.db")
RULES = os.path.join(ROOT, "rules", "yara")


def run_gate(target: str) -> int:
    cmd = [CLI, "--json", "-d", DB, "-r", RULES, target]
    proc = subprocess.run(cmd, capture_output=True, text=True)
    try:
        data = json.loads(proc.stdout)
    except json.JSONDecodeError:
        print(f"ERROR: failed to parse JSON from kestrel-scan for {target}", file=sys.stderr)
        return 2

    detections = data.get("detections", [])
    sys_verified_fp = []
    unowned_checks = []
    for d in detections:
        prov = d.get("provenance", "")
        verdict = d.get("verdict", "")
        if prov in ("SYSTEM_VERIFIED", "PIP_VERIFIED") and verdict in ("SUSPICIOUS", "MALICIOUS"):
            sys_verified_fp.append(d)
        elif prov in ("UNOWNED_IN_SYSTEM_PATH", "SYSTEM_UNVERIFIABLE", "GENERATED_CACHE") and "SUSPICIOUS" in verdict:
            unowned_checks.append(d)

    for d in unowned_checks:
        print(f"REVIEW [UNOWNED Check]: {d.get('file')} ({d.get('provenance')}) -> {d.get('details')}")

    if sys_verified_fp:
        for d in sys_verified_fp:
            print(f"FAIL [PACKAGE-VERIFIED FP]: {d.get('file')} ({d.get('package')}) -> {d.get('verdict')} | {d.get('details')}", file=sys.stderr)
        return 1

    print(f"PASS: {target} — 0 SUSPICIOUS/MALICIOUS among package-verified files ({len(unowned_checks)} unowned Check(s) for review).")
    return 0


if __name__ == "__main__":
    targets = sys.argv[1:] or [os.path.join(ROOT, "tests", "samples")]
    rc = 0
    for t in targets:
        rc |= run_gate(t)
    sys.exit(rc)
