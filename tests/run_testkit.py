#!/usr/bin/env python3
import json
import os
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
WORKER = os.path.join(ROOT, "engine", "kestrel-scanworker")
DB = os.path.join(ROOT, "rules", "signatures.db")
RULES = os.path.join(ROOT, "rules", "yara")
KIT = os.environ.get("KESTREL_TESTKIT", "/tmp/kestrel_testkit")
EXP_PATH = os.path.join(ROOT, "tests", "expected_verdicts.json")


def main() -> int:
    with open(EXP_PATH, "r", encoding="utf-8") as f:
        expected = json.load(f)

    print(f"{'fixture':<24} | {'expected':<10} | {'actual':<10} | {'score':>5} | {'status':<6} | reasons")
    print("-" * 100)
    failures = 0
    for name, rule in expected.items():
        fpath = os.path.join(KIT, name)
        res = subprocess.run([WORKER, fpath, DB, RULES], capture_output=True, text=True, timeout=15)
        data = json.loads(res.stdout)
        actual = data.get("verdict", "UNKNOWN")
        score = int(data.get("score", 0))
        details = data.get("details", "")[:60]
        exp_v = rule["verdict"]
        min_s = int(rule["min_score"])
        ok = (actual == exp_v) and score >= min_s
        if not ok:
            failures += 1
        status = "PASS" if ok else "FAIL"
        print(f"{name:<24} | {exp_v:<10} | {actual:<10} | {score:>5} | {status:<6} | {details}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
