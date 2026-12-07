#!/usr/bin/env python3
import os
import re
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

SKIP_DIRS = {".git", ".pytest_cache", "__pycache__", "build"}


def main() -> int:
    issues = []

    gi = open(os.path.join(ROOT, ".gitignore"), "r", encoding="utf-8").read() if os.path.exists(os.path.join(ROOT, ".gitignore")) else ""
    for pat in ("*.o", "kestrel-engine", "*.log"):
        if pat not in gi:
            issues.append(f".gitignore missing pattern: {pat}")

    if os.path.exists(os.path.join(ROOT, "gui", "theme.qss")):
        issues.append("Light theme gui/theme.qss still exists")

    # Check for private keys, secrets, system()/popen() in engine/src
    for dirpath, dirnames, filenames in os.walk(ROOT):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]
        for fn in filenames:
            fp = os.path.join(dirpath, fn)
            rel = os.path.relpath(fp, ROOT)
            if fn.endswith((".key", ".pem")) and "test" not in rel:
                issues.append(f"Private key file in tree: {rel}")
            if rel.startswith("engine/src/") and fn.endswith((".cpp", ".hpp")):
                txt = open(fp, "r", encoding="utf-8", errors="replace").read()
                if "BEGIN PRIVATE KEY" in txt or "BEGIN RSA PRIVATE KEY" in txt:
                    issues.append(f"Embedded private key in {rel}")
                for m in re.finditer(r"\b(system|popen)\s*\(", txt):
                    issues.append(f"Forbidden {m.group(1)}() call in {rel}")
                if "TODO" in txt or "FIXME" in txt:
                    issues.append(f"TODO/FIXME found in shipped code: {rel}")

    if issues:
        for i in issues:
            print(f"[FAIL] {i}", file=sys.stderr)
        return 1
    print("[PASS] release_check: 0 issues found")
    return 0


if __name__ == "__main__":
    sys.exit(main())
