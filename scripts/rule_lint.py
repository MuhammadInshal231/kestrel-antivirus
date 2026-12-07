#!/usr/bin/env python3
import os
import re
import sys
import yara

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
RULES_DIR = os.path.join(ROOT, "rules", "yara")

REQUIRED_V2_META = {
    "author", "description", "version", "attack_technique",
    "kestrel_weight", "confidence", "dual_use",
}
REQUIRED_V3_META = {
    "author", "description", "version", "created", "mitre",
    "kestrel_weight", "confidence", "dual_use", "shadow",
    "category", "platform", "evidence_basis", "provenance",
}


def lint_rules(rules_dir: str = RULES_DIR) -> int:
    files = sorted(f for f in os.listdir(rules_dir) if f.endswith((".yar", ".yara")))
    if not files:
        print("No YARA files found", file=sys.stderr)
        return 1

    filepaths = {f: os.path.join(rules_dir, f) for f in files}
    try:
        yara.compile(filepaths=filepaths, error_on_warning=True)
    except Exception as exc:
        print(f"[FAIL] YARA compile/warning error: {exc}", file=sys.stderr)
        return 1

    seen_names = set()
    errors = []
    for fname in files:
        txt = open(filepaths[fname], "r", encoding="utf-8").read()
        blocks = re.split(r"(?=^\s*rule\s+)", txt, flags=re.MULTILINE)
        for blk in blocks:
            m = re.match(r"^\s*rule\s+([A-Za-z0-9_]+)", blk)
            if not m:
                continue
            rname = m.group(1)
            if rname in seen_names:
                errors.append(f"Duplicate rule name: {rname}")
            seen_names.add(rname)

            if fname in ("kestrel_elf_threats.yar", "kestrel_scripts_evasion.yar"):
                for k in REQUIRED_V3_META:
                    if not re.search(rf"^\s*{k}\s*=", blk, flags=re.MULTILINE):
                        errors.append(f"{rname} ({fname}) missing metadata: {k}")
                if "filesize <" not in blk:
                    errors.append(f"{rname} ({fname}) missing filesize bound")
            elif fname.startswith("kestrel_"):
                for k in REQUIRED_V2_META:
                    if not re.search(rf"^\s*{k}\s*=", blk, flags=re.MULTILINE):
                        errors.append(f"{rname} ({fname}) missing metadata: {k}")
                if "filesize <" not in blk:
                    errors.append(f"{rname} ({fname}) missing filesize bound")

            # Check for unbounded hex jumps > 1024
            for jm in re.finditer(r"\[\s*(\d*)\s*-\s*(\d*)\s*\]", blk):
                hi = jm.group(2)
                if not hi or int(hi) > 1024:
                    errors.append(f"{rname} ({fname}) has unbounded/wide hex jump: {jm.group(0)}")

    if errors:
        for e in errors:
            print(f"[FAIL] {e}", file=sys.stderr)
        return 1

    print(f"[PASS] rule_lint: {len(files)} files, {len(seen_names)} unique rules, 0 errors, 0 warnings")
    return 0


if __name__ == "__main__":
    sys.exit(lint_rules())
