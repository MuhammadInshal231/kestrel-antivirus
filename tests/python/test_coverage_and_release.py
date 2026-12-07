import json
import os
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
KESTREL_CLI = os.path.join(ROOT, "cli", "kestrel")


def test_coverage_totals_and_partial_scan(tmp_path):
    sys.path.insert(0, os.path.join(ROOT, "tests"))
    import gen_testkit

    tk = tmp_path / "tk"
    gen_testkit.generate_testkit(str(tk))

    # Add a 22MB sparse file -> must be SCANNED_PARTIAL, never CLEAN
    big = tk / "big_22mb.bin"
    with open(big, "wb") as f:
        f.seek(22 * 1024 * 1024)
        f.write(b"\x00")

    res = subprocess.run([sys.executable, KESTREL_CLI, "--json", "coverage", str(tk)], capture_output=True, text=True, timeout=30)
    assert res.returncode == 0
    cov = json.loads(res.stdout)
    assert cov["total_files"] == sum(cov["by_outcome"].values())
    assert cov["total_files"] == sum(cov["by_type"].values())
    assert cov["by_outcome"].get("SCANNED_PARTIAL", 0) >= 1

    # Mismatched extensions dispatched by content
    by_file = {os.path.basename(x["file"]): x for x in cov["files"]}
    assert by_file["elf_disguised.txt"]["true_type"] == "ELF_EXE"
    assert by_file["readme.pdf"]["true_type"] == "PE_EXE"


def test_selftest_rules_and_scripts():
    assert subprocess.run([sys.executable, KESTREL_CLI, "--json", "selftest"], timeout=30).returncode == 0
    assert subprocess.run([sys.executable, KESTREL_CLI, "--json", "config", "get"], timeout=10).returncode == 0
    assert subprocess.run([sys.executable, KESTREL_CLI, "--json", "rules", "stats"], timeout=10).returncode == 0
    assert subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "rule_lint.py")], timeout=15).returncode == 0
    assert subprocess.run([sys.executable, os.path.join(ROOT, "scripts", "release_check.py")], timeout=15).returncode == 0
