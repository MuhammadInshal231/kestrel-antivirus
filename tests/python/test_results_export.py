import json
import os
import stat
import subprocess
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from gui.results_export import build_export_paths, sanitize_scan_target, write_scan_export

SCAN_CLI = os.path.join(ROOT, "engine", "kestrel-scan")
DB = os.path.join(ROOT, "rules", "signatures.db")
RULES = os.path.join(ROOT, "rules", "yara")


def test_filename_sanitizer_and_collisions(tmp_path):
    assert sanitize_scan_target("/") == "root"
    assert sanitize_scan_target(["/a", "/b"]) == "multiple-targets"
    assert sanitize_scan_target("/a", full_scan=True) == "full-scan"
    assert sanitize_scan_target("/usr/bin") == "usr_bin"
    assert sanitize_scan_target("/tmp/my folder/ünîcödé file!.txt") == "tmp_my_folder_n_c_d_file_.txt"

    home = os.path.expanduser("~")
    assert sanitize_scan_target(os.path.join(home, "Documents", "test")) == "home_Documents_test"

    long_p = "/a/" + ("verylongsegment_" * 10)
    slug = sanitize_scan_target(long_p)
    assert len(slug) <= 90 and "_" in slug

    res_dir = tmp_path / "Kestrel_Results"
    j1, s1 = build_export_paths("/usr/bin", results_dir=str(res_dir))
    assert (os.stat(res_dir).st_mode & 0o777) == 0o700
    open(j1, "w").close()
    j2, s2 = build_export_paths("/usr/bin", results_dir=str(res_dir))
    assert j2.endswith("_2.json") and s2.endswith("_2_summary.txt")
    assert j1 != j2


def test_export_summary_and_cli_save(tmp_path):
    res_dir = tmp_path / "results"
    target_dir = tmp_path / "sample_scan"
    target_dir.mkdir()
    f1 = target_dir / "hello.txt"
    f1.write_text("hello world\n")

    env = os.environ.copy()
    env["KESTREL_RESULTS_DIR"] = str(res_dir)
    proc = subprocess.run(
        [SCAN_CLI, "--db", DB, "--rules-dir", RULES, "--json", "--save", "--rule-report", str(target_dir)],
        capture_output=True,
        text=True,
        env=env,
        timeout=15,
    )
    assert proc.returncode == 0
    assert "Kestrel Scan Summary" in proc.stderr
    assert "YARA Rule Report:" in proc.stderr
    assert "Provenance Counts:" in proc.stderr

    files = os.listdir(res_dir)
    jsons = [f for f in files if f.endswith(".json")]
    sums = [f for f in files if f.endswith("_summary.txt")]
    assert len(jsons) == 1 and len(sums) == 1
    assert (os.stat(res_dir).st_mode & 0o777) == 0o700
    sum_txt = (res_dir / sums[0]).read_text()
    assert "Percent Clean" in sum_txt
    assert "SYSTEM_DIVERTED" in sum_txt

    # Also test Python write_scan_export
    jp, sp = write_scan_export(str(target_dir), [{"path": str(f1), "verdict": "CLEAN", "score": 0, "provenance": "USER_FILE"}], results_dir=str(res_dir))
    assert os.path.isfile(jp) and os.path.isfile(sp)
