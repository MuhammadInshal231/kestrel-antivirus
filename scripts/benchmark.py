#!/usr/bin/env python3
import argparse
import json
import os
import subprocess
import sys
import tempfile
import time

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
SCAN_BIN = os.path.join(ROOT, "engine", "kestrel-scan")
DB_PATH = os.path.join(ROOT, "rules", "signatures.db")
RULES_DIR = os.path.join(ROOT, "rules", "yara")


def _build_tricky_benign(d: str) -> None:
    os.makedirs(d, exist_ok=True)
    open(os.path.join(d, "min.js"), "w").write("function a(b){return b+1;}console.log(a(2));")
    open(os.path.join(d, "form.php"), "w").write("<?php echo htmlspecialchars($_POST['q'] ?? '', ENT_QUOTES); ?>")
    open(os.path.join(d, "admin_health.sh"), "w").write("#!/bin/sh\ncurl -s https://example.invalid/health | grep -q ok\n")
    open(os.path.join(d, "net_diag.sh"), "w").write("#!/bin/sh\nnc -zv 192.0.2.1 443 || true\n")


def _scan_dir(path: str) -> tuple[dict, float]:
    t0 = time.perf_counter()
    res = subprocess.run(
        [SCAN_BIN, "--db", DB_PATH, "--rules-dir", RULES_DIR, "--json", "--rule-report", path],
        capture_output=True, text=True, timeout=60,
    )
    dt = time.perf_counter() - t0
    data = json.loads(res.stdout) if res.stdout.strip() else {}
    return data, dt


def run_benchmark(external_dir: str = "") -> dict:
    sys.path.insert(0, os.path.join(ROOT, "tests"))
    import gen_testkit

    with tempfile.TemporaryDirectory(prefix="kestrel_bench_") as td:
        benign_dir = os.path.join(td, "benign")
        _build_tricky_benign(benign_dir)
        benign_data, benign_dt = _scan_dir(benign_dir)
        benign_fps = [d for d in benign_data.get("detections", []) if d.get("verdict") in ("SUSPICIOUS", "MALICIOUS")]

        tk_dir = os.path.join(td, "testkit")
        manifest = gen_testkit.generate_testkit(tk_dir)
        tk_data, tk_dt = _scan_dir(tk_dir)
        det_map = {os.path.basename(d["file"]): d for d in tk_data.get("detections", [])}
        tk_hits = 0
        for item in manifest["samples"]:
            d = det_map.get(item["file"])
            if d and d["verdict"] != "CLEAN":
                tk_hits += 1

        # Mutation checks: whitespace, padding, extension rename
        mut_dir = os.path.join(td, "mutations")
        os.makedirs(mut_dir, exist_ok=True)
        mut_cases = []
        for src_name, dst_name, pad in [
            ("sh_revshell_noext", "sh_padded.dat", b"\n# padding\n" * 20),
            ("pe_injection.exe", "pe_inj.doc", b"\x00" * 256),
            ("php_webshell_noext", "php_ws.txt", b"\n<!-- comment -->\n"),
        ]:
            raw = open(os.path.join(tk_dir, src_name), "rb").read() + pad
            mp = os.path.join(mut_dir, dst_name)
            open(mp, "wb").write(raw)
            os.chmod(mp, 0o644)
            mut_cases.append(dst_name)
        mut_data, _ = _scan_dir(mut_dir)
        mut_dets = {os.path.basename(d["file"]): d["verdict"] for d in mut_data.get("detections", [])}
        evasions = [c for c in mut_cases if mut_dets.get(c, "CLEAN") == "CLEAN"]

        ext_summary = "not evaluated on real malware"
        if external_dir and os.path.isdir(external_dir):
            ext_data, ext_dt = _scan_dir(external_dir)
            ext_summary = {"source": external_dir, "total_scanned": ext_data.get("total_scanned", 0), "flagged": ext_data.get("flagged", 0), "time_s": round(ext_dt, 3)}

        report = {
            "benign": {"total": benign_data.get("total_scanned", 0), "false_positives": len(benign_fps), "time_s": round(benign_dt, 4)},
            "synthetic_malicious": {"total": len(manifest["samples"]), "detected": tk_hits, "time_s": round(tk_dt, 4)},
            "external_corpus": ext_summary,
            "mutations": {"tested": len(mut_cases), "evasions": evasions},
        }
        return report


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--external", default="")
    ap.add_argument("--json-out", default="")
    args = ap.parse_args()
    rep = run_benchmark(args.external)
    print(json.dumps(rep, indent=2))
    md = [
        "# Kestrel Benchmark Report",
        "",
        "Reproduce: `python3 scripts/benchmark.py`",
        "",
        f"- **Benign tricky corpus**: {rep['benign']['total']} files, {rep['benign']['false_positives']} false positives ({rep['benign']['time_s']}s)",
        f"- **Synthetic malicious testkit**: {rep['synthetic_malicious']['detected']}/{rep['synthetic_malicious']['total']} detected ({rep['synthetic_malicious']['time_s']}s)",
        f"- **External corpus**: {rep['external_corpus']}",
        f"- **Mutations tested**: {rep['mutations']['tested']}, evasions: {rep['mutations']['evasions']}",
    ]
    open(os.path.join(ROOT, "docs", "BENCHMARK.md"), "w", encoding="utf-8").write("\n".join(md) + "\n")
    if args.json_out:
        open(args.json_out, "w", encoding="utf-8").write(json.dumps(rep, indent=2))
