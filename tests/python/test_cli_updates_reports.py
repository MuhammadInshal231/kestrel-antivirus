import json
import os
import subprocess
import tarfile
import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
CLI = os.path.join(PROJECT_ROOT, "cli", "kestrel")
SIGN_BIN = os.path.join(PROJECT_ROOT, "engine", "kestrel-sign")
EICAR = os.path.join(PROJECT_ROOT, "tests", "samples", "eicar.com")
YARA_DIR = os.path.join(PROJECT_ROOT, "rules", "yara")
SIG_DB = os.path.join(PROJECT_ROOT, "rules", "signatures.db")


def test_cli_version_and_doctor_json():
    r1 = subprocess.run([CLI, "--json", "version"], capture_output=True, text=True)
    assert r1.returncode == 0
    assert json.loads(r1.stdout)["version"] == "1.0.0"

    r2 = subprocess.run([CLI, "--json", "doctor"], capture_output=True, text=True)
    assert r2.returncode == 0
    checks = json.loads(r2.stdout)
    assert any(c["check"] == "kernel_version" and c["status"] == "PASS" for c in checks)


def test_cli_scan_eicar():
    r = subprocess.run([CLI, "--json", "scan", EICAR], capture_output=True, text=True)
    assert r.returncode == 2
    assert "MALICIOUS" in r.stdout or "EICAR" in r.stdout


def test_signed_offline_update_and_rollback(tmp_path):
    priv = tmp_path / "upd.priv"
    pub = tmp_path / "upd.pub"
    wrong_priv = tmp_path / "wrong.priv"
    wrong_pub = tmp_path / "wrong.pub"
    subprocess.run([SIGN_BIN, "gen-keys", str(priv), str(pub)], check=True)
    subprocess.run([SIGN_BIN, "gen-keys", str(wrong_priv), str(wrong_pub)], check=True)

    state_dir = tmp_path / "update_state"
    b1 = tmp_path / "bundle_v1.tar.gz"
    b2 = tmp_path / "bundle_v2.tar.gz"
    b_old = tmp_path / "bundle_v0.tar.gz"

    subprocess.run([CLI, "update", "create", str(b1), str(priv), "1", YARA_DIR, SIG_DB], check=True)
    subprocess.run([CLI, "update", "create", str(b2), str(priv), "2", YARA_DIR, SIG_DB], check=True)
    subprocess.run([CLI, "update", "create", str(b_old), str(priv), "1", YARA_DIR, SIG_DB], check=True)

    # 1. Import v1
    r1 = subprocess.run([CLI, "--json", "update", "import", str(b1), "--pubkey", str(pub), "--state-dir", str(state_dir)], capture_output=True, text=True)
    assert r1.returncode == 0, r1.stderr
    assert json.loads(r1.stdout)["new_version"] == 1

    # 2. Wrong key refused
    r_wrong = subprocess.run([CLI, "update", "import", str(b2), "--pubkey", str(wrong_pub), "--state-dir", str(state_dir)], capture_output=True, text=True)
    assert r_wrong.returncode != 0

    # 3. Tampered bundle refused
    tampered = tmp_path / "tampered.tar.gz"
    ext = tmp_path / "tamper_ext"
    ext.mkdir()
    with tarfile.open(b2, "r:gz") as tf:
        tf.extractall(ext)
    (ext / "yara" / "eicar.yar").write_text("// TAMPERED\n")
    with tarfile.open(tampered, "w:gz") as tf:
        for root, _, fns in os.walk(ext):
            for fn in fns:
                fp = os.path.join(root, fn)
                tf.add(fp, arcname=os.path.relpath(fp, ext))
    r_tamp = subprocess.run([CLI, "update", "import", str(tampered), "--pubkey", str(pub), "--state-dir", str(state_dir)], capture_output=True, text=True)
    assert r_tamp.returncode != 0

    # 4. Import v2, then refuse anti-rollback v1
    r2 = subprocess.run([CLI, "--json", "update", "import", str(b2), "--pubkey", str(pub), "--state-dir", str(state_dir)], capture_output=True, text=True)
    assert r2.returncode == 0
    assert json.loads(r2.stdout)["new_version"] == 2

    r_anti = subprocess.run([CLI, "update", "import", str(b_old), "--pubkey", str(pub), "--state-dir", str(state_dir)], capture_output=True, text=True)
    assert r_anti.returncode != 0

    # 5. Rollback v2 -> v1
    r_rb = subprocess.run([CLI, "--json", "update", "rollback", "--state-dir", str(state_dir)], capture_output=True, text=True)
    assert r_rb.returncode == 0
    assert json.loads(r_rb.stdout)["active_version"] == 1


def test_html_report_escaping_and_self_contained(tmp_path):
    # Import generate_html_report directly via SourceFileLoader
    import importlib.machinery, importlib.util
    loader = importlib.machinery.SourceFileLoader("kestrel_cli", CLI)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)

    html_out = mod.generate_html_report({
        "generated_at": "2026-11-24T19:20:00Z",
        "quarantine": [{"id": "Q-1", "original_path": "/tmp/<script>alert(1)</script>", "threat": "<b>Bad</b>", "sha256": "abc"}],
        "alerts": [{"category": "BURST", "verdict": "Checkmate", "score": 90, "exe": "/tmp/\"xss\"", "action": "SIGSTOP"}],
    })
    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
    assert "http://" not in html_out and "https://" not in html_out
