import subprocess
import os
import json
import re
import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
ENGINE_DIR = os.path.join(PROJECT_ROOT, "engine")
CLI_BIN = os.path.join(ENGINE_DIR, "kestrel-scan")
SIGN_BIN = os.path.join(ENGINE_DIR, "kestrel-sign")
VERIFY_LOG_BIN = os.path.join(ENGINE_DIR, "kestrel-verify-log")
DB_PATH = os.path.join(PROJECT_ROOT, "rules", "signatures.db")
RULES_DIR = os.path.join(PROJECT_ROOT, "rules", "yara")
SAMPLES_DIR = os.path.join(PROJECT_ROOT, "tests", "samples")
EICAR_FILE = os.path.join(SAMPLES_DIR, "eicar.com")
CLEAN_FILE = os.path.join(SAMPLES_DIR, "clean.txt")

def strip_ansi(text):
    ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
    return ansi_escape.sub('', text)

def test_phase2_binaries_exist():
    for b in [CLI_BIN, SIGN_BIN, VERIFY_LOG_BIN]:
        assert os.path.exists(b), f"Binary {b} does not exist"
        assert os.access(b, os.X_OK), f"Binary {b} is not executable"

def test_cli_detailed_flag_eicar():
    proc = subprocess.run([CLI_BIN, "-d", DB_PATH, "-r", RULES_DIR, "--detailed", EICAR_FILE],
                          capture_output=True, text=True)
    assert proc.returncode == 2
    clean = strip_ansi(proc.stdout)
    assert "MALICIOUS" in clean
    assert "MD5:" in clean
    assert "SHA256:" in clean
    assert "Reason:" in clean

def test_cli_json_output():
    proc = subprocess.run([CLI_BIN, "-d", DB_PATH, "-r", RULES_DIR, "--json", EICAR_FILE],
                          capture_output=True, text=True)
    assert proc.returncode == 2
    data = json.loads(proc.stdout)
    assert data["total_scanned"] == 1
    assert data["malicious"] == 1
    assert len(data["detections"]) == 1
    assert data["detections"][0]["verdict"] == "MALICIOUS"

def test_cli_no_fuzzy_flag():
    proc = subprocess.run([CLI_BIN, "-d", DB_PATH, "--no-fuzzy", CLEAN_FILE],
                          capture_output=True, text=True)
    assert proc.returncode == 0

def test_yara_webshell_detection():
    # Create benign synthetic webshell string in test temp
    test_webshell = os.path.join(SAMPLES_DIR, "test_webshell.php")
    with open(test_webshell, "w") as f:
        f.write("<?php system($_GET['cmd']); ?>\n")

    proc = subprocess.run([CLI_BIN, "-d", DB_PATH, "-r", RULES_DIR, test_webshell],
                          capture_output=True, text=True)
    if os.path.exists(test_webshell):
        os.remove(test_webshell)

    assert proc.returncode == 2
    clean = strip_ansi(proc.stdout)
    assert "MALICIOUS" in clean
    assert "Kestrel_PHP_Command_Execution_Webshell" in clean

def test_security_audit_log_verification():
    log_file = os.path.join(SAMPLES_DIR, "audit_pytest.log")
    if os.path.exists(log_file):
        os.remove(log_file)

    # Trigger scan which can write logs or test verify CLI
    # Generate test log lines
    from datetime import datetime
    import hashlib

    prev_hash = "0000000000000000000000000000000000000000000000000000000000000000"
    lines = []
    for i in range(3):
        body = f'{{"timestamp":"2026-11-24T12:00:00Z","level":"INFO","message":"Test event {i}","prev_hash":"{prev_hash}"}}'
        entry_hash = hashlib.sha256(body.encode()).hexdigest()
        lines.append(f'{{"entry_hash":"{entry_hash}","data":{body}}}\n')
        prev_hash = entry_hash

    with open(log_file, "w") as f:
        f.writelines(lines)

    proc = subprocess.run([VERIFY_LOG_BIN, log_file], capture_output=True, text=True)
    assert proc.returncode == 0
    assert "Audit Log Verification PASSED" in proc.stdout

    # Tamper with log
    with open(log_file, "a") as f:
        f.write('{"entry_hash":"bad","data":{"message":"injected"}}\n')

    proc_tampered = subprocess.run([VERIFY_LOG_BIN, log_file], capture_output=True, text=True)
    assert proc_tampered.returncode == 2
    if os.path.exists(log_file):
        os.remove(log_file)

def test_security_ed25519_cli_signing():
    priv = os.path.join(SAMPLES_DIR, "sign_test.priv")
    pub = os.path.join(SAMPLES_DIR, "sign_test.pub")
    sig = os.path.join(SAMPLES_DIR, "sign_test.sig")
    target = CLEAN_FILE

    p1 = subprocess.run([SIGN_BIN, "gen-keys", priv, pub], capture_output=True, text=True)
    assert p1.returncode == 0
    p2 = subprocess.run([SIGN_BIN, "sign", target, priv, sig], capture_output=True, text=True)
    assert p2.returncode == 0
    p3 = subprocess.run([SIGN_BIN, "verify", target, pub, sig], capture_output=True, text=True)
    assert p3.returncode == 0
    assert "VALID" in p3.stdout

    for f in [priv, pub, sig]:
        if os.path.exists(f):
            os.remove(f)
