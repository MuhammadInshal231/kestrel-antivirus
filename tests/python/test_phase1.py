import subprocess
import os
import sqlite3
import re
import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
ENGINE_DIR = os.path.join(PROJECT_ROOT, "engine")
CLI_BIN = os.path.join(ENGINE_DIR, "kestrel-scan")
DB_PATH = os.path.join(PROJECT_ROOT, "rules", "signatures.db")
SAMPLES_DIR = os.path.join(PROJECT_ROOT, "tests", "samples")
EICAR_FILE = os.path.join(SAMPLES_DIR, "eicar.com")
CLEAN_FILE = os.path.join(SAMPLES_DIR, "clean.txt")

def strip_ansi(text):
    ansi_escape = re.compile(r'\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~])')
    return ansi_escape.sub('', text)

def test_binary_exists():
    assert os.path.exists(CLI_BIN), f"CLI binary not found at {CLI_BIN}"
    assert os.access(CLI_BIN, os.X_OK), "CLI binary is not executable"

def test_signature_db_records_all_algorithms():
    assert os.path.exists(DB_PATH), f"Signatures DB not found at {DB_PATH}"
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute("SELECT algorithm, hash, threat_name FROM signatures")
    rows = cur.fetchall()
    conn.close()

    algos = {r[0] for r in rows}
    assert "md5" in algos
    assert "sha1" in algos
    assert "sha256" in algos
    assert "sha512" in algos
    assert len(rows) >= 4

def test_cli_scan_clean_file():
    proc = subprocess.run([CLI_BIN, "-d", DB_PATH, CLEAN_FILE], capture_output=True, text=True)
    assert proc.returncode == 0
    clean_output = strip_ansi(proc.stdout)
    assert "No threats detected" in clean_output

def test_cli_scan_eicar_file_default():
    proc = subprocess.run([CLI_BIN, "-d", DB_PATH, EICAR_FILE], capture_output=True, text=True)
    assert proc.returncode == 2
    clean_output = strip_ansi(proc.stdout)
    assert "MALICIOUS" in clean_output
    assert "EICAR-Standard-AV-Test-File" in clean_output
    assert "Matched:" in clean_output or "Matched Algorithm:" in clean_output

@pytest.mark.parametrize("algo", ["md5", "sha1", "sha256", "sha512"])
def test_cli_scan_eicar_individual_algos(algo):
    proc = subprocess.run([CLI_BIN, "-d", DB_PATH, "--algo", algo, EICAR_FILE], capture_output=True, text=True)
    assert proc.returncode == 2
    clean_output = strip_ansi(proc.stdout)
    assert "MALICIOUS" in clean_output
    assert f"Matched: {algo}" in clean_output or f"Matched Algorithm: {algo}" in clean_output

def test_cli_show_hashes_flag():
    proc = subprocess.run([CLI_BIN, "-d", DB_PATH, "--show-hashes", EICAR_FILE], capture_output=True, text=True)
    assert proc.returncode == 2
    clean_output = strip_ansi(proc.stdout)
    assert "MD5:" in clean_output
    assert "SHA1:" in clean_output
    assert "SHA256:" in clean_output
    assert "SHA512:" in clean_output
    assert "44d88612fea8a8f36de82e1278abb02f" in clean_output
    assert "3395856ce81f2b7382dee72602f798b642f14140" in clean_output
    assert "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f" in clean_output
    assert "cc805d5fab1fd71a4ab352a9c533e65fb2d5b885518f4e565e68847223b8e6b8" in clean_output

def test_cli_scan_folder(tmp_path):
    import shutil
    scan_dir = tmp_path / "scan_folder_fixture"
    scan_dir.mkdir()
    shutil.copy(EICAR_FILE, scan_dir / "eicar.com")
    shutil.copy(CLEAN_FILE, scan_dir / "clean.txt")
    proc = subprocess.run([CLI_BIN, "-d", DB_PATH, str(scan_dir)], capture_output=True, text=True)
    assert proc.returncode == 2
    clean_output = strip_ansi(proc.stdout)
    assert "Malicious Threats   : 1" in clean_output
    assert "Total Files Scanned : 2" in clean_output

def test_cli_invalid_algo_flag():
    proc = subprocess.run([CLI_BIN, "-d", DB_PATH, "--algo", "ripemd160", EICAR_FILE], capture_output=True, text=True)
    assert proc.returncode == 1
    clean_err = strip_ansi(proc.stderr)
    assert "Invalid algorithm" in clean_err
