import subprocess
import os
import json
import time
import socket
import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
ENGINE_DIR = os.path.join(PROJECT_ROOT, "engine")
ENGINE_BIN = os.path.join(ENGINE_DIR, "kestrel-engine")
NETGUARD_BIN = os.path.join(ENGINE_DIR, "kestrel-netguard")
SCANWORKER_BIN = os.path.join(ENGINE_DIR, "kestrel-scanworker")
SAMPLES_DIR = os.path.join(PROJECT_ROOT, "tests", "samples")
EICAR_FILE = os.path.join(SAMPLES_DIR, "eicar.com")
CLEAN_FILE = os.path.join(SAMPLES_DIR, "clean.txt")
SOCK_PATH = "/tmp/kestrel_engine.sock"

def test_phase3_binaries():
    for b in [ENGINE_BIN, NETGUARD_BIN, SCANWORKER_BIN]:
        assert os.path.exists(b), f"{b} missing"
        assert os.access(b, os.X_OK)

def test_kestrel_netguard_dry_run():
    p = subprocess.run([NETGUARD_BIN, "--dry-run", "isolate"], capture_output=True, text=True)
    assert p.returncode == 0
    assert "nftables" in p.stdout
    assert "chain inbound" in p.stdout

    p2 = subprocess.run([NETGUARD_BIN, "--dry-run", "release"], capture_output=True, text=True)
    assert p2.returncode == 0
    assert "flush" in p2.stdout

def test_kestrel_scanworker_sandboxed():
    p = subprocess.run([SCANWORKER_BIN, EICAR_FILE], capture_output=True, text=True)
    assert p.returncode == 2
    data = json.loads(p.stdout)
    assert data["verdict"] == "MALICIOUS"
    assert data["threat"] == "EICAR-Standard-AV-Test-File"

def test_engine_daemon_ipc_and_quarantine():
    # Clean previous socket if any
    if os.path.exists(SOCK_PATH):
        os.remove(SOCK_PATH)

    # Launch daemon in background
    daemon_proc = subprocess.Popen([ENGINE_BIN], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(1.0) # Allow daemon to bind socket

    try:
        assert os.path.exists(SOCK_PATH), "Daemon socket was not created"

        # 1. Test IPC Ping
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(SOCK_PATH)
        s.sendall(b'{"jsonrpc":"2.0","method":"ping","id":1}\n')
        resp = s.recv(4096).decode()
        s.close()
        data = json.loads(resp)
        assert data["result"] == "pong"

        # 2. Test IPC Status
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(SOCK_PATH)
        s.sendall(b'{"jsonrpc":"2.0","method":"status","id":2}\n')
        resp = s.recv(4096).decode()
        s.close()
        data = json.loads(resp)
        assert data["result"]["protection_active"] is True
        assert data["result"]["client_is_admin"] is True

        # 3. Test Real-time Drop Detection & Vault Quarantine (< 1 second)
        test_drop = "/tmp/drop_eicar_test.com"
        with open(EICAR_FILE, "rb") as src:
            eicar_bytes = src.read()

        t0 = time.perf_counter()
        with open(test_drop, "wb") as dst:
            dst.write(eicar_bytes)

        # Wait for daemon to detect and vault (accounts for 1.5s debounce)
        quarantined = False
        for _ in range(60):
            if not os.path.exists(test_drop):
                quarantined = True
                break
            time.sleep(0.05)

        elapsed = time.perf_counter() - t0
        print(f"\n[+] Real-time detect & quarantine duration: {elapsed*1000:.2f} ms")
        assert quarantined, "File was not removed by real-time quarantine engine"
        assert elapsed < 3.0, f"Quarantine took too long: {elapsed} seconds"

        # 4. Check Quarantine List via IPC
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(SOCK_PATH)
        s.sendall(b'{"jsonrpc":"2.0","method":"quarantine_list","id":3}\n')
        resp = s.recv(4096).decode()
        s.close()
        qlist = json.loads(resp)["result"]
        assert len(qlist) >= 1
        matched_item = [x for x in qlist if "drop_eicar_test.com" in x["original_path"]]
        assert len(matched_item) >= 1
        qid = matched_item[-1]["id"]

        # 5. Restore file via IPC
        restore_target = "/tmp/restored_eicar.com"
        if os.path.exists(restore_target):
            os.remove(restore_target)

        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.connect(SOCK_PATH)
        req = json.dumps({"jsonrpc": "2.0", "method": "quarantine_restore", "qid": qid, "dest": restore_target, "id": 4}) + "\n"
        s.sendall(req.encode())
        resp = s.recv(4096).decode()
        s.close()

        assert os.path.exists(restore_target)
        with open(restore_target, "rb") as rf:
            assert rf.read() == eicar_bytes

        if os.path.exists(restore_target):
            os.remove(restore_target)

    finally:
        daemon_proc.terminate()
        daemon_proc.wait(timeout=2)
        if os.path.exists(SOCK_PATH):
            os.remove(SOCK_PATH)
