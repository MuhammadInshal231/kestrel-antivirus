import json
import os
import shutil
import signal
import socket
import subprocess
import time
import pytest

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "../.."))
ENGINE_DIR = os.path.join(PROJECT_ROOT, "engine")
ENGINE_BIN = os.path.join(ENGINE_DIR, "kestrel-engine")
PROCGUARD_BIN = os.path.join(ENGINE_DIR, "kestrel-procguard")
SCANWORKER_BIN = os.path.join(ENGINE_DIR, "kestrel-scanworker")
VERIFY_LOG_BIN = os.path.join(ENGINE_DIR, "kestrel-verify-log")
SOCK_PATH = "/tmp/kestrel_engine.sock"


def rpc_call(method, params=None, req_id=1):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(3.0)
    s.connect(SOCK_PATH)
    payload = {"jsonrpc": "2.0", "method": method, "id": req_id}
    if params:
        payload.update(params)
    s.sendall((json.dumps(payload) + "\n").encode())
    resp = s.recv(65536).decode()
    s.close()
    return json.loads(resp)


def test_phase4_binaries_exist():
    for b in [ENGINE_BIN, PROCGUARD_BIN, SCANWORKER_BIN, VERIFY_LOG_BIN]:
        assert os.path.exists(b), f"Missing binary: {b}"
        assert os.access(b, os.X_OK), f"Not executable: {b}"


def test_seccomp_blocks_socket():
    r = subprocess.run([SCANWORKER_BIN, "--test-socket"], capture_output=True)
    assert r.returncode != 0, f"Expected seccomp kill, got {r.returncode}"


def test_seccomp_blocks_exec():
    r = subprocess.run([SCANWORKER_BIN, "--test-exec"], capture_output=True)
    assert r.returncode != 0, f"Expected seccomp kill, got {r.returncode}"


def test_procguard_refuses_protected_pid():
    r = subprocess.run([PROCGUARD_BIN, "--freeze", "1"], capture_output=True, text=True)
    assert r.returncode != 0
    assert "REFUSED" in r.stdout or "PROTECTED" in r.stdout


def test_audit_log_verify_cli(tmp_path):
    log_file = tmp_path / "events.log"
    # Engine writes chained audit log when started; test empty/valid log via kestrel-verify-log
    log_file.write_text("")
    r = subprocess.run([VERIFY_LOG_BIN, str(log_file)], capture_output=True, text=True)
    assert r.returncode == 0


def test_engine_behavior_ipc_canary_and_benign(tmp_path):
    if os.path.exists(SOCK_PATH):
        os.remove(SOCK_PATH)

    daemon = subprocess.Popen([ENGINE_BIN], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(1.0)
    try:
        assert os.path.exists(SOCK_PATH), "Engine socket missing"

        # 1. Check CapEff does NOT have CAP_SYS_ADMIN (bit 21 = 0x200000)
        with open(f"/proc/{daemon.pid}/status") as f:
            status_txt = f.read()
        cap_line = [l for l in status_txt.splitlines() if l.startswith("CapEff:")][0]
        cap_eff = int(cap_line.split(":")[1].strip(), 16)
        assert (cap_eff & (1 << 21)) == 0, f"CAP_SYS_ADMIN still set in CapEff: {cap_line}"

        # 2. behavior_status
        st = rpc_call("behavior_status")
        assert st["result"]["mode"] == "Interactive"

        # 3. behavior_process_action refuses untracked PID
        refuse = rpc_call("behavior_process_action", {"pid": os.getpid(), "action": "resume"}, req_id=2)
        assert "error" in refuse
        assert "not frozen" in refuse["error"]["message"].lower()

        # 4. behavior_dump disabled by default (Interactive mode)
        dump_refuse = rpc_call("behavior_dump", {"pid": os.getpid()}, req_id=3)
        assert "error" in dump_refuse
        assert "paranoid" in dump_refuse["error"]["message"].lower()

        # 5. Canary deploy + touch + measured latency
        watch_dir = tmp_path / "canary_zone"
        watch_dir.mkdir()
        # Add watch_dir or use /tmp subdir (engine watches /tmp)
        tmp_canary_dir = f"/tmp/kestrel_p4_canary_{os.getpid()}"
        os.makedirs(tmp_canary_dir, exist_ok=True)
        try:
            dep = rpc_call("canary_deploy", {"directory": tmp_canary_dir}, req_id=4)
            assert dep["result"]["deployed_count"] >= 1
            t0 = time.perf_counter()
            canary_file = os.path.join(tmp_canary_dir, ".kestrel_canary.docx")
            with open(canary_file, "ab") as cf:
                cf.write(b"TAMPERED")
            time.sleep(0.35)
            alerts = rpc_call("behavior_alerts", {"category": "CANARY_TRIGGER"}, req_id=5)
            latency_ms = (time.perf_counter() - t0) * 1000.0
            assert len(alerts["result"]) >= 1, f"Expected CANARY_TRIGGER alert, got {alerts}"
            print(f"\n[+] Canary trigger E2E latency: {latency_ms:.1f} ms")
            rpc_call("canary_remove", {"directory": tmp_canary_dir}, req_id=6)
        finally:
            shutil.rmtree(tmp_canary_dir, ignore_errors=True)

        # 6. Benign workload (copy 120 files in /tmp) must NOT freeze
        benign_dir = f"/tmp/kestrel_p4_benign_{os.getpid()}"
        os.makedirs(benign_dir, exist_ok=True)
        try:
            for i in range(120):
                with open(os.path.join(benign_dir, f"doc_{i}.txt"), "w") as bf:
                    bf.write(f"Benign document {i}\n")
            time.sleep(0.3)
            st2 = rpc_call("behavior_status", req_id=7)
            assert st2["result"]["frozen_pids_count"] == 0
        finally:
            shutil.rmtree(benign_dir, ignore_errors=True)

    finally:
        daemon.terminate()
        daemon.wait(timeout=3)
        if os.path.exists(SOCK_PATH):
            os.remove(SOCK_PATH)


def test_stress_kill9_and_restart_reconcile():
    if os.path.exists(SOCK_PATH):
        os.remove(SOCK_PATH)

    vault_dir = "/tmp/kestrel_test_vault"
    os.makedirs(vault_dir, exist_ok=True)
    leftover_tmp = os.path.join(vault_dir, "Q-unfinished.vault.tmp")
    with open(leftover_tmp, "wb") as f:
        f.write(b"PARTIAL")

    daemon = subprocess.Popen([ENGINE_BIN], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.8)
    try:
        # Leftover .tmp must be reconciled on startup
        assert not os.path.exists(leftover_tmp), ".tmp file was not reconciled on startup"
        # Simulate crash with SIGKILL
        daemon.kill()
        daemon.wait(timeout=2)
    finally:
        if os.path.exists(SOCK_PATH):
            os.remove(SOCK_PATH)

    # Restart and verify clean recovery
    daemon2 = subprocess.Popen([ENGINE_BIN], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    time.sleep(0.8)
    try:
        pong = rpc_call("ping", req_id=9)
        assert pong["result"] == "pong"
    finally:
        daemon2.terminate()
        daemon2.wait(timeout=3)
        if os.path.exists(SOCK_PATH):
            os.remove(SOCK_PATH)
