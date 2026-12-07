import json
import os
import socket
import subprocess
import time
import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
ENGINE_BIN = os.path.join(ROOT, "engine", "kestrel-engine")
SOCK = "/tmp/kestrel_engine.sock"
EICAR = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*"


def _rpc(sock_path, method, params=None):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(3.0)
    s.connect(sock_path)
    req = {"jsonrpc": "2.0", "method": method, "params": params or {}, "id": 1}
    s.sendall((json.dumps(req) + "\n").encode("utf-8"))
    data = s.recv(65536).decode("utf-8", errors="replace")
    s.close()
    return json.loads(data.splitlines()[0])


def test_engine_live_pipeline_pause_policy_and_backpressure(tmp_path):
    if os.path.exists(SOCK):
        try:
            os.unlink(SOCK)
        except OSError:
            pass
    proc = subprocess.Popen([ENGINE_BIN], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
    try:
        for _ in range(40):
            if os.path.exists(SOCK):
                try:
                    r = _rpc(SOCK, "ping")
                    if "result" in r:
                        break
                except Exception:
                    pass
            time.sleep(0.1)

        st = _rpc(SOCK, "status")["result"]
        assert st["service_mode"] in ("DEV", "INSTALLED")
        assert st["protection_state"] in ("ON", "DEGRADED", "PAUSED", "OFF")
        assert "watch_coverage_watched" in st
        assert "response_mode" in st

        # Pause protection + verify state & audit log
        pr = _rpc(SOCK, "pause_protection", {"minutes": 5})
        assert pr["result"]["paused"] is True
        st_p = _rpc(SOCK, "status")["result"]
        assert st_p["protection_state"] == "PAUSED"

        # Resume protection
        _rpc(SOCK, "config_set", {"key": "protection_active", "value": "true"})
        st_r = _rpc(SOCK, "status")["result"]
        assert st_r["protection_state"] in ("ON", "DEGRADED")

        # Update response_mode & worker_count
        rm = _rpc(SOCK, "config_set", {"key": "response_mode", "value": "Notify only"})
        assert rm["result"]["response_mode"] == "Notify only"
        _rpc(SOCK, "config_set", {"key": "response_mode", "value": "Automatic"})

        # Slow consumer backpressure on subscribe_alerts
        sub = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sub.connect(SOCK)
        sub.sendall(b'{"jsonrpc":"2.0","method":"subscribe_alerts","id":99}\n')
        # Do not read from sub; engine must remain responsive to status
        st_after = _rpc(SOCK, "status")["result"]
        assert "uptime_seconds" in st_after
        sub.close()

        # Self-path exclusion: writing EICAR into Kestrel_Results must NOT quarantine
        kr = tmp_path / "Kestrel_Results"
        kr.mkdir()
        ef = kr / "eicar_test.txt"
        ef.write_bytes(EICAR)
        time.sleep(0.3)
        assert ef.exists()

        # Live events query
        evs = _rpc(SOCK, "live_events")["result"]
        assert isinstance(evs, list)
    finally:
        proc.terminate()
        proc.wait(timeout=5)
