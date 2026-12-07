import json
import os
import socket
import threading
import time
import pytest

os.environ["QT_QPA_PLATFORM"] = "offscreen"

from gui.qt_compat import Qt
from gui.qt_compat import QApplication
from gui.ipc_client import KestrelIpcClient
from gui.main import KestrelMainWindow


@pytest.fixture(scope="session")
def qapp():
    app = QApplication.instance() or QApplication([])
    return app


class MockIpcServer:
    def __init__(self, sock_path: str, is_admin: bool = True):
        self.sock_path = sock_path
        self.is_admin = is_admin
        self.calls = []
        self._running = False
        self._sock = None
        self._thread = None

    def start(self):
        if os.path.exists(self.sock_path):
            os.remove(self.sock_path)
        self._sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self._sock.bind(self.sock_path)
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self._running = True
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def stop(self):
        self._running = False
        if self._thread:
            self._thread.join(timeout=2)
        if self._sock:
            self._sock.close()
        if os.path.exists(self.sock_path):
            os.remove(self.sock_path)

    def _serve(self):
        while self._running:
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                raw = conn.recv(65536).decode("utf-8", errors="replace").strip()
                if not raw:
                    continue
                req = json.loads(raw.splitlines()[0])
                method = req.get("method")
                rid = req.get("id", 1)
                self.calls.append(method)

                if method == "status":
                    res = {
                        "uptime_seconds": 42.5,
                        "protection_active": True,
                        "watched_directories": 3,
                        "queue_depth": 0,
                        "dropped_event_count": 0,
                        "log_integrity_state": "OK",
                        "alert_counts": 1,
                        "frozen_pids_count": 0,
                        "client_is_admin": self.is_admin,
                        "rules_version": "2026.11.24",
                    }
                    conn.sendall((json.dumps({"jsonrpc": "2.0", "result": res, "id": rid}) + "\n").encode())
                elif method == "quarantine_list":
                    items = [
                        {
                            "id": "Q-1001",
                            "original_path": "/tmp/<b>evil</b>_" + ("A" * 10240),
                            "threat": "<b>EICAR</b>",
                            "sha256": "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f",
                        }
                    ]
                    conn.sendall((json.dumps({"jsonrpc": "2.0", "result": items, "id": rid}) + "\n").encode())
                elif method == "behavior_alerts":
                    alerts = [
                        {
                            "category": "CANARY_TRIGGER",
                            "verdict": "Checkmate",
                            "score": 100,
                            "pid": 1234,
                            "exe": "/tmp/<b>ransom</b>_" + ("B" * 10240),
                            "action": "SIGSTOP_FROZEN",
                        }
                    ]
                    conn.sendall((json.dumps({"jsonrpc": "2.0", "result": alerts, "id": rid}) + "\n").encode())
                elif method == "quarantine_inspect":
                    conn.sendall((json.dumps({"jsonrpc": "2.0", "result": "<b>Inspect</b> safe plain text", "id": rid}) + "\n").encode())
                elif method == "scan":
                    conn.sendall((json.dumps({"stream": "progress", "scanned": 1, "current_file": "/tmp/eicar.com"}) + "\n").encode())
                    conn.sendall((json.dumps({"jsonrpc": "2.0", "result": [{"path": "/tmp/<b>eicar</b>.com", "verdict": "MALICIOUS", "score": 200, "threat": "EICAR"}], "id": rid}) + "\n").encode())
                else:
                    conn.sendall((json.dumps({"jsonrpc": "2.0", "result": {"ok": True}, "id": rid}) + "\n").encode())
            finally:
                conn.close()


def test_gui_pages_screenshots_and_security(qapp, tmp_path):
    sock_path = str(tmp_path / "mock_kestrel.sock")
    srv = MockIpcServer(sock_path, is_admin=True)
    srv.start()
    try:
        client = KestrelIpcClient(sock_path=sock_path)
        win = KestrelMainWindow(client=client)
        win.show()
        for _ in range(10):
            qapp.processEvents()
            time.sleep(0.03)

        # Save offscreen screenshots of all 7 pages
        shots_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), "../../docs/screenshots"))
        os.makedirs(shots_dir, exist_ok=True)
        page_names = ["dashboard", "scan", "quarantine", "behavior", "protection", "logs", "settings"]
        for idx, name in enumerate(page_names):
            win.switch_page(idx)
            qapp.processEvents()
            time.sleep(0.02)
            win.grab().save(os.path.join(shots_dir, f"{idx+1}_{name}.png"))
            assert os.path.exists(os.path.join(shots_dir, f"{idx+1}_{name}.png"))

        # Verify untrusted 10KB + <b>x</b> strings are plain-text and elided
        win.switch_page(2)
        qapp.processEvents()
        path_cell = win.quarantine_page.table.item(0, 1).text()
        assert "<b>" in path_cell  # Literal plain text, not stripped HTML
        assert len(path_cell) <= 105  # Elided
        assert win.dashboard_page.lbl_conn.textFormat() == Qt.TextFormat.PlainText

        # Verify RPC wiring for config_set
        win.protection_page._config_set("add_watch_zone", "/tmp/z")
        assert "config_set" in srv.calls

        # Verify role-based disabling when client_is_admin == False
        srv.is_admin = False
        win.poll_status()
        for _ in range(10):
            qapp.processEvents()
            time.sleep(0.03)
        assert not win.dashboard_page.toggle_btn.isEnabled()
        assert not win.quarantine_page.btn_delete.isEnabled()
        assert not win.behavior_page.btn_kill.isEnabled()
        assert not win.protection_page.btn_save_sens.isEnabled()
        assert not win.logs_page.btn_ack.isEnabled()

        # Verify graceful offline degradation and reconnect
        srv.stop()
        win.poll_status()
        for _ in range(10):
            qapp.processEvents()
            time.sleep(0.03)
        assert "Offline" in win.lbl_role.text() or "not running" in win.dashboard_page.lbl_conn.text()

        srv.is_admin = True
        srv.start()
        win.poll_status()
        for _ in range(10):
            qapp.processEvents()
            time.sleep(0.03)
        assert "Admin" in win.lbl_role.text()
        win.close()
    finally:
        srv.stop()
