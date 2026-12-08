import json
import os
import sqlite3
import subprocess
import time
from typing import Callable, List, Tuple

from PyQt6.QtCore import Qt, QThread, pyqtSignal
from PyQt6.QtWidgets import QDialog, QVBoxLayout, QLabel, QProgressBar


CheckFn = Callable[[], Tuple[bool, str]]


def run_preflight_checks(checks: List[Tuple[str, CheckFn]], timeout_sec: float = 10.0) -> Tuple[bool, str]:
    for name, fn in checks:
        t0 = time.monotonic()
        try:
            ok, msg = fn()
        except Exception as exc:
            return False, f"{name} failed: {exc}"
        if time.monotonic() - t0 > timeout_sec:
            return False, f"{name} timed out (> {timeout_sec:.1f}s)"
        if not ok:
            return False, f"{name} failed: {msg}"
    return True, "All startup checks passed."


def default_checks(root_dir: str) -> List[Tuple[str, CheckFn]]:
    def check_bins() -> Tuple[bool, str]:
        for b in ("kestrel-engine", "kestrel-scan", "kestrel-scanworker"):
            p = os.path.join(root_dir, "engine", b)
            if not (os.path.isfile(p) and os.access(p, os.X_OK)):
                return False, f"missing or not executable: {p}"
        return True, "Engine binaries present"

    def check_yara() -> Tuple[bool, str]:
        ydir = os.path.join(root_dir, "rules", "yara")
        if not os.path.isdir(ydir):
            return False, f"missing {ydir}"
        yars = [f for f in os.listdir(ydir) if f.endswith((".yar", ".yara"))]
        return (len(yars) > 0, f"{len(yars)} YARA rule files")

    def check_db() -> Tuple[bool, str]:
        db = os.path.join(root_dir, "signatures.db")
        if not os.path.isfile(db):
            db = os.path.join(root_dir, "rules", "signatures.db")
        if not os.path.isfile(db):
            return False, "signatures.db not found"
        conn = sqlite3.connect(db)
        try:
            cnt = conn.execute("SELECT COUNT(*) FROM signatures").fetchone()[0]
            return (cnt > 0, f"{cnt} signatures loaded")
        finally:
            conn.close()

    def check_scanworker() -> Tuple[bool, str]:
        worker = os.path.join(root_dir, "engine", "kestrel-scanworker")
        eicar = os.path.join(root_dir, "tests", "samples", "eicar.com")
        if not os.path.isfile(eicar):
            return False, f"missing {eicar}"
        res = subprocess.run([worker, eicar], capture_output=True, text=True, timeout=10)
        data = json.loads(res.stdout)
        if data.get("verdict") != "MALICIOUS":
            return False, f"unexpected verdict: {data.get('verdict')}"
        return True, "Scanworker EICAR self-test passed"

    def check_daemon_ipc_scan() -> Tuple[bool, str]:
        from gui.ipc_client import KestrelIpcClient
        samples = os.path.join(root_dir, "tests", "samples")
        c = KestrelIpcClient()
        res = c.scan_stream(samples)
        if not res or res.get("total_scanned", 0) < 1:
            return False, "daemon IPC scan returned 0 files"
        return True, f"Daemon IPC scan OK ({res.get('total_scanned')} files)"

    return [
        ("Engine binaries", check_bins),
        ("YARA rules", check_yara),
        ("Signature database", check_db),
        ("Scanworker self-test", check_scanworker),
        ("Daemon IPC scan", check_daemon_ipc_scan),
    ]


class StartupPreflightWorker(QThread):
    progress = pyqtSignal(int, str)
    finished_checks = pyqtSignal(bool, str)

    def __init__(self, checks: List[Tuple[str, CheckFn]], timeout_sec: float = 10.0, parent=None):
        super().__init__(parent)
        self.checks = checks
        self.timeout_sec = timeout_sec

    def run(self) -> None:
        total = max(1, len(self.checks))
        for idx, (name, fn) in enumerate(self.checks):
            self.progress.emit(int(idx * 100 / total), f"Checking {name}...")
            ok, msg = run_preflight_checks([(name, fn)], timeout_sec=self.timeout_sec)
            if not ok:
                self.finished_checks.emit(False, msg)
                return
        self.progress.emit(100, "All checks passed.")
        self.finished_checks.emit(True, "All checks passed.")


class StartupSplash(QDialog):
    def __init__(self, checks: List[Tuple[str, CheckFn]], timeout_sec: float = 10.0, parent=None):
        super().__init__(parent)
        self.setWindowFlags(Qt.WindowType.FramelessWindowHint | Qt.WindowType.Dialog)
        self.setFixedSize(420, 160)
        self.passed = False
        self.error_message = ""

        layout = QVBoxLayout(self)
        self.lbl_title = QLabel("Kestrel Antivirus — Starting Services")
        self.lbl_status = QLabel("Initializing...")
        self.bar = QProgressBar()
        self.bar.setRange(0, 100)
        layout.addWidget(self.lbl_title)
        layout.addWidget(self.bar)
        layout.addWidget(self.lbl_status)

        self._worker = StartupPreflightWorker(checks, timeout_sec=timeout_sec, parent=self)
        self._worker.progress.connect(self._on_progress)
        self._worker.finished_checks.connect(self._on_finished)
        self._worker.start()

    def _on_progress(self, pct: int, text: str) -> None:
        self.bar.setValue(pct)
        self.lbl_status.setText(text)

    def _on_finished(self, ok: bool, msg: str) -> None:
        self.passed = ok
        self.error_message = "" if ok else msg
        self.lbl_status.setText(msg)
        if ok:
            self.accept()
        else:
            self.reject()
