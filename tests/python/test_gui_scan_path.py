import os

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from gui.qt_compat import QApplication
from gui.pages.scan_page import ScanPage
from gui.ipc_client import KestrelIpcClient


def test_empty_target_never_reports_100():
    app = QApplication.instance() or QApplication([])
    page = ScanPage(KestrelIpcClient("/tmp/nonexistent_kestrel.sock"))
    page._on_finished({"total_scanned": 0, "results": []}, "")
    assert page.progress_bar.value() == 0
    assert "0 files found" in page.lbl_progress.text()


def test_none_result_never_reports_100():
    app = QApplication.instance() or QApplication([])
    page = ScanPage(KestrelIpcClient("/tmp/nonexistent_kestrel.sock"))
    page._on_finished(None, "")
    assert page.progress_bar.value() == 0
    assert "Scan error" in page.lbl_progress.text()


def test_ipc_scan_50_times_and_mid_scan_kill():
    import subprocess
    import time
    import pytest
    from gui.ipc_client import EngineOfflineError

    root = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    engine_bin = os.path.join(root, "engine", "kestrel-engine")
    samples_dir = os.path.join(root, "tests", "samples")

    proc = subprocess.Popen([engine_bin], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        c = KestrelIpcClient("/tmp/kestrel_engine.sock")
        for _ in range(30):
            try:
                if c.call("ping") == "pong":
                    break
            except Exception:
                time.sleep(0.1)

        for _ in range(50):
            res = c.scan_stream(samples_dir)
            assert res["total_scanned"] == 3
            assert res["malicious_count"] == 1
            verdicts = {os.path.basename(r["path"]): r["verdict"] for r in res["results"]}
            assert verdicts["eicar.com"] == "MALICIOUS"
            assert verdicts["clean.txt"] == "CLEAN"
            assert verdicts["benign_rapid_rename.py"] == "CLEAN"

        proc.kill()
        proc.wait(timeout=3)
        with pytest.raises(EngineOfflineError):
            c.scan_stream(samples_dir)
    finally:
        if proc.poll() is None:
            proc.terminate()
            proc.wait(timeout=3)
