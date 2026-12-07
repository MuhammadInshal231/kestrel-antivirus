import ast
import os
import sys
import pytest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


def test_qt_compat_imports_audit():
    import gui.qt_compat as qt_compat

    gui_dir = os.path.join(ROOT, "gui")
    missing = []
    for dirpath, _, filenames in os.walk(gui_dir):
        for fn in filenames:
            if not fn.endswith(".py"):
                continue
            fpath = os.path.join(dirpath, fn)
            tree = ast.parse(open(fpath, "r", encoding="utf-8").read(), filename=fpath)
            for node in ast.walk(tree):
                if isinstance(node, ast.ImportFrom) and node.module == "gui.qt_compat":
                    for alias in node.names:
                        if not hasattr(qt_compat, alias.name):
                            missing.append((os.path.relpath(fpath, ROOT), alias.name))
    assert not missing, f"Missing exports in gui.qt_compat: {missing}"


def test_gui_offscreen_smoke(monkeypatch, tmp_path):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    monkeypatch.setenv("KESTREL_RESULTS_DIR", str(tmp_path / "results"))

    from gui.qt_compat import QApplication, QDesktopServices, QFileDialog, QMessageBox, QPushButton
    import gui.main as gui_main

    app = QApplication.instance() or QApplication([])

    # Mock external openers and dialogs
    opened_urls = []
    monkeypatch.setattr(QDesktopServices, "openUrl", lambda url: opened_urls.append(url.toString()) or True)
    monkeypatch.setattr(QFileDialog, "getExistingDirectory", lambda *a, **kw: str(tmp_path))
    monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a, **kw: (str(tmp_path / "out.json"), "JSON"))
    monkeypatch.setattr(QMessageBox, "information", lambda *a, **kw: QMessageBox.StandardButton.Ok)
    monkeypatch.setattr(QMessageBox, "warning", lambda *a, **kw: QMessageBox.StandardButton.Ok)
    monkeypatch.setattr(QMessageBox, "critical", lambda *a, **kw: QMessageBox.StandardButton.Ok)
    monkeypatch.setattr(QMessageBox, "question", lambda *a, **kw: QMessageBox.StandardButton.No)

    win = gui_main.KestrelMainWindow()
    # Stub client calls so offscreen test never requires a live daemon
    monkeypatch.setattr(win.client, "call", lambda method, params=None: {})

    # Visit every page and click non-scanning buttons
    for btn in win._nav_buttons:
        btn.click()
        page = win.stack.currentWidget()
        for child_btn in page.findChildren(QPushButton):
            txt = child_btn.text().lower()
            if any(skip in txt for skip in ("full scan", "quick scan", "scan path", "stop", "kill", "erase")):
                continue
            if child_btn.isEnabled():
                child_btn.click()

    # Scan page: Open results folder (happy path + cannot open + missing folder)
    sp = win.scan_page
    sp._open_results_folder()
    assert len(opened_urls) >= 1

    # Folder cannot be opened (openUrl returns False) -> must not crash
    monkeypatch.setattr(QDesktopServices, "openUrl", lambda url: False)
    sp._open_results_folder()

    # Missing folder / exception in ensure_results_dir -> must not crash
    monkeypatch.setenv("KESTREL_RESULTS_DIR", "/proc/1/nonexistent_kestrel_dir")
    sp._open_results_folder()

    # Export results -> must not crash
    monkeypatch.setenv("KESTREL_RESULTS_DIR", str(tmp_path / "results2"))
    sp._results = [{"path": "/tmp/a.txt", "verdict": "CLEAN", "score": 0, "provenance": "USER_FILE"}]
    sp._export_results()

    # Trigger Settings browse & theme toggle
    win.settings_page._browse_results_dir()
    win.apply_theme("Dark")
    assert not os.path.exists(os.path.join(ROOT, "gui", "theme.qss"))

    # Trigger Protection page refresh, live monitor widgets & admin state
    win.protection_page.set_admin_state(True)
    win.protection_page.update_status({
        "protection_state": "ON", "service_mode": "DEV", "uptime_seconds": 12.0,
        "watch_coverage_watched": 3, "watch_coverage_total": 4,
        "events_per_minute": 5.0, "queue_depth": 1, "dropped_event_count": 0,
        "cache_hit_rate": 80.0, "avg_scan_ms": 2.5, "active_workers": 1,
        "worker_count": 2, "throttled": False, "memory_rss_bytes": 18000000,
    })
    win.protection_page.ingest_events([{
        "time": "12:00:00", "event_type": "created", "path": "/tmp/x.txt",
        "verdict": "CLEAN", "score": 0, "action": "none", "latency_ms": 1.2,
    }])
    win.protection_page.refresh()
    win.close()
