import os
import time

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from gui.startup_splash import run_preflight_checks


def test_preflight_all_pass():
    checks = [
        ("c1", lambda: (True, "ok1")),
        ("c2", lambda: (True, "ok2")),
    ]
    ok, msg = run_preflight_checks(checks, timeout_sec=2.0)
    assert ok is True
    assert "passed" in msg.lower()


def test_preflight_one_fail():
    checks = [
        ("c1", lambda: (True, "ok1")),
        ("c2", lambda: (False, "broken")),
        ("c3", lambda: (True, "ok3")),
    ]
    ok, msg = run_preflight_checks(checks, timeout_sec=2.0)
    assert ok is False
    assert "c2 failed: broken" in msg


def test_preflight_timeout():
    def slow():
        time.sleep(0.2)
        return True, "late"

    ok, msg = run_preflight_checks([("slow_check", slow)], timeout_sec=0.05)
    assert ok is False
    assert "timed out" in msg
