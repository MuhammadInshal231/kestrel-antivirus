import os
import time
import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from gui.qt_compat import QApplication, QPixmap
from gui.widgets.live_graph import LiveGraph, VERDICT_COLORS


@pytest.fixture(scope="module")
def qapp():
    app = QApplication.instance() or QApplication([])
    return app


def test_live_graph_samples_and_screenshot(qapp):
    w = LiveGraph()
    w.resize(640, 200)
    w.show()

    for i in range(60):
        w.push_sample({
            "files_per_sec": 120.0 + (i % 30) * 5.0,
            "files_walked": 1000 + i * 100,
            "queue_depth": i % 8,
            "safe": 80 + (i % 10),
            "noted": 5 + (i % 3),
            "check": 2 if i % 7 == 0 else 0,
            "checkmate": 1 if i % 15 == 0 else 0,
            "cpu_pct": 12.5 + (i % 5),
            "rss_bytes": 24 * 1024 * 1024,
            "dropped_events": 0,
        })
    qapp.processEvents()
    assert len(w.samples) == 60
    assert w.online is True

    w.set_online(False)
    assert w.online is False
    w.push_sample({"files_per_sec": 150.0, "safe": 100})
    assert w.online is True

    out_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(__file__))), "docs", "screenshots")
    os.makedirs(out_dir, exist_ok=True)
    out_png = os.path.join(out_dir, "live_graph.png")
    pix = w.grab()
    assert not pix.isNull()
    assert pix.save(out_png)
    assert os.path.exists(out_png) and os.path.getsize(out_png) > 0


def test_live_graph_10k_rapid_samples_performance(qapp):
    w = LiveGraph()
    w.resize(800, 200)
    w.show()

    t0 = time.monotonic()
    for i in range(10000):
        w.push_sample({
            "files_per_sec": float(i % 500),
            "safe": 50,
            "noted": 5,
            "check": 1,
            "checkmate": 0,
        })
    pix = w.grab()
    elapsed = time.monotonic() - t0
    assert not pix.isNull()
    assert len(w.samples) == 120
    assert elapsed < 2.0


def test_live_graph_verdict_colors():
    assert set(VERDICT_COLORS.keys()) == {"safe", "noted", "check", "checkmate"}
