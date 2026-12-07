from collections import deque
from typing import Dict, Any, Optional

from PyQt6.QtCore import QTimer, Qt, QRectF, QPointF
from PyQt6.QtGui import QPainter, QPen, QColor
from PyQt6.QtWidgets import QWidget, QToolTip


VERDICT_COLORS = {
    "safe": QColor("#2ecc71"),
    "noted": QColor("#7f8c8d"),
    "check": QColor("#f39c12"),
    "checkmate": QColor("#e74c3c"),
}


class LiveGraph(QWidget):
    def __init__(self, parent=None, capacity: int = 120):
        super().__init__(parent)
        self.capacity = capacity
        self.samples: deque[Dict[str, Any]] = deque(maxlen=capacity)
        self.online = True
        self.setMinimumHeight(140)
        self.setMouseTracking(True)
        self._dirty = False

        self._timer = QTimer(self)
        self._timer.setInterval(100)
        self._timer.timeout.connect(self._on_tick)
        self._timer.start()

    def push_sample(self, sample: Dict[str, Any]) -> None:
        self.samples.append({
            "files_per_sec": float(sample.get("files_per_sec", 0.0)),
            "files_walked": int(sample.get("files_walked", 0)),
            "queue_depth": int(sample.get("queue_depth", 0)),
            "safe": int(sample.get("safe", 0)),
            "noted": int(sample.get("noted", 0)),
            "check": int(sample.get("check", 0)),
            "checkmate": int(sample.get("checkmate", 0)),
            "cpu_pct": float(sample.get("cpu_pct", 0.0)),
            "rss_bytes": int(sample.get("rss_bytes", 0)),
            "dropped_events": int(sample.get("dropped_events", 0)),
            "watch_event_rate": float(sample.get("watch_event_rate", 0.0)),
        })
        self.online = True
        self._dirty = True

    def set_online(self, online: bool) -> None:
        if self.online != online:
            self.online = online
            self._dirty = True
            if self.isVisible():
                self.update()

    def _on_tick(self) -> None:
        if self._dirty and self.isVisible():
            self._dirty = False
            self.update()

    def mouseMoveEvent(self, event) -> None:
        if not self.samples:
            return
        last = self.samples[-1]
        tip = (
            f"Files/s: {last['files_per_sec']:.1f} | Queue: {last['queue_depth']} | "
            f"CPU: {last['cpu_pct']:.1f}% | RSS: {last['rss_bytes'] // (1024 * 1024)} MB | "
            f"Drops: {last['dropped_events']}"
        )
        QToolTip.showText(event.globalPosition().toPoint(), tip, self)

    def paintEvent(self, event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing, True)
        w = self.width()
        h = self.height()

        p.fillRect(0, 0, w, h, QColor("#12151a"))
        p.setPen(QPen(QColor("#262b34"), 1))
        p.drawRect(0, 0, w - 1, h - 1)

        if not self.online:
            p.setOpacity(0.45)

        pad = 10
        header_h = 20
        graph_w = max(10, w - 2 * pad)
        graph_h = max(10, h - header_h - 2 * pad)
        top_y = header_h + pad

        if self.samples:
            last = self.samples[-1]
            status = "LIVE" if self.online else "ENGINE OFFLINE"
            p.setPen(QColor("#d0d7de"))
            p.drawText(
                pad, 16,
                f"{status} | {last['files_per_sec']:.1f} files/s | "
                f"Q:{last['queue_depth']} CPU:{last['cpu_pct']:.1f}% "
                f"RSS:{last['rss_bytes'] // (1024 * 1024)}MB Drops:{last['dropped_events']}"
            )

            data = list(self.samples)
            if len(data) > graph_w and graph_w > 0:
                step = max(1, len(data) // graph_w)
                data = data[::step]

            max_fps = max([d["files_per_sec"] for d in data] + [1.0])
            n = len(data)
            bar_w = max(2.0, graph_w / max(1, n))

            for idx, d in enumerate(data):
                x = pad + idx * bar_w
                tot_v = d["safe"] + d["noted"] + d["check"] + d["checkmate"]
                if tot_v > 0:
                    y_cur = top_y + graph_h
                    for key in ("safe", "noted", "check", "checkmate"):
                        cnt = d[key]
                        if cnt <= 0:
                            continue
                        seg_h = (cnt / tot_v) * (graph_h * 0.45)
                        p.fillRect(QRectF(x, y_cur - seg_h, max(1.0, bar_w - 1.0), seg_h), VERDICT_COLORS[key])
                        y_cur -= seg_h

            if n >= 2:
                p.setPen(QPen(QColor("#58a6ff"), 2))
                prev_pt: Optional[QPointF] = None
                for idx, d in enumerate(data):
                    x = pad + idx * bar_w + bar_w * 0.5
                    y = top_y + graph_h - (d["files_per_sec"] / max_fps) * (graph_h * 0.85)
                    pt = QPointF(x, y)
                    if prev_pt is not None:
                        p.drawLine(prev_pt, pt)
                    prev_pt = pt
        else:
            p.setPen(QColor("#8b949e"))
            p.drawText(pad, h // 2, "Waiting for engine metrics..." if self.online else "Engine offline")

        p.end()
