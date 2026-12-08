from collections import deque
from gui.qt_compat import Qt, Signal
from gui.qt_compat import QColor, QPainter, QPen, QPainterPath
from gui.qt_compat import (
    QGridLayout,
    QHBoxLayout,
    QPushButton,
    QVBoxLayout,
    QWidget,
)
from gui.ipc_client import elide_text
from gui.widgets.common import CardWidget, VerdictBadge, make_plain_label


class TelemetryGraphWidget(QWidget):
    """Lightweight QPainter live telemetry chart for scanned files and behavior alerts."""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setMinimumHeight(150)
        self._scans = deque([0] * 30, maxlen=30)
        self._alerts = deque([0] * 30, maxlen=30)

    def push_sample(self, scanned_total: int, alerts_total: int):
        self._scans.append(max(0, int(scanned_total)))
        self._alerts.append(max(0, int(alerts_total)))
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        w = self.width()
        h = self.height()
        pad_l, pad_r, pad_t, pad_b = 40, 16, 18, 24
        cw = max(10, w - pad_l - pad_r)
        ch = max(10, h - pad_t - pad_b)

        # Subtle gridlines
        grid_pen = QPen(QColor(148, 163, 184, 60), 1)
        p.setPen(grid_pen)
        for i in range(4):
            y = pad_t + int(ch * i / 3)
            p.drawLine(pad_l, y, pad_l + cw, y)

        max_val = max(10, max(self._scans), max(self._alerts))
        p.setPen(QColor(100, 116, 139))
        p.drawText(4, pad_t + 10, str(max_val))
        p.drawText(4, pad_t + ch, "0")

        def draw_series(data, color: QColor, fill_alpha: int):
            pts = list(data)
            n = len(pts)
            if n < 2:
                return
            path = QPainterPath()
            fill = QPainterPath()
            for idx, val in enumerate(pts):
                x = pad_l + (cw * idx / (n - 1))
                y = pad_t + ch - (ch * (val / max_val))
                if idx == 0:
                    path.moveTo(x, y)
                    fill.moveTo(x, pad_t + ch)
                    fill.lineTo(x, y)
                else:
                    path.lineTo(x, y)
                    fill.lineTo(x, y)
            fill.lineTo(pad_l + cw, pad_t + ch)
            fill.closeSubpath()
            p.fillPath(fill, QColor(color.red(), color.green(), color.blue(), fill_alpha))
            p.setPen(QPen(color, 2))
            p.drawPath(path)

        draw_series(self._scans, QColor("#2563EB"), 38)
        draw_series(self._alerts, QColor("#EF4444"), 45)

        # Legend
        p.setPen(QColor("#2563EB"))
        p.drawText(pad_l, h - 5, f"● Scanned Files ({self._scans[-1]})")
        p.setPen(QColor("#EF4444"))
        p.drawText(pad_l + 160, h - 5, f"● Behavior Alerts ({self._alerts[-1]})")
        p.end()


class DashboardPage(QWidget):
    toggle_protection_requested = Signal(bool)
    refresh_requested = Signal()

    def __init__(self, parent=None):
        super().__init__(parent)
        self._is_admin = False
        self._protection_active = False

        root = QVBoxLayout(self)
        root.setSpacing(14)

        # Header + Integrity Alarm Banner
        self.alarm_banner = make_plain_label(
            "ALERT: Audit log integrity alarm active! Review Logs and acknowledge.",
            css_class="status-checkmate",
            max_len=140,
        )
        self.alarm_banner.setVisible(False)
        root.addWidget(self.alarm_banner)

        top_row = QHBoxLayout()
        title = make_plain_label("King — Endpoint Protection Dashboard")
        title.setStyleSheet("font-size: 20px; font-weight: bold;")
        top_row.addWidget(title)
        top_row.addStretch()

        self.health_badge = VerdictBadge("Offline")
        top_row.addWidget(self.health_badge)

        self.toggle_btn = QPushButton("Engine Offline")
        self.toggle_btn.setProperty("class", "btn-primary")
        self.toggle_btn.setEnabled(False)
        self.toggle_btn.clicked.connect(self._on_toggle)
        top_row.addWidget(self.toggle_btn)
        root.addLayout(top_row)

        # Metrics Grid
        grid = QGridLayout()
        grid.setSpacing(12)

        self.lbl_conn = make_plain_label("Engine: Connecting...")
        self.lbl_uptime = make_plain_label("Uptime: --")
        self.lbl_watcher = make_plain_label("Watcher Mode: inotify")
        self.lbl_zones = make_plain_label("Watched Directories: 0")
        self.lbl_queue = make_plain_label("Queue Depth: 0 | Dropped: 0")
        self.lbl_alerts = make_plain_label("Behavior Alerts: 0")
        self.lbl_frozen = make_plain_label("Frozen Processes: 0")
        self.lbl_last_scan = make_plain_label("Total Scanned Files: 0")
        self.lbl_rules = make_plain_label("Rules Version: 0.9.0 | Cache: 0.0%")
        self.lbl_sched = make_plain_label("Next Scheduled Scan: Daily (idle)")
        self.lbl_rt_det = make_plain_label("Last Real-Time Detection: None")

        cards = [
            ("Engine Health", [self.lbl_conn, self.lbl_uptime, self.lbl_rules]),
            ("Real-Time Watcher", [self.lbl_watcher, self.lbl_zones, self.lbl_queue, self.lbl_sched]),
            ("Threat Posture", [self.lbl_alerts, self.lbl_frozen, self.lbl_last_scan, self.lbl_rt_det]),
        ]
        for col, (ctitle, labels) in enumerate(cards):
            c = CardWidget(ctitle)
            for l in labels:
                c.card_layout.addWidget(l)
            grid.addWidget(c, 0, col)

        root.addLayout(grid)

        # 2x2 Telemetry Graphs Grid
        graphs_grid = QGridLayout()
        graphs_grid.setSpacing(12)

        graph_card = CardWidget("Live Endpoint Activity")
        self.graph = TelemetryGraphWidget()
        graph_card.card_layout.addWidget(self.graph)
        graphs_grid.addWidget(graph_card, 0, 0)

        health_card = CardWidget("Engine Health")
        self.health_graph = TelemetryGraphWidget()
        health_card.card_layout.addWidget(self.health_graph)
        graphs_grid.addWidget(health_card, 0, 1)

        watcher_card = CardWidget("Real-Time Watcher")
        self.watcher_graph = TelemetryGraphWidget()
        watcher_card.card_layout.addWidget(self.watcher_graph)
        graphs_grid.addWidget(watcher_card, 1, 0)

        posture_card = CardWidget("Threat Posture")
        self.posture_graph = TelemetryGraphWidget()
        posture_card.card_layout.addWidget(self.posture_graph)
        graphs_grid.addWidget(posture_card, 1, 1)

        root.addLayout(graphs_grid)
        root.addStretch()

    def _on_toggle(self):
        self.toggle_protection_requested.emit(not self._protection_active)

    def set_admin_state(self, is_admin: bool):
        self._is_admin = is_admin
        self.toggle_btn.setEnabled(is_admin)
        if not is_admin:
            self.toggle_btn.setToolTip("Disabled: Admin role required to toggle protection")
        else:
            self.toggle_btn.setToolTip("Toggle real-time filesystem protection")

    def update_status(self, status: dict, offline_msg: str = ""):
        if offline_msg:
            self.lbl_conn.setText("Engine: Offline (waiting for daemon)")
            self.lbl_conn.setToolTip(elide_text(offline_msg, 200))
            self.health_badge.set_verdict("Offline")
            self.toggle_btn.setText("Engine Offline")
            self.toggle_btn.setEnabled(False)
            return

        self._protection_active = bool(status.get("protection_active", False))
        prot_state = status.get("protection_state", "ON" if self._protection_active else "OFF")
        svc_mode = status.get("service_mode", "DEV")
        self.toggle_btn.setText(f"Protection: {prot_state}")
        self.toggle_btn.setEnabled(self._is_admin)
        self.lbl_conn.setText(f"Engine: Connected ({svc_mode} mode)")
        self.lbl_conn.setToolTip("")
        self.lbl_uptime.setText(f"Uptime: {status.get('uptime_seconds', 0):.1f}s")
        self.lbl_watcher.setText(f"Watcher Mode: {elide_text(status.get('watcher_mode', 'inotify'), 32)} ({svc_mode})")
        self.lbl_zones.setText(f"Watched Directories: {status.get('watched_directories', 0)}")
        self.lbl_queue.setText(
            f"Queue Depth: {status.get('queue_depth', 0)} | Dropped: {status.get('dropped_event_count', 0)}"
        )
        alerts = int(status.get("alert_counts", 0))
        frozen = int(status.get("frozen_pids_count", 0))
        scanned_total = int(status.get("total_scanned_files", 0))
        self.lbl_alerts.setText(f"Behavior Alerts: {alerts}")
        self.lbl_frozen.setText(f"Frozen Processes: {frozen}")
        self.lbl_last_scan.setText(f"Total Scanned Files: {scanned_total}")
        self.lbl_rt_det.setText(elide_text(f"Last Real-Time Detection: {status.get('last_realtime_detection', 'None')}", 70))
        hit_rate = float(status.get("cache_hit_rate", 0.0))
        self.lbl_rules.setText(
            elide_text(f"Rules: {status.get('rules_version', '0.9.0')} | Cache Hit: {hit_rate:.1f}%", 60)
        )

        self.graph.push_sample(scanned_total, alerts)
        rss_mb = int(status.get("memory_rss_bytes", 0)) // (1024 * 1024)
        q_depth = int(status.get("queue_depth", 0))
        drops = int(status.get("dropped_event_count", 0))
        watched = int(status.get("watched_directories", 0))
        self.health_graph.push_sample(rss_mb, q_depth)
        self.watcher_graph.push_sample(watched, drops)
        self.posture_graph.push_sample(scanned_total, alerts + frozen)

        alarm = status.get("log_integrity_state", "OK") == "ALARM"
        cb_tripped = bool(status.get("circuit_breaker_tripped", False))
        rules_missing = status.get("rules_loaded") is False
        banner_msgs = []
        if alarm:
            banner_msgs.append("Audit log integrity alarm active!")
        if prot_state == "OFF":
            banner_msgs.append("Real-time protection is OFF!")
        if cb_tripped:
            banner_msgs.append("Quarantine circuit breaker tripped (notify-only)!")
        if prot_state == "DEGRADED":
            banner_msgs.append("Protection DEGRADED (watch limit or queue drop)!")
        if rules_missing:
            banner_msgs.append("YARA rules not loaded!")
        if banner_msgs:
            self.alarm_banner.setText("ALERT: " + " | ".join(banner_msgs))
            self.alarm_banner.setVisible(True)
        else:
            self.alarm_banner.setVisible(False)
        if alarm or frozen > 0 or prot_state == "OFF":
            self.health_badge.set_verdict("Checkmate")
        elif alerts > 0 or prot_state in ("PAUSED", "DEGRADED") or cb_tripped:
            self.health_badge.set_verdict("Check")
        else:
            self.health_badge.set_verdict("Safe")
