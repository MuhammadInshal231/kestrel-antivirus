import csv
import json
import os
from gui.qt_compat import Qt
from gui.qt_compat import (
    QApplication,
    QComboBox,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QListWidget,
    QPushButton,
    QSlider,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)
from gui.ipc_client import KestrelIpcClient, elide_text
from gui.widgets.common import CardWidget, VerdictBadge, make_plain_label


class ProtectionPage(QWidget):
    def __init__(self, client: KestrelIpcClient, parent=None):
        super().__init__(parent)
        self.client = client
        self._is_admin = False
        self._feed_paused = False
        self._live_events: list[dict] = []

        root = QVBoxLayout(self)
        root.setSpacing(10)

        title = make_plain_label("Bishop — Live Protection & Policy")
        title.setStyleSheet("font-size: 20px; font-weight: bold;")
        root.addWidget(title)

        # Live Monitor Status + Pause Controls
        stat_card = CardWidget("Real-Time Protection Status")
        s_top = QHBoxLayout()
        self.lbl_state = make_plain_label("State: ON | Mode: DEV | Uptime: 0s", max_len=120)
        self.lbl_coverage = make_plain_label("Watch coverage: 0 of 0 folders", max_len=80)
        self.btn_pause_5 = QPushButton("Pause 5m")
        self.btn_pause_15 = QPushButton("Pause 15m")
        self.btn_pause_60 = QPushButton("Pause 60m")
        self.btn_resume = QPushButton("Resume")
        self.btn_reset_cb = QPushButton("Reset Circuit Breaker")
        self.btn_pause_5.clicked.connect(lambda: self._pause(5))
        self.btn_pause_15.clicked.connect(lambda: self._pause(15))
        self.btn_pause_60.clicked.connect(lambda: self._pause(60))
        self.btn_resume.clicked.connect(lambda: self._config_set("protection_active", "true"))
        self.btn_reset_cb.clicked.connect(self._reset_circuit_breaker)
        s_top.addWidget(self.lbl_state, 1)
        s_top.addWidget(self.lbl_coverage)
        for b in [self.btn_pause_5, self.btn_pause_15, self.btn_pause_60, self.btn_resume, self.btn_reset_cb]:
            s_top.addWidget(b)
        stat_card.card_layout.addLayout(s_top)

        self.lbl_counters = make_plain_label(
            "Events/min: 0.0 | Queue: 0 | Dropped: 0 | Cache hit: 0.0% | Avg: 0.0 ms | Workers: 0/2 | Throttled: no | RSS: 0 MB",
            max_len=180,
        )
        stat_card.card_layout.addWidget(self.lbl_counters)
        root.addWidget(stat_card)

        # Live Events Table
        live_card = CardWidget("Live Events Feed")
        f_row = QHBoxLayout()
        self.live_search = QLineEdit()
        self.live_search.setPlaceholderText("Filter live events by path or reason...")
        self.live_search.textChanged.connect(self._render_live_events)
        self.live_filter = QComboBox()
        self.live_filter.addItems(["All", "Threats", "Suspicious", "Unscanned", "Behavior"])
        self.live_filter.currentTextChanged.connect(self._render_live_events)
        self.btn_pause_feed = QPushButton("Pause Feed")
        self.btn_pause_feed.setCheckable(True)
        self.btn_pause_feed.toggled.connect(self._toggle_feed_pause)
        self.btn_refresh_live = QPushButton("Refresh")
        self.btn_refresh_live.clicked.connect(self.refresh)
        self.btn_copy_live = QPushButton("Copy")
        self.btn_copy_live.clicked.connect(self._copy_live)
        self.btn_export_live = QPushButton("Export")
        self.btn_export_live.clicked.connect(self._export_live)
        f_row.addWidget(self.live_search, 1)
        for w in [self.live_filter, self.btn_pause_feed, self.btn_refresh_live, self.btn_copy_live, self.btn_export_live]:
            f_row.addWidget(w)
        live_card.card_layout.addLayout(f_row)

        self.live_table = QTableWidget(0, 7)
        self.live_table.setHorizontalHeaderLabels(["Time", "Event", "Path", "Verdict", "Score", "Action", "Latency (ms)"])
        self.live_table.horizontalHeader().setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        self.live_table.setColumnWidth(0, 72)
        self.live_table.setColumnWidth(1, 95)
        self.live_table.setColumnWidth(3, 100)
        self.live_table.setColumnWidth(4, 55)
        self.live_table.setColumnWidth(5, 95)
        self.live_table.setColumnWidth(6, 85)
        live_card.card_layout.addWidget(self.live_table)
        root.addWidget(live_card)

        # Response Mode, Workers & Sensitivity
        sens_card = CardWidget("Response Policy & Sensitivity")
        s_row = QHBoxLayout()
        s_row.addWidget(make_plain_label("Response Mode:"))
        self.resp_combo = QComboBox()
        self.resp_combo.addItems(["Automatic", "Notify only", "Ask me"])
        self.btn_apply_resp = QPushButton("Apply Policy")
        self.btn_apply_resp.clicked.connect(lambda: self._config_set("response_mode", self.resp_combo.currentText()))
        s_row.addWidget(self.resp_combo)
        s_row.addWidget(self.btn_apply_resp)

        s_row.addWidget(make_plain_label("Workers:"))
        self.workers_combo = QComboBox()
        self.workers_combo.addItems(["1", "2", "4", "6"])
        self.workers_combo.setCurrentText("2")
        self.btn_apply_workers = QPushButton("Apply Workers")
        self.btn_apply_workers.clicked.connect(lambda: self._config_set("worker_count", self.workers_combo.currentText()))
        s_row.addWidget(self.workers_combo)
        s_row.addWidget(self.btn_apply_workers)

        self.slider = QSlider(Qt.Orientation.Horizontal)
        self.slider.setRange(25, 100)
        self.slider.setValue(75)
        self.lbl_sens = make_plain_label("Checkmate: 75")
        self.slider.valueChanged.connect(lambda v: self.lbl_sens.setText(f"Checkmate: {v}"))
        self.btn_save_sens = QPushButton("Apply Sensitivity")
        self.btn_save_sens.setProperty("class", "btn-primary")
        self.btn_save_sens.clicked.connect(self.apply_sensitivity)
        s_row.addWidget(self.lbl_sens)
        s_row.addWidget(self.slider)
        s_row.addWidget(self.btn_save_sens)
        sens_card.card_layout.addLayout(s_row)
        root.addWidget(sens_card)

        # Watch zones & Exclusions & Allowlist
        zone_card = CardWidget("Watch Zones, Exclusions & Allowlist")
        z_row = QHBoxLayout()
        self.zone_input = QLineEdit()
        self.zone_input.setPlaceholderText("Directory path to watch/exempt or SHA-256 hash to allowlist...")
        self.btn_add_zone = QPushButton("Add Watch Zone")
        self.btn_add_zone.clicked.connect(lambda: self._config_set("add_watch_zone", self.zone_input.text().strip()))
        self.btn_add_excl = QPushButton("Add Exclusion")
        self.btn_add_excl.clicked.connect(lambda: self._config_set("add_exclusion", self.zone_input.text().strip()))
        self.btn_add_allow = QPushButton("Allowlist SHA-256")
        self.btn_add_allow.clicked.connect(lambda: self._config_set("allowlist_add", self.zone_input.text().strip()))
        for w in [self.zone_input, self.btn_add_zone, self.btn_add_excl, self.btn_add_allow]:
            z_row.addWidget(w)
        zone_card.card_layout.addLayout(z_row)

        self.list_widget = QListWidget()
        self.list_widget.setMaximumHeight(90)
        zone_card.card_layout.addWidget(self.list_widget)
        self.lbl_status = make_plain_label("Ready.", max_len=140)
        zone_card.card_layout.addWidget(self.lbl_status)
        root.addWidget(zone_card)

    def update_status(self, st: dict):
        if not isinstance(st, dict) or not st:
            return
        state = st.get("protection_state", "ON" if st.get("protection_active") else "OFF")
        mode = st.get("service_mode", "DEV")
        up = float(st.get("uptime_seconds", 0.0))
        self.lbl_state.setText(f"State: {state} | Mode: {mode} | Uptime: {up:.0f}s")
        ww = int(st.get("watch_coverage_watched", st.get("watched_directories", 0)))
        wt = int(st.get("watch_coverage_total", 0))
        self.lbl_coverage.setText(f"Watch coverage: {ww} of {wt} folders")
        rss_mb = int(st.get("memory_rss_bytes", 0)) / (1024 * 1024)
        self.lbl_counters.setText(
            f"Events/min: {float(st.get('events_per_minute', 0)):.1f} | "
            f"Queue: {int(st.get('queue_depth', 0))} | "
            f"Dropped: {int(st.get('dropped_event_count', 0))} | "
            f"Cache hit: {float(st.get('cache_hit_rate', 0)):.1f}% | "
            f"Avg: {float(st.get('avg_scan_ms', 0)):.1f} ms | "
            f"Workers: {int(st.get('active_workers', 0))}/{int(st.get('worker_count', 2))} | "
            f"Throttled: {'yes' if st.get('throttled') else 'no'} | "
            f"RSS: {rss_mb:.1f} MB"
        )

    def _toggle_feed_pause(self, checked: bool):
        self._feed_paused = checked
        self.btn_pause_feed.setText("Resume Feed" if checked else "Pause Feed")

    def ingest_events(self, events: list[dict]):
        if self._feed_paused or not isinstance(events, list):
            return
        self._live_events = events[:5000]
        self._render_live_events()

    def _render_live_events(self):
        q = self.live_search.text().strip().lower()
        flt = self.live_filter.currentText()
        self.live_table.setUpdatesEnabled(False)
        self.live_table.setRowCount(0)
        try:
            for ev in self._live_events[:500]:
                v = str(ev.get("verdict", "CLEAN"))
                et = str(ev.get("event_type", ""))
                if flt == "Threats" and "MALICIOUS" not in v and "Checkmate" not in v:
                    continue
                if flt == "Suspicious" and "SUSPICIOUS" not in v and "Check" not in v:
                    continue
                if flt == "Unscanned" and "UNSCANNED" not in v:
                    continue
                if flt == "Behavior" and "behavior" not in et.lower():
                    continue
                blob = f"{ev.get('path', '')} {ev.get('details', '')} {v} {et}".lower()
                if q and q not in blob:
                    continue
                r = self.live_table.rowCount()
                self.live_table.insertRow(r)
                self.live_table.setItem(r, 0, QTableWidgetItem(str(ev.get("time", ""))))
                self.live_table.setItem(r, 1, QTableWidgetItem(et))
                self.live_table.setItem(r, 2, QTableWidgetItem(elide_text(str(ev.get("path", "")), 90)))
                self.live_table.setCellWidget(r, 3, VerdictBadge(v))
                self.live_table.setItem(r, 4, QTableWidgetItem(str(ev.get("score", 0))))
                self.live_table.setItem(r, 5, QTableWidgetItem(str(ev.get("action", ""))))
                self.live_table.setItem(r, 6, QTableWidgetItem(f"{float(ev.get('latency_ms', 0)):.1f}"))
        finally:
            self.live_table.setUpdatesEnabled(True)

    def _copy_live(self):
        cb = QApplication.clipboard()
        if cb:
            cb.setText(json.dumps(self._live_events[:100], indent=2))

    def _export_live(self):
        try:
            from gui.results_export import write_scan_export
            jp, sp = write_scan_export("live-events", self._live_events, total_scanned=len(self._live_events))
            self.lbl_status.setText(f"Exported live events: {jp}")
        except Exception as exc:
            self.lbl_status.setText(elide_text(f"Export error: {exc}", 140))

    def _pause(self, mins: int):
        try:
            self.client.call("pause_protection", {"minutes": mins})
            self.lbl_status.setText(f"Protection paused for {mins} min.")
        except Exception as exc:
            self.lbl_status.setText(elide_text(f"Pause error: {exc}", 140))

    def _reset_circuit_breaker(self):
        try:
            self.client.call("reset_circuit_breaker", {})
            self.lbl_status.setText("Circuit breaker reset.")
        except Exception as exc:
            self.lbl_status.setText(elide_text(f"Reset error: {exc}", 140))

    def refresh(self):
        try:
            cfg = self.client.call("config_get") or {}
            self.list_widget.clear()
            for z in cfg.get("watch_zones", []):
                self.list_widget.addItem(f"[Watch Zone] {elide_text(z, 100)}")
            for e in cfg.get("exclusions", []):
                self.list_widget.addItem(f"[Exclusion] {elide_text(e, 100)}")
            for h in cfg.get("allowlist", []):
                self.list_widget.addItem(f"[Allowlist SHA-256] {elide_text(h, 80)}")
            sens = int(cfg.get("sensitivity_threshold", 75))
            self.slider.setValue(sens)
            evs = self.client.call("live_events") or []
            if isinstance(evs, list):
                self.ingest_events(evs)
            self.lbl_status.setText(f"Loaded {self.list_widget.count()} active policy rule(s).")
        except Exception as exc:
            self.lbl_status.setText(elide_text(f"Policy load unavailable: {exc}", 140))

    def set_admin_state(self, is_admin: bool):
        self._is_admin = is_admin
        for b in [
            self.btn_save_sens, self.btn_add_zone, self.btn_add_excl, self.btn_add_allow,
            self.btn_pause_5, self.btn_pause_15, self.btn_pause_60, self.btn_resume,
            self.btn_reset_cb, self.btn_apply_resp, self.btn_apply_workers,
        ]:
            b.setEnabled(is_admin)
            b.setToolTip("" if is_admin else "Disabled: Admin role required")

    def apply_sensitivity(self):
        self._config_set("sensitivity_threshold", str(self.slider.value()))

    def _config_set(self, key: str, value: str):
        if not value:
            self.lbl_status.setText("Enter a value first.")
            return
        try:
            self.client.call("config_set", {"key": key, "value": value})
            self.list_widget.addItem(f"{key}: {elide_text(value, 100)}")
            self.lbl_status.setText(f"Updated {key} successfully.")
        except Exception as exc:
            self.lbl_status.setText(elide_text(f"config_set error: {exc}", 140))
