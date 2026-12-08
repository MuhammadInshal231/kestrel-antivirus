import os
import time
from gui.qt_compat import Qt, QThread, Signal
from gui.qt_compat import (
    QApplication,
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)
from gui.ipc_client import KestrelIpcClient, elide_text
from gui.widgets.common import CardWidget, VerdictBadge, make_plain_label, verdict_to_chess


class ScanWorkerThread(QThread):
    progress = Signal(dict)
    finished_scan = Signal(object, str)

    def __init__(self, client: KestrelIpcClient, targets):
        super().__init__()
        self.client = client
        self.targets = [targets] if isinstance(targets, str) else list(targets)
        self._cancelled = False
        self._last_emit = 0.0

    def cancel(self):
        self._cancelled = True

    def _on_prog(self, msg: dict):
        now = time.monotonic()
        if now - self._last_emit >= 0.08:
            self._last_emit = now
            self.progress.emit(msg)

    def run(self):
        try:
            import time
            t0 = time.monotonic()
            merged_results = []
            total_scanned = 0
            total_duration = 0.0
            early = False
            for t in self.targets:
                if self._cancelled:
                    early = True
                    break
                if not os.path.exists(t):
                    continue
                res = self.client.scan_stream(
                    t,
                    on_progress=self._on_prog,
                    cancel_flag=lambda: self._cancelled,
                )
                if isinstance(res, dict):
                    merged_results.extend(res.get("results", []))
                    total_scanned += int(res.get("total_scanned", len(res.get("results", []))))
                    total_duration += float(res.get("scan_time_seconds", 0.0))
                    if res.get("finalized_early") or res.get("cancelled"):
                        early = True
                        break
                elif isinstance(res, list):
                    merged_results.extend(res)
                    total_scanned += len(res)
            if total_duration <= 0.0:
                total_duration = max(0.0, time.monotonic() - t0)
            self.finished_scan.emit(
                {
                    "summary": "Scan complete",
                    "total_scanned": total_scanned,
                    "scan_time_seconds": total_duration,
                    "results": merged_results,
                    "finalized_early": early,
                },
                "",
            )
        except Exception as exc:
            self.finished_scan.emit(None, str(exc))


class ScanPage(QWidget):
    def __init__(self, client: KestrelIpcClient, parent=None):
        super().__init__(parent)
        self.client = client
        self._worker = None
        self._results = []
        self._scan_duration_sec = 0.0

        root = QVBoxLayout(self)
        root.setSpacing(12)

        title = make_plain_label("Knight — On-Demand File & System Scanner")
        title.setStyleSheet("font-size: 20px; font-weight: bold;")
        root.addWidget(title)

        # Controls card
        ctrl = CardWidget("Scan Target")
        btn_row = QHBoxLayout()
        self.btn_quick = QPushButton("Quick Scan")
        self.btn_quick.setToolTip("Scan ~/Downloads, ~/Desktop, ~/Documents, and /tmp")
        self.btn_quick.setProperty("class", "btn-primary")
        self.btn_quick.clicked.connect(self._start_quick_scan)

        self.btn_full = QPushButton("Full Scan (/home)")
        self.btn_full.clicked.connect(lambda: self.start_scan("/home"))

        self.path_input = QLineEdit()
        self.path_input.setPlaceholderText("Custom file or folder path...")
        self.btn_browse = QPushButton("Browse")
        self.btn_browse.clicked.connect(self._browse)

        self.btn_custom = QPushButton("Scan Path")
        self.btn_custom.setProperty("class", "btn-primary")
        self.btn_custom.clicked.connect(lambda: self.start_scan(self.path_input.text().strip()))

        self.btn_cancel = QPushButton("End and Finalize")
        self.btn_cancel.setToolTip("Stop scanning and show results for files already scanned")
        self.btn_cancel.setEnabled(False)
        self.btn_cancel.clicked.connect(self._cancel_scan)

        self.btn_quarantine = QPushButton("Quarantine Selected")
        self.btn_quarantine.clicked.connect(self._quarantine_selected)

        for w in [self.btn_quick, self.btn_full]:
            btn_row.addWidget(w)
        btn_row.addWidget(self.path_input, 1)
        for w in [self.btn_browse, self.btn_custom, self.btn_cancel, self.btn_quarantine]:
            btn_row.addWidget(w)
        ctrl.card_layout.addLayout(btn_row)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.lbl_progress = make_plain_label("Idle — ready to scan.", max_len=140)
        ctrl.card_layout.addWidget(self.progress_bar)
        ctrl.card_layout.addWidget(self.lbl_progress)
        root.addWidget(ctrl)

        # Results filter + export bar
        filter_row = QHBoxLayout()
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Search results by path or reason...")
        self.search_input.textChanged.connect(self._render_results)
        self.filter_combo = QComboBox()
        self.filter_combo.addItems([
            "All", "Threats only", "Suspicious", "Unscanned",
            "System verified", "System modified", "Unowned", "User file",
        ])
        self.filter_combo.currentTextChanged.connect(self._render_results)
        self.btn_copy_report = QPushButton("Copy Report")
        self.btn_copy_report.clicked.connect(self._copy_report)
        self.btn_export = QPushButton("Export...")
        self.btn_export.clicked.connect(self._export_results)
        self.btn_open_results = QPushButton("Open results folder")
        self.btn_open_results.clicked.connect(self._open_results_folder)
        filter_row.addWidget(self.search_input, 1)
        filter_row.addWidget(self.filter_combo)
        filter_row.addWidget(self.btn_copy_report)
        filter_row.addWidget(self.btn_export)
        filter_row.addWidget(self.btn_open_results)
        root.addLayout(filter_row)

        # Results table
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["File Path", "Verdict", "Origin", "Score", "Reason / Threat"])
        self.table.setSortingEnabled(True)
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        self.table.setColumnWidth(1, 118)
        self.table.setColumnWidth(2, 130)
        self.table.setColumnWidth(3, 70)
        self.table.horizontalHeader().setSectionResizeMode(4, QHeaderView.ResizeMode.Stretch)
        self.table.cellClicked.connect(self._on_row_clicked)
        root.addWidget(self.table)

        # Expandable "Why" details
        self.why_box = QTextEdit()
        self.why_box.setReadOnly(True)
        self.why_box.setMaximumHeight(100)
        self.why_box.setPlaceholderText("Select a scan row to inspect detection reasons...")
        root.addWidget(self.why_box)

    def _browse(self):
        path = QFileDialog.getExistingDirectory(self, "Select Directory to Scan")
        if path:
            self.path_input.setText(path)

    def _set_scanning_ui(self, active: bool):
        self.btn_quick.setEnabled(not active)
        self.btn_full.setEnabled(not active)
        self.btn_custom.setEnabled(not active)
        self.btn_cancel.setEnabled(active)

    def _start_quick_scan(self):
        targets = [
            os.path.expanduser("~/Downloads"),
            os.path.expanduser("~/Desktop"),
            os.path.expanduser("~/Documents"),
            "/tmp",
        ]
        existing = [t for t in targets if os.path.exists(t)]
        self.start_scan(existing or [os.path.expanduser("~")])

    def start_scan(self, target):
        if self._worker is not None and self._worker.isRunning():
            return
        if not target:
            self.lbl_progress.setText("Please enter a valid target path.")
            return
        label = ", ".join(target) if isinstance(target, list) else target
        self.table.setRowCount(0)
        self._results.clear()
        self.why_box.clear()
        self.progress_bar.setRange(0, 0)
        self.lbl_progress.setText(elide_text(f"Scanning: {label}", 120))
        self._set_scanning_ui(True)

        w = ScanWorkerThread(self.client, target)
        self._worker = w
        w.progress.connect(self._on_progress)
        w.finished_scan.connect(self._on_finished)
        w.finished.connect(lambda: self._clear_worker(w))
        w.start()

    def _clear_worker(self, w):
        if self._worker is w:
            self._worker = None
        w.deleteLater()

    def _cancel_scan(self):
        if self._worker:
            self._worker.cancel()
            self.lbl_progress.setText("Ending and finalizing partial results...")

    def _quarantine_selected(self):
        row = self.table.currentRow()
        if row < 0 or row >= len(self._results):
            QMessageBox.information(self, "Quarantine", "Select a scanned file row first.")
            return
        path = self._results[row].get("path", "")
        if not path:
            return
        try:
            res = self.client.call("quarantine_file", {"path": path})
            qid = res.get("id", "") if isinstance(res, dict) else ""
            QMessageBox.information(self, "Quarantined", f"Moved to encrypted vault (ID: {qid}).")
        except Exception as exc:
            QMessageBox.warning(self, "Quarantine Failed", elide_text(str(exc), 200))

    def _on_progress(self, msg: dict):
        scanned = msg.get("scanned", 0)
        cur = elide_text(msg.get("file") or msg.get("current_file", ""), 80)
        self.lbl_progress.setText(f"Scanned: {scanned} | Current: {cur}")

    def _on_finished(self, result, err: str):
        self.progress_bar.setRange(0, 100)
        self._set_scanning_ui(False)
        if err or result is None:
            self.progress_bar.setValue(0)
            msg = err or "Engine returned no scan result"
            self.lbl_progress.setText(elide_text(f"Scan error: {msg}", 140))
            return

        early = isinstance(result, dict) and bool(result.get("finalized_early") or result.get("cancelled"))
        items = result if isinstance(result, list) else (result.get("results", []) if isinstance(result, dict) else [])
        total_scanned = result.get("total_scanned", len(items)) if isinstance(result, dict) else len(items)
        if total_scanned == 0 and not items:
            self.progress_bar.setValue(0)
            self.lbl_progress.setText("0 files found (nothing scanned).")
            return
        self.progress_bar.setValue(100)
        self._scan_duration_sec = float(result.get("scan_time_seconds", 0.0)) if isinstance(result, dict) else 0.0
        # Prioritize threats first, then cap displayed clean items to keep Qt table responsive
        threats = [it for it in items if verdict_to_chess(it.get("verdict", "Safe")) != "Safe"]
        cleans = [it for it in items if verdict_to_chess(it.get("verdict", "Safe")) == "Safe"]
        display_items = threats + cleans[:500]
        self._all_results = items
        self._results = display_items
        self._render_results()

        prefix = "Scan finalized early" if early else "Scan complete"
        self.lbl_progress.setText(
            f"{prefix}: {total_scanned} file(s) scanned ({len(threats)} threat(s), showing {len(display_items)} row(s))."
        )

    def _render_results(self):
        q = self.search_input.text().strip().lower() if hasattr(self, "search_input") else ""
        flt = self.filter_combo.currentText() if hasattr(self, "filter_combo") else "All"
        self.table.setSortingEnabled(False)
        self.table.setUpdatesEnabled(False)
        self.table.setRowCount(0)
        try:
            for item in self._results:
                verdict = verdict_to_chess(item.get("verdict", "Safe"))
                prov = item.get("provenance", "USER_FILE")
                if flt == "Threats only" and verdict not in ("Checkmate", "Check"):
                    continue
                if flt == "Suspicious" and verdict != "Check":
                    continue
                if flt == "Unscanned" and verdict != "Unscanned":
                    continue
                if flt == "System verified" and prov != "SYSTEM_VERIFIED":
                    continue
                if flt == "System modified" and prov != "SYSTEM_MODIFIED":
                    continue
                if flt == "Unowned" and prov not in ("UNOWNED_IN_SYSTEM_PATH", "SYSTEM_UNVERIFIABLE"):
                    continue
                if flt == "User file" and prov != "USER_FILE":
                    continue
                reason = item.get("details") or item.get("threat") or "Clean"
                blob = f"{item.get('path', '')} {reason} {verdict} {prov}".lower()
                if q and q not in blob:
                    continue
                row = self.table.rowCount()
                self.table.insertRow(row)
                self.table.setItem(row, 0, QTableWidgetItem(elide_text(item.get("path", ""), 100)))
                self.table.setCellWidget(row, 1, VerdictBadge(verdict))
                self.table.setItem(row, 2, QTableWidgetItem(prov))
                raw_score = int(item.get("score", 0))
                score_disp = "100+" if raw_score > 100 else str(raw_score)
                self.table.setItem(row, 3, QTableWidgetItem(score_disp))
                self.table.setItem(row, 4, QTableWidgetItem(elide_text(reason, 100)))
        finally:
            self.table.setUpdatesEnabled(True)
            self.table.setSortingEnabled(True)

    def _copy_report(self):
        txt = self.why_box.toPlainText().strip()
        if not txt:
            return
        cb = QApplication.clipboard()
        if cb:
            cb.setText(txt)

    def _open_results_folder(self):
        from gui.results_export import ensure_results_dir
        from gui.qt_compat import QDesktopServices, QUrl
        try:
            d = ensure_results_dir()
            if not os.path.isdir(d):
                raise FileNotFoundError(f"Results folder does not exist: {d}")
            ok = QDesktopServices.openUrl(QUrl.fromLocalFile(d))
            if not ok:
                QMessageBox.warning(self, "Open Results Folder", f"Could not open folder:\n{d}")
                self.lbl_progress.setText(elide_text(f"Could not open results folder: {d}", 120))
        except Exception as exc:
            QMessageBox.warning(self, "Open Results Folder", f"Failed to open results folder:\n{exc}")
            self.lbl_progress.setText(elide_text(f"Open results folder failed: {exc}", 120))

    def _export_results(self):
        from gui.results_export import write_scan_export
        try:
            target = self.path_input.text().strip() or "scan"
            json_path, summary_path = write_scan_export(
                target,
                getattr(self, "_all_results", self._results),
                total_scanned=len(getattr(self, "_all_results", self._results)),
                duration_sec=self._scan_duration_sec,
            )
            self.lbl_progress.setText(f"Exported: {json_path} & {summary_path}")
        except Exception as exc:
            QMessageBox.warning(self, "Export Failed", f"Failed to export results:\n{exc}")
            self.lbl_progress.setText(elide_text(f"Export failed: {exc}", 120))

    def _on_row_clicked(self, row: int, _col: int):
        if 0 <= row < len(self._results):
            item = self._results[row]
            ym_lines = []
            for ym in item.get("yara_matches", []):
                ym_lines.append(
                    f"  - {ym.get('rule', '')} (weight={ym.get('weight', 100)}, "
                    f"confidence={ym.get('confidence', 'high')}, technique={ym.get('attack_technique', '')})"
                )
            ym_txt = ("\nYARA Rules:\n" + "\n".join(ym_lines)) if ym_lines else ""
            self.why_box.setPlainText(
                f"Path: {elide_text(item.get('path', ''), 200)}\n"
                f"Verdict: {verdict_to_chess(item.get('verdict', 'Safe'))}\n"
                f"Origin: {item.get('provenance', 'USER_FILE')}\n"
                f"Score: {item.get('score', 0)}\n"
                f"Details: {elide_text(item.get('details', item.get('threat', '')), 500)}{ym_txt}"
            )
