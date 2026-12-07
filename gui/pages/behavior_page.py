from gui.qt_compat import Qt
from gui.qt_compat import (
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)
from gui.ipc_client import KestrelIpcClient, elide_text
from gui.widgets.common import CardWidget, VerdictBadge, make_plain_label


class BehaviorPage(QWidget):
    def __init__(self, client: KestrelIpcClient, parent=None):
        super().__init__(parent)
        self.client = client
        self._is_admin = False

        root = QVBoxLayout(self)
        root.setSpacing(12)

        title = make_plain_label("Queen — Behavior Monitoring & Ransomware Defense")
        title.setStyleSheet("font-size: 20px; font-weight: bold;")
        root.addWidget(title)

        # Mode + Canary bar
        ctrl = CardWidget("Mode & Canary Controls")
        row = QHBoxLayout()
        self.mode_combo = QComboBox()
        self.mode_combo.addItems(["Interactive", "Paranoid"])
        self.btn_mode = QPushButton("Apply Mode")
        self.btn_mode.setProperty("class", "btn-primary")
        self.btn_mode.clicked.connect(self.apply_mode)

        self.btn_canary_deploy = QPushButton("Deploy Canary...")
        self.btn_canary_deploy.clicked.connect(self.deploy_canary)
        self.btn_canary_remove = QPushButton("Remove Canary...")
        self.btn_canary_remove.clicked.connect(self.remove_canary)
        self.btn_refresh = QPushButton("Refresh Alerts")
        self.btn_refresh.clicked.connect(self.refresh)

        for w in [self.mode_combo, self.btn_mode, self.btn_canary_deploy, self.btn_canary_remove, self.btn_refresh]:
            row.addWidget(w)
        ctrl.card_layout.addLayout(row)
        self.mode_info = make_plain_label(
            "Interactive: freezes suspicious bursts; Paranoid: also enables opt-in vault copy and bounded memory dumps.",
            max_len=140,
        )
        ctrl.card_layout.addWidget(self.mode_info)
        self.lbl_telemetry = make_plain_label("Behavior Telemetry: Connecting...", max_len=160)
        ctrl.card_layout.addWidget(self.lbl_telemetry)
        root.addWidget(ctrl)

        # Alerts table
        self.table = QTableWidget(0, 5)
        self.table.setHorizontalHeaderLabels(["Category", "Verdict", "Score", "PID / Exe", "Action"])
        self.table.setColumnWidth(1, 118)
        self.table.horizontalHeader().setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        root.addWidget(self.table)

        # Frozen process actions
        proc_row = QHBoxLayout()
        self.btn_resume = QPushButton("Resume Selected PID")
        self.btn_resume.clicked.connect(lambda: self.act_on_selected("resume"))
        self.btn_kill = QPushButton("Kill Selected PID")
        self.btn_kill.clicked.connect(lambda: self.act_on_selected("kill"))
        proc_row.addWidget(self.btn_resume)
        proc_row.addWidget(self.btn_kill)
        proc_row.addStretch()
        root.addLayout(proc_row)

        self.evidence_view = QPlainTextEdit()
        self.evidence_view.setReadOnly(True)
        self.evidence_view.setMaximumHeight(100)
        self.evidence_view.setPlaceholderText("Live behavior stream & alert evidence...")
        root.addWidget(self.evidence_view)

    def set_admin_state(self, is_admin: bool):
        self._is_admin = is_admin
        for b in [self.btn_mode, self.btn_canary_deploy, self.btn_canary_remove, self.btn_resume, self.btn_kill]:
            b.setEnabled(is_admin)
            if not is_admin:
                b.setToolTip("Disabled: Admin role required")
            else:
                b.setToolTip("")

    def refresh(self):
        try:
            st = self.client.call("behavior_status") or {}
            self.lbl_telemetry.setText(
                f"State: {st.get('state', 'ACTIVE')} | Mode: {st.get('mode', 'Interactive')} | "
                f"Persistence Zones: {st.get('monitored_persistence_zones', 0)} | "
                f"Canaries: {st.get('active_canaries', 0)} | "
                f"Frozen PIDs: {st.get('frozen_pids_count', 0)} | "
                f"Alerts: {st.get('total_behavior_alerts', 0)}"
            )
            alerts = self.client.call("behavior_alerts")
            self.table.setRowCount(0)
            for a in (alerts or []):
                r = self.table.rowCount()
                self.table.insertRow(r)
                self.table.setItem(r, 0, QTableWidgetItem(elide_text(a.get("category", ""), 40)))
                self.table.setCellWidget(r, 1, VerdictBadge(a.get("verdict", "Check")))
                self.table.setItem(r, 2, QTableWidgetItem(str(a.get("score", 0))))
                self.table.setItem(r, 3, QTableWidgetItem(f"{a.get('pid', 0)} : {elide_text(a.get('exe', ''), 80)}"))
                self.table.setItem(r, 4, QTableWidgetItem(elide_text(a.get("action", ""), 30)))
            if not alerts:
                self.evidence_view.setPlainText("Behavior monitoring active. No ransomware bursts or persistence tampering detected yet.")
        except Exception as exc:
            self.evidence_view.setPlainText(elide_text(f"Behavior alerts unavailable: {exc}", 200))

    def apply_mode(self):
        mode = self.mode_combo.currentText()
        try:
            self.client.call("behavior_mode_set", {"mode": mode})
            self.evidence_view.setPlainText(f"Behavior mode updated to {mode}.")
        except Exception as exc:
            QMessageBox.warning(self, "Mode Change Failed", elide_text(str(exc), 200))

    def deploy_canary(self):
        d = QFileDialog.getExistingDirectory(self, "Select Directory for Canary Decoy Files")
        if not d:
            return
        try:
            res = self.client.call("canary_deploy", {"directory": d})
            self.evidence_view.setPlainText(f"Deployed {res.get('deployed_count', 0)} canary files in {elide_text(d, 100)}")
        except Exception as exc:
            QMessageBox.warning(self, "Canary Deploy Failed", elide_text(str(exc), 200))

    def remove_canary(self):
        d = QFileDialog.getExistingDirectory(self, "Select Directory to Remove Canary Files")
        if not d:
            return
        try:
            self.client.call("canary_remove", {"directory": d})
            self.evidence_view.setPlainText(f"Removed canary files from {elide_text(d, 100)}")
        except Exception as exc:
            QMessageBox.warning(self, "Canary Remove Failed", elide_text(str(exc), 200))

    def act_on_selected(self, action: str):
        row = self.table.currentRow()
        if row < 0:
            return
        pid_txt = self.table.item(row, 3).text().split(":")[0].strip()
        if not pid_txt.isdigit():
            return
        pid = int(pid_txt)
        if action == "kill":
            ans = QMessageBox.warning(self, "Confirm Kill", f"Kill frozen PID {pid}?", QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No)
            if ans != QMessageBox.StandardButton.Yes:
                return
        try:
            res = self.client.call("behavior_process_action", {"pid": pid, "action": action})
            self.evidence_view.setPlainText(f"Action {action} on PID {pid}: {res}")
            self.refresh()
        except Exception as exc:
            QMessageBox.warning(self, "Process Action Failed", elide_text(str(exc), 200))
