import json
from gui.qt_compat import (
    QFileDialog,
    QHBoxLayout,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)
from gui.ipc_client import KestrelIpcClient, elide_text
from gui.widgets.common import CardWidget, VerdictBadge, make_plain_label


class LogsPage(QWidget):
    def __init__(self, client: KestrelIpcClient, parent=None):
        super().__init__(parent)
        self.client = client
        self._is_admin = False

        root = QVBoxLayout(self)
        root.setSpacing(12)

        title = make_plain_label("Pawn — Tamper-Evident Audit Logs & Integrity")
        title.setStyleSheet("font-size: 20px; font-weight: bold;")
        root.addWidget(title)

        card = CardWidget("Audit Chain Status")
        row = QHBoxLayout()
        self.chain_badge = VerdictBadge("Safe")
        self.lbl_chain = make_plain_label("Chain State: Unknown")
        self.btn_refresh = QPushButton("Verify & Refresh")
        self.btn_refresh.clicked.connect(self.refresh)
        self.btn_ack = QPushButton("Acknowledge Integrity Alarm")
        self.btn_ack.setProperty("class", "btn-primary")
        self.btn_ack.clicked.connect(self.ack_alarm)
        self.btn_export = QPushButton("Export JSON")
        self.btn_export.clicked.connect(self.export_logs)

        for w in [self.chain_badge, self.lbl_chain, self.btn_refresh, self.btn_ack, self.btn_export]:
            row.addWidget(w)
        card.card_layout.addLayout(row)
        root.addWidget(card)

        self.log_view = QPlainTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setPlaceholderText("Audit events and behavior history appear here...")
        root.addWidget(self.log_view)

    def set_admin_state(self, is_admin: bool):
        self._is_admin = is_admin
        self.btn_ack.setEnabled(is_admin)
        self.btn_ack.setToolTip("" if is_admin else "Disabled: Admin role required to acknowledge integrity alarm")

    def refresh(self):
        try:
            st = self.client.call("status") or {}
            state = st.get("log_integrity_state", "OK")
            self.lbl_chain.setText(f"Chain State: {state}")
            self.chain_badge.set_verdict("Checkmate" if state == "ALARM" else "Safe")

            alerts = self.client.call("behavior_alerts") or []
            lines = [json.dumps(a) for a in alerts]
            self.log_view.setPlainText("\n".join(lines) if lines else "No behavior/audit alerts recorded.")
        except Exception as exc:
            self.lbl_chain.setText(elide_text(f"Offline: {exc}", 100))
            self.chain_badge.set_verdict("Offline")

    def ack_alarm(self):
        ans = QMessageBox.question(self, "Acknowledge Alarm", "Clear the audit log integrity alarm and record ACK?")
        if ans != QMessageBox.StandardButton.Yes:
            return
        try:
            self.client.call("log_integrity_ack")
            self.refresh()
        except Exception as exc:
            QMessageBox.warning(self, "Acknowledge Failed", elide_text(str(exc), 200))

    def export_logs(self):
        path, _ = QFileDialog.getSaveFileName(self, "Export Audit Log Summary", "kestrel_logs.json", "JSON (*.json)")
        if not path:
            return
        with open(path, "w", encoding="utf-8") as f:
            f.write(self.log_view.toPlainText())
