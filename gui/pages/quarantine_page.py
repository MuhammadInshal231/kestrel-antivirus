from gui.qt_compat import Qt
from gui.qt_compat import (
    QFileDialog,
    QHBoxLayout,
    QHeaderView,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
    QWidget,
)
from gui.ipc_client import KestrelIpcClient, elide_text
from gui.widgets.common import make_plain_label


class QuarantinePage(QWidget):
    def __init__(self, client: KestrelIpcClient, parent=None):
        super().__init__(parent)
        self.client = client
        self._is_admin = False
        self._items = []

        root = QVBoxLayout(self)
        root.setSpacing(12)

        title = make_plain_label("Rook — Encrypted Quarantine Vault")
        title.setStyleSheet("font-size: 20px; font-weight: bold;")
        root.addWidget(title)

        bar = QHBoxLayout()
        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Filter by path, threat, or SHA-256...")
        self.search_input.textChanged.connect(self._render_table)
        bar.addWidget(self.search_input)

        self.btn_refresh = QPushButton("Refresh")
        self.btn_refresh.clicked.connect(self.refresh)
        self.btn_inspect = QPushButton("Inspect")
        self.btn_inspect.clicked.connect(self.inspect_selected)
        self.btn_restore = QPushButton("Restore...")
        self.btn_restore.setProperty("class", "btn-primary")
        self.btn_restore.clicked.connect(self.restore_selected)
        self.btn_delete = QPushButton("Delete (Crypto-Erase)")
        self.btn_delete.clicked.connect(self.delete_selected)

        for b in [self.btn_refresh, self.btn_inspect, self.btn_restore, self.btn_delete]:
            bar.addWidget(b)
        root.addLayout(bar)

        self.lbl_vault_info = make_plain_label("Vault: 0 item(s) | Encryption: KVA2 (Argon2id + AES-256-GCM)", max_len=140)
        root.addWidget(self.lbl_vault_info)

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["Vault ID", "Original Path", "Threat", "SHA-256"])
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeMode.Stretch)
        root.addWidget(self.table)

        self.inspect_view = QPlainTextEdit()
        self.inspect_view.setReadOnly(True)
        self.inspect_view.setMaximumHeight(130)
        self.inspect_view.setPlaceholderText("Select an item and click Inspect to view quarantine metadata...")
        root.addWidget(self.inspect_view)

    def set_admin_state(self, is_admin: bool):
        self._is_admin = is_admin
        self.btn_restore.setEnabled(is_admin)
        self.btn_delete.setEnabled(is_admin)
        tip = "" if is_admin else "Disabled: Admin role required for vault restore/delete"
        self.btn_restore.setToolTip(tip)
        self.btn_delete.setToolTip(tip)

    def refresh(self):
        try:
            res = self.client.call("quarantine_list")
            self._items = res if isinstance(res, list) else []
            self.lbl_vault_info.setText(f"Vault: {len(self._items)} item(s) | Encryption: KVA2 (Argon2id + AES-256-GCM)")
            self._render_table()
            if not self._items:
                self.inspect_view.setPlainText("Vault is empty. Threats quarantined by real-time protection or 'Scan -> Quarantine Selected' appear here.")
        except Exception as exc:
            self.inspect_view.setPlainText(elide_text(f"Vault list unavailable: {exc}", 200))

    def _render_table(self):
        q = self.search_input.text().strip().lower()
        self.table.setRowCount(0)
        for item in self._items:
            blob = f"{item.get('id','')} {item.get('original_path','')} {item.get('threat','')} {item.get('sha256','')}".lower()
            if q and q not in blob:
                continue
            r = self.table.rowCount()
            self.table.insertRow(r)
            self.table.setItem(r, 0, QTableWidgetItem(elide_text(item.get("id", ""), 48)))
            self.table.setItem(r, 1, QTableWidgetItem(elide_text(item.get("original_path", ""), 100)))
            self.table.setItem(r, 2, QTableWidgetItem(elide_text(item.get("threat", ""), 60)))
            self.table.setItem(r, 3, QTableWidgetItem(elide_text(item.get("sha256", ""), 64)))

    def _selected_qid(self) -> str:
        row = self.table.currentRow()
        if row < 0:
            return ""
        it = self.table.item(row, 0)
        return it.text() if it else ""

    def inspect_selected(self):
        qid = self._selected_qid()
        if not qid:
            return
        try:
            rep = self.client.call("quarantine_inspect", {"qid": qid})
            self.inspect_view.setPlainText(elide_text(rep, 2000))
        except Exception as exc:
            self.inspect_view.setPlainText(elide_text(f"Inspect failed: {exc}", 200))

    def restore_selected(self):
        qid = self._selected_qid()
        if not qid:
            return
        dest, _ = QFileDialog.getSaveFileName(self, f"Restore {qid} to Destination (no overwrite)")
        if not dest:
            return
        ans = QMessageBox.question(
            self,
            "Confirm Restore",
            f"Restore quarantined item {qid} to:\n{elide_text(dest, 160)}?",
        )
        if ans != QMessageBox.StandardButton.Yes:
            return
        try:
            self.client.call("quarantine_restore", {"qid": qid, "dest": dest})
            self.inspect_view.setPlainText(f"Restored {qid} -> {elide_text(dest, 160)}")
            self.refresh()
        except Exception as exc:
            QMessageBox.warning(self, "Restore Failed", elide_text(str(exc), 200))

    def delete_selected(self):
        qid = self._selected_qid()
        if not qid:
            return
        ans = QMessageBox.warning(
            self,
            "Confirm Crypto-Erase",
            f"Permanently crypto-erase quarantined item:\n{qid}?",
            QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
        )
        if ans != QMessageBox.StandardButton.Yes:
            return
        try:
            self.client.call("quarantine_delete", {"qid": qid})
            self.inspect_view.setPlainText(f"Crypto-erased {qid}")
            self.refresh()
        except Exception as exc:
            QMessageBox.warning(self, "Delete Failed", elide_text(str(exc), 200))
