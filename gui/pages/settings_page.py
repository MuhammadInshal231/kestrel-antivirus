from gui.qt_compat import Signal
from gui.qt_compat import (
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QVBoxLayout,
    QWidget,
)
from gui.results_export import get_results_dir, set_results_dir
from gui.widgets.common import CardWidget, make_plain_label


class SettingsPage(QWidget):
    def __init__(self, parent=None):
        super().__init__(parent)
        root = QVBoxLayout(self)
        root.setSpacing(12)

        title = make_plain_label("Settings & About Kestrel")
        title.setStyleSheet("font-size: 20px; font-weight: bold;")
        root.addWidget(title)

        ui_card = CardWidget("Notifications & Results")
        row = QHBoxLayout()
        row.addWidget(make_plain_label("Theme: Dark (Default)"))
        row.addWidget(make_plain_label("Desktop Notifications:"))
        self.notif_combo = QComboBox()
        self.notif_combo.addItems(["Check and Checkmate", "Checkmate Only", "Muted"])
        row.addWidget(self.notif_combo)
        row.addStretch()
        ui_card.card_layout.addLayout(row)

        res_row = QHBoxLayout()
        res_row.addWidget(make_plain_label("Results Folder:"))
        self.results_dir_input = QLineEdit(get_results_dir())
        self.results_dir_input.editingFinished.connect(self._save_results_dir)
        btn_browse_res = QPushButton("Browse...")
        btn_browse_res.clicked.connect(self._browse_results_dir)
        res_row.addWidget(self.results_dir_input, 1)
        res_row.addWidget(btn_browse_res)
        ui_card.card_layout.addLayout(res_row)

        root.addWidget(ui_card)

        about_card = CardWidget("Version & Diagnostics")
        about_text = QPlainTextEdit()
        about_text.setReadOnly(True)
        about_text.setPlainText(
            "Kestrel Linux Endpoint Antivirus v0.9.0\n"
            "Architecture: C++17 privilege-separated engine + unprivileged Qt6 GUI\n"
            "Fuzzy Hashing: Kestrel fuzzy hash (ssdeep-inspired / TLSH-inspired)\n"
            "IPC: Unix domain socket JSON-RPC 2.0 + NDJSON\n"
            "Updates: Offline Ed25519-signed bundles via 'kestrel update import'\n"
            "Run 'kestrel doctor' in terminal for full system diagnostics."
        )
        about_card.card_layout.addWidget(about_text)
        root.addWidget(about_card)
        root.addStretch()

    def _save_results_dir(self):
        d = self.results_dir_input.text().strip()
        if not d:
            return
        try:
            set_results_dir(d)
        except Exception as exc:
            QMessageBox.warning(self, "Settings", f"Could not save results folder setting:\n{exc}")

    def _browse_results_dir(self):
        d = QFileDialog.getExistingDirectory(self, "Select Kestrel Results Folder", self.results_dir_input.text())
        if d:
            self.results_dir_input.setText(d)
            self._save_results_dir()
