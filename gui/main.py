import os
import sys

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from gui.qt_compat import QSize, QThread, QTimer, Qt, Signal, qInstallMessageHandler
from gui.qt_compat import QColor, QIcon, QPainter, QPixmap
from gui.qt_compat import (
    QApplication,
    QFrame,
    QHBoxLayout,
    QLabel,
    QMainWindow,
    QMenu,
    QMessageBox,
    QPushButton,
    QStackedWidget,
    QSystemTrayIcon,
    QVBoxLayout,
    QWidget,
)

from gui.ipc_client import KestrelIpcClient, elide_text
from gui.pages.dashboard_page import DashboardPage
from gui.pages.scan_page import ScanPage
from gui.pages.quarantine_page import QuarantinePage
from gui.pages.behavior_page import BehaviorPage
from gui.pages.protection_page import ProtectionPage
from gui.pages.logs_page import LogsPage
from gui.pages.settings_page import SettingsPage


class StatusPollThread(QThread):
    status_ready = Signal(dict, str)

    def __init__(self, client: KestrelIpcClient):
        super().__init__()
        self.client = client

    def run(self):
        try:
            st = self.client.call("status") or {}
            self.status_ready.emit(st, "")
        except Exception as exc:
            self.status_ready.emit({}, str(exc))


def make_tray_icon(color_hex: str) -> QIcon:
    pm = QPixmap(24, 24)
    pm.fill(Qt.GlobalColor.transparent)
    p = QPainter(pm)
    p.setBrush(QColor(color_hex))
    p.setPen(QColor("#0D1117"))
    p.drawEllipse(2, 2, 20, 20)
    p.end()
    return QIcon(pm)


class KestrelMainWindow(QMainWindow):
    def __init__(self, client: KestrelIpcClient = None):
        super().__init__()
        self.client = client or KestrelIpcClient()
        self.setWindowTitle("Kestrel Endpoint Antivirus")
        self.resize(1120, 720)

        self._poll_thread = None
        self._nav_buttons = []

        central = QWidget()
        self.setCentralWidget(central)
        outer = QHBoxLayout(central)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        # Sidebar
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sb_layout = QVBoxLayout(sidebar)
        sb_layout.setContentsMargins(10, 10, 10, 10)
        sb_layout.setSpacing(6)

        hdr = QFrame()
        hdr.setObjectName("sidebarHeader")
        hdr_outer = QHBoxLayout(hdr)
        hdr_outer.setContentsMargins(10, 10, 10, 10)
        hdr_outer.setSpacing(10)

        logo_path = os.path.join(os.path.dirname(__file__), "assets", "logo.png")
        if os.path.exists(logo_path):
            logo_lbl = QLabel()
            pm = QPixmap(logo_path).scaled(40, 40, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation)
            logo_lbl.setPixmap(pm)
            logo_lbl.setFixedSize(40, 40)
            hdr_outer.addWidget(logo_lbl)

        hdr_l = QVBoxLayout()
        hdr_l.setSpacing(2)
        lbl_title = QLabel("KESTREL")
        lbl_title.setObjectName("appLogoTitle")
        lbl_title.setTextFormat(Qt.TextFormat.PlainText)
        self.lbl_role = QLabel("Role: Connecting...")
        self.lbl_role.setTextFormat(Qt.TextFormat.PlainText)
        self.lbl_role.setStyleSheet("color: #8B949E; font-size: 11px;")
        hdr_l.addWidget(lbl_title)
        hdr_l.addWidget(self.lbl_role)
        self.btn_reconnect = QPushButton("Reconnect Engine")
        self.btn_reconnect.setStyleSheet(
            "QPushButton { background-color: #1F2937; color: #E5E7EB; border: 1px solid #374151; "
            "border-radius: 4px; padding: 3px 8px; font-size: 11px; }"
            "QPushButton:hover { background-color: #374151; border-color: #58A6FF; }"
        )
        self.btn_reconnect.clicked.connect(self._reconnect_engine)
        hdr_l.addWidget(self.btn_reconnect)
        hdr_outer.addLayout(hdr_l)
        sb_layout.addWidget(hdr)

        # Pages
        self.stack = QStackedWidget()
        self.stack.setObjectName("mainArea")

        self.dashboard_page = DashboardPage()
        self.scan_page = ScanPage(self.client)
        self.quarantine_page = QuarantinePage(self.client)
        self.behavior_page = BehaviorPage(self.client)
        self.protection_page = ProtectionPage(self.client)
        self.logs_page = LogsPage(self.client)
        self.settings_page = SettingsPage()

        pages = [
            ("Dashboard", "king.svg", self.dashboard_page),
            ("Scan", "knight.svg", self.scan_page),
            ("Quarantine", "rook.svg", self.quarantine_page),
            ("Behavior", "queen.svg", self.behavior_page),
            ("Protection", "bishop.svg", self.protection_page),
            ("Logs", "pawn.svg", self.logs_page),
            ("Settings", "king.svg", self.settings_page),
        ]

        assets_dir = os.path.join(os.path.dirname(__file__), "assets")
        for idx, (label, icon_file, widget) in enumerate(pages):
            self.stack.addWidget(widget)
            btn = QPushButton(f"  {label}")
            btn.setProperty("class", "nav-btn")
            btn.setCheckable(True)
            icon_path = os.path.join(assets_dir, icon_file)
            if os.path.exists(icon_path):
                btn.setIcon(QIcon(icon_path))
                btn.setIconSize(QSize(20, 20))
            btn.clicked.connect(lambda _=False, i=idx: self.switch_page(i))
            sb_layout.addWidget(btn)
            self._nav_buttons.append(btn)

        sb_layout.addStretch()
        outer.addWidget(sidebar)
        outer.addWidget(self.stack, 1)

        # Signals
        self.dashboard_page.toggle_protection_requested.connect(self._toggle_protection)

        # Tray & Window icon
        logo_path = os.path.join(os.path.dirname(__file__), "assets", "logo.png")
        if os.path.exists(logo_path):
            app_icon = QIcon(logo_path)
            self.setWindowIcon(app_icon)
            self.tray = QSystemTrayIcon(app_icon, self)
        else:
            self.tray = QSystemTrayIcon(make_tray_icon("#22C55E"), self)
        tray_menu = QMenu()
        tray_menu.addAction("Show Kestrel", self.show)
        tray_menu.addAction("Quit", QApplication.quit)
        self.tray.setContextMenu(tray_menu)
        if QSystemTrayIcon.isSystemTrayAvailable():
            self.tray.show()

        self.apply_theme("Dark")
        self.switch_page(0)

        # Auto-reconnect / status polling timer (non-blocking)
        self.poll_timer = QTimer(self)
        self.poll_timer.timeout.connect(self.poll_status)
        self.poll_timer.start(3000)
        self.poll_status()

    def apply_theme(self, _mode: str = "Dark"):
        qss_path = os.path.join(os.path.dirname(__file__), "theme_dark.qss")
        if os.path.exists(qss_path):
            with open(qss_path, "r", encoding="utf-8") as f:
                self.setStyleSheet(f.read())

    def switch_page(self, index: int):
        self.stack.setCurrentIndex(index)
        for i, btn in enumerate(self._nav_buttons):
            btn.setChecked(i == index)
        if index == 2:
            self.quarantine_page.refresh()
        elif index == 3:
            self.behavior_page.refresh()
        elif index == 4:
            self.protection_page.refresh()
        elif index == 5:
            self.logs_page.refresh()

    def poll_status(self):
        if self._poll_thread is not None and self._poll_thread.isRunning():
            return
        t = StatusPollThread(self.client)
        self._poll_thread = t
        t.status_ready.connect(self._on_status)
        t.finished.connect(lambda: self._clear_poll_thread(t))
        t.start()

    def _clear_poll_thread(self, t):
        if self._poll_thread is t:
            self._poll_thread = None
        t.deleteLater()

    def _reconnect_engine(self):
        import subprocess
        import time
        self.lbl_role.setText("Status: Reconnecting...")
        try:
            if self.client.call("ping") == "pong":
                self.poll_status()
                return
        except Exception:
            pass
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        engine_bin = os.path.join(root, "engine", "kestrel-engine")
        if os.path.isfile(engine_bin):
            subprocess.Popen(
                [engine_bin],
                cwd=root,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            for _ in range(20):
                time.sleep(0.15)
                try:
                    if self.client.call("ping") == "pong":
                        break
                except Exception:
                    pass
        self.poll_status()

    def _on_status(self, status: dict, err: str):
        if err:
            self.lbl_role.setText("Status: Engine Offline")
            self.lbl_role.setToolTip(elide_text(err, 200))
            self._apply_admin_role(False)
            self.dashboard_page.update_status({}, offline_msg=err)
            self.tray.setIcon(make_tray_icon("#F59E0B"))
            return

        is_admin = bool(status.get("client_is_admin", False))
        self.lbl_role.setText("Role: Admin" if is_admin else "Role: Viewer (read-only)")
        self.lbl_role.setToolTip(f"Connected to {self.client.sock_path}")
        self._apply_admin_role(is_admin)
        self.dashboard_page.update_status(status)
        self.protection_page.update_status(status)

        prot_state = status.get("protection_state", "ON" if status.get("protection_active") else "OFF")
        if status.get("log_integrity_state") == "ALARM" or int(status.get("frozen_pids_count", 0)) > 0 or prot_state == "OFF":
            self.tray.setIcon(make_tray_icon("#EF4444"))
        elif prot_state in ("PAUSED", "DEGRADED") or bool(status.get("circuit_breaker_tripped", False)):
            self.tray.setIcon(make_tray_icon("#F59E0B"))
        else:
            self.tray.setIcon(make_tray_icon("#22C55E"))

    def notify_rate_limited(self, title: str, message: str):
        import time
        now = time.monotonic()
        last = getattr(self, "_last_notif_ts", 0.0)
        pending = getattr(self, "_pending_notifs", 0)
        if now - last < 10.0:
            self._pending_notifs = pending + 1
            return
        self._last_notif_ts = now
        if pending > 0:
            message = f"{pending + 1} threats/events detected ({message})"
            self._pending_notifs = 0
        if self.tray.isSystemTrayAvailable():
            self.tray.showMessage(title, message)

    def _apply_admin_role(self, is_admin: bool):
        self.dashboard_page.set_admin_state(is_admin)
        self.quarantine_page.set_admin_state(is_admin)
        self.behavior_page.set_admin_state(is_admin)
        self.protection_page.set_admin_state(is_admin)
        self.logs_page.set_admin_state(is_admin)

    def _toggle_protection(self, enable: bool):
        try:
            self.client.call("config_set", {"key": "protection_active", "value": "true" if enable else "false"})
            self.poll_status()
        except Exception:
            pass


def _install_exception_hooks():
    import logging
    import traceback
    log_path = os.path.join(os.path.expanduser("~"), ".local", "share", "kestrel", "gui_errors.log")
    try:
        os.makedirs(os.path.dirname(log_path), mode=0o700, exist_ok=True)
    except OSError:
        log_path = "/tmp/kestrel_gui_errors.log"
    logging.basicConfig(filename=log_path, level=logging.ERROR, format="%(asctime)s %(levelname)s %(message)s")

    def _excepthook(exc_type, exc_value, exc_tb):
        tb_str = "".join(traceback.format_exception(exc_type, exc_value, exc_tb))
        logging.error("Uncaught exception:\n%s", tb_str)
        sys.stderr.write(tb_str)
        if QApplication.instance() is not None:
            try:
                QMessageBox.critical(None, "Kestrel GUI Error", f"An unexpected error occurred:\n{exc_value}\n\nLogged to: {log_path}")
            except Exception:
                pass

    def _qt_msg_handler(msg_type, context, message):
        logging.error("Qt message (%s): %s", msg_type, message)

    sys.excepthook = _excepthook
    try:
        qInstallMessageHandler(_qt_msg_handler)
    except Exception:
        pass


def main():
    _install_exception_hooks()
    app = QApplication(sys.argv)
    app.setApplicationName("Kestrel Antivirus")
    app.setDesktopFileName("kestrel")
    logo_path = os.path.join(os.path.dirname(__file__), "assets", "logo.png")
    if os.path.exists(logo_path):
        app.setWindowIcon(QIcon(logo_path))
    win = KestrelMainWindow()
    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
