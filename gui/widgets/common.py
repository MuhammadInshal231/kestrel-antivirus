from gui.qt_compat import Qt
from gui.qt_compat import QFrame, QLabel, QVBoxLayout
from gui.ipc_client import elide_text


def make_plain_label(text: str = "", css_class: str = "", max_len: int = 120) -> QLabel:
    """Create a QLabel that strictly enforces Qt.TextFormat.PlainText and elides untrusted strings."""
    lbl = QLabel()
    lbl.setTextFormat(Qt.TextFormat.PlainText)
    lbl.setText(elide_text(text, max_len=max_len))
    if css_class:
        lbl.setProperty("class", css_class)
    return lbl


def verdict_to_chess(raw_verdict: str) -> str:
    v = (raw_verdict or "").strip().lower()
    if v == "offline":
        return "Offline"
    if v.startswith("skipped"):
        return "Skipped"
    if v.startswith("low_risk") or v == "low risk":
        return "Low risk"
    if v in ("unscanned", "incomplete"):
        return "Unscanned"
    if v in ("malicious", "checkmate", "critical"):
        return "Checkmate"
    if v in ("suspicious", "check", "warning"):
        return "Check"
    return "Safe"


class VerdictBadge(QLabel):
    def __init__(self, verdict: str = "Safe", parent=None):
        super().__init__(parent)
        self.setTextFormat(Qt.TextFormat.PlainText)
        self.setMinimumWidth(92)
        self.setAlignment(Qt.AlignmentFlag.AlignCenter)
        self.set_verdict(verdict)

    def set_verdict(self, verdict: str):
        chess = verdict_to_chess(verdict)
        self.setText(chess)
        if chess in ("Offline", "Unscanned", "Skipped", "Low risk"):
            self.setProperty("class", "status-offline")
        elif chess == "Checkmate":
            self.setProperty("class", "status-checkmate")
        elif chess == "Check":
            self.setProperty("class", "status-check")
        else:
            self.setProperty("class", "status-safe")
        self.style().unpolish(self)
        self.style().polish(self)


class CardWidget(QFrame):
    def __init__(self, title: str = "", parent=None):
        super().__init__(parent)
        self.setProperty("class", "card")
        self.card_layout = QVBoxLayout(self)
        self.card_layout.setSpacing(10)
        if title:
            hdr = make_plain_label(title, max_len=80)
            hdr.setStyleSheet("font-size: 15px; font-weight: bold;")
            self.card_layout.addWidget(hdr)
