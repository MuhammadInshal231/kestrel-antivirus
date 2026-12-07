try:
    from PySide6 import QtCore, QtGui, QtWidgets  # type: ignore
    from PySide6.QtCore import Qt, QSize, QThread, QTimer, QUrl, Signal, qInstallMessageHandler  # type: ignore
    from PySide6.QtGui import QColor, QDesktopServices, QIcon, QPainter, QPainterPath, QPen, QPixmap  # type: ignore
    from PySide6.QtWidgets import (  # type: ignore
        QApplication, QComboBox, QFileDialog, QFrame, QGridLayout, QHBoxLayout,
        QHeaderView, QLabel, QLineEdit, QListWidget, QMainWindow, QMenu,
        QMessageBox, QPlainTextEdit, QProgressBar, QPushButton, QSlider,
        QStackedWidget, QSystemTrayIcon, QTableWidget, QTableWidgetItem,
        QTextEdit, QVBoxLayout, QWidget,
    )
    QT_BINDING = "PySide6"
except ImportError:
    from PyQt6 import QtCore, QtGui, QtWidgets
    from PyQt6.QtCore import Qt, QSize, QThread, QTimer, QUrl, pyqtSignal as Signal, qInstallMessageHandler
    from PyQt6.QtGui import QColor, QDesktopServices, QIcon, QPainter, QPainterPath, QPen, QPixmap
    from PyQt6.QtWidgets import (
        QApplication, QComboBox, QFileDialog, QFrame, QGridLayout, QHBoxLayout,
        QHeaderView, QLabel, QLineEdit, QListWidget, QMainWindow, QMenu,
        QMessageBox, QPlainTextEdit, QProgressBar, QPushButton, QSlider,
        QStackedWidget, QSystemTrayIcon, QTableWidget, QTableWidgetItem,
        QTextEdit, QVBoxLayout, QWidget,
    )
    QT_BINDING = "PyQt6"
