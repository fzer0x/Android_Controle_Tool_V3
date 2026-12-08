"""Reusable PowerUser UI widgets: MetricCard, OutputConsole, CommandPalette, CopyableMessageBox."""

from __future__ import annotations

from typing import Callable, Optional

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtGui import QFont, QKeySequence
from PyQt6.QtWidgets import (
    QApplication,
    QDialog,
    QFileDialog,
    QFrame,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QTextEdit,
    QVBoxLayout,
    QWidget,
)


class CopyableMessageBox(QMessageBox):
    """QMessageBox with selectable/copyable text."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        for child in self.findChildren(QTextEdit):
            child.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)

    @staticmethod
    def info(parent, title: str, text: str) -> int:
        msg = CopyableMessageBox(parent)
        msg.setIcon(QMessageBox.Icon.Information)
        msg.setWindowTitle(title)
        msg.setText(text)
        return msg.exec()

    @staticmethod
    def warn(parent, title: str, text: str) -> int:
        msg = CopyableMessageBox(parent)
        msg.setIcon(QMessageBox.Icon.Warning)
        msg.setWindowTitle(title)
        msg.setText(text)
        return msg.exec()

    @staticmethod
    def error(parent, title: str, text: str) -> int:
        msg = CopyableMessageBox(parent)
        msg.setIcon(QMessageBox.Icon.Critical)
        msg.setWindowTitle(title)
        msg.setText(text)
        return msg.exec()


class MetricCard(QFrame):
    """Compact KPI telemetry card with title, big value, and subtitle."""

    def __init__(self, title: str, value: str = "—", subtitle: str = "", accent: str = "#3b82f6", parent=None) -> None:
        super().__init__(parent)
        self.setObjectName("Card")
        self.setMinimumWidth(155)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 12, 14, 12)
        layout.setSpacing(4)

        self.title_lbl = QLabel(title.upper())
        self.title_lbl.setObjectName("MutedLabel")
        self.title_lbl.setStyleSheet("font-size: 8pt; font-weight: 700; letter-spacing: 0.8px;")

        self.value_lbl = QLabel(value)
        self.value_lbl.setStyleSheet(f"font-size: 18pt; font-weight: 800; color: {accent};")

        self.sub_lbl = QLabel(subtitle)
        self.sub_lbl.setObjectName("MutedLabel")
        self.sub_lbl.setWordWrap(True)

        layout.addWidget(self.title_lbl)
        layout.addWidget(self.value_lbl)
        layout.addWidget(self.sub_lbl)

    def set_metric(self, value: str, subtitle: str = "", accent: Optional[str] = None) -> None:
        self.value_lbl.setText(value)
        if subtitle is not None:
            self.sub_lbl.setText(subtitle)
        if accent:
            self.value_lbl.setStyleSheet(f"font-size: 18pt; font-weight: 800; color: {accent};")


class OutputConsole(QWidget):
    """Monospace terminal output widget with toolbar (Clear, Copy, Export)."""

    def __init__(self, title: str = "Output", max_blocks: int = 5000, parent=None) -> None:
        super().__init__(parent)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(4)

        bar = QHBoxLayout()
        lbl = QLabel(title)
        lbl.setStyleSheet("font-weight: 700;")
        bar.addWidget(lbl)
        bar.addStretch()

        self.copy_btn = QPushButton("Copy")
        self.copy_btn.setFixedHeight(26)
        self.copy_btn.clicked.connect(self._copy_all)

        self.save_btn = QPushButton("Export")
        self.save_btn.setFixedHeight(26)
        self.save_btn.clicked.connect(self._save_to_file)

        self.clear_btn = QPushButton("Clear")
        self.clear_btn.setFixedHeight(26)
        self.clear_btn.clicked.connect(self.clear)

        bar.addWidget(self.copy_btn)
        bar.addWidget(self.save_btn)
        bar.addWidget(self.clear_btn)
        layout.addLayout(bar)

        self.text = QPlainTextEdit()
        self.text.setObjectName("Terminal")
        self.text.setReadOnly(True)
        self.text.setMaximumBlockCount(max_blocks)
        layout.addWidget(self.text)

    def append_line(self, line: str) -> None:
        self.text.appendPlainText(line)
        sb = self.text.verticalScrollBar()
        sb.setValue(sb.maximum())

    def set_text(self, content: str) -> None:
        self.text.setPlainText(content)

    def clear(self) -> None:
        self.text.clear()

    def _copy_all(self) -> None:
        QApplication.clipboard().setText(self.text.toPlainText())

    def _save_to_file(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export Output", "act_output.txt", "Text Files (*.txt);;Log Files (*.log)")
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self.text.toPlainText())


class CommandPaletteDialog(QDialog):
    """VS Code / Raycast-style Ctrl+K Command Palette for instant navigation & actions."""

    def __init__(self, commands: list[tuple[str, str, Callable[[], None]]], parent=None) -> None:
        super().__init__(parent)
        self.setWindowTitle("Command Palette")
        self.setWindowFlags(Qt.WindowType.Popup | Qt.WindowType.FramelessWindowHint)
        self.resize(560, 380)
        self._commands = commands
        self._filtered = list(commands)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 12, 12, 12)
        layout.setSpacing(8)

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("Type a tab or power-user action (e.g. 'scrcpy', 'frida', 'reboot', 'logcat')...")
        self.search_input.setFixedHeight(36)
        self.search_input.textChanged.connect(self._filter)
        self.search_input.returnPressed.connect(self._execute_selected)

        self.list_widget = QListWidget()
        self.list_widget.itemActivated.connect(self._execute_selected)

        layout.addWidget(self.search_input)
        layout.addWidget(self.list_widget)

        self._populate(self._commands)
        self.search_input.setFocus()

    def _populate(self, items: list[tuple[str, str, Callable[[], None]]]) -> None:
        self.list_widget.clear()
        self._filtered = items
        for category, label, _cb in items:
            it = QListWidgetItem(f"[{category}]  {label}")
            self.list_widget.addItem(it)
        if self.list_widget.count() > 0:
            self.list_widget.setCurrentRow(0)

    def _filter(self, query: str) -> None:
        q = query.strip().lower()
        if not q:
            self._populate(self._commands)
            return
        tokens = q.split()
        matches = [
            c for c in self._commands
            if all(t in f"{c[0]} {c[1]}".lower() for t in tokens)
        ]
        self._populate(matches)

    def _execute_selected(self) -> None:
        row = self.list_widget.currentRow()
        if 0 <= row < len(self._filtered):
            cb = self._filtered[row][2]
            self.accept()
            cb()

    def keyPressEvent(self, event) -> None:
        if event.key() == Qt.Key.Key_Down:
            r = min(self.list_widget.currentRow() + 1, self.list_widget.count() - 1)
            self.list_widget.setCurrentRow(r)
            return
        if event.key() == Qt.Key.Key_Up:
            r = max(self.list_widget.currentRow() - 1, 0)
            self.list_widget.setCurrentRow(r)
            return
        if event.key() == Qt.Key.Key_Escape:
            self.reject()
            return
        super().keyPressEvent(event)
