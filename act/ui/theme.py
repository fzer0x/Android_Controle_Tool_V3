"""Modern 2026 PyQt6 QSS Theme Engine (Zero external theme dependencies)."""

from __future__ import annotations

from pathlib import Path

_CHECK_SVG = (Path(__file__).resolve().parent / "assets" / "check.svg").as_posix()

THEMES: dict[str, dict[str, str]] = {
    "Obsidian Dark": {
        "bg": "#111318",
        "surface": "#181b22",
        "surface_alt": "#1f242e",
        "surface_hover": "#272d3a",
        "border": "#2b3240",
        "text": "#e6edf3",
        "text_muted": "#8b949e",
        "accent": "#3b82f6",
        "accent_hover": "#60a5fa",
        "accent_pressed": "#2563eb",
        "success": "#22c55e",
        "warning": "#f59e0b",
        "danger": "#ef4444",
        "sidebar_bg": "#0d0f14",
        "terminal_bg": "#0a0c10",
        "terminal_text": "#c9d1d9",
    },
    "Midnight Cyber": {
        "bg": "#0b1020",
        "surface": "#121a30",
        "surface_alt": "#182340",
        "surface_hover": "#213054",
        "border": "#24355a",
        "text": "#e2e8f0",
        "text_muted": "#94a3b8",
        "accent": "#06b6d4",
        "accent_hover": "#22d3ee",
        "accent_pressed": "#0891b2",
        "success": "#10b981",
        "warning": "#f59e0b",
        "danger": "#f43f5e",
        "sidebar_bg": "#070b16",
        "terminal_bg": "#050811",
        "terminal_text": "#a5f3fc",
    },
    "OLED Pitch Black": {
        "bg": "#000000",
        "surface": "#0c0c0e",
        "surface_alt": "#141418",
        "surface_hover": "#1e1e24",
        "border": "#26262e",
        "text": "#f4f4f5",
        "text_muted": "#a1a1aa",
        "accent": "#a855f7",
        "accent_hover": "#c084fc",
        "accent_pressed": "#9333ea",
        "success": "#22c55e",
        "warning": "#eab308",
        "danger": "#ef4444",
        "sidebar_bg": "#050507",
        "terminal_bg": "#000000",
        "terminal_text": "#e4e4e7",
    },
    "Clean Light": {
        "bg": "#f4f6f9",
        "surface": "#ffffff",
        "surface_alt": "#eef1f6",
        "surface_hover": "#e2e8f0",
        "border": "#d0d7de",
        "text": "#1f2328",
        "text_muted": "#57606a",
        "accent": "#2563eb",
        "accent_hover": "#3b82f6",
        "accent_pressed": "#1d4ed8",
        "success": "#16a34a",
        "warning": "#d97706",
        "danger": "#dc2626",
        "sidebar_bg": "#eaeef4",
        "terminal_bg": "#1e1e2e",
        "terminal_text": "#cdd6f4",
    },
}


def get_theme_palette(name: str) -> dict[str, str]:
    return THEMES.get(name, THEMES["Obsidian Dark"])


def build_stylesheet(name: str = "Obsidian Dark") -> str:
    p = get_theme_palette(name)
    return f"""
    QWidget {{
        background-color: {p['bg']};
        color: {p['text']};
        font-family: "Inter", "Segoe UI", "Ubuntu", "Cantarell", sans-serif;
        font-size: 10pt;
    }}
    QMainWindow, QDialog {{
        background-color: {p['bg']};
    }}
    QFrame#Sidebar {{
        background-color: {p['sidebar_bg']};
        border-right: 1px solid {p['border']};
    }}
    QFrame#TopBar {{
        background-color: {p['surface']};
        border-bottom: 1px solid {p['border']};
    }}
    QFrame#Card {{
        background-color: {p['surface']};
        border: 1px solid {p['border']};
        border-radius: 10px;
    }}
    QLabel {{
        background: transparent;
    }}
    QLabel#MutedLabel {{
        color: {p['text_muted']};
        font-size: 9pt;
    }}
    QLabel#SectionTitle {{
        font-size: 13pt;
        font-weight: 700;
        color: {p['text']};
    }}
    QLabel#SidebarCategory {{
        color: {p['text_muted']};
        font-size: 8pt;
        font-weight: 700;
        letter-spacing: 1px;
        padding: 10px 12px 4px 12px;
    }}
    QPushButton {{
        background-color: {p['surface_alt']};
        color: {p['text']};
        border: 1px solid {p['border']};
        border-radius: 6px;
        padding: 6px 14px;
        font-weight: 600;
    }}
    QPushButton:hover {{
        background-color: {p['surface_hover']};
        border-color: {p['accent']};
    }}
    QPushButton:pressed {{
        background-color: {p['accent_pressed']};
        color: #ffffff;
    }}
    QPushButton:disabled {{
        background-color: {p['surface']};
        color: {p['text_muted']};
        border-color: {p['border']};
    }}
    QPushButton#PrimaryButton {{
        background-color: {p['accent']};
        color: #ffffff;
        border: 1px solid {p['accent']};
    }}
    QPushButton#PrimaryButton:hover {{
        background-color: {p['accent_hover']};
    }}
    QPushButton#DangerButton {{
        background-color: transparent;
        color: {p['danger']};
        border: 1px solid {p['danger']};
    }}
    QPushButton#DangerButton:hover {{
        background-color: {p['danger']};
        color: #ffffff;
    }}
    QPushButton#SuccessButton {{
        background-color: {p['success']};
        color: #ffffff;
        border: 1px solid {p['success']};
    }}
    QPushButton#NavButton {{
        background-color: transparent;
        color: {p['text_muted']};
        border: none;
        border-radius: 6px;
        padding: 8px 12px;
        text-align: left;
        font-weight: 500;
    }}
    QPushButton#NavButton:hover {{
        background-color: {p['surface_hover']};
        color: {p['text']};
    }}
    QPushButton#NavButton[active="true"] {{
        background-color: {p['accent']};
        color: #ffffff;
        font-weight: 700;
    }}
    QGroupBox {{
        background-color: {p['surface']};
        border: 1px solid {p['border']};
        border-radius: 8px;
        margin-top: 14px;
        padding: 12px 10px 10px 10px;
        font-weight: 600;
    }}
    QGroupBox::title {{
        subcontrol-origin: margin;
        subcontrol-position: top left;
        left: 12px;
        padding: 0 6px;
        background-color: {p['surface']};
        color: {p['accent']};
    }}
    QLineEdit, QTextEdit, QPlainTextEdit, QSpinBox, QDoubleSpinBox, QComboBox {{
        background-color: {p['surface_alt']};
        color: {p['text']};
        border: 1px solid {p['border']};
        border-radius: 6px;
        padding: 5px 8px;
        selection-background-color: {p['accent']};
        selection-color: #ffffff;
    }}
    QLineEdit:focus, QTextEdit:focus, QPlainTextEdit:focus, QSpinBox:focus, QComboBox:focus {{
        border: 1px solid {p['accent']};
    }}
    QPlainTextEdit#Terminal, QTextEdit#Terminal {{
        background-color: {p['terminal_bg']};
        color: {p['terminal_text']};
        font-family: "JetBrains Mono", "Fira Code", "Cascadia Code", "Consolas", monospace;
        font-size: 9.5pt;
        border: 1px solid {p['border']};
        border-radius: 6px;
    }}
    QComboBox QAbstractItemView {{
        background-color: {p['surface']};
        color: {p['text']};
        border: 1px solid {p['border']};
        selection-background-color: {p['accent']};
        selection-color: #ffffff;
    }}
    QTabWidget::pane {{
        border: 1px solid {p['border']};
        border-radius: 8px;
        background-color: {p['surface']};
    }}
    QTabBar::tab {{
        background-color: {p['surface_alt']};
        color: {p['text_muted']};
        border: 1px solid {p['border']};
        border-bottom: none;
        padding: 7px 14px;
        border-top-left-radius: 6px;
        border-top-right-radius: 6px;
        margin-right: 3px;
        font-weight: 600;
    }}
    QTabBar::tab:selected {{
        background-color: {p['accent']};
        color: #ffffff;
        border-color: {p['accent']};
    }}
    QTabBar::tab:hover:!selected {{
        background-color: {p['surface_hover']};
        color: {p['text']};
    }}
    QTreeWidget, QListWidget, QTableWidget {{
        background-color: {p['surface']};
        alternate-background-color: {p['surface_alt']};
        color: {p['text']};
        border: 1px solid {p['border']};
        border-radius: 6px;
        gridline-color: {p['border']};
    }}
    QTreeWidget::item, QListWidget::item, QTableWidget::item {{
        padding: 4px;
    }}
    QTreeWidget::item:selected, QListWidget::item:selected, QTableWidget::item:selected {{
        background-color: {p['accent']};
        color: #ffffff;
    }}
    QHeaderView::section {{
        background-color: {p['surface_alt']};
        color: {p['text']};
        padding: 6px 8px;
        border: none;
        border-right: 1px solid {p['border']};
        border-bottom: 1px solid {p['border']};
        font-weight: 700;
    }}
    QProgressBar {{
        border: 1px solid {p['border']};
        border-radius: 6px;
        background-color: {p['surface_alt']};
        text-align: center;
        color: {p['text']};
        height: 18px;
    }}
    QProgressBar::chunk {{
        background-color: {p['accent']};
        border-radius: 5px;
    }}
    QScrollBar:vertical {{
        border: none;
        background: {p['bg']};
        width: 9px;
        margin: 0px;
    }}
    QScrollBar:horizontal {{
        border: none;
        background: {p['bg']};
        height: 9px;
        margin: 0px;
    }}
    QScrollBar::handle {{
        background: {p['border']};
        border-radius: 4px;
        min-height: 24px;
        min-width: 24px;
    }}
    QScrollBar::handle:hover {{
        background: {p['text_muted']};
    }}
    QScrollBar::add-line, QScrollBar::sub-line {{
        height: 0px;
        width: 0px;
    }}
    QMenuBar {{
        background-color: {p['sidebar_bg']};
        border-bottom: 1px solid {p['border']};
    }}
    QMenuBar::item:selected {{
        background-color: {p['surface_hover']};
    }}
    QMenu {{
        background-color: {p['surface']};
        border: 1px solid {p['border']};
        border-radius: 6px;
        padding: 4px;
    }}
    QMenu::item {{
        padding: 6px 20px;
        border-radius: 4px;
    }}
    QMenu::item:selected {{
        background-color: {p['accent']};
        color: #ffffff;
    }}
    QStatusBar {{
        background-color: {p['sidebar_bg']};
        border-top: 1px solid {p['border']};
        color: {p['text_muted']};
    }}
    QSplitter::handle {{
        background-color: {p['border']};
    }}
    QCheckBox {{
        spacing: 8px;
        color: {p['text']};
    }}
    QCheckBox::indicator {{
        width: 17px;
        height: 17px;
        border-radius: 4px;
        border: 2px solid {p['text_muted']};
        background-color: {p['surface_alt']};
    }}
    QCheckBox::indicator:hover {{
        border-color: {p['accent_hover']};
    }}
    QCheckBox::indicator:checked {{
        background-color: {p['accent']};
        border: 2px solid {p['accent']};
        image: url("{_CHECK_SVG}");
    }}
    QCheckBox::indicator:checked:hover {{
        background-color: {p['accent_hover']};
        border-color: {p['accent_hover']};
    }}
    QCheckBox::indicator:disabled {{
        background-color: {p['surface']};
        border-color: {p['border']};
    }}
    QToolTip {{
        background-color: {p['surface_alt']};
        color: {p['text']};
        border: 1px solid {p['accent']};
        border-radius: 4px;
        padding: 4px 8px;
    }}
    """
