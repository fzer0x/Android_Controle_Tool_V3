#!/usr/bin/env python3
"""Android Control Tool (ACT) v3.0.0 — Application Entry Point."""

from __future__ import annotations

import os
import sys

if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
    _qt_plugins = os.path.join(sys._MEIPASS, "PyQt6", "Qt6", "plugins")
    if os.path.isdir(_qt_plugins):
        os.environ["QT_PLUGIN_PATH"] = _qt_plugins
        _qt_platforms = os.path.join(_qt_plugins, "platforms")
        if os.path.isdir(_qt_platforms):
            os.environ["QT_QPA_PLATFORM_PLUGIN_PATH"] = _qt_platforms

from PyQt6.QtWidgets import QApplication

from act.core.logging_setup import global_exception_hook, setup_logging
from act.ui.main_window import MainWindow


def main() -> int:
    app = QApplication(sys.argv)
    app.setApplicationName("Android Control Tool")
    app.setOrganizationName("AndroidToolMaster")

    setup_logging()
    sys.excepthook = global_exception_hook

    window = MainWindow()
    window.show()
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
