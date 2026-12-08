#!/usr/bin/env python3
"""Android Control Tool (ACT) v3.0.0 — Security Research & PowerUser Edition Entry Point."""

from __future__ import annotations

import sys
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
