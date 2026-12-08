"""Centralized rotating logging and global exception handling."""

from __future__ import annotations

import logging
import os
import sys
import traceback
from logging.handlers import RotatingFileHandler
from PyQt6.QtCore import QStandardPaths
from PyQt6.QtWidgets import QApplication, QMessageBox

_LOG_FILE_PATH: str = ""


def get_log_file_path() -> str:
    return _LOG_FILE_PATH


def clear_log_file() -> bool:
    """Safely truncate the active application log file."""
    if not _LOG_FILE_PATH:
        return False
    root_logger = logging.getLogger()
    for handler in root_logger.handlers:
        if isinstance(handler, RotatingFileHandler) and os.path.abspath(
            handler.baseFilename
        ) == os.path.abspath(_LOG_FILE_PATH):
            handler.acquire()
            try:
                if handler.stream is not None:
                    handler.stream.flush()
                    handler.stream.close()
                    handler.stream = None
                with open(_LOG_FILE_PATH, "w", encoding="utf-8"):
                    pass
                handler.stream = handler._open()
            finally:
                handler.release()
            return True
    if os.path.isfile(_LOG_FILE_PATH):
        with open(_LOG_FILE_PATH, "w", encoding="utf-8"):
            pass
        return True
    return False


def setup_logging(level: int = logging.INFO) -> str:
    """Configure rotating file + console logging."""
    global _LOG_FILE_PATH
    log_dir = QStandardPaths.writableLocation(
        QStandardPaths.StandardLocation.AppDataLocation
    )
    if not log_dir:
        log_dir = os.path.join(os.path.expanduser("~"), ".android_control_tool")
    os.makedirs(log_dir, exist_ok=True)
    log_file = os.path.join(log_dir, "android_control_tool.log")
    _LOG_FILE_PATH = log_file

    root_logger = logging.getLogger()
    root_logger.setLevel(level)
    root_logger.handlers.clear()

    fmt = logging.Formatter(
        "%(asctime)s | %(levelname)-8s | %(name)s:%(lineno)d | %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
    )

    file_handler = RotatingFileHandler(
        log_file, maxBytes=5 * 1024 * 1024, backupCount=3, encoding="utf-8"
    )
    file_handler.setFormatter(fmt)
    root_logger.addHandler(file_handler)

    if sys.stdout is not None:
        console_handler = logging.StreamHandler(sys.stdout)
        console_handler.setFormatter(fmt)
        root_logger.addHandler(console_handler)

    logging.info("Android Control Tool logging initialized -> %s", log_file)
    return log_file


def global_exception_hook(exctype, value, tb) -> None:
    """Log unhandled exceptions without silently losing stack traces."""
    if issubclass(exctype, KeyboardInterrupt):
        sys.__excepthook__(exctype, value, tb)
        return

    error_msg = "".join(traceback.format_exception(exctype, value, tb))
    logging.critical("Unhandled exception:\n%s", error_msg)

    app = QApplication.instance()
    if app is not None:
        box = QMessageBox()
        box.setIcon(QMessageBox.Icon.Critical)
        box.setWindowTitle("Unhandled Error — Android Control Tool")
        box.setText(f"An unexpected error occurred:\n{exctype.__name__}: {value}")
        box.setDetailedText(error_msg)
        box.exec()
