"""Device Properties (getprop) Explorer & Live Android Settings (system/secure/global) Editor."""

from __future__ import annotations

import json
import re

from PyQt6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QPushButton,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from act.core.async_runner import run_async, shell_quote
from act.core.device_manager import DeviceManager


class PropertiesTab(QWidget):
    """Searchable getprop Explorer + Live Android Settings (system/secure/global) Editor."""

    def __init__(self, device_manager: DeviceManager, parent=None) -> None:
        super().__init__(parent)
        self.dm = device_manager
        self._props: list[tuple[str, str]] = []
        self._settings_rows: list[tuple[str, str]] = []
        self._init_ui()
        self.dm.current_device_changed.connect(self._on_device_changed)

    def _on_device_changed(self, _dev_id: str) -> None:
        self._props.clear()
        self._settings_rows.clear()
        self.prop_tree.clear()
        self.set_tree.clear()

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(10)

        title = QLabel("System Properties & Android Settings Editor")
        title.setObjectName("SectionTitle")
        layout.addWidget(title)

        tabs = QTabWidget()
        tabs.addTab(self._build_getprop_tab(), "System Properties (getprop)")
        tabs.addTab(self._build_settings_tab(), "Live Settings (system / secure / global)")
        layout.addWidget(tabs, 1)

    def _build_getprop_tab(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)
        bar = QHBoxLayout()
        self.prop_search = QLineEdit()
        self.prop_search.setPlaceholderText("Search properties (e.g. ro.build, persist.sys, vendor)...")
        self.prop_search.textChanged.connect(self._filter_props)
        ref = QPushButton("Refresh")
        ref.setObjectName("PrimaryButton")
        ref.clicked.connect(self.refresh_properties)
        exp = QPushButton("Export JSON")
        exp.clicked.connect(self._export_props)
        bar.addWidget(self.prop_search, 1)
        bar.addWidget(ref)
        bar.addWidget(exp)
        l.addLayout(bar)

        self.prop_tree = QTreeWidget()
        self.prop_tree.setHeaderLabels(["Property Key", "Value"])
        self.prop_tree.setAlternatingRowColors(True)
        self.prop_tree.setSortingEnabled(True)
        l.addWidget(self.prop_tree, 1)
        return w

    def _build_settings_tab(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)
        bar = QHBoxLayout()
        self.ns_combo = QComboBox()
        self.ns_combo.addItems(["global", "secure", "system"])
        self.ns_combo.currentTextChanged.connect(lambda _: self.refresh_android_settings())
        self.set_search = QLineEdit()
        self.set_search.setPlaceholderText("Search Android settings (double-click any row to edit live)...")
        self.set_search.textChanged.connect(self._filter_settings)
        ref = QPushButton("Refresh")
        ref.setObjectName("PrimaryButton")
        ref.clicked.connect(self.refresh_android_settings)
        add_btn = QPushButton("Put Key=Value")
        add_btn.clicked.connect(self._add_setting)

        bar.addWidget(QLabel("Namespace:"))
        bar.addWidget(self.ns_combo)
        bar.addWidget(self.set_search, 1)
        bar.addWidget(ref)
        bar.addWidget(add_btn)
        l.addLayout(bar)

        self.set_tree = QTreeWidget()
        self.set_tree.setHeaderLabels(["Setting Key", "Current Value"])
        self.set_tree.setAlternatingRowColors(True)
        self.set_tree.setSortingEnabled(True)
        self.set_tree.itemDoubleClicked.connect(self._edit_setting_item)
        l.addWidget(self.set_tree, 1)
        return w

    def refresh_properties(self) -> None:
        if not self.dm.current_device:
            return
        run_async(self.dm.execute_shell, "getprop", on_finished=self._on_props)

    def _on_props(self, res: tuple[int, str]) -> None:
        rc, out = res
        if rc != 0:
            return
        rows = []
        for line in out.splitlines():
            m = re.match(r"^\[([^\]]+)\]:\s*\[(.*)\]$", line.strip())
            if m:
                rows.append((m.group(1), m.group(2)))
        self._props = rows
        self._filter_props(self.prop_search.text())

    def _filter_props(self, query: str) -> None:
        q = query.strip().lower()
        self.prop_tree.clear()
        for k, v in self._props:
            if q and q not in k.lower() and q not in v.lower():
                continue
            self.prop_tree.addTopLevelItem(QTreeWidgetItem([k, v]))
        self.prop_tree.resizeColumnToContents(0)

    def _export_props(self) -> None:
        path, _ = QFileDialog.getSaveFileName(self, "Export Properties", "device_props.json", "JSON (*.json)")
        if path:
            with open(path, "w", encoding="utf-8") as f:
                json.dump(dict(self._props), f, indent=2)

    def refresh_android_settings(self) -> None:
        if not self.dm.current_device:
            return
        ns = self.ns_combo.currentText()
        run_async(self.dm.execute_shell, f"settings list {ns}", on_finished=self._on_settings)

    def _on_settings(self, res: tuple[int, str]) -> None:
        rc, out = res
        if rc != 0:
            return
        rows = []
        for line in out.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                rows.append((k.strip(), v.strip()))
        self._settings_rows = rows
        self._filter_settings(self.set_search.text())

    def _filter_settings(self, query: str) -> None:
        q = query.strip().lower()
        self.set_tree.clear()
        for k, v in self._settings_rows:
            if q and q not in k.lower() and q not in v.lower():
                continue
            self.set_tree.addTopLevelItem(QTreeWidgetItem([k, v]))
        self.set_tree.resizeColumnToContents(0)

    def _edit_setting_item(self, item: QTreeWidgetItem) -> None:
        ns = self.ns_combo.currentText()
        key, cur = item.text(0), item.text(1)
        val, ok = QInputDialog.getText(self, f"Edit {ns}/{key}", f"New value for '{key}':", text=cur)
        if ok:
            run_async(
                self.dm.execute_shell,
                f"settings put {shell_quote(ns)} {shell_quote(key)} {shell_quote(val)}",
                on_finished=lambda _: self.refresh_android_settings(),
            )

    def _add_setting(self) -> None:
        ns = self.ns_combo.currentText()
        key, ok = QInputDialog.getText(self, f"Put {ns} Setting", "Key name:")
        if not ok or not key.strip():
            return
        val, ok2 = QInputDialog.getText(self, f"Put {ns} Setting", f"Value for '{key.strip()}':")
        if ok2:
            run_async(
                self.dm.execute_shell,
                f"settings put {shell_quote(ns)} {shell_quote(key.strip())} {shell_quote(val)}",
                on_finished=lambda _: self.refresh_android_settings(),
            )
