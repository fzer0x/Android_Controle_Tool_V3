"""UI Hierarchy & Layout Inspector (`uiautomator dump` + Interactive Screenshot Overlay)."""

from __future__ import annotations

import os
import re
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from typing import Optional

from PyQt6.QtCore import QPointF, QRectF, QTimer, Qt, pyqtSignal
from PyQt6.QtGui import QColor, QMouseEvent, QPainter, QPen, QPixmap
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QFileDialog,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from act.core.async_runner import run_async
from act.core.device_manager import DeviceManager
from act.ui.widgets import CopyableMessageBox

_BOUNDS_RE = re.compile(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]")


@dataclass
class UINode:
    """Single parsed Android UI hierarchy node."""

    node_id: int
    cls: str
    resource_id: str
    text: str
    content_desc: str
    package: str
    bounds: tuple[int, int, int, int]
    clickable: bool
    enabled: bool
    scrollable: bool
    attribs: dict[str, str] = field(default_factory=dict)
    children: list["UINode"] = field(default_factory=list)

    @property
    def short_class(self) -> str:
        return self.cls.rsplit(".", 1)[-1] if self.cls else "Node"

    @property
    def area(self) -> int:
        x1, y1, x2, y2 = self.bounds
        return max(0, x2 - x1) * max(0, y2 - y1)

    @property
    def center(self) -> tuple[int, int]:
        x1, y1, x2, y2 = self.bounds
        return (x1 + x2) // 2, (y1 + y2) // 2

    def contains(self, x: int, y: int) -> bool:
        x1, y1, x2, y2 = self.bounds
        return x1 <= x <= x2 and y1 <= y <= y2


class _ScreenCanvas(QWidget):
    """Interactive scaled device screenshot with clickable bounding-box overlay."""

    node_clicked = pyqtSignal(int)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setMinimumWidth(260)
        self.setMouseTracking(True)
        self._pixmap: Optional[QPixmap] = None
        self._nodes: list[UINode] = []
        self._selected: Optional[UINode] = None
        self._hovered: Optional[UINode] = None
        self._img_rect = QRectF()

    def set_snapshot(self, pixmap: Optional[QPixmap], nodes: list[UINode]) -> None:
        self._pixmap = pixmap
        self._nodes = nodes
        self._selected = None
        self._hovered = None
        self.update()

    def set_selected_node(self, node: Optional[UINode]) -> None:
        self._selected = node
        self.update()

    def _compute_image_rect(self) -> QRectF:
        if self._pixmap is None or self._pixmap.isNull():
            return QRectF()
        pw, ph = self._pixmap.width(), self._pixmap.height()
        ww, wh = max(1, self.width() - 16), max(1, self.height() - 16)
        scale = min(ww / pw, wh / ph)
        dw, dh = pw * scale, ph * scale
        ox = (self.width() - dw) / 2.0
        oy = (self.height() - dh) / 2.0
        return QRectF(ox, oy, dw, dh)

    def _device_to_widget_rect(self, bounds: tuple[int, int, int, int]) -> QRectF:
        if self._pixmap is None or self._pixmap.isNull() or self._img_rect.isEmpty():
            return QRectF()
        sx = self._img_rect.width() / self._pixmap.width()
        sy = self._img_rect.height() / self._pixmap.height()
        x1, y1, x2, y2 = bounds
        return QRectF(
            self._img_rect.left() + x1 * sx,
            self._img_rect.top() + y1 * sy,
            max(1.0, (x2 - x1) * sx),
            max(1.0, (y2 - y1) * sy),
        )

    def _widget_to_device_point(self, pos: QPointF) -> Optional[tuple[int, int]]:
        if self._pixmap is None or self._pixmap.isNull() or not self._img_rect.contains(pos):
            return None
        rx = (pos.x() - self._img_rect.left()) / self._img_rect.width()
        ry = (pos.y() - self._img_rect.top()) / self._img_rect.height()
        return int(rx * self._pixmap.width()), int(ry * self._pixmap.height())

    def _hit_test(self, dx: int, dy: int) -> Optional[UINode]:
        hits = [n for n in self._nodes if n.area > 0 and n.contains(dx, dy)]
        if not hits:
            return None
        hits.sort(key=lambda n: n.area)
        return hits[0]

    def paintEvent(self, _event) -> None:
        p = QPainter(self)
        p.setRenderHint(QPainter.RenderHint.Antialiasing)
        if self._pixmap is None or self._pixmap.isNull():
            p.setPen(QColor("#8b949e"))
            p.drawText(self.rect(), Qt.AlignmentFlag.AlignCenter, "Click 'Capture Layout' to inspect screen")
            return

        self._img_rect = self._compute_image_rect()
        p.drawPixmap(self._img_rect.toRect(), self._pixmap)

        if self._hovered is not None and self._hovered is not self._selected:
            hr = self._device_to_widget_rect(self._hovered.bounds)
            p.setPen(QPen(QColor("#38bdf8"), 1.5, Qt.PenStyle.DashLine))
            p.setBrush(QColor(56, 189, 248, 35))
            p.drawRect(hr)

        if self._selected is not None:
            sr = self._device_to_widget_rect(self._selected.bounds)
            p.setPen(QPen(QColor("#ef4444"), 2.5))
            p.setBrush(QColor(239, 68, 68, 50))
            p.drawRect(sr)

    def mouseMoveEvent(self, event: QMouseEvent) -> None:
        pt = self._widget_to_device_point(event.position())
        hit = self._hit_test(*pt) if pt else None
        if hit is not self._hovered:
            self._hovered = hit
            self.update()

    def mousePressEvent(self, event: QMouseEvent) -> None:
        if event.button() != Qt.MouseButton.LeftButton:
            return
        pt = self._widget_to_device_point(event.position())
        hit = self._hit_test(*pt) if pt else None
        if hit is not None:
            self._selected = hit
            self.update()
            self.node_clicked.emit(hit.node_id)


def parse_uiautomator_xml(xml_text: str) -> tuple[list[UINode], list[UINode]]:
    """Parse uiautomator XML into (root_nodes, flat_nodes)."""
    start = xml_text.find("<?xml")
    if start < 0:
        start = xml_text.find("<hierarchy")
    if start < 0:
        raise ValueError("No valid uiautomator XML found in device output.")
    root_el = ET.fromstring(xml_text[start:])
    flat: list[UINode] = []

    def _walk(el: ET.Element) -> Optional[UINode]:
        if el.tag != "node":
            return None
        b_str = el.attrib.get("bounds", "")
        m = _BOUNDS_RE.search(b_str)
        bounds = (int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4))) if m else (0, 0, 0, 0)
        node = UINode(
            node_id=len(flat),
            cls=el.attrib.get("class", ""),
            resource_id=el.attrib.get("resource-id", ""),
            text=el.attrib.get("text", ""),
            content_desc=el.attrib.get("content-desc", ""),
            package=el.attrib.get("package", ""),
            bounds=bounds,
            clickable=el.attrib.get("clickable") == "true",
            enabled=el.attrib.get("enabled") == "true",
            scrollable=el.attrib.get("scrollable") == "true",
            attribs=dict(el.attrib),
        )
        flat.append(node)
        for ch in el:
            child_node = _walk(ch)
            if child_node is not None:
                node.children.append(child_node)
        return node

    roots: list[UINode] = []
    for ch in root_el:
        n = _walk(ch)
        if n is not None:
            roots.append(n)
    return roots, flat


class LayoutInspectorTab(QWidget):
    """Live Android UI Hierarchy & Layout Inspector with interactive screenshot overlay."""

    macro_step_generated = pyqtSignal(str)

    def __init__(self, device_manager: DeviceManager, parent=None) -> None:
        super().__init__(parent)
        self.dm = device_manager
        self._roots: list[UINode] = []
        self._flat_nodes: list[UINode] = []
        self._item_by_id: dict[int, QTreeWidgetItem] = {}
        self._raw_xml: str = ""
        self._selected_node: Optional[UINode] = None
        self._init_ui()
        self.dm.current_device_changed.connect(self._on_device_changed)

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(10)

        hdr = QHBoxLayout()
        title = QLabel("UI Hierarchy & Layout Inspector")
        title.setObjectName("SectionTitle")
        hdr.addWidget(title)
        hdr.addStretch()

        self.capture_btn = QPushButton("Capture Layout")
        self.capture_btn.setObjectName("PrimaryButton")
        self.capture_btn.clicked.connect(self.capture_layout)
        export_btn = QPushButton("Export XML")
        export_btn.clicked.connect(self._export_xml)
        hdr.addWidget(self.capture_btn)
        hdr.addWidget(export_btn)
        layout.addLayout(hdr)

        splitter = QSplitter(Qt.Orientation.Horizontal)

        # Left: Interactive Screenshot Canvas
        self.canvas = _ScreenCanvas()
        self.canvas.node_clicked.connect(self._select_node_by_id)
        splitter.addWidget(self.canvas)

        # Right: Hierarchy Tree + Node Properties
        right = QWidget()
        rl = QVBoxLayout(right)
        rl.setContentsMargins(6, 0, 0, 0)
        rl.setSpacing(8)

        self.search_edit = QLineEdit()
        self.search_edit.setPlaceholderText("Filter by resource-id, text, class, or content-desc...")
        self.search_edit.textChanged.connect(self._rebuild_tree)
        rl.addWidget(self.search_edit)

        self.tree = QTreeWidget()
        self.tree.setHeaderLabels(["Class", "Resource ID", "Text / Desc", "Bounds"])
        self.tree.setAlternatingRowColors(True)
        self.tree.itemSelectionChanged.connect(self._on_tree_selected)
        rl.addWidget(self.tree, 3)

        prop_box = QGroupBox("Selected Node Inspector & Actions")
        pl = QVBoxLayout(prop_box)
        self.prop_text = QPlainTextEdit()
        self.prop_text.setObjectName("Terminal")
        self.prop_text.setReadOnly(True)
        self.prop_text.setMaximumHeight(160)
        pl.addWidget(self.prop_text)

        act_row = QHBoxLayout()
        tap_btn = QPushButton("Tap Node Center")
        tap_btn.setObjectName("PrimaryButton")
        tap_btn.clicked.connect(self._tap_selected)
        self.auto_refresh_cb = QCheckBox("Auto-Refresh after Tap")
        copy_id_btn = QPushButton("Copy Resource ID")
        copy_id_btn.clicked.connect(self._copy_resource_id)
        copy_xpath_btn = QPushButton("Copy XPath")
        copy_xpath_btn.clicked.connect(self._copy_xpath)
        send_macro_btn = QPushButton("→ Add Tap to Macro")
        send_macro_btn.clicked.connect(self._send_to_macro)
        for b in (tap_btn, self.auto_refresh_cb, copy_id_btn, copy_xpath_btn, send_macro_btn):
            act_row.addWidget(b)
        act_row.addStretch()
        pl.addLayout(act_row)
        rl.addWidget(prop_box, 1)

        splitter.addWidget(right)
        splitter.setSizes([420, 740])
        layout.addWidget(splitter, 1)

        self.status_lbl = QLabel("Ready. Click 'Capture Layout' to dump uiautomator XML + screenshot.")
        self.status_lbl.setObjectName("MutedLabel")
        layout.addWidget(self.status_lbl)

    def _on_device_changed(self, _dev_id: str) -> None:
        self._roots = []
        self._flat_nodes = []
        self._item_by_id.clear()
        self._raw_xml = ""
        self._selected_node = None
        self.tree.clear()
        self.prop_text.clear()
        self.canvas.set_snapshot(None, [])

    def capture_layout(self) -> None:
        if not self.dm.current_device:
            CopyableMessageBox.warn(self, "No Device", "Connect an ADB device first.")
            return
        self.capture_btn.setEnabled(False)
        self.capture_btn.setText("Capturing...")
        self.status_lbl.setText("Capturing screenshot and uiautomator hierarchy...")

        def _worker() -> tuple[str, str]:
            fd, tmp_png = tempfile.mkstemp(prefix="act_layout_", suffix=".png")
            os.close(fd)
            rc_ss, msg_ss = self.dm.capture_screenshot(tmp_png)
            if rc_ss != 0:
                if os.path.exists(tmp_png):
                    os.remove(tmp_png)
                raise RuntimeError(f"Screenshot failed: {msg_ss}")

            rc_xml, xml_out = self.dm.execute_shell(
                "uiautomator dump /data/local/tmp/act_ui.xml >/dev/null 2>&1 && "
                "cat /data/local/tmp/act_ui.xml && rm -f /data/local/tmp/act_ui.xml",
                timeout=20,
            )
            if rc_xml != 0 or "<hierarchy" not in xml_out:
                if os.path.exists(tmp_png):
                    os.remove(tmp_png)
                raise RuntimeError(f"uiautomator dump failed: {xml_out}")
            return tmp_png, xml_out

        run_async(_worker, on_finished=self._on_captured, on_error=self._on_capture_error)

    def _on_captured(self, res: tuple[str, str]) -> None:
        self.capture_btn.setEnabled(True)
        self.capture_btn.setText("Capture Layout")
        tmp_png, xml_out = res
        pixmap = QPixmap(tmp_png)
        try:
            os.remove(tmp_png)
        except OSError:
            pass
        try:
            roots, flat = parse_uiautomator_xml(xml_out)
        except Exception as exc:
            self.status_lbl.setText(f"XML parse error: {exc}")
            return

        self._raw_xml = xml_out
        self._roots = roots
        self._flat_nodes = flat
        self.canvas.set_snapshot(pixmap, flat)
        self._rebuild_tree()
        self.status_lbl.setText(
            f"Captured {len(flat)} UI nodes ({pixmap.width()}x{pixmap.height()} px). Click any element on the screen."
        )

    def _on_capture_error(self, err: str) -> None:
        self.capture_btn.setEnabled(True)
        self.capture_btn.setText("Capture Layout")
        self.status_lbl.setText(f"Capture failed: {err}")

    def _rebuild_tree(self) -> None:
        q = self.search_edit.text().strip().lower()
        self.tree.clear()
        self._item_by_id.clear()

        def _make_item(node: UINode) -> QTreeWidgetItem:
            label = node.text or node.content_desc
            b = node.bounds
            item = QTreeWidgetItem([
                node.short_class,
                node.resource_id.split("/")[-1] if "/" in node.resource_id else node.resource_id,
                label[:60],
                f"[{b[0]},{b[1]}][{b[2]},{b[3]}]",
            ])
            item.setData(0, Qt.ItemDataRole.UserRole, node.node_id)
            self._item_by_id[node.node_id] = item
            return item

        if q:
            for node in self._flat_nodes:
                hay = f"{node.cls} {node.resource_id} {node.text} {node.content_desc}".lower()
                if q in hay:
                    self.tree.addTopLevelItem(_make_item(node))
        else:
            def _add_recursive(node: UINode, parent_item: Optional[QTreeWidgetItem]) -> None:
                item = _make_item(node)
                if parent_item is None:
                    self.tree.addTopLevelItem(item)
                else:
                    parent_item.addChild(item)
                for ch in node.children:
                    _add_recursive(ch, item)

            for r in self._roots:
                _add_recursive(r, None)
            self.tree.expandToDepth(2)

        for i in range(3):
            self.tree.resizeColumnToContents(i)

    def _select_node_by_id(self, node_id: int) -> None:
        if 0 <= node_id < len(self._flat_nodes):
            self._show_node(self._flat_nodes[node_id])
            item = self._item_by_id.get(node_id)
            if item is not None:
                self.tree.blockSignals(True)
                self.tree.setCurrentItem(item)
                self.tree.scrollToItem(item)
                self.tree.blockSignals(False)

    def _on_tree_selected(self) -> None:
        item = self.tree.currentItem()
        if item is None:
            return
        node_id = item.data(0, Qt.ItemDataRole.UserRole)
        if isinstance(node_id, int) and 0 <= node_id < len(self._flat_nodes):
            node = self._flat_nodes[node_id]
            self._show_node(node)
            self.canvas.set_selected_node(node)

    def _show_node(self, node: UINode) -> None:
        self._selected_node = node
        cx, cy = node.center
        lines = [
            f"class        : {node.cls}",
            f"resource-id  : {node.resource_id or '(none)'}",
            f"text         : {node.text or '(empty)'}",
            f"content-desc : {node.content_desc or '(empty)'}",
            f"package      : {node.package}",
            f"bounds       : {node.bounds}  (center: {cx}, {cy})",
            f"flags        : clickable={node.clickable}  enabled={node.enabled}  scrollable={node.scrollable}",
        ]
        self.prop_text.setPlainText("\n".join(lines))

    def _tap_selected(self) -> None:
        if not self._selected_node or not self.dm.current_device:
            return
        cx, cy = self._selected_node.center

        def _after_tap(r: tuple[int, str]) -> None:
            self.status_lbl.setText(f"Tapped ({cx}, {cy}) -> rc={r[0]}")
            if r[0] == 0 and self.auto_refresh_cb.isChecked():
                QTimer.singleShot(900, self.capture_layout)

        run_async(self.dm.execute_shell, f"input tap {cx} {cy}", on_finished=_after_tap)

    def _copy_resource_id(self) -> None:
        if self._selected_node and self._selected_node.resource_id:
            QApplication.clipboard().setText(self._selected_node.resource_id)
            self.status_lbl.setText(f"Copied resource-id: {self._selected_node.resource_id}")

    def _copy_xpath(self) -> None:
        n = self._selected_node
        if not n:
            return
        if n.resource_id:
            xp = f'//{n.cls}[@resource-id="{n.resource_id}"]'
        elif n.text:
            xp = f'//{n.cls}[@text="{n.text}"]'
        elif n.content_desc:
            xp = f'//{n.cls}[@content-desc="{n.content_desc}"]'
        else:
            b = n.bounds
            xp = f'//{n.cls}[@bounds="[{b[0]},{b[1]}][{b[2]},{b[3]}]"]'
        QApplication.clipboard().setText(xp)
        self.status_lbl.setText(f"Copied XPath: {xp}")

    def _send_to_macro(self) -> None:
        if self._selected_node:
            cx, cy = self._selected_node.center
            label = self._selected_node.resource_id or self._selected_node.text or self._selected_node.short_class
            step = f"# Tap {label}\nshell: input tap {cx} {cy}"
            QApplication.clipboard().setText(step)
            self.macro_step_generated.emit(step)
            self.status_lbl.setText(f"Added macro tap ({cx}, {cy}) to Macro tab & clipboard.")

    def _export_xml(self) -> None:
        if not self._raw_xml:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Export UI Hierarchy XML", "window_dump.xml", "XML (*.xml)")
        if path:
            with open(path, "w", encoding="utf-8") as f:
                f.write(self._raw_xml)
            self.status_lbl.setText(f"Exported XML to {path}")
