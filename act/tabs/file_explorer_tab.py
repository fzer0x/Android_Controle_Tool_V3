"""Dual-Pane File Explorer (Local <-> Android Device) with Root Mode, Bookmarks, and Chmod."""

from __future__ import annotations

import os
from typing import Any

from PyQt6.QtCore import Qt, pyqtSignal
from PyQt6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDialog,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QSplitter,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from act.core.async_runner import run_async
from act.core.device_manager import DeviceManager
from act.core.managers import FileManager
from act.ui.widgets import CopyableMessageBox


class _DropRemoteTree(QTreeWidget):
    """Remote file tree accepting drag-and-drop local files from the OS."""

    files_dropped = pyqtSignal(list)

    def __init__(self, parent=None) -> None:
        super().__init__(parent)
        self.setAcceptDrops(True)

    def dragEnterEvent(self, event) -> None:
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
        else:
            super().dragEnterEvent(event)

    def dragMoveEvent(self, event) -> None:
        if event.mimeData().hasUrls():
            event.acceptProposedAction()
        else:
            super().dragMoveEvent(event)

    def dropEvent(self, event) -> None:
        if event.mimeData().hasUrls():
            paths = [u.toLocalFile() for u in event.mimeData().urls() if u.isLocalFile()]
            if paths:
                self.files_dropped.emit(paths)
                event.acceptProposedAction()
                return
        super().dropEvent(event)


class FileExplorerTab(QWidget):
    """Dual-Pane Local <-> Remote File Explorer with Root (`su`) support."""

    BOOKMARKS = [
        "/sdcard",
        "/sdcard/Download",
        "/sdcard/DCIM",
        "/data/local/tmp",
        "/data/adb",
        "/data/adb/modules",
        "/system",
        "/vendor",
        "/",
    ]

    def __init__(self, device_manager: DeviceManager, file_manager: FileManager, parent=None) -> None:
        super().__init__(parent)
        self.dm = device_manager
        self.fm = file_manager
        self.local_path = os.path.expanduser("~")
        self.remote_path = "/sdcard"
        self._init_ui()
        self.refresh_local()
        self.dm.current_device_changed.connect(self._on_device_changed)

    def _on_device_changed(self, dev_id: str) -> None:
        self.remote_tree.clear()
        if dev_id and self.isVisible():
            self.refresh_remote()

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(10)

        # Top header
        hdr = QHBoxLayout()
        title = QLabel("Dual-Pane File Explorer")
        title.setObjectName("SectionTitle")
        hdr.addWidget(title)
        hdr.addStretch()

        self.hidden_cb = QCheckBox("Show Hidden")
        self.hidden_cb.toggled.connect(lambda _: self.refresh_local())
        hdr.addWidget(self.hidden_cb)

        self.root_cb = QCheckBox("Root Mode (su)")
        self.root_cb.toggled.connect(lambda _: self.refresh_remote())
        hdr.addWidget(self.root_cb)

        self.bookmark_combo = QComboBox()
        self.bookmark_combo.addItems(self.BOOKMARKS)
        self.bookmark_combo.currentTextChanged.connect(self._jump_bookmark)
        hdr.addWidget(QLabel("Bookmark:"))
        hdr.addWidget(self.bookmark_combo)
        layout.addLayout(hdr)

        # Dual panes
        splitter = QSplitter(Qt.Orientation.Horizontal)

        # Left: Local PC
        local_w = QWidget()
        ll = QVBoxLayout(local_w)
        ll.setContentsMargins(0, 0, 4, 0)
        lbar = QHBoxLayout()
        l_up = QPushButton("↑ Up")
        l_up.clicked.connect(self._local_up)
        self.local_path_edit = QLineEdit(self.local_path)
        self.local_path_edit.returnPressed.connect(lambda: self.navigate_local(self.local_path_edit.text()))
        l_ref = QPushButton("Refresh")
        l_ref.clicked.connect(self.refresh_local)
        lbar.addWidget(QLabel("Local:"))
        lbar.addWidget(l_up)
        lbar.addWidget(self.local_path_edit, 1)
        lbar.addWidget(l_ref)
        ll.addLayout(lbar)

        self.local_tree = QTreeWidget()
        self.local_tree.setHeaderLabels(["Name", "Size", "Type"])
        self.local_tree.setAlternatingRowColors(True)
        self.local_tree.setSelectionMode(QTreeWidget.SelectionMode.ExtendedSelection)
        self.local_tree.itemDoubleClicked.connect(self._local_double_click)
        ll.addWidget(self.local_tree)

        l_actions = QHBoxLayout()
        push_btn = QPushButton("Push Selected → Device")
        push_btn.setObjectName("PrimaryButton")
        push_btn.clicked.connect(self._push_selected)
        l_mkdir = QPushButton("New Folder")
        l_mkdir.clicked.connect(self._local_mkdir)
        l_actions.addWidget(push_btn)
        l_actions.addWidget(l_mkdir)
        l_actions.addStretch()
        ll.addLayout(l_actions)

        # Right: Android Device
        remote_w = QWidget()
        rl = QVBoxLayout(remote_w)
        rl.setContentsMargins(4, 0, 0, 0)
        rbar = QHBoxLayout()
        r_up = QPushButton("↑ Up")
        r_up.clicked.connect(self._remote_up)
        self.remote_path_edit = QLineEdit(self.remote_path)
        self.remote_path_edit.returnPressed.connect(lambda: self.navigate_remote(self.remote_path_edit.text()))
        r_ref = QPushButton("Refresh")
        r_ref.clicked.connect(self.refresh_remote)
        rbar.addWidget(QLabel("Device:"))
        rbar.addWidget(r_up)
        rbar.addWidget(self.remote_path_edit, 1)
        rbar.addWidget(r_ref)
        rl.addLayout(rbar)

        self.remote_tree = _DropRemoteTree()
        self.remote_tree.setHeaderLabels(["Name", "Size", "Perms", "Owner", "Date"])
        self.remote_tree.setAlternatingRowColors(True)
        self.remote_tree.setSelectionMode(QTreeWidget.SelectionMode.ExtendedSelection)
        self.remote_tree.itemDoubleClicked.connect(self._remote_double_click)
        self.remote_tree.files_dropped.connect(self._push_paths)
        rl.addWidget(self.remote_tree)

        r_actions = QHBoxLayout()
        pull_btn = QPushButton("← Pull")
        pull_btn.setObjectName("PrimaryButton")
        pull_btn.clicked.connect(self._pull_selected)
        r_edit = QPushButton("Edit Text")
        r_edit.clicked.connect(self._remote_edit_text)
        r_mkdir = QPushButton("New Folder")
        r_mkdir.clicked.connect(self._remote_mkdir)
        r_ren = QPushButton("Rename")
        r_ren.clicked.connect(self._remote_rename)
        r_chmod = QPushButton("Chmod")
        r_chmod.clicked.connect(self._remote_chmod)
        r_copy = QPushButton("Copy Path")
        r_copy.clicked.connect(self._copy_remote_path)
        r_del = QPushButton("Delete")
        r_del.setObjectName("DangerButton")
        r_del.clicked.connect(self._remote_delete)
        for b in (pull_btn, r_edit, r_mkdir, r_ren, r_chmod, r_copy, r_del):
            r_actions.addWidget(b)
        rl.addLayout(r_actions)

        splitter.addWidget(local_w)
        splitter.addWidget(remote_w)
        splitter.setSizes([520, 620])
        layout.addWidget(splitter, 1)

        foot = QHBoxLayout()
        self.status_lbl = QLabel("Ready. Tip: Drag & drop files from your OS onto the Device pane to push.")
        self.status_lbl.setObjectName("MutedLabel")
        self.transfer_bar = QProgressBar()
        self.transfer_bar.setMaximumWidth(220)
        self.transfer_bar.setVisible(False)
        foot.addWidget(self.status_lbl, 1)
        foot.addWidget(self.transfer_bar)
        layout.addLayout(foot)

    # --- Local ---

    def navigate_local(self, path: str) -> None:
        if path == "" and os.name == "nt":
            self.local_path = ""
            self.local_path_edit.setText("This PC (Drives)")
            self.refresh_local()
            return
        if os.path.isdir(path):
            self.local_path = os.path.abspath(path)
            self.local_path_edit.setText(self.local_path)
            self.refresh_local()

    def _local_up(self) -> None:
        if not self.local_path:
            return
        parent = os.path.dirname(self.local_path)
        if parent and parent != self.local_path:
            self.navigate_local(parent)
        elif os.name == "nt":
            # At Windows drive root (e.g. C:\) -> show all available drives
            self.navigate_local("")

    def refresh_local(self) -> None:
        self.local_tree.clear()
        if not self.local_path and os.name == "nt":
            import string
            for letter in string.ascii_uppercase:
                drive = f"{letter}:\\"
                if os.path.isdir(drive):
                    item = QTreeWidgetItem([f"💾 {drive}", "", "Drive"])
                    item.setData(0, Qt.ItemDataRole.UserRole, (drive, True))
                    self.local_tree.addTopLevelItem(item)
            self.local_tree.resizeColumnToContents(0)
            return
        try:
            raw_entries = list(os.scandir(self.local_path))

            def _sort_key(e):
                try:
                    return (not e.is_dir(), e.name.lower())
                except OSError:
                    return (True, e.name.lower())

            entries = sorted(raw_entries, key=_sort_key)
            show_hidden = self.hidden_cb.isChecked()
            for e in entries:
                if not show_hidden and e.name.startswith("."):
                    continue
                try:
                    is_dir = e.is_dir()
                    size_str = "" if is_dir else self._fmt_size(e.stat().st_size)
                except OSError:
                    continue
                item = QTreeWidgetItem([
                    ("📁 " if is_dir else "📄 ") + e.name,
                    size_str,
                    "Folder" if is_dir else "File",
                ])
                item.setData(0, Qt.ItemDataRole.UserRole, (e.path, is_dir))
                self.local_tree.addTopLevelItem(item)
            self.local_tree.resizeColumnToContents(0)
        except Exception as exc:
            self.status_lbl.setText(f"Local read error: {exc}")

    def _local_double_click(self, item: QTreeWidgetItem) -> None:
        path, is_dir = item.data(0, Qt.ItemDataRole.UserRole)
        if is_dir:
            self.navigate_local(path)

    def _local_mkdir(self) -> None:
        name, ok = QInputDialog.getText(self, "New Local Folder", "Folder name:")
        if ok and name.strip():
            os.makedirs(os.path.join(self.local_path, name.strip()), exist_ok=True)
            self.refresh_local()

    # --- Remote ---

    def _jump_bookmark(self, path: str) -> None:
        self.navigate_remote(path)

    def navigate_remote(self, path: str) -> None:
        self.remote_path = path.rstrip("/") or "/"
        self.remote_path_edit.setText(self.remote_path)
        self.refresh_remote()

    def _remote_up(self) -> None:
        if self.remote_path == "/":
            return
        parent = "/".join(self.remote_path.rstrip("/").split("/")[:-1]) or "/"
        self.navigate_remote(parent)

    def refresh_remote(self) -> None:
        if not self.dm.current_device:
            return
        self.status_lbl.setText(f"Listing {self.remote_path}...")
        use_root = self.root_cb.isChecked()
        run_async(
            self.fm.list_remote,
            self.remote_path,
            use_root,
            on_finished=self._populate_remote,
            on_error=lambda e: self.status_lbl.setText(f"Error: {e}"),
        )

    def _populate_remote(self, entries: list[dict[str, Any]]) -> None:
        self.remote_tree.clear()
        for e in entries:
            icon = "📁 " if e["is_dir"] else ("🔗 " if e["is_link"] else "📄 ")
            item = QTreeWidgetItem([
                icon + e["name"],
                e["size"],
                e["perms"],
                e["owner"],
                e["date"],
            ])
            full = f"{self.remote_path.rstrip('/')}/{e['name']}"
            item.setData(0, Qt.ItemDataRole.UserRole, (full, e["is_dir"], e["is_link"]))
            self.remote_tree.addTopLevelItem(item)
        self.remote_tree.resizeColumnToContents(0)
        self.status_lbl.setText(f"{len(entries)} items in {self.remote_path}")

    def _remote_double_click(self, item: QTreeWidgetItem) -> None:
        full, is_dir, is_link = item.data(0, Qt.ItemDataRole.UserRole)
        if is_dir:
            self.navigate_remote(full)
        elif is_link:
            use_root = self.root_cb.isChecked()
            run_async(
                self.fm.is_remote_dir,
                full,
                use_root,
                on_finished=lambda ok, p=full: self.navigate_remote(p) if ok else self.status_lbl.setText(f"Symlink target is a file: {p}"),
            )

    def _push_selected(self) -> None:
        if not self.dm.current_device:
            return
        items = self.local_tree.selectedItems()
        if not items:
            return
        paths = [it.data(0, Qt.ItemDataRole.UserRole)[0] for it in items]
        self._push_paths(paths)

    def _push_paths(self, paths: list[str]) -> None:
        if not self.dm.current_device or not paths:
            return
        dest = self.remote_path
        use_root = self.root_cb.isChecked()
        self.transfer_bar.setRange(0, len(paths))
        self.transfer_bar.setValue(0)
        self.transfer_bar.setVisible(True)
        self.status_lbl.setText(f"Pushing {len(paths)} item(s) to {dest}...")

        def _worker(emit_progress):
            results = []
            for idx, p in enumerate(paths, start=1):
                rc, out = self.fm.push(p, dest, use_root=use_root)
                results.append((p, rc, out))
                emit_progress(idx, f"Pushed {idx}/{len(paths)}: {os.path.basename(p)}")
            return results

        run_async(
            _worker,
            pass_progress=True,
            on_progress=lambda v, msg: (self.transfer_bar.setValue(v), self.status_lbl.setText(msg)),
            on_finished=self._on_transfer_done,
            on_error=lambda e: (self.transfer_bar.setVisible(False), self.status_lbl.setText(f"Push error: {e}")),
        )

    def _pull_selected(self) -> None:
        if not self.dm.current_device:
            return
        items = self.remote_tree.selectedItems()
        if not items:
            return
        paths = [it.data(0, Qt.ItemDataRole.UserRole)[0] for it in items]
        dest = self.local_path
        use_root = self.root_cb.isChecked()
        self.transfer_bar.setRange(0, len(paths))
        self.transfer_bar.setValue(0)
        self.transfer_bar.setVisible(True)
        self.status_lbl.setText(f"Pulling {len(paths)} item(s) to {dest}...")

        def _worker(emit_progress):
            results = []
            for idx, p in enumerate(paths, start=1):
                rc, out = self.fm.pull(p, dest, use_root=use_root)
                results.append((p, rc, out))
                emit_progress(idx, f"Pulled {idx}/{len(paths)}: {os.path.basename(p)}")
            return results

        run_async(
            _worker,
            pass_progress=True,
            on_progress=lambda v, msg: (self.transfer_bar.setValue(v), self.status_lbl.setText(msg)),
            on_finished=self._on_transfer_done,
            on_error=lambda e: (self.transfer_bar.setVisible(False), self.status_lbl.setText(f"Pull error: {e}")),
        )

    def _on_transfer_done(self, results: list[tuple[str, int, str]]) -> None:
        self.transfer_bar.setVisible(False)
        ok = sum(1 for _, rc, _ in results if rc == 0)
        fail = len(results) - ok
        self.status_lbl.setText(f"Transfer finished: {ok} succeeded, {fail} failed.")
        self.refresh_local()
        self.refresh_remote()

    def _remote_mkdir(self) -> None:
        if not self.dm.current_device:
            return
        name, ok = QInputDialog.getText(self, "New Remote Folder", "Folder name:")
        if ok and name.strip():
            target = f"{self.remote_path.rstrip('/')}/{name.strip()}"
            run_async(
                self.fm.mkdir_remote,
                target,
                self.root_cb.isChecked(),
                on_finished=lambda _: self.refresh_remote(),
            )

    def _remote_rename(self) -> None:
        items = self.remote_tree.selectedItems()
        if not items or not self.dm.current_device:
            return
        old_full = items[0].data(0, Qt.ItemDataRole.UserRole)[0]
        old_name = os.path.basename(old_full.rstrip("/"))
        new_name, ok = QInputDialog.getText(self, "Rename Remote Item", "New name:", text=old_name)
        if not ok or not new_name.strip() or "/" in new_name:
            return
        new_full = f"{self.remote_path.rstrip('/')}/{new_name.strip()}"
        run_async(
            self.fm.rename_remote,
            old_full,
            new_full,
            self.root_cb.isChecked(),
            on_finished=lambda r: (self.status_lbl.setText(f"Rename -> rc={r[0]} {r[1]}"), self.refresh_remote()),
        )

    def _remote_edit_text(self) -> None:
        items = self.remote_tree.selectedItems()
        if not items or not self.dm.current_device:
            return
        full, is_dir, _is_link = items[0].data(0, Qt.ItemDataRole.UserRole)
        if is_dir:
            CopyableMessageBox.warn(self, "Directory Selected", "Select a text file to edit.")
            return
        use_root = self.root_cb.isChecked()
        self.status_lbl.setText(f"Reading {full}...")

        def _open_dialog(res: tuple[int, str]) -> None:
            rc, content = res
            if rc != 0:
                CopyableMessageBox.warn(self, "Read Failed", f"Could not read {full}:\n{content}")
                return
            dlg = QDialog(self)
            dlg.setWindowTitle(f"Edit Remote File — {full}")
            dlg.resize(760, 540)
            vl = QVBoxLayout(dlg)
            ed = QPlainTextEdit(content)
            ed.setObjectName("Terminal")
            vl.addWidget(ed, 1)
            btns = QHBoxLayout()
            save_btn = QPushButton("Save & Push to Device")
            save_btn.setObjectName("PrimaryButton")
            close_btn = QPushButton("Close")
            close_btn.clicked.connect(dlg.reject)
            btns.addStretch()
            btns.addWidget(save_btn)
            btns.addWidget(close_btn)
            vl.addLayout(btns)

            def _save() -> None:
                text_val = ed.toPlainText()
                self.status_lbl.setText(f"Saving {full}...")
                run_async(
                    self.fm.write_remote_text,
                    full,
                    text_val,
                    use_root,
                    on_finished=lambda r: (
                        self.status_lbl.setText(f"Saved {full} (rc={r[0]})" if r[0] == 0 else f"Save failed: {r[1]}"),
                        self.refresh_remote(),
                    ),
                )
                dlg.accept()

            save_btn.clicked.connect(_save)
            dlg.exec()

        run_async(self.fm.read_remote_text, full, use_root, on_finished=_open_dialog)

    def _remote_chmod(self) -> None:
        items = self.remote_tree.selectedItems()
        if not items:
            return
        mode, ok = QInputDialog.getText(self, "Chmod", f"Permissions for {len(items)} item(s) (e.g. 755, 644):", text="755")
        if not ok or not mode.strip():
            return
        paths = [it.data(0, Qt.ItemDataRole.UserRole)[0] for it in items]
        use_root = self.root_cb.isChecked()
        m_str = mode.strip()

        def _worker():
            ok_cnt = sum(1 for p in paths if self.fm.chmod_remote(p, m_str, use_root)[0] == 0)
            return ok_cnt, len(paths)

        run_async(
            _worker,
            on_finished=lambda r: (self.status_lbl.setText(f"chmod {m_str}: {r[0]}/{r[1]} succeeded"), self.refresh_remote()),
        )

    def _remote_delete(self) -> None:
        items = self.remote_tree.selectedItems()
        if not items:
            return
        paths = [it.data(0, Qt.ItemDataRole.UserRole)[0] for it in items]
        reply = QMessageBox.question(
            self, "Confirm Delete", f"Permanently delete {len(paths)} item(s) on device?\n" + "\n".join(paths[:5])
        )
        if reply != QMessageBox.StandardButton.Yes:
            return
        use_root = self.root_cb.isChecked()

        def _worker():
            for p in paths:
                self.fm.delete_remote(p, use_root)

        run_async(_worker, on_finished=lambda _: self.refresh_remote())

    def _copy_remote_path(self) -> None:
        items = self.remote_tree.selectedItems()
        path = items[0].data(0, Qt.ItemDataRole.UserRole)[0] if items else self.remote_path
        QApplication.clipboard().setText(path)
        self.status_lbl.setText(f"Copied: {path}")

    @staticmethod
    def _fmt_size(n: int) -> str:
        for unit in ("B", "KB", "MB", "GB"):
            if n < 1024:
                return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
            n /= 1024
        return f"{n:.1f} TB"
