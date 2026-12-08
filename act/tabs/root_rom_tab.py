"""Consolidated Root Tools (Magisk / KernelSU / APatch Module Manager) & ROM Modifications."""

from __future__ import annotations

import os
import re
import tempfile
import zipfile

from PyQt6.QtWidgets import (
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QGridLayout,
    QGroupBox,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPlainTextEdit,
    QPushButton,
    QSpinBox,
    QTabWidget,
    QTreeWidget,
    QTreeWidgetItem,
    QVBoxLayout,
    QWidget,
)

from act.core.async_runner import (
    is_valid_module_id,
    is_valid_resolution,
    run_async,
    shell_quote,
)
from act.core.device_manager import DeviceManager
from act.ui.widgets import CopyableMessageBox, OutputConsole


class RootRomTab(QWidget):
    """Magisk/KernelSU/APatch Module Manager, Build.prop Editor, SELinux, DPI, Ad-Block & Integrity."""

    def __init__(self, device_manager: DeviceManager, parent=None) -> None:
        super().__init__(parent)
        self.dm = device_manager
        self._init_ui()

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(16, 14, 16, 14)
        layout.setSpacing(10)

        title = QLabel("Root Tools (Magisk / KernelSU / APatch) & ROM Mods")
        title.setObjectName("SectionTitle")
        layout.addWidget(title)

        tabs = QTabWidget()
        tabs.addTab(self._build_modules_tab(), "Root Modules Manager")
        tabs.addTab(self._build_rom_mods_tab(), "ROM & Display Tweaks")
        tabs.addTab(self._build_system_root_tab(), "System, Build.prop & Integrity")
        layout.addWidget(tabs, 1)

        self.console = OutputConsole("Root / ROM Log")
        self.console.setMaximumHeight(175)
        layout.addWidget(self.console)

    # --- Sub-tab 1: Magisk / KernelSU / APatch Modules ---

    def _build_modules_tab(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)

        bar = QHBoxLayout()
        ref_btn = QPushButton("Refresh Modules")
        ref_btn.setObjectName("PrimaryButton")
        ref_btn.clicked.connect(self.refresh_modules)
        inst_btn = QPushButton("Install Module ZIP")
        inst_btn.setObjectName("SuccessButton")
        inst_btn.clicked.connect(self._install_module_zip)
        en_btn = QPushButton("Enable")
        en_btn.clicked.connect(lambda: self._toggle_module(True))
        dis_btn = QPushButton("Disable")
        dis_btn.clicked.connect(lambda: self._toggle_module(False))
        rem_btn = QPushButton("Mark for Removal")
        rem_btn.setObjectName("DangerButton")
        rem_btn.clicked.connect(self._remove_module)

        for b in (ref_btn, inst_btn, en_btn, dis_btn, rem_btn):
            bar.addWidget(b)
        bar.addStretch()
        l.addLayout(bar)

        self.mod_tree = QTreeWidget()
        self.mod_tree.setHeaderLabels(["Module ID", "Name", "Version", "Author", "Status"])
        self.mod_tree.setAlternatingRowColors(True)
        l.addWidget(self.mod_tree, 1)
        return w

    def refresh_modules(self) -> None:
        if not self.dm.current_device:
            return
        script = (
            "for d in /data/adb/modules/*; do "
            "[ -d \"$d\" ] || continue; "
            "id=$(basename \"$d\"); "
            "name=$(grep '^name=' \"$d/module.prop\" 2>/dev/null | cut -d= -f2-); "
            "ver=$(grep '^version=' \"$d/module.prop\" 2>/dev/null | cut -d= -f2-); "
            "auth=$(grep '^author=' \"$d/module.prop\" 2>/dev/null | cut -d= -f2-); "
            "st='Enabled'; "
            "[ -f \"$d/disable\" ] && st='Disabled'; "
            "[ -f \"$d/remove\" ] && st='Pending Removal'; "
            "echo \"$id|$name|$ver|$auth|$st\"; "
            "done"
        )
        run_async(self.dm.execute_shell, script, True, on_finished=self._populate_modules)

    def _populate_modules(self, res: tuple[int, str]) -> None:
        rc, out = res
        self.mod_tree.clear()
        if rc != 0:
            self.console.append_line(f"Module scan failed: {out}")
            return
        for line in out.splitlines():
            if "|" in line:
                parts = line.split("|")
                if len(parts) >= 5:
                    self.mod_tree.addTopLevelItem(QTreeWidgetItem(parts[:5]))
        for i in range(4):
            self.mod_tree.resizeColumnToContents(i)

    def _toggle_module(self, enable: bool) -> None:
        it = self.mod_tree.currentItem()
        if not it:
            return
        mid = it.text(0).strip()
        if not is_valid_module_id(mid):
            self.console.append_line(f"[ERROR] Invalid module ID: {mid!r}")
            return
        target = shell_quote(f"/data/adb/modules/{mid}/disable")
        cmd = f"rm -f {target}" if enable else f"touch {target}"
        run_async(
            self.dm.execute_shell,
            cmd,
            True,
            on_finished=lambda r: (self.console.append_line(f"Module {mid}: {'enabled' if enable else 'disabled'} (reboot to apply)"), self.refresh_modules()),
        )

    def _remove_module(self) -> None:
        it = self.mod_tree.currentItem()
        if not it:
            return
        mid = it.text(0).strip()
        if not is_valid_module_id(mid):
            self.console.append_line(f"[ERROR] Invalid module ID: {mid!r}")
            return
        target = shell_quote(f"/data/adb/modules/{mid}/remove")
        run_async(
            self.dm.execute_shell,
            f"touch {target}",
            True,
            on_finished=lambda r: (self.console.append_line(f"Module {mid} marked for removal on next reboot."), self.refresh_modules()),
        )

    def _install_module_zip(self) -> None:
        if not self.dm.current_device:
            return
        path, _ = QFileDialog.getOpenFileName(self, "Select Magisk/KernelSU Module ZIP", "", "ZIP (*.zip)")
        if not path:
            return
        remote = "/data/local/tmp/act_module.zip"
        self.console.append_line(f"Pushing & installing module {os.path.basename(path)}...")

        def _worker():
            rc, out = self.dm.execute_adb_command(["push", path, remote], timeout=120)
            if rc != 0:
                return rc, out
            # Auto-detect installer: ksud -> apd -> magisk
            cmd = (
                f"if command -v ksud >/dev/null 2>&1; then ksud module install {remote}; "
                f"elif command -v apd >/dev/null 2>&1; then apd module install {remote}; "
                f"else magisk --install-module {remote}; fi; rm -f {remote}"
            )
            return self.dm.execute_shell(cmd, True, timeout=180)

        run_async(_worker, on_finished=lambda r: (self.console.append_line(r[1]), self.refresh_modules()))

    # --- Sub-tab 2: ROM & Display Tweaks ---

    def _build_rom_mods_tab(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)
        g = QGridLayout()

        # DPI & Resolution
        disp_box = QGroupBox("Display DPI, Resolution & Refresh Rate")
        dg = QGridLayout(disp_box)
        self.dpi_spin = QSpinBox()
        self.dpi_spin.setRange(120, 800)
        self.dpi_spin.setValue(420)
        dpi_apply = QPushButton("Set DPI")
        dpi_apply.clicked.connect(lambda: self._run_shell(f"wm density {self.dpi_spin.value()}"))
        dpi_reset = QPushButton("Reset DPI")
        dpi_reset.clicked.connect(lambda: self._run_shell("wm density reset"))

        self.res_edit = QLineEdit()
        self.res_edit.setPlaceholderText("e.g. 1080x2400")
        res_apply = QPushButton("Set Resolution")
        res_apply.clicked.connect(self._apply_resolution)
        res_reset = QPushButton("Reset Resolution")
        res_reset.clicked.connect(lambda: self._run_shell("wm size reset"))

        dg.addWidget(QLabel("DPI:"), 0, 0)
        dg.addWidget(self.dpi_spin, 0, 1)
        dg.addWidget(dpi_apply, 0, 2)
        dg.addWidget(dpi_reset, 0, 3)
        dg.addWidget(QLabel("Size:"), 1, 0)
        dg.addWidget(self.res_edit, 1, 1)
        dg.addWidget(res_apply, 1, 2)
        dg.addWidget(res_reset, 1, 3)
        g.addWidget(disp_box, 0, 0)

        # Animation Scales
        anim_box = QGroupBox("Animation Scales (Snappiness)")
        al = QHBoxLayout(anim_box)
        for label, scale in [("Instant (0x)", "0"), ("Fast (0.5x)", "0.5"), ("Default (1x)", "1.0"), ("Slow (1.5x)", "1.5")]:
            b = QPushButton(label)
            b.clicked.connect(
                lambda _=False, s=scale: self._run_shell(
                    f"settings put global window_animation_scale {s} && "
                    f"settings put global transition_animation_scale {s} && "
                    f"settings put global animator_duration_scale {s}"
                )
            )
            al.addWidget(b)
        g.addWidget(anim_box, 0, 1)

        # SELinux & Ad-Block
        sec_box = QGroupBox("SELinux & Systemless Ad-Block (Root)")
        sl = QHBoxLayout(sec_box)
        for lbl, cmd in [
            ("SELinux Enforcing", "setenforce 1 && getenforce"),
            ("SELinux Permissive", "setenforce 0 && getenforce"),
            ("Check SELinux", "getenforce"),
            ("Restore Default Hosts", "printf '127.0.0.1 localhost\\n::1 ip6-localhost\\n' > /data/adb/modules/hosts/system/etc/hosts 2>/dev/null || true"),
        ]:
            b = QPushButton(lbl)
            b.clicked.connect(lambda _=False, c=cmd: self._run_shell(c, True))
            sl.addWidget(b)
        g.addWidget(sec_box, 1, 0, 1, 2)

        l.addLayout(g)
        l.addStretch()
        return w

    # --- Sub-tab 3: System, Resetprop, Module Generator & Integrity ---

    def _build_system_root_tab(self) -> QWidget:
        w = QWidget()
        l = QVBoxLayout(w)
        l.setSpacing(10)

        # Quick root/system tools
        row = QHBoxLayout()
        for lbl, cb in [
            ("Check Root & SU Binary", lambda: self._run_shell("id && which su && magisk -v 2>/dev/null || ksud -V 2>/dev/null", True)),
            ("Edit /system/build.prop (Legacy)", self._open_build_prop),
            ("Inspect AVB / Keybox / Bootloader", lambda: self._run_shell(
                "getprop | grep -E 'verifiedboot|flash.locked|vbmeta|warranty|crypto.state|ro.debuggable|ro.secure'"
            )),
            ("Magisk DenyList Status", lambda: self._run_shell("magisk --denylist status && magisk --denylist ls", True)),
            ("Remount Partitions (RW)", lambda: self._run_shell("mount -o rw,remount / 2>/dev/null; mount -o rw,remount /system 2>/dev/null", True)),
        ]:
            b = QPushButton(lbl)
            b.clicked.connect(cb)
            row.addWidget(b)
        l.addLayout(row)

        # Systemless resetprop (Android 10+ safe)
        rp_box = QGroupBox("Systemless resetprop (Live Property Override — Works on Read-Only /system)")
        rpg = QGridLayout(rp_box)
        self.rp_key = QLineEdit()
        self.rp_key.setPlaceholderText("Property key (e.g. ro.debuggable, persist.sys.usb.config)")
        self.rp_val = QLineEdit()
        self.rp_val.setPlaceholderText("New value (leave empty for Get / Delete)")
        rp_get = QPushButton("Get")
        rp_get.clicked.connect(self._resetprop_get)
        rp_set = QPushButton("Set (resetprop)")
        rp_set.setObjectName("PrimaryButton")
        rp_set.clicked.connect(self._resetprop_set)
        rp_del = QPushButton("Delete (--delete)")
        rp_del.setObjectName("DangerButton")
        rp_del.clicked.connect(self._resetprop_delete)

        rpg.addWidget(QLabel("Key:"), 0, 0)
        rpg.addWidget(self.rp_key, 0, 1)
        rpg.addWidget(QLabel("Value:"), 0, 2)
        rpg.addWidget(self.rp_val, 0, 3)
        rpg.addWidget(rp_get, 0, 4)
        rpg.addWidget(rp_set, 0, 5)
        rpg.addWidget(rp_del, 0, 6)
        l.addWidget(rp_box)

        # Systemless Magisk / KernelSU / APatch Module Generator
        gen_box = QGroupBox("Systemless Magisk / KernelSU / APatch Module Generator")
        gl = QVBoxLayout(gen_box)
        meta_row = QHBoxLayout()
        self.mod_id_edit = QLineEdit("act_custom_props")
        self.mod_name_edit = QLineEdit("ACT Systemless Props")
        self.mod_ver_edit = QLineEdit("1.0.0")
        self.mod_author_edit = QLineEdit("ACT PowerUser")
        meta_row.addWidget(QLabel("ID:"))
        meta_row.addWidget(self.mod_id_edit)
        meta_row.addWidget(QLabel("Name:"))
        meta_row.addWidget(self.mod_name_edit)
        meta_row.addWidget(QLabel("Ver:"))
        meta_row.addWidget(self.mod_ver_edit)
        meta_row.addWidget(QLabel("Author:"))
        meta_row.addWidget(self.mod_author_edit)
        gl.addLayout(meta_row)

        self.mod_props_edit = QPlainTextEdit()
        self.mod_props_edit.setObjectName("Terminal")
        self.mod_props_edit.setMaximumHeight(95)
        self.mod_props_edit.setPlaceholderText(
            "# system.prop lines (key=value, applied systemlessly on boot):\n"
            "persist.sys.fflag.override.settings_fuse=true\n"
            "ro.config.low_ram=false"
        )
        gl.addWidget(self.mod_props_edit)

        gen_btns = QHBoxLayout()
        save_zip_btn = QPushButton("Export Module ZIP")
        save_zip_btn.clicked.connect(lambda: self._generate_module(install_now=False))
        inst_zip_btn = QPushButton("Build & Install Module on Device (Root)")
        inst_zip_btn.setObjectName("SuccessButton")
        inst_zip_btn.clicked.connect(lambda: self._generate_module(install_now=True))
        gen_btns.addWidget(save_zip_btn)
        gen_btns.addWidget(inst_zip_btn)
        gen_btns.addStretch()
        gl.addLayout(gen_btns)
        l.addWidget(gen_box)

        l.addStretch()
        return w

    def _apply_resolution(self) -> None:
        res = self.res_edit.text().strip()
        if not is_valid_resolution(res):
            CopyableMessageBox.warn(self, "Invalid Resolution", "Use format WIDTHxHEIGHT (e.g. 1080x2400).")
            return
        self._run_shell(f"wm size {shell_quote(res)}")

    def _resetprop_get(self) -> None:
        key = self.rp_key.text().strip()
        if not key:
            return
        self._run_shell(f"resetprop {shell_quote(key)} 2>/dev/null || getprop {shell_quote(key)}", True)

    def _resetprop_set(self) -> None:
        key = self.rp_key.text().strip()
        val = self.rp_val.text()
        if not key:
            return
        cmd = (
            f"if command -v resetprop >/dev/null 2>&1; then resetprop -n {shell_quote(key)} {shell_quote(val)}; "
            f"elif [ -x /data/adb/magisk/magisk ]; then /data/adb/magisk/magisk resetprop -n {shell_quote(key)} {shell_quote(val)}; "
            f"elif [ -x /data/adb/ksu/bin/resetprop ]; then /data/adb/ksu/bin/resetprop -n {shell_quote(key)} {shell_quote(val)}; "
            f"else setprop {shell_quote(key)} {shell_quote(val)}; fi && "
            f"echo 'Updated {key}='$(getprop {shell_quote(key)})"
        )
        self._run_shell(cmd, True)

    def _resetprop_delete(self) -> None:
        key = self.rp_key.text().strip()
        if not key:
            return
        cmd = (
            f"if command -v resetprop >/dev/null 2>&1; then resetprop --delete {shell_quote(key)}; "
            f"elif [ -x /data/adb/magisk/magisk ]; then /data/adb/magisk/magisk resetprop --delete {shell_quote(key)}; "
            f"elif [ -x /data/adb/ksu/bin/resetprop ]; then /data/adb/ksu/bin/resetprop --delete {shell_quote(key)}; "
            f"else echo 'resetprop binary not found'; fi"
        )
        self._run_shell(cmd, True)

    @staticmethod
    def build_systemless_module_zip(
        zip_path: str,
        mod_id: str,
        name: str,
        version: str,
        author: str,
        system_prop_text: str,
        extra_files: dict[str, bytes] | None = None,
    ) -> str:
        """Create a valid Magisk / KernelSU / APatch flashable module ZIP."""
        clean_id = re.sub(r"[^a-zA-Z0-9._-]", "_", mod_id.strip()) or "act_module"
        module_prop = (
            f"id={clean_id}\n"
            f"name={name.strip() or clean_id}\n"
            f"version={version.strip() or '1.0.0'}\n"
            f"versionCode=1\n"
            f"author={author.strip() or 'ACT'}\n"
            f"description=Generated by Android Control Tool (Systemless Module)\n"
        )
        update_binary = (
            "#!/sbin/sh\n"
            "umask 022\n"
            "ui_print() { echo \"$1\"; }\n"
            "OUTFD=$2\n"
            "ZIPFILE=$3\n"
            "ui_print \"Installing systemless module...\"\n"
        )
        def _write_entry(zf: zipfile.ZipFile, arcname: str, data: str | bytes, executable: bool = False) -> None:
            zi = zipfile.ZipInfo(arcname)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.create_system = 3  # Unix
            mode = 0o100755 if executable else 0o100644
            zi.external_attr = mode << 16
            zf.writestr(zi, data)

        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            _write_entry(zf, "module.prop", module_prop)
            _write_entry(zf, "META-INF/com/google/android/update-binary", update_binary, executable=True)
            _write_entry(zf, "META-INF/com/google/android/updater-script", "#MAGISK\n")
            if system_prop_text.strip():
                _write_entry(zf, "system.prop", system_prop_text.strip() + "\n")
            for rel_path, content in (extra_files or {}).items():
                is_exec = rel_path.endswith(".sh") or rel_path.endswith("update-binary")
                _write_entry(zf, rel_path, content, executable=is_exec)
        return zip_path

    def _generate_module(self, install_now: bool) -> None:
        mod_id = self.mod_id_edit.text().strip() or "act_custom_props"
        name = self.mod_name_edit.text().strip() or mod_id
        ver = self.mod_ver_edit.text().strip() or "1.0.0"
        author = self.mod_author_edit.text().strip() or "ACT"
        props_text = self.mod_props_edit.toPlainText()

        if not install_now:
            path, _ = QFileDialog.getSaveFileName(self, "Save Systemless Module ZIP", f"{mod_id}.zip", "ZIP (*.zip)")
            if not path:
                return
            if not path.lower().endswith(".zip"):
                path += ".zip"
            self.build_systemless_module_zip(path, mod_id, name, ver, author, props_text)
            self.console.append_line(f"Exported systemless module ZIP -> {path}")
            return

        if not self.dm.current_device:
            CopyableMessageBox.warn(self, "No Device", "Connect a rooted ADB device first.")
            return
        tmp_zip = os.path.join(tempfile.gettempdir(), f"{mod_id}.zip")
        self.build_systemless_module_zip(tmp_zip, mod_id, name, ver, author, props_text)
        self.console.append_line(f"Installing generated systemless module '{mod_id}'...")

        def _worker():
            remote = f"/data/local/tmp/{mod_id}.zip"
            try:
                rc, out = self.dm.execute_adb_command(["push", tmp_zip, remote], timeout=60)
                if rc != 0:
                    return rc, out
                cmd = (
                    f"if command -v ksud >/dev/null 2>&1; then ksud module install {shell_quote(remote)}; "
                    f"elif command -v apd >/dev/null 2>&1; then apd module install {shell_quote(remote)}; "
                    f"else magisk --install-module {shell_quote(remote)}; fi; rm -f {shell_quote(remote)}"
                )
                return self.dm.execute_shell(cmd, True, timeout=120)
            finally:
                if os.path.exists(tmp_zip):
                    try:
                        os.remove(tmp_zip)
                    except OSError:
                        pass

        run_async(
            _worker,
            on_finished=lambda r: (self.console.append_line(r[1] or f"Module install rc={r[0]}"), self.refresh_modules()),
            on_error=lambda e: self.console.append_line(f"[ERROR] Module install failed: {e}"),
        )

    def _run_shell(self, cmd: str, root: bool = False) -> None:
        if not self.dm.current_device:
            self.console.append_line("[ERROR] No device connected.")
            return
        self.console.append_line(f"{'#' if root else '$'} {cmd}")
        run_async(
            self.dm.execute_shell,
            cmd,
            root,
            on_finished=lambda r: self.console.append_line(r[1] or f"Done (rc={r[0]})"),
        )

    def _open_build_prop(self) -> None:
        if not self.dm.current_device:
            return
        run_async(
            self.dm.execute_shell,
            "cat /system/build.prop",
            True,
            on_finished=self._show_build_prop_dialog,
        )

    def _show_build_prop_dialog(self, res: tuple[int, str]) -> None:
        rc, content = res
        if rc != 0 or not content:
            CopyableMessageBox.warn(self, "Read Failed", f"Could not read /system/build.prop:\n{content}")
            return
        dlg = QDialog(self)
        dlg.setWindowTitle("/system/build.prop Editor (Backup created automatically)")
        dlg.resize(720, 520)
        vl = QVBoxLayout(dlg)
        ed = QPlainTextEdit(content)
        ed.setObjectName("Terminal")
        vl.addWidget(ed)
        btns = QHBoxLayout()
        save_btn = QPushButton("Save & Push (Root)")
        save_btn.setObjectName("PrimaryButton")
        close_btn = QPushButton("Close")
        close_btn.clicked.connect(dlg.reject)
        btns.addStretch()
        btns.addWidget(save_btn)
        btns.addWidget(close_btn)
        vl.addLayout(btns)

        def _save():
            fd, tmp = tempfile.mkstemp(prefix="act_build_prop_", suffix=".prop")
            with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as f:
                f.write(ed.toPlainText())
            remote_tmp = "/data/local/tmp/act_build.prop"
            def _push():
                try:
                    rc_p, out_p = self.dm.execute_adb_command(["push", tmp, remote_tmp])
                    if rc_p != 0:
                        return rc_p, out_p
                    return self.dm.execute_shell(
                        f"cp /system/build.prop /sdcard/build.prop.bak && "
                        f"mount -o rw,remount /system 2>/dev/null; "
                        f"cp {shell_quote(remote_tmp)} /system/build.prop && chmod 644 /system/build.prop; "
                        f"rm -f {shell_quote(remote_tmp)}",
                        True,
                    )
                finally:
                    if os.path.exists(tmp):
                        try:
                            os.remove(tmp)
                        except OSError:
                            pass
            run_async(_push, on_finished=lambda r: self.console.append_line(f"build.prop save rc={r[0]}: {r[1]}"))
            dlg.accept()

        save_btn.clicked.connect(_save)
        dlg.exec()
