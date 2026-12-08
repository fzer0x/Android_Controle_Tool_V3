# -*- mode: python ; coding: utf-8 -*-

from pathlib import Path
import PyQt6

project_root = Path(SPECPATH)
qt_plugins_root = Path(PyQt6.__file__).resolve().parent / "Qt6" / "plugins"

# Explicitly collect essential Qt6 plugins so frozen builds never fail with
# "no Qt platform plugin could be initialized" (e.g. missing qwindows.dll).
_QT_PLUGIN_SUBDIRS = (
    "platforms",
    "styles",
    "imageformats",
    "iconengines",
    "platformthemes",
    "xcbglintegrations",
    "wayland-decoration-client",
    "wayland-graphics-integration-client",
    "wayland-shell-integration",
)

qt_binaries = []
if qt_plugins_root.is_dir():
    for subdir in _QT_PLUGIN_SUBDIRS:
        sub_path = qt_plugins_root / subdir
        if sub_path.is_dir():
            for plugin_file in sub_path.iterdir():
                if plugin_file.is_file():
                    qt_binaries.append((str(plugin_file), f"PyQt6/Qt6/plugins/{subdir}"))

a = Analysis(
    [str(project_root / "main.py")],
    pathex=[str(project_root)],
    binaries=qt_binaries,
    datas=[
        (str(project_root / "act" / "ui" / "assets"), "act/ui/assets"),
    ],
    hiddenimports=[
        "PyQt6.QtSvg",
        "pyqtgraph",
        "numpy",
    ],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[
        "tkinter",
        "matplotlib",
        "scipy",
        "PyQt5",
        "PySide6",
        "PySide2",
        "IPython",
        "pytest",
    ],
    noarchive=False,
    optimize=0,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="AndroidControlTool",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
