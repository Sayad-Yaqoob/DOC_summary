# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for building the standalone Windows PKCERT Report Generator .exe."""

from pathlib import Path
from PyInstaller.utils.hooks import collect_data_files, collect_submodules

block_cipher = None
project_root = Path(SPECPATH)

datas = [
    (str(project_root / "assets" / "logo.png"), "assets"),
    (str(project_root / "logo.png"), "."),
    (str(project_root / "config" / "settings.json"), "config"),
    (str(project_root / "config" / "metadata_template.json"), "config"),
    (str(project_root / ".env.example"), "."),
]
datas += collect_data_files("docx")
datas += collect_data_files("matplotlib")
datas += collect_data_files("reportlab")

hiddenimports = [
    "PIL._tkinter_finder",
    "matplotlib.backends.backend_agg",
    "pydantic",
    "httpx",
    "httpcore",
    "anyio",
    "groq",
    "dotenv",
    "pymupdf",
    "docx",
    "reportlab",
]
hiddenimports += collect_submodules("src")

icon_file = project_root / "build" / "pkcert.ico"

a = Analysis(
    [str(project_root / "src" / "main.py")],
    pathex=[str(project_root)],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["IPython", "jupyter", "notebook", "scipy", "pytest"],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)

pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.zipfiles,
    a.datas,
    [],
    name="PKCERT_Report_Generator",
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
    icon=str(icon_file) if icon_file.is_file() else None,
)
