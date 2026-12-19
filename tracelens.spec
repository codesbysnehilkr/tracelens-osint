# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec for TraceLens — produces TraceLens.exe (Windows) and TraceLens (macOS/Linux).

Build on the target OS:
  Windows : scripts\\build_exe.bat   -> dist\\TraceLens.exe
  macOS   : ./scripts/build_macos.sh -> dist/TraceLens (and dist/TraceLens.app)
  Both    : Push to GitHub to run .github/workflows/build-executables.yml
"""

import sys
from PyInstaller.utils.hooks import collect_data_files, collect_submodules

block_cipher = None

datas = [
    ("frontend", "frontend"),
    (".env.example", "."),
]
datas += collect_data_files("phonenumbers")
datas += collect_data_files("certifi")

hiddenimports = [
    "uvicorn.logging",
    "uvicorn.loops",
    "uvicorn.loops.auto",
    "uvicorn.protocols",
    "uvicorn.protocols.http",
    "uvicorn.protocols.http.auto",
    "uvicorn.protocols.websockets",
    "uvicorn.protocols.websockets.auto",
    "uvicorn.lifespan",
    "uvicorn.lifespan.on",
    "dotenv",
    "pydantic_settings",
    "dns.resolver",
    "dns.rdtypes",
    "dns.rdtypes.ANY",
    "dns.rdtypes.IN",
    "trio",
    "httpx",
    "aiohttp",
    "bs4",
]
hiddenimports += collect_submodules("holehe")
hiddenimports += collect_submodules("ignorant")
hiddenimports += collect_submodules("socialscan")
hiddenimports += collect_submodules("backend")
hiddenimports += collect_submodules("uvicorn")
hiddenimports += collect_submodules("dns")

# Keep executable compact by excluding heavy optional Sherlock data-analysis deps
excludes = [
    "pandas",
    "numpy",
    "openpyxl",
    "pytest",
    "pytest_asyncio",
    "tkinter",
    "matplotlib",
]

a = Analysis(
    ["tracelens_entry.py"],
    pathex=["."],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=excludes,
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
    name="TraceLens",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    runtime_tmpdir=None,
    console=True,  # Keeps localhost URL & Ctrl+C shutdown visible clearly
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)

if sys.platform == "darwin":
    app = BUNDLE(
        exe,
        name="TraceLens.app",
        icon=None,
        bundle_identifier="com.tracelens.osint",
        info_plist={
            "CFBundleShortVersionString": "1.0.0",
            "CFBundleDisplayName": "TraceLens OSINT",
            "NSHighResolutionCapable": True,
        },
    )
