#!/usr/bin/env python3
"""Build a clean, shareable TraceLens ZIP package with zero local secrets or venvs."""

from __future__ import annotations

import argparse
import stat
import subprocess
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DIST_DIR = ROOT / "dist"
APP_FOLDER = "TraceLens"
VERSION = "1.0.0"

EXCLUDE_DIRS = {
    ".venv",
    ".build-venv",
    "venv",
    "data",
    "dist",
    "build",
    "wheels",
    "__pycache__",
    ".pytest_cache",
    ".git",
    ".vscode",
    ".idea",
}

EXCLUDE_FILES = {
    ".env",
    ".DS_Store",
}

EXCLUDE_SUFFIXES = {
    ".pyc",
    ".pyo",
    ".db",
    ".db-wal",
    ".db-shm",
    ".db-journal",
    ".zip",
    ".log",
}

EXECUTABLE_NAMES = {"run.sh", "package_app.py", "build_macos.sh", "TraceLens-macOS.command"}


def should_include(path: Path) -> bool:
    rel = path.relative_to(ROOT)
    for part in rel.parts[:-1]:
        if part in EXCLUDE_DIRS or part.endswith(".egg-info"):
            return False
    name = rel.name
    if name in EXCLUDE_FILES:
        return False
    if path.suffix in EXCLUDE_SUFFIXES:
        return False
    if name.startswith(".env.") and name != ".env.example":
        return False
    return True


def add_file_to_zip(zf: zipfile.ZipFile, src: Path, arcname: str) -> None:
    st = src.stat()
    info = zipfile.ZipInfo(arcname)
    # Preserve executable bit on run.sh / scripts
    mode = st.st_mode
    if src.name in EXECUTABLE_NAMES:
        mode |= stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH
    info.external_attr = (mode & 0xFFFF) << 16
    info.compress_type = zipfile.ZIP_DEFLATED
    zf.writestr(info, src.read_bytes())


def build_package(with_wheels: bool = False) -> Path:
    DIST_DIR.mkdir(parents=True, exist_ok=True)
    suffix = "-offline-wheels" if with_wheels else ""
    out_zip = DIST_DIR / f"TraceLens-{VERSION}{suffix}.zip"

    files = sorted(p for p in ROOT.rglob("*") if p.is_file() and should_include(p))
    count = 0

    with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for src in files:
            rel = src.relative_to(ROOT)
            arcname = f"{APP_FOLDER}/{rel.as_posix()}"
            add_file_to_zip(zf, src, arcname)
            count += 1

        if with_wheels:
            print(
                "WARNING: Bundled wheels contain native binaries for THIS OS/CPU/Python version only.\n"
                "For cross-platform sharing (Windows/macOS/Linux), build without --with-wheels."
            )
            with tempfile.TemporaryDirectory() as tmpdir:
                wheel_dir = Path(tmpdir)
                cmd = [
                    sys.executable,
                    "-m",
                    "pip",
                    "download",
                    "-r",
                    str(ROOT / "backend" / "requirements.txt"),
                    "-d",
                    str(wheel_dir),
                ]
                subprocess.run(cmd, check=True)
                for wf in sorted(wheel_dir.iterdir()):
                    if wf.is_file():
                        add_file_to_zip(zf, wf, f"{APP_FOLDER}/wheels/{wf.name}")
                        count += 1

    size_kb = out_zip.stat().st_size / 1024
    print(f"Created {out_zip}")
    print(f"Included {count} file(s) · Size: {size_kb:.1f} KB")
    print("Excluded: .venv/, data/, .env, __pycache__/, .pytest_cache/, *.db, .DS_Store")
    return out_zip


def main() -> None:
    parser = argparse.ArgumentParser(description="Package TraceLens into a clean shareable ZIP.")
    parser.add_argument(
        "--with-wheels",
        action="store_true",
        help="Bundle downloaded Python wheels for offline install on the same OS/CPU/Python version.",
    )
    args = parser.parse_args()
    build_package(with_wheels=args.with_wheels)


if __name__ == "__main__":
    main()
