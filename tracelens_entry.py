#!/usr/bin/env python3
"""Standalone desktop entrypoint for TraceLens (works from source, macOS .app, and Windows .exe)."""

from __future__ import annotations

import multiprocessing
import os
import socket
import threading
import time
import webbrowser

import uvicorn

from backend.app.config import DATA_DIR, ENV_PATH, IS_FROZEN
from backend.app.main import app


def _find_free_port(host: str, preferred: int = 8000, max_tries: int = 15) -> int:
    for port in range(preferred, preferred + max_tries):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                sock.bind((host, port))
                return port
            except OSError:
                continue
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind((host, 0))
        return int(sock.getsockname()[1])


def _open_browser_when_ready(host: str, port: int, url: str) -> None:
    deadline = time.time() + 12.0
    while time.time() < deadline:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(0.4)
            if sock.connect_ex((host, port)) == 0:
                webbrowser.open(url)
                return
        time.sleep(0.25)


def main() -> None:
    # Required for PyInstaller frozen executables on Windows/macOS
    multiprocessing.freeze_support()

    host = "127.0.0.1"
    preferred_port = int(os.environ.get("PORT", "8000"))
    port = _find_free_port(host, preferred=preferred_port)
    url = f"http://{host}:{port}"

    print("=" * 60)
    print("  TraceLens — Free OSINT Workbench (India-First)")
    print(f"  Mode   : {'Frozen Executable' if IS_FROZEN else 'Source'}")
    print(f"  URL    : {url}  (localhost only)")
    print(f"  Data   : {DATA_DIR}")
    print(f"  Config : {ENV_PATH}")
    print("  Close this window or press Ctrl+C to stop.")
    print("=" * 60)

    if os.environ.get("NO_BROWSER", "0") != "1":
        t = threading.Thread(target=_open_browser_when_ready, args=(host, port, url), daemon=True)
        t.start()

    uvicorn.run(app, host=host, port=port, log_level="info", access_log=False)


if __name__ == "__main__":
    main()
