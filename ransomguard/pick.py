"""Native 'choose a folder' dialog (tkinter ships with Python on Windows).

The dialog runs in a short-lived child process so the web server's threads never touch a GUI toolkit.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile

from . import config


def pick_folder() -> str:
    """Show the dialog and return the chosen folder ('' if cancelled). Runs in the current process."""
    import tkinter
    from tkinter import filedialog

    root = tkinter.Tk()
    root.withdraw()
    try:
        root.attributes("-topmost", True)
    except tkinter.TclError:
        pass
    try:
        return filedialog.askdirectory(title="Choose a folder for RansomGuard to protect", mustexist=True, parent=root) or ""
    finally:
        root.destroy()


def pick_folder_subprocess(timeout: int = 300) -> str:
    """Run the dialog in a child process. The result comes back through a temp file because pythonw.exe and
    windowed .exe builds have no stdout to print to."""
    fd, out = tempfile.mkstemp(prefix="rg_pick_", suffix=".txt")
    os.close(fd)
    base = [sys.executable] if config.FROZEN else [sys.executable, "-m", "ransomguard"]
    kw = {"creationflags": subprocess.CREATE_NO_WINDOW} if sys.platform.startswith("win") else {}  # type: ignore[attr-defined]
    try:
        subprocess.run(base + ["pick-folder", "--out", out], capture_output=True, timeout=timeout, stdin=subprocess.DEVNULL, cwd=str(config.ROOT), **kw)
        with open(out, encoding="utf-8") as fh:
            return fh.read().strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""
    finally:
        try:
            os.remove(out)
        except OSError:
            pass
