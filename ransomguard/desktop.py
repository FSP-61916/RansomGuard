"""RansomGuard as a desktop program: no console, no browser tabs.

* asks Windows for Administrator rights (UAC) so it is allowed to stop a malicious process
* starts the engine + the local dashboard server (127.0.0.1 only)
* opens the dashboard in its own app-style window (Microsoft Edge / Chrome in --app mode: no tabs, no address bar)
* shows a small control window (tkinter) with live status; closing the dashboard window does NOT stop protection,
  quitting the control window does.
"""
from __future__ import annotations

import ctypes
import http.client
import json
import logging
import logging.handlers
import os
import shutil
import socket
import subprocess
import sys
import threading
import webbrowser
from typing import Optional

from . import __version__, config
from .engine import Engine, EngineError
from .server import serve
from .store import Store
from .vault import Vault

log = logging.getLogger("ransomguard.desktop")
IS_WIN = sys.platform.startswith("win")


# ---------------------------------------------------------------- privileges
def is_admin() -> bool:
    try:
        if IS_WIN:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())  # type: ignore[attr-defined]
        return os.geteuid() == 0
    except (AttributeError, OSError):
        return False


def relaunch_as_admin(port: int, folders: list[str], no_window: bool) -> bool:
    """Ask Windows (UAC prompt) to start a second copy with Administrator rights. True if Windows accepted."""
    if not IS_WIN:
        return False
    exe = sys.executable
    if config.FROZEN:
        args = ["desktop", "--no-elevate"]
    else:
        pyw = os.path.join(os.path.dirname(exe), "pythonw.exe")      # no console window
        if os.path.basename(exe).lower() == "python.exe" and os.path.exists(pyw):
            exe = pyw
        args = ["-m", "ransomguard", "desktop", "--no-elevate"]
    args += ["--port", str(port)]
    for f in folders:
        args += ["--folder", f]
    if no_window:
        args.append("--no-window")
    try:
        rc = ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, subprocess.list2cmdline(args), str(config.ROOT), 1)  # type: ignore[attr-defined]
        return rc > 32
    except (AttributeError, OSError):
        return False


# ---------------------------------------------------------------- helpers
def already_running(port: int) -> bool:
    """True if a RansomGuard dashboard already answers on this port (so we do not start a second engine)."""
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=1.5)
        c.request("GET", "/api/state", headers={"Host": f"127.0.0.1:{port}"})
        d = json.loads(c.getresponse().read() or b"{}")
        c.close()
        return isinstance(d, dict) and "version" in d and "settings" in d
    except (OSError, ValueError, http.client.HTTPException):
        return False


def port_free(port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        try:
            s.bind(("127.0.0.1", port))
            return True
        except OSError:
            return False


def free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def find_app_browser() -> Optional[str]:
    """Edge ships with Windows 10/11; Chrome is the alternative. Both support --app=URL (a window without browser chrome)."""
    cands = []
    for env in ("ProgramFiles(x86)", "ProgramFiles", "LOCALAPPDATA"):
        base = os.environ.get(env)
        if base:
            cands += [os.path.join(base, "Microsoft", "Edge", "Application", "msedge.exe"),
                      os.path.join(base, "Google", "Chrome", "Application", "chrome.exe")]
    cands += [shutil.which(n) or "" for n in ("msedge", "chrome", "google-chrome", "chromium", "chromium-browser")]
    return next((c for c in cands if c and os.path.isfile(c)), None)


def open_dashboard(url: str) -> Optional[subprocess.Popen]:
    exe = find_app_browser()
    if exe:
        profile = config.DATA_DIR / "appwindow"           # own profile => own process => no tabs from your normal browser
        try:
            profile.mkdir(parents=True, exist_ok=True)
            return subprocess.Popen([exe, f"--app={url}", f"--user-data-dir={profile}", "--window-size=1320,900", "--no-first-run",
                                     "--no-default-browser-check"], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            log.exception("Could not start the app window; using the default browser")
    webbrowser.open(url)
    return None


def setup_logging() -> None:
    config.DATA_DIR.mkdir(parents=True, exist_ok=True)
    h = logging.handlers.RotatingFileHandler(config.DATA_DIR / "ransomguard.log", maxBytes=1_000_000, backupCount=2, encoding="utf-8")
    h.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s"))
    logging.getLogger().handlers[:] = [h]
    logging.getLogger().setLevel(logging.INFO)


# ---------------------------------------------------------------- control window
LEVEL_COLORS = {"off": "#7a84a8", "normal": "#1fb59f", "elevated": "#d9a21b", "high": "#f0782f", "critical": "#e5384f"}


class ControlWindow:
    """Small always-available status window. tkinter is part of the standard Python installer on Windows."""

    def __init__(self, engine: Engine, url: str, admin: bool, on_open, on_quit):
        import tkinter as tk
        from tkinter import messagebox

        self.tk, self.messagebox, self.engine, self.on_open, self.on_quit = tk, messagebox, engine, on_open, on_quit
        self.root = r = tk.Tk()
        r.title(f"RansomGuard {__version__}")
        r.geometry("400x250")
        r.resizable(False, False)
        r.configure(bg="#0b1020")
        self.status = tk.Label(r, text="Starting…", font=("Segoe UI", 20, "bold"), fg="#1fb59f", bg="#0b1020")
        self.status.pack(pady=(22, 2))
        self.detail = tk.Label(r, text="", font=("Segoe UI", 10), fg="#aab3d6", bg="#0b1020", justify="center")
        self.detail.pack()
        warn = "" if admin else "Not running as Administrator: Windows may refuse to stop some processes."
        tk.Label(r, text=warn, font=("Segoe UI", 9), fg="#f0782f", bg="#0b1020", wraplength=360).pack(pady=(8, 0))
        row = tk.Frame(r, bg="#0b1020")
        row.pack(side="bottom", pady=20)
        for text, cmd in (("Open dashboard", self.on_open), ("Minimize", r.iconify), ("Quit", self.quit)):
            tk.Button(row, text=text, width=13, command=cmd, relief="flat", bg="#1b2548", fg="#e8ecff", activebackground="#2b3a6e",
                      activeforeground="#ffffff", pady=5).pack(side="left", padx=6)
        r.protocol("WM_DELETE_WINDOW", self.quit)
        self._last_active = False
        self.tick()

    def tick(self) -> None:
        try:
            st = self.engine.state()
            if not st["folders"]:
                key, text, det = "off", "No folder yet", "Click “Open dashboard” and choose a folder to protect."
            elif not st["running"]:
                key, text, det = "off", "Monitoring off", "Start monitoring in the dashboard."
            elif st["active"]:
                key = "critical" if st["active"]["level"] in ("critical", "high") else "elevated"
                text = "Threat contained" if st["active"]["contained"] else "UNDER ATTACK"
                det = f"Threat score {st['score']}/100. Open the dashboard to contain and restore."
            else:
                key, text = st["level"], "Protected" if st["level"] == "normal" else st["level"].capitalize()
                det = f"{st['stats']['files']:,} files watched · {st['vault']['files']:,} backed up"
            self.status.config(text=text, fg=LEVEL_COLORS.get(key, "#1fb59f"))
            self.detail.config(text=det)
            active = bool(st["active"]) and not st["active"]["contained"]
            if active and not self._last_active:           # new attack: bring this window to the front
                self.root.deiconify()
                self.root.lift()
                self.root.attributes("-topmost", True)
                self.root.after(2500, lambda: self.root.attributes("-topmost", False))
            self._last_active = active
        except Exception:  # noqa: BLE001 - the status window must never crash the program
            log.exception("status refresh failed")
        self.root.after(1000, self.tick)

    def quit(self) -> None:
        if self.messagebox.askyesno("Quit RansomGuard", "Quitting stops all ransomware protection.\n\nQuit anyway?", parent=self.root):
            self.on_quit()
            self.root.destroy()

    def run(self) -> None:
        self.root.mainloop()


# ---------------------------------------------------------------- entry point
def run(port: int = config.DEFAULT_PORT, folders: Optional[list[str]] = None, elevate: bool = True, open_window: bool = True) -> int:
    folders = list(folders or [])
    setup_logging()

    if already_running(port):                                # second launch: just show the existing dashboard
        open_dashboard(f"http://127.0.0.1:{port}")
        return 0

    admin = is_admin()
    if IS_WIN and elevate and not admin:
        if relaunch_as_admin(port, folders, not open_window):
            return 0                                         # the elevated copy takes over
        log.warning("Administrator rights were not granted; continuing without them")

    if not port_free(port):
        port = free_port()

    store = Store(config.DB_PATH)
    engine = Engine(store, Vault(store))
    for f in folders:
        try:
            engine.add_folder(f)
        except EngineError as exc:
            if exc.status != 409:
                log.warning("Ignored folder %s: %s", f, exc)
    srv = serve(engine, port)
    threading.Thread(target=srv.serve_forever, name="ransomguard-http", daemon=True).start()
    if engine.cfg["folders"]:
        engine.start()
    url = f"http://127.0.0.1:{port}"
    log.info("RansomGuard %s running at %s (admin=%s)", __version__, url, admin)

    app_proc: list[Optional[subprocess.Popen]] = [open_dashboard(url) if open_window else None]

    def show() -> None:
        p = app_proc[0]
        if p is None or p.poll() is not None:               # window was closed: open a fresh one
            app_proc[0] = open_dashboard(url)

    def shutdown() -> None:
        log.info("Shutting down")
        engine.stop()
        srv.shutdown()
        p = app_proc[0]
        if p is not None and p.poll() is None:
            p.terminate()

    try:
        ControlWindow(engine, url, admin, show, shutdown).run()
    except Exception:  # noqa: BLE001 - no tkinter / no display: run headless until the dashboard window is closed
        log.exception("Control window unavailable; running without it")
        try:
            p = app_proc[0]
            if p is not None:
                p.wait()
            else:
                threading.Event().wait()
        except KeyboardInterrupt:
            pass
        shutdown()
    return 0
