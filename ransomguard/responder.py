"""Find which process is writing the most data, and stop it. Real OS calls, with safety rules."""
from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import time
from typing import Optional

from . import config

PROTECTED_NAMES = {"system", "registry", "smss.exe", "csrss.exe", "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe", "svchost.exe",
                   "explorer.exe", "dwm.exe", "fontdrvhost.exe", "msmpeng.exe", "init", "systemd", "kthreadd", "sshd", "dbus-daemon"}
MIN_DELTA_BYTES = 32 * 1024


def is_windows() -> bool:
    return sys.platform.startswith("win")


def ancestors() -> set[int]:
    """PIDs we must never kill: this process and its parents."""
    pids = {os.getpid(), os.getppid()}
    if sys.platform.startswith("linux"):
        pid = os.getppid()
        for _ in range(20):
            try:
                with open(f"/proc/{pid}/stat") as f:
                    pid = int(f.read().rsplit(")", 1)[1].split()[1])
            except (OSError, ValueError, IndexError):
                break
            if pid <= 1:
                break
            pids.add(pid)
    return pids


def is_protected(pid: int, name: str, exe: Optional[str]) -> bool:
    if pid <= 4 or pid in ancestors():
        return True
    if (name or "").lower() in PROTECTED_NAMES:
        return True
    e = (exe or "").lower().replace("/", "\\")
    sysroot = (os.environ.get("SystemRoot") or "c:\\windows").lower().rstrip("\\") + "\\"
    return e.startswith(sysroot) or e.startswith("c:\\windows\\")


def _linux_sample() -> dict[int, dict]:
    out = {}
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            with open(f"/proc/{d}/io") as f:
                w = next(int(l.split()[1]) for l in f if l.startswith("wchar:"))
            with open(f"/proc/{d}/comm") as f:
                name = f.read().strip()
            try:
                exe = os.readlink(f"/proc/{d}/exe")
            except OSError:
                exe = None
            out[int(d)] = {"name": name, "exe": exe, "bytes": w}
        except (OSError, StopIteration, ValueError):
            continue
    return out


def top_writers(seconds: float = 1.0, limit: int = 5) -> list[dict]:
    """Bytes written per process over `seconds`, highest first (excluding protected processes)."""
    if is_windows():
        exe = shutil.which("powershell.exe") or shutil.which("powershell") or shutil.which("pwsh")
        if not exe or not config.TOP_WRITERS_PS1.exists():
            return []
        try:
            p = subprocess.run([exe, "-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass", "-File", str(config.TOP_WRITERS_PS1), "-Seconds", str(max(1, int(seconds)))],
                               capture_output=True, timeout=30, stdin=subprocess.DEVNULL, creationflags=subprocess.CREATE_NO_WINDOW)  # type: ignore[attr-defined]
            data = json.loads((p.stdout or b"[]").decode("utf-8-sig", "replace").strip() or "[]")
        except (OSError, ValueError, subprocess.TimeoutExpired):
            return []
        rows = [{"pid": int(r["pid"]), "name": r.get("name"), "exe": r.get("exe"), "bytes": int(r.get("bytes") or 0)} for r in (data if isinstance(data, list) else [data])]
    elif sys.platform.startswith("linux"):
        a = _linux_sample()
        time.sleep(seconds)
        b = _linux_sample()
        rows = [{"pid": p, "name": v["name"], "exe": v["exe"], "bytes": v["bytes"] - a[p]["bytes"]} for p, v in b.items() if p in a]
    else:
        return []
    rows = [r for r in rows if r["bytes"] > 0 and not is_protected(r["pid"], r["name"], r["exe"])]
    rows.sort(key=lambda r: -r["bytes"])
    return rows[:limit]


def kill(pid: int, name: str = "", exe: Optional[str] = None) -> tuple[bool, str]:
    if is_protected(pid, name, exe):
        return False, f"Refused: {name or pid} is a protected system process."
    try:
        if is_windows():
            r = subprocess.run(["taskkill.exe", "/PID", str(pid), "/T", "/F"], capture_output=True, timeout=15, creationflags=subprocess.CREATE_NO_WINDOW)  # type: ignore[attr-defined]
            return (r.returncode == 0), (r.stdout or r.stderr).decode("utf-8", "replace").strip()[:200]
        os.kill(pid, signal.SIGKILL)
        return True, "SIGKILL sent"
    except (OSError, subprocess.TimeoutExpired) as exc:
        return False, str(exc)
