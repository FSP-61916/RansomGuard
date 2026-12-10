"""The live monitoring engine: scan -> detect -> open incident -> contain (kill) -> restore."""
from __future__ import annotations

import copy
import hashlib
import logging
import os
import shutil
import sys
import threading
import time
from collections import deque
from pathlib import Path
from typing import Callable, Optional

from . import __version__, config, monitor, responder
from .detector import Detector
from .store import Store, now_iso
from .vault import Vault

log = logging.getLogger("ransomguard.engine")
AFFECT = {"high_entropy", "content_destroyed", "ext_changed", "suspicious_ext", "canary", "ransom_note"}
CANARY_FILES = {
    "!_budget_backup_do_not_delete.txt": "Quarterly budget backup (internal)\n" + "\n".join(f"Dept {i:02d}: allocation {i * 1375 % 9000 + 1000} approved" for i in range(60)),
    "zz_old_passwords_backup.txt": "Old account notes - archive only\n" + "\n".join(f"service-{i:02d}: user admin{i} reset required" for i in range(60)),
}
FORBIDDEN_PREFIXES = ("c:\\windows", "c:\\program files", "c:\\programdata", "/etc", "/usr", "/bin", "/sbin", "/boot", "/proc", "/sys", "/dev", "/lib", "/var/lib")


class EngineError(Exception):
    def __init__(self, message: str, status: int = 400):
        super().__init__(message)
        self.status = status


def validate_folder(path: str) -> str:
    if not isinstance(path, str) or not path.strip() or len(path) > 400:
        raise EngineError("Enter a folder path.")
    p = os.path.realpath(os.path.expanduser(path.strip().strip('"')))
    if not os.path.isdir(p):
        raise EngineError(f"Not an existing folder: {p}")
    if os.path.dirname(p) == p:
        raise EngineError("Protecting a whole drive root is not allowed; choose a specific folder.")
    low = p.lower().replace("/", "\\") if sys.platform.startswith("win") else p
    if any(low == f or low.startswith(f + ("\\" if sys.platform.startswith("win") else "/")) for f in FORBIDDEN_PREFIXES):
        raise EngineError("System folders cannot be protected.")
    data = os.path.realpath(config.DATA_DIR)
    if data == p or data.startswith(p + os.sep) or p.startswith(data + os.sep):
        raise EngineError("The folder overlaps RansomGuard's own data directory.")
    return p


class Engine:
    def __init__(self, store: Store, vault: Vault, cfg: Optional[dict] = None, settings_path=config.SETTINGS_PATH,
                 top_writers_fn: Callable = responder.top_writers, kill_fn: Callable = responder.kill, persist: bool = True):
        self.store, self.vault, self.settings_path, self.persist = store, vault, settings_path, persist
        self.cfg = copy.deepcopy(cfg) if cfg is not None else config.load_settings(settings_path)
        self._top_writers, self._kill = top_writers_fn, kill_fn
        self.lock = threading.RLock()          # guards state read by the web server
        self._cycle_lock = threading.RLock()   # serialises scan cycles with restore
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self.snap: dict[str, dict] = {}
        self.feed: deque = deque(maxlen=120)
        self.series: dict[int, int] = {}
        self.seq = 0
        self.total_events = 0
        self.detector = self._new_detector()
        self.res = {"score": 0, "level": "normal", "signals": [], "window_events": 0, "changes_in_window": 0}
        self.incident: Optional[dict] = None
        self.stats = {"cycles": 0, "cycle_ms": 0, "last_error": None, "started_at": None, "truncated": False}

    # ------------------------------------------------------------ configuration
    def _new_detector(self) -> Detector:
        return Detector(self.cfg["window_s"], self.cfg["alert_threshold"], self.cfg["critical_threshold"])

    def _save(self) -> None:
        if self.persist:
            config.save_settings(self.cfg, self.settings_path)

    def canary_paths(self) -> set[str]:
        return {os.path.join(f, n) for f in self.cfg["folders"] for n in CANARY_FILES if os.path.exists(os.path.join(f, n))}

    def _plant_canaries(self, folder: str) -> None:
        if not self.cfg["canaries"]:
            return
        for name, text in CANARY_FILES.items():
            p = os.path.join(folder, name)
            if not os.path.exists(p):
                try:
                    Path(p).write_text(text, encoding="utf-8")
                except OSError as exc:
                    log.warning("Could not plant canary %s: %s", p, exc)

    def add_folder(self, path: str) -> str:
        p = validate_folder(path)
        with self._cycle_lock, self.lock:
            if p in self.cfg["folders"]:
                raise EngineError("That folder is already protected.", 409)
            self.cfg["folders"].append(p)
            self._save()
        return p

    def remove_folder(self, path: str) -> None:
        with self._cycle_lock, self.lock:
            p = os.path.realpath(path)
            if p not in self.cfg["folders"]:
                raise EngineError("That folder is not protected.", 404)
            self.cfg["folders"].remove(p)
            self.snap.pop(p, None)
            for n in CANARY_FILES:
                try:
                    os.remove(os.path.join(p, n))
                except OSError:
                    pass
            self._save()

    def update_settings(self, patch: dict) -> dict:
        with self._cycle_lock, self.lock:
            new = dict(self.cfg)
            for k, v in patch.items():
                if k in ("auto_respond", "canaries", "vault_enabled"):
                    if not isinstance(v, bool):
                        raise EngineError(f"{k} must be true or false")
                    new[k] = v
                elif k in config.LIMITS:
                    lo, hi = config.LIMITS[k]
                    if isinstance(v, bool) or not isinstance(v, (int, float)) or not lo <= v <= hi:
                        raise EngineError(f"{k} must be between {lo} and {hi}")
                    new[k] = v
                elif k != "folders":
                    raise EngineError(f"Unknown setting: {k}")
            if new["critical_threshold"] <= new["alert_threshold"]:
                raise EngineError("critical_threshold must be higher than alert_threshold")
            self.cfg = copy.deepcopy(new)
            self.detector = self._new_detector()
            self._save()
            return dict(self.cfg)

    # ------------------------------------------------------------ lifecycle
    @property
    def running(self) -> bool:
        return bool(self._thread and self._thread.is_alive())

    def start(self) -> None:
        if self.running:
            return
        self._stop.clear()
        self.stats["started_at"] = now_iso()
        self._thread = threading.Thread(target=self._loop, name="ransomguard-engine", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=10)
        self._thread = None
        with self.lock:
            self.snap.clear()          # next start re-baselines instead of reporting a gap as changes

    def _loop(self) -> None:
        while not self._stop.is_set():
            t0 = time.time()
            try:
                self._cycle()
                self.stats["last_error"] = None
            except Exception as exc:  # noqa: BLE001 - the monitor must never die
                log.exception("Cycle failed")
                self.stats["last_error"] = str(exc)[:200]
            self.stats["cycle_ms"] = int((time.time() - t0) * 1000)
            self._stop.wait(max(0.05, float(self.cfg["interval"]) - (time.time() - t0)))

    # ------------------------------------------------------------ one monitoring cycle
    def _cycle(self) -> None:
        with self._cycle_lock:
            now = time.time()
            skip = {os.path.abspath(str(config.DATA_DIR))}
            events: list[dict] = []
            canaries = None
            truncated = False
            for folder in list(self.cfg["folders"]):
                prev = self.snap.get(folder)
                if prev is None:
                    self._plant_canaries(folder)
                cur = monitor.scan(folder, prev or {}, skip)
                truncated = truncated or len(cur) >= config.MAX_FILES
                if prev is not None:
                    events += monitor.diff(prev, cur, now)
                self.snap[folder] = cur
            if events:
                canaries = self.canary_paths()
                for e in events:
                    if e["path"] in canaries or (e["old_path"] in canaries):
                        e["flags"].append("canary")
            with self.lock:
                self._ingest(events, now)
            self.stats["truncated"] = truncated
            self._backup(now)
            self.stats["cycles"] += 1

    def _ingest(self, events: list[dict], now: float) -> None:
        for e in events:
            self.seq += 1
            e["id"] = self.seq
            self.feed.appendleft(e)
        self.total_events += len(events)
        if events:
            self.series[int(now)] = self.series.get(int(now), 0) + len(events)
            for k in [k for k in self.series if k < now - 180]:
                del self.series[k]
            self.store.add_events(events)
        self.detector.feed(events)
        self.res = self.detector.evaluate(now)
        self._update_incident(events, now)

    # ------------------------------------------------------------ incidents
    def _update_incident(self, events: list[dict], now: float) -> None:
        res, inc = self.res, self.incident
        if inc is None and res["score"] >= self.cfg["alert_threshold"]:
            inc = self.incident = {"id": None, "started_at": now_iso(), "status": "active", "peak": res["score"], "level": res["level"],
                                   "signals": res["signals"], "restore_paths": [], "quarantine_paths": [], "suspects": [], "actions": [],
                                   "contained": False, "containing": False, "attempts": 0, "last_attempt": 0.0, "last_hot": now, "restored": None}
            self._collect(inc, list(self.detector._events))
            self._act(inc, f"Alert raised: threat score {res['score']} ({res['level']}).")
            inc["id"] = self.store.save_incident(inc)
        if not inc or inc["status"] != "active":
            return
        inc.update(peak=max(inc["peak"], res["score"]), level=res["level"] if res["score"] >= inc["peak"] else inc["level"], signals=res["signals"] or inc["signals"])
        if res["score"] >= 20:
            inc["last_hot"] = now
        self._collect(inc, events)
        if res["level"] == "critical" and not inc["contained"] and not inc["containing"] and inc["attempts"] < 3 and now - inc["last_attempt"] > 5:
            if self.cfg["auto_respond"]:
                self._start_containment(inc)
            elif inc["attempts"] == 0 and not any("Auto-contain is OFF" in a["text"] for a in inc["actions"]):
                self._act(inc, "Critical threat, but auto-contain is OFF. Use the Contain button to stop the suspect process.")
        if now - inc["last_hot"] >= self.cfg["quiet_s"]:
            inc["status"] = "ended"
            inc["ended_at"] = now_iso()
            self._act(inc, "Activity stopped; incident closed.")
            self.incident = None
        self.store.save_incident(inc)

    def _collect(self, inc: dict, events: list[dict]) -> None:
        restore, quarantine = set(inc["restore_paths"]), set(inc["quarantine_paths"])
        for e in events:
            flagged = bool(AFFECT & set(e["flags"]))
            orig = e["old_path"] or e["path"]
            if e["kind"] == "deleted" or (e["kind"] == "modified" and flagged):
                restore.add(e["path"])
            elif e["kind"] == "renamed" and flagged:
                restore.add(orig)
                quarantine.add(e["path"])
            elif e["kind"] == "created" and flagged:
                quarantine.add(e["path"])
            if "canary" in e["flags"]:
                restore.add(orig)
        inc["restore_paths"], inc["quarantine_paths"] = sorted(restore), sorted(quarantine)
        inc["files_affected"] = len(restore | quarantine)

    def _act(self, inc: dict, text: str) -> None:
        inc["actions"].append({"t": now_iso(), "text": text})
        log.info("[incident] %s", text)

    # ------------------------------------------------------------ containment
    def _start_containment(self, inc: dict) -> None:
        inc["containing"] = True
        inc["attempts"] += 1
        inc["last_attempt"] = time.time()
        threading.Thread(target=self._contain_worker, args=(inc,), daemon=True).start()

    def _contain_worker(self, inc: dict) -> None:
        try:
            rows = self._top_writers(1.0)
            with self.lock:
                inc["suspects"] = rows[:3]
                if not rows or rows[0]["bytes"] < responder.MIN_DELTA_BYTES:
                    self._act(inc, "No process was writing enough data to identify a suspect; nothing was killed.")
                    return
                top = rows[0]
            ok, msg = self._kill(top["pid"], top["name"], top.get("exe"))
            with self.lock:
                if ok:
                    inc["contained"] = True
                    self._act(inc, f"Stopped suspect process {top['name']} (PID {top['pid']}, wrote {top['bytes'] // 1024} KB in 1 s). {msg}")
                else:
                    self._act(inc, f"Could not stop {top['name']} (PID {top['pid']}): {msg}")
        except Exception as exc:  # noqa: BLE001
            log.exception("Containment failed")
            with self.lock:
                self._act(inc, f"Containment error: {exc}")
        finally:
            inc["containing"] = False

    def contain(self, iid: Optional[int] = None) -> None:
        with self.lock:
            inc = self.incident
            if not inc or (iid and inc["id"] != iid):
                raise EngineError("There is no active incident to contain.", 409)
            if inc["containing"]:
                raise EngineError("Containment is already running.", 409)
            inc["attempts"] = min(inc["attempts"], 2)
            self._start_containment(inc)

    # ------------------------------------------------------------ restore
    def restore(self, iid: int) -> dict:
        with self._cycle_lock:
            with self.lock:
                inc = self.incident if (self.incident and self.incident["id"] == iid) else self.store.get_incident(iid)
            if not inc:
                raise EngineError("Incident not found.", 404)
            restored, missing, quarantined = 0, [], 0
            qdir = config.QUARANTINE_DIR / f"incident-{iid}"
            for q in inc["quarantine_paths"]:
                if os.path.isfile(q) and any(q.startswith(f + os.sep) for f in self.cfg["folders"]):
                    qdir.mkdir(parents=True, exist_ok=True)
                    try:
                        shutil.move(q, qdir / (hashlib.sha1(q.encode()).hexdigest()[:8] + "_" + os.path.basename(q)))
                        quarantined += 1
                    except OSError as exc:
                        log.warning("Quarantine failed for %s: %s", q, exc)
            for p in inc["restore_paths"]:
                if any(p.startswith(f + os.sep) for f in self.cfg["folders"]):
                    if self.vault.restore(p):
                        restored += 1
                    else:
                        missing.append(p)
            result = {"restored": restored, "quarantined": quarantined, "no_backup": len(missing), "missing": missing[:20]}
            with self.lock:
                inc["restored"] = result
                self._act(inc, f"Restore: {restored} file(s) recovered from the vault, {quarantined} encrypted/rogue file(s) quarantined, {len(missing)} had no clean backup.")
                self.store.save_incident(inc)
            self._resync()
            return result

    def _resync(self) -> None:
        """After restore: rescan silently so the repair itself is not reported as an attack."""
        skip = {os.path.abspath(str(config.DATA_DIR))}
        for folder in list(self.cfg["folders"]):
            self.snap[folder] = monitor.scan(folder, {}, skip)
        self.detector = self._new_detector()
        self.res = {"score": 0, "level": "normal", "signals": [], "window_events": 0, "changes_in_window": 0}

    # ------------------------------------------------------------ backups
    def _backup(self, now: float) -> None:
        if not self.cfg["vault_enabled"] or self.incident is not None or self.res["score"] >= 20:
            return
        done = 0
        hot = {e["path"] for e in self.detector._events if e["flags"]}
        for folder, files in list(self.snap.items()):
            for path, info in list(files.items()):
                if path in hot or now - info.mtime_ns / 1e9 < 2.0:
                    continue
                if self.vault.needs_backup(path, info) and self.vault.backup(path, info):
                    done += 1
                    if done >= config.BACKUPS_PER_CYCLE:
                        return

    # ------------------------------------------------------------ state for the UI
    def state(self) -> dict:
        with self.lock:
            now = int(time.time())
            series = [self.series.get(t, 0) for t in range(now - 119, now + 1)]
            inc = self.incident
            recent = self.store.incidents(10)
            if inc:
                recent = [dict(inc)] + [r for r in recent if r["id"] != inc["id"]]
            def brief(i):
                return {"id": i.get("id"), "started_at": i.get("started_at"), "ended_at": i.get("ended_at"), "status": i.get("status"), "peak": i.get("peak"),
                        "level": i.get("level"), "signals": i.get("signals", []), "files_affected": i.get("files_affected", 0), "restore_count": len(i.get("restore_paths", [])), "actions": i.get("actions", [])[-12:],
                        "suspects": i.get("suspects", []), "contained": i.get("contained", False), "containing": i.get("containing", False), "restored": i.get("restored")}
            canaries = self.canary_paths()
            feed = [{**e, "canary": e["path"] in canaries} for e in list(self.feed)[:60]]
            return {"version": __version__, "running": self.running, "platform": sys.platform, "settings": dict(self.cfg),
                    "folders": [{"path": f, "files": len(self.snap.get(f, {})), "ready": f in self.snap} for f in self.cfg["folders"]],
                    "score": self.res["score"], "level": self.res["level"], "signals": self.res["signals"],
                    "active": brief(inc) if inc else None, "incidents": [brief(i) for i in recent],
                    "feed": feed, "series": series, "canaries": len(canaries), "vault": self.store.vault_stats(),
                    "stats": {**self.stats, "total_events": self.total_events, "files": sum(len(v) for v in self.snap.values())}}
