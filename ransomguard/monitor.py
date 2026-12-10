"""Folder scanner and change detector. Uses only os/stat, works on Windows and Linux."""
from __future__ import annotations

import os
import re
import time
from dataclasses import dataclass
from typing import Optional

from . import config
from .entropy import NATURAL_HIGH_EXT, detect_magic, shannon

SKIP_NAMES = {"$recycle.bin", "system volume information", ".git", "node_modules", "__pycache__"}
RANSOM_NOTE_NAME = re.compile(r"(read[_ -]?me|decrypt|restore|recover|how[_ -]?to|ransom|unlock|your[_ -]?files)", re.I)
RANSOM_NOTE_TEXT = re.compile(r"(bitcoin|\bbtc\b|decrypt|ransom|your files (are|have been)|private key|wallet address|payment)", re.I)
KNOWN_EXT = NATURAL_HIGH_EXT | {".txt", ".csv", ".json", ".md", ".log", ".xml", ".html", ".htm", ".py", ".js", ".doc", ".xls", ".ppt", ".rtf", ".ini", ".cfg", ".bak", ".tmp", ".sql", ".yaml", ".yml", ".css"}
HIGH = 7.5


@dataclass
class FileInfo:
    size: int
    mtime_ns: int
    ino: int
    entropy: Optional[float]
    magic: Optional[str]


def file_info(path: str) -> Optional[FileInfo]:
    try:
        st = os.stat(path)
    except OSError:
        return None
    entropy = magic = None
    try:
        with open(path, "rb") as f:
            head = f.read(config.HEAD_BYTES)
        entropy, magic = round(shannon(head), 3), detect_magic(head)
    except OSError:
        pass  # locked while being written: no entropy this round
    return FileInfo(st.st_size, st.st_mtime_ns, getattr(st, "st_ino", 0) or 0, entropy, magic)


def scan(root: str, prev: dict, skip: set[str]) -> dict:
    """Return {path: FileInfo}. Unchanged files (same size+mtime) reuse the previous info: cheap for big folders."""
    out: dict[str, FileInfo] = {}
    fresh_after = time.time_ns() - 2_000_000_000   # files touched in the last 2 s are always re-read (timestamps can tie)
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            it = os.scandir(d)
        except OSError:
            continue
        with it:
            for e in it:
                try:
                    if e.is_dir(follow_symlinks=False):
                        if e.name.lower() not in SKIP_NAMES and os.path.abspath(e.path) not in skip:
                            stack.append(e.path)
                    elif e.is_file(follow_symlinks=False):
                        st = e.stat(follow_symlinks=False)
                        p = prev.get(e.path)
                        if p and p.size == st.st_size and p.mtime_ns == st.st_mtime_ns and st.st_mtime_ns < fresh_after:
                            out[e.path] = p
                        else:
                            fi = file_info(e.path)
                            if fi:
                                out[e.path] = fi
                        if len(out) >= config.MAX_FILES:
                            return out
                except OSError:
                    continue
    return out


def _ext(path: str) -> str:
    return os.path.splitext(path)[1].lower()


def _flags(kind: str, path: str, old: Optional[FileInfo], new: Optional[FileInfo], old_path: Optional[str]) -> list[str]:
    f: list[str] = []
    if new is None:
        return f
    natural = _ext(path) in NATURAL_HIGH_EXT or (old_path and _ext(old_path) in NATURAL_HIGH_EXT)
    en, eo = new.entropy, (old.entropy if old else None)
    if en is not None and en >= HIGH and not natural and (eo is None or eo < 7.0):
        f.append("high_entropy")
    if old and old.magic and en is not None and en >= 7.2 and new.magic != old.magic:
        f.append("content_destroyed")      # a Word/PDF/text file that no longer looks like one
    if old_path and _ext(old_path) != _ext(path):
        f.append("ext_changed")
        if _ext(path) not in KNOWN_EXT and (en or 0) >= HIGH:
            f.append("suspicious_ext")
    if kind == "created" and _ext(path) not in KNOWN_EXT and (en or 0) >= HIGH and path.count(".") >= 2:
        f.append("suspicious_ext")          # e.g. report.docx.locked written as a new file
    if kind == "created" and RANSOM_NOTE_NAME.search(os.path.basename(path)) and new.size < 20000 and _ext(path) in (".txt", ".html", ".hta", ".url", ""):
        try:
            with open(path, "r", encoding="utf-8", errors="ignore") as fh:
                if RANSOM_NOTE_TEXT.search(fh.read(4096)):
                    f.append("ransom_note")
        except OSError:
            pass
    return f


def diff(prev: dict, cur: dict, now: float) -> list[dict]:
    """Turn two snapshots into events: created / modified / renamed / deleted, each with detection flags."""
    events: list[dict] = []
    gone = {p: i for p, i in prev.items() if p not in cur}
    new = {p: i for p, i in cur.items() if p not in prev}
    ino_gone = {i.ino: p for p, i in gone.items() if i.ino}
    renamed_src: set[str] = set()

    def ev(kind, path, old_path, old, new_info):
        return {"t": now, "kind": kind, "path": path, "old_path": old_path, "size": new_info.size if new_info else (old.size if old else 0),
                "entropy_old": old.entropy if old else None, "entropy_new": new_info.entropy if new_info else None,
                "flags": _flags(kind, path, old, new_info, old_path)}

    for p, i in new.items():
        src = ino_gone.get(i.ino) if i.ino else None
        if src and src not in renamed_src:
            renamed_src.add(src)
            events.append(ev("renamed", p, src, gone[src], i))
        else:
            events.append(ev("created", p, None, None, i))
    for p, i in cur.items():
        o = prev.get(p)
        if o and (o.size != i.size or o.mtime_ns != i.mtime_ns or o.entropy != i.entropy or o.magic != i.magic):
            events.append(ev("modified", p, None, o, i))
    for p, o in gone.items():
        if p not in renamed_src:
            events.append(ev("deleted", p, None, o, None))
    return events
