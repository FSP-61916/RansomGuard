"""Backup vault: keeps the last known-clean copy of protected files so an attack can be undone."""
from __future__ import annotations

import hashlib
import os
import shutil
from pathlib import Path

from . import config
from .entropy import NATURAL_HIGH_EXT
from .monitor import FileInfo


class Vault:
    def __init__(self, store, directory: Path = config.VAULT_DIR):
        self.store, self.dir = store, Path(directory)
        self.dir.mkdir(parents=True, exist_ok=True)

    def _vpath(self, path: str) -> Path:
        return self.dir / (hashlib.sha256(path.encode("utf-8")).hexdigest() + ".bak")

    def needs_backup(self, path: str, info: FileInfo) -> bool:
        if info.size > config.VAULT_MAX_FILE:
            return False
        row = self.store.vault_get(path)
        if row and row["size"] == info.size and row["mtime_ns"] == info.mtime_ns:
            return False
        if row:  # never overwrite a clean copy with content that looks encrypted
            ext = os.path.splitext(path)[1].lower()
            if info.entropy is not None and info.entropy >= 7.5 and ext not in NATURAL_HIGH_EXT and (row["entropy"] or 0) < 7.0:
                return False
            if row["magic"] and info.magic != row["magic"] and (info.entropy or 0) >= 7.2:
                return False
        return True

    def backup(self, path: str, info: FileInfo) -> bool:
        old = self.store.vault_get(path)          # a re-backup replaces the old copy, so do not count it twice
        if self.store.vault_stats()["bytes"] - (old["size"] if old else 0) + info.size > config.VAULT_MAX_TOTAL:
            return False
        dest = self._vpath(path)
        try:
            shutil.copy2(path, dest)
        except OSError:
            return False
        self.store.vault_put(path, str(dest), info.size, info.mtime_ns, info.magic, info.entropy)
        return True

    def restore(self, path: str) -> bool:
        row = self.store.vault_get(path)
        if not row or not os.path.exists(row["vpath"]):
            return False
        try:
            os.makedirs(os.path.dirname(path), exist_ok=True)
            shutil.copy2(row["vpath"], path)
            return True
        except OSError:
            return False
