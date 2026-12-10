import copy
import json
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
FROZEN = bool(getattr(sys, "frozen", False))          # True when running as the packaged RansomGuard.exe
# Packaged .exe: program files are read-only/temporary, so keep user data in %LOCALAPPDATA%\RansomGuard.
_DEFAULT_DATA = Path(os.environ.get("LOCALAPPDATA") or Path.home()) / "RansomGuard" if FROZEN else ROOT / "data"
DATA_DIR = Path(os.environ.get("RANSOMGUARD_DATA_DIR", _DEFAULT_DATA))
VAULT_DIR = DATA_DIR / "vault"
QUARANTINE_DIR = DATA_DIR / "quarantine"
DB_PATH = DATA_DIR / "ransomguard.db"
SETTINGS_PATH = DATA_DIR / "settings.json"
STATIC_DIR = Path(__file__).resolve().parent / "static"
TOP_WRITERS_PS1 = ROOT / "scripts" / "top-writers.ps1"
HOST = "127.0.0.1"
DEFAULT_PORT = 8081

DEFAULTS = {
    "folders": [],
    "auto_respond": False,        # kill the suspect process automatically on a critical alert
    "canaries": True,             # plant decoy files that no legitimate program touches
    "interval": 1.0,              # seconds between folder scans
    "window_s": 15,               # detector looks at events from the last N seconds
    "alert_threshold": 50,
    "critical_threshold": 75,
    "quiet_s": 20,                # incident ends after this long below score 20
    "vault_enabled": True,
}
LIMITS = {"interval": (0.2, 30.0), "window_s": (3, 120), "alert_threshold": (10, 100), "critical_threshold": (20, 100), "quiet_s": (5, 300)}
MAX_FILES = 50000
HEAD_BYTES = 65536
VAULT_MAX_FILE = 50 * 1024 * 1024
VAULT_MAX_TOTAL = 1024 * 1024 * 1024
BACKUPS_PER_CYCLE = 40


def load_settings(path: Path = SETTINGS_PATH) -> dict:
    cfg = copy.deepcopy(DEFAULTS)
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
        for k in DEFAULTS:
            if k in data:
                cfg[k] = copy.deepcopy(data[k])
    except (OSError, ValueError):
        pass
    return cfg


def save_settings(cfg: dict, path: Path = SETTINGS_PATH) -> None:
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    tmp = Path(str(path) + ".tmp")
    tmp.write_text(json.dumps({k: cfg[k] for k in DEFAULTS}, indent=2), encoding="utf-8")
    os.replace(tmp, path)
