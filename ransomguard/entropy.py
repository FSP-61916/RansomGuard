"""Shannon entropy and file-type signatures (pure functions)."""
from __future__ import annotations

import math
from collections import Counter
from typing import Optional

MAGICS = ((b"PK\x03\x04", "zip/office"), (b"%PDF", "pdf"), (b"\x89PNG", "png"), (b"\xff\xd8\xff", "jpeg"), (b"GIF8", "gif"),
          (b"MZ", "exe"), (b"Rar!", "rar"), (b"7z\xbc\xaf", "7z"), (b"\x1f\x8b", "gzip"), (b"SQLite format", "sqlite"),
          (b"\xd0\xcf\x11\xe0", "ole-office"), (b"ID3", "mp3"), (b"RIFF", "riff"))
# Formats that are naturally compressed: high entropy is NORMAL for them, so entropy alone proves nothing.
NATURAL_HIGH_EXT = {".zip", ".jpg", ".jpeg", ".png", ".gif", ".mp3", ".mp4", ".mkv", ".avi", ".mov", ".7z", ".rar", ".gz", ".bz2", ".xz",
                    ".docx", ".xlsx", ".pptx", ".odt", ".ods", ".pdf", ".webp", ".flac", ".aac", ".apk", ".jar", ".iso", ".cab", ".msi"}


def shannon(data: bytes) -> float:
    """Bits per byte, 0.0 (all identical) to 8.0 (uniformly random, like good encryption)."""
    n = len(data)
    if n == 0:
        return 0.0
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def detect_magic(head: bytes) -> Optional[str]:
    for sig, name in MAGICS:
        if head.startswith(sig):
            return name
    sample = head[:512]
    if sample:
        try:
            text = sample.decode("utf-8")
        except UnicodeDecodeError:
            try:
                text = sample[:-3].decode("utf-8")
            except UnicodeDecodeError:
                return None
        printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
        if printable / max(1, len(text)) > 0.95:
            return "text"
    return None
