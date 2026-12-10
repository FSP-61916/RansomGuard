"""Behavioural scoring (pure, no I/O). Combines several weak signals into one 0-100 threat score."""
from __future__ import annotations

from collections import deque

SIGNALS = {
    "canary": "Decoy (canary) file touched",
    "mass_modify": "Many files modified in a short time",
    "entropy": "Files turned into random-looking data (high entropy)",
    "destroyed": "Documents lost their file-type signature",
    "rename": "Mass renaming / new extensions",
    "ransom_note": "Ransom-note file appeared",
    "mass_delete": "Many files deleted",
}
LEVELS = ((75, "critical"), (50, "high"), (25, "elevated"), (0, "normal"))


def level_for(score: int, critical: int = 75, alert: int = 50) -> str:
    if score >= critical:
        return "critical"
    if score >= alert:
        return "high"
    if score >= 25:
        return "elevated"
    return "normal"


class Detector:
    def __init__(self, window_s: float = 15.0, alert: int = 50, critical: int = 75):
        self.window_s, self.alert, self.critical = window_s, alert, critical
        self._events: deque = deque()

    def feed(self, events: list[dict]) -> None:
        self._events.extend(events)

    def evaluate(self, now: float) -> dict:
        cutoff = now - self.window_s
        while self._events and self._events[0]["t"] < cutoff:
            self._events.popleft()
        ev = list(self._events)
        mods = sum(1 for e in ev if e["kind"] in ("modified", "renamed", "created"))
        counts = {
            "canary": sum(1 for e in ev if "canary" in e["flags"]),
            "mass_modify": sum(1 for e in ev if e["kind"] == "modified"),
            "entropy": sum(1 for e in ev if "high_entropy" in e["flags"]),
            "destroyed": sum(1 for e in ev if "content_destroyed" in e["flags"]),
            "rename": sum(1 for e in ev if "ext_changed" in e["flags"] or "suspicious_ext" in e["flags"]),
            "ransom_note": sum(1 for e in ev if "ransom_note" in e["flags"]),
            "mass_delete": sum(1 for e in ev if e["kind"] == "deleted"),
        }
        points = {
            "canary": 60 if counts["canary"] else 0,
            "mass_modify": 40 if counts["mass_modify"] >= 30 else 25 if counts["mass_modify"] >= 10 else 0,
            "entropy": 55 if counts["entropy"] >= 15 else 40 if counts["entropy"] >= 5 else 15 if counts["entropy"] >= 2 else 0,
            "destroyed": 55 if counts["destroyed"] >= 10 else 40 if counts["destroyed"] >= 4 else 15 if counts["destroyed"] >= 2 else 0,
            "rename": 30 if counts["rename"] >= 5 else 0,
            "ransom_note": 40 if counts["ransom_note"] else 0,
            "mass_delete": 20 if counts["mass_delete"] >= 10 else 0,
        }
        score = min(100, sum(points.values()))
        signals = [{"id": k, "label": SIGNALS[k], "count": counts[k], "points": points[k]} for k in SIGNALS if points[k]]
        signals.sort(key=lambda s: -s["points"])
        return {"score": score, "level": level_for(score, self.critical, self.alert), "signals": signals,
                "window_events": len(ev), "changes_in_window": mods}
