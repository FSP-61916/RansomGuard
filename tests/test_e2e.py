"""End-to-end: real engine + real files + a real encrypting process that RansomGuard must find and kill."""
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

from ransomguard import config, responder
from ransomguard.engine import Engine
from ransomguard.server import make_handler, serve
from ransomguard.store import Store
from ransomguard.vault import Vault
from tests.helpers import ROOT, make_zone, read_tree, wait_for

LINUX = sys.platform.startswith("linux")


def make_engine(tmp, **cfg):
    store = Store(Path(tmp) / "t.db")
    c = dict(config.DEFAULTS, interval=0.2, quiet_s=8, **cfg)
    patcher = mock.patch.object(config, "QUARANTINE_DIR", Path(tmp) / "quarantine")
    patcher.start()
    return Engine(store, Vault(store, Path(tmp) / "vault"), cfg=c, persist=False), patcher


@unittest.skipUnless(LINUX or os.name == "nt", "needs /proc or Windows process APIs")
class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.zone = make_zone(Path(self.tmp) / "zone", 48)
        self.engine, self.patcher = make_engine(self.tmp, auto_respond=True)
        self.addCleanup(self.patcher.stop)
        self.addCleanup(self.engine.stop)
        self.proc = None

    def tearDown(self):
        if self.proc and self.proc.poll() is None:
            self.proc.kill()

    def start_and_wait_for_vault(self):
        self.engine.add_folder(self.zone)
        self.engine.start()
        self.assertTrue(wait_for(lambda: self.engine.store.vault_stats()["files"] >= self.engine.state()["stats"]["files"] > 40, 40), "vault never filled")

    def attack(self, rate=12):
        self.proc = subprocess.Popen([sys.executable, str(ROOT / "tools" / "test_attacker.py"), self.zone, "--rate", str(rate)], stdout=subprocess.PIPE, text=True)

    def test_quiet_folder_raises_no_incident_and_normal_edits_are_ignored(self):
        self.start_and_wait_for_vault()
        txt = next(Path(self.zone).rglob("doc_*.txt"))
        for i in range(5):
            txt.write_text(txt.read_text() + f"\nperson edit {i}\n"); time.sleep(0.3)
        time.sleep(1.5)
        st = self.engine.state()
        self.assertIsNone(st["active"]); self.assertEqual(st["level"], "normal")
        self.assertGreater(st["stats"]["total_events"], 0)          # the edits WERE seen, just not alarming

    def test_detect_kill_and_restore(self):
        self.start_and_wait_for_vault()
        original = {k: v for k, v in read_tree(self.zone).items() if not k.startswith(".ransomguard")}
        total_targets = len(original)
        self.attack(rate=12)
        self.assertTrue(wait_for(lambda: self.engine.state()["active"] is not None, 20), "no alert raised")
        self.assertTrue(wait_for(lambda: (self.engine.state()["active"] or {}).get("contained"), 25), f"not contained: {self.engine.state()['active']}")
        self.assertTrue(wait_for(lambda: self.proc.poll() is not None, 5), "attacker still running after containment")
        self.assertEqual(self.proc.returncode, -9)                  # SIGKILL from RansomGuard, not a clean finish
        encrypted = sum(1 for k in read_tree(self.zone) if k.endswith(".locked"))
        self.assertLess(encrypted, total_targets)                    # stopped part-way: the rest was saved
        time.sleep(1.5)                                             # let the scanner see the final state
        st = self.engine.state()
        inc = st["active"]
        self.assertGreaterEqual(inc["peak"], 75)
        ids = {s["id"] for s in inc["signals"]}
        self.assertTrue({"entropy", "rename"} <= ids or {"destroyed", "rename"} <= ids, ids)
        self.assertTrue(any("Stopped suspect process" in a["text"] for a in inc["actions"]))
        self.assertEqual(inc["suspects"][0]["pid"], self.proc.pid)

        result = self.engine.restore(inc["id"])
        self.assertGreater(result["restored"], 0)
        after = {k: v for k, v in read_tree(self.zone).items() if not k.startswith(".ransomguard") and not k.startswith("README_DECRYPT")}
        after = {k: v for k, v in after.items() if not k.startswith(("!_budget", "zz_old"))}
        orig = {k: v for k, v in original.items() if not k.startswith(("!_budget", "zz_old"))}
        self.assertEqual(sorted(after), sorted(orig), "files missing or leftovers after restore")
        bad = [k for k in orig if after[k] != orig[k]]
        self.assertEqual(bad, [], "restored files differ from the originals")
        self.assertEqual(result["no_backup"], 0)

    def test_without_auto_contain_nothing_is_killed_until_asked(self):
        self.engine.update_settings({"auto_respond": False})
        self.start_and_wait_for_vault()
        self.attack(rate=6)
        self.assertTrue(wait_for(lambda: (self.engine.state()["active"] or {}).get("level") == "critical", 25))
        time.sleep(1.5)
        self.assertIsNone(self.proc.poll(), "process was killed although auto-contain is off")
        self.engine.contain()
        self.assertTrue(wait_for(lambda: self.proc.poll() is not None, 15), "manual containment failed")

    def test_decoy_file_alone_triggers_alert(self):
        self.start_and_wait_for_vault()
        canary = next(iter(self.engine.canary_paths()))
        Path(canary).write_text("tampered")
        self.assertTrue(wait_for(lambda: self.engine.state()["active"] is not None, 10))
        self.assertIn("canary", {s["id"] for s in self.engine.state()["active"]["signals"]})


@unittest.skipUnless(LINUX, "needs /proc")
class ResponderTests(unittest.TestCase):
    def test_top_writer_is_found_and_killed(self):
        code = "import time\nf=open('/tmp/rg_writer.bin','wb')\nwhile True:\n    f.write(b'x'*65536); f.flush(); time.sleep(0.01)\n"
        p = subprocess.Popen([sys.executable, "-c", code])
        self.addCleanup(lambda: p.poll() is None and p.kill())
        time.sleep(0.5)
        rows = responder.top_writers(1.0)
        self.assertEqual(rows[0]["pid"], p.pid)
        ok, _ = responder.kill(p.pid, rows[0]["name"], rows[0]["exe"])
        self.assertTrue(ok)
        self.assertTrue(wait_for(lambda: p.poll() is not None, 5))

    def test_protected_processes_are_never_killed(self):
        self.assertTrue(responder.is_protected(os.getpid(), "python3", None))
        self.assertTrue(responder.is_protected(1, "init", None))
        self.assertTrue(responder.is_protected(4321, "svchost.exe", r"C:\Windows\System32\svchost.exe"))
        ok, msg = responder.kill(os.getpid(), "python3")
        self.assertFalse(ok); self.assertIn("protected", msg)


class ServerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.engine, p = make_engine(self.tmp)
        self.addCleanup(p.stop); self.addCleanup(self.engine.stop)
        self.srv = serve(self.engine, 0); self.port = self.srv.server_address[1]
        self.srv.RequestHandlerClass = make_handler(self.engine, self.port)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.addCleanup(lambda: (self.srv.shutdown(), self.srv.server_close()))

    def req(self, path, method="GET", body=None, headers=None):
        h = {"Host": f"127.0.0.1:{self.port}", **(headers or {})}
        r = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", method=method, headers=h, data=json.dumps(body).encode() if body is not None else None)
        try:
            with urllib.request.urlopen(r) as resp:
                return resp.status, json.loads(resp.read() or b"{}") if "json" in resp.headers.get("Content-Type", "") else resp.read()
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read() or b"{}")

    def post(self, path, body=None):
        return self.req(path, "POST", body or {}, {"X-Requested-With": "ransomguard", "Content-Type": "application/json"})

    def test_state_when_empty(self):
        code, st = self.req("/api/state")
        self.assertEqual((code, st["running"], st["folders"], st["level"]), (200, False, [], "normal"))
        self.assertEqual(len(st["series"]), 120)

    def test_security_checks(self):
        self.assertEqual(self.req("/api/state", headers={"Host": "evil.example"})[0], 403)
        self.assertEqual(self.req("/api/folders", "POST", {"path": "/tmp"}, {"Content-Type": "application/json"})[0], 403)
        self.assertEqual(self.req("/api/folders", "POST", {"path": "/tmp"}, {"X-Requested-With": "ransomguard", "Origin": "http://evil.example"})[0], 403)

    def test_add_folder_validation_and_settings(self):
        self.assertEqual(self.post("/api/folders", {"path": "/"})[0], 400)
        self.assertEqual(self.post("/api/folders", {"path": "/etc"})[0], 400)
        self.assertEqual(self.post("/api/monitor", {"running": True})[0], 409)       # nothing to protect yet
        self.assertEqual(self.post("/api/settings", {"auto_respond": "yes"})[0], 400)
        self.assertEqual(self.post("/api/settings", {"interval": 0})[0], 400)
        self.assertEqual(self.post("/api/settings", {"alert_threshold": 90, "critical_threshold": 80})[0], 400)
        code, st = self.post("/api/settings", {"auto_respond": True})
        self.assertEqual((code, st["settings"]["auto_respond"]), (200, True))

    def test_add_protect_and_remove_folder_via_api(self):
        zone = make_zone(Path(self.tmp) / "zone", 16)
        code, st = self.post("/api/folders", {"path": zone})
        self.assertEqual(code, 200)
        self.assertTrue(wait_for(lambda: self.req("/api/state")[1]["folders"][0]["files"] > 10, 10))
        self.assertGreaterEqual(self.req("/api/state")[1]["canaries"], 2)            # decoys planted
        self.assertEqual(self.post("/api/folders", {"path": zone})[0], 409)
        self.assertEqual(self.post("/api/folders/remove", {"path": zone})[0], 200)
        self.assertFalse(any(n.startswith("!_budget") for n in os.listdir(zone)))     # decoys cleaned up


if __name__ == "__main__":
    unittest.main()
