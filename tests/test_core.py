import os
import tempfile
import time
import unittest
import zipfile

from ransomguard import detector, entropy, monitor
from ransomguard.engine import EngineError, validate_folder
from tests.helpers import ROOT, make_zone


def xor_encrypt(data: bytes) -> bytes:   # real random-looking bytes, like encryption output
    return os.urandom(len(data))


class TestEntropy(unittest.TestCase):
    def test_values(self):
        self.assertEqual(entropy.shannon(b"\x00" * 1000), 0.0)
        self.assertGreater(entropy.shannon(os.urandom(65536)), 7.99)
        self.assertLess(entropy.shannon(b"the quick brown fox jumps over the lazy dog " * 50), 5.0)

    def test_magic(self):
        self.assertEqual(entropy.detect_magic(b"PK\x03\x04rest"), "zip/office")
        self.assertEqual(entropy.detect_magic(b"%PDF-1.7"), "pdf")
        self.assertEqual(entropy.detect_magic(b"hello world, plain text\n" * 5), "text")
        self.assertIsNone(entropy.detect_magic(os.urandom(600)))


class TestScanDiff(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        make_zone(self.d, 16)

    def snap(self, prev=None):
        return monitor.scan(self.d, prev or {}, set())

    def test_no_change_no_events(self):
        a = self.snap()
        self.assertEqual(monitor.diff(a, self.snap(a), time.time()), [])

    def test_created_modified_deleted(self):
        a = self.snap()
        p_new = os.path.join(self.d, "new.txt"); open(p_new, "w").write("hello " * 100)
        p_mod = next(p for p in a if p.endswith(".txt"))
        with open(p_mod, "a") as f: f.write("more text added by a person\n")
        p_del = next(p for p in a if p.endswith(".csv")); os.remove(p_del)
        ev = {(e["kind"], e["path"]): e for e in monitor.diff(a, self.snap(a), time.time())}
        self.assertIn(("created", p_new), ev); self.assertIn(("modified", p_mod), ev); self.assertIn(("deleted", p_del), ev)
        self.assertEqual(ev[("modified", p_mod)]["flags"], [])      # a normal edit raises no flags

    @unittest.skipIf(os.name == "nt" and False, "")
    def test_rename_detected_by_inode(self):
        a = self.snap()
        p = next(p for p in a if p.endswith(".md"))
        os.rename(p, p + ".locked")
        ev = monitor.diff(a, self.snap(a), time.time())
        r = [e for e in ev if e["kind"] == "renamed"]
        self.assertEqual((len(r), r[0]["old_path"], "ext_changed" in r[0]["flags"]), (1, p, True))

    def test_encrypted_text_file_flags(self):
        a = self.snap()
        p = next(p for p in a if p.endswith(".txt"))
        size = os.path.getsize(p); open(p, "wb").write(os.urandom(size))
        e = [e for e in monitor.diff(a, self.snap(a), time.time()) if e["path"] == p][0]
        self.assertTrue({"high_entropy", "content_destroyed"} <= set(e["flags"]))

    def test_encrypted_docx_caught_by_signature_not_entropy(self):
        a = self.snap()
        p = next(p for p in a if p.endswith(".docx"))
        size = os.path.getsize(p); open(p, "wb").write(os.urandom(size))
        e = [e for e in monitor.diff(a, self.snap(a), time.time()) if e["path"] == p][0]
        self.assertIn("content_destroyed", e["flags"])
        self.assertNotIn("high_entropy", e["flags"])                # docx is naturally high-entropy

    def test_legit_docx_save_not_flagged(self):
        a = self.snap()
        p = next(p for p in a if p.endswith(".docx"))
        with zipfile.ZipFile(p, "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("word/document.xml", "<w:document>edited by a person</w:document>" * 40)
        e = [e for e in monitor.diff(a, self.snap(a), time.time()) if e["path"] == p][0]
        self.assertEqual(e["flags"], [])

    def test_ransom_note_flag(self):
        a = self.snap()
        open(os.path.join(self.d, "README_DECRYPT.txt"), "w").write("Your files are encrypted. Send bitcoin to the wallet address.")
        e = [e for e in monitor.diff(a, self.snap(a), time.time()) if e["path"].endswith("README_DECRYPT.txt")][0]
        self.assertIn("ransom_note", e["flags"])

    def test_copying_a_big_zip_in_is_not_suspicious(self):
        a = self.snap()
        with zipfile.ZipFile(os.path.join(self.d, "archive.zip"), "w", zipfile.ZIP_DEFLATED) as z:
            z.writestr("x.bin", os.urandom(30000))
        e = [e for e in monitor.diff(a, self.snap(a), time.time()) if e["path"].endswith("archive.zip")][0]
        self.assertEqual(e["flags"], [])


def ev(kind="modified", flags=(), t=0.0, path="x"):
    return {"t": t, "kind": kind, "path": path, "old_path": None, "flags": list(flags)}


class TestDetector(unittest.TestCase):
    def run_events(self, events, now=10.0):
        d = detector.Detector(15, 50, 75); d.feed(events); return d.evaluate(now)

    def test_quiet_is_normal(self):
        self.assertEqual(self.run_events([ev(t=9)])["level"], "normal")

    def test_ransomware_pattern_is_critical(self):
        events = [ev("renamed", ["high_entropy", "content_destroyed", "ext_changed"], t=8, path=f"f{i}") for i in range(20)]
        r = self.run_events(events)
        self.assertEqual((r["level"], r["score"]), ("critical", 100))

    def test_bulk_legit_edit_stays_below_alert(self):
        r = self.run_events([ev("modified", [], t=9, path=f"f{i}") for i in range(40)])
        self.assertLess(r["score"], 50)

    def test_canary_alone_is_high(self):
        r = self.run_events([ev("modified", ["canary"], t=9)])
        self.assertEqual((r["score"], r["level"]), (60, "high"))

    def test_old_events_expire_from_window(self):
        d = detector.Detector(15, 50, 75)
        d.feed([ev("modified", ["canary"], t=0)])
        self.assertEqual(d.evaluate(10)["score"], 60)
        self.assertEqual(d.evaluate(40)["score"], 0)

    def test_signals_explain_the_score(self):
        r = self.run_events([ev("modified", ["high_entropy"], t=9, path=f"f{i}") for i in range(6)])
        self.assertEqual([s["id"] for s in r["signals"]], ["entropy"])


class TestValidation(unittest.TestCase):
    def test_rejects_bad_folders(self):
        for bad in ("", "/definitely/not/here", "/", "/etc", "/usr/lib"):
            with self.assertRaises(EngineError, msg=bad):
                validate_folder(bad)

    def test_accepts_real_folder(self):
        d = tempfile.mkdtemp()
        self.assertEqual(validate_folder(d), os.path.realpath(d))

    def test_attacker_refuses_outside_test_zone(self):
        import subprocess, sys
        d = tempfile.mkdtemp(); open(os.path.join(d, "important.txt"), "w").write("keep me")
        r = subprocess.run([sys.executable, str(ROOT / "tools" / "test_attacker.py"), d], capture_output=True, text=True)
        self.assertEqual(r.returncode, 2)
        self.assertEqual(open(os.path.join(d, "important.txt")).read(), "keep me")


if __name__ == "__main__":
    unittest.main()
