"""Regression tests for the Windows containment path, vault accounting and the desktop launcher helpers."""
import json
import os
import subprocess
import tempfile
import threading
import unittest
from types import SimpleNamespace
from unittest import mock

from ransomguard import config, desktop, responder
from ransomguard.engine import Engine
from ransomguard.monitor import FileInfo
from ransomguard.server import serve
from ransomguard.store import Store
from ransomguard.vault import Vault


class WindowsTopWriters(unittest.TestCase):
    def test_utf8_bom_from_powershell_is_tolerated(self):
        """PowerShell 5.1 can prefix its output with a BOM; that used to make containment find 'no suspect'."""
        payload = b"\xef\xbb\xbf" + json.dumps([{"pid": 4242, "name": "evil.exe", "exe": "C:\\Users\\x\\evil.exe", "bytes": 9_000_000}]).encode()
        fake = SimpleNamespace(stdout=payload, stderr=b"", returncode=0)
        with mock.patch.object(responder, "is_windows", return_value=True), mock.patch.object(responder.shutil, "which", return_value="powershell.exe"), \
                mock.patch.object(config.TOP_WRITERS_PS1.__class__, "exists", return_value=True), \
                mock.patch.object(subprocess, "CREATE_NO_WINDOW", 0, create=True), mock.patch.object(responder.subprocess, "run", return_value=fake):
            rows = responder.top_writers(1)
        self.assertEqual([r["pid"] for r in rows], [4242])

    def test_system_root_on_any_drive_is_protected(self):
        with mock.patch.dict(os.environ, {"SystemRoot": "D:\\WINNT"}):
            self.assertTrue(responder.is_protected(1234, "foo.exe", "D:\\WINNT\\System32\\foo.exe"))
            self.assertFalse(responder.is_protected(1234, "foo.exe", "D:\\Tools\\foo.exe"))


class VaultAccounting(unittest.TestCase):
    def test_rebackup_does_not_double_count_toward_the_limit(self):
        with tempfile.TemporaryDirectory() as d:
            store = Store(":memory:")
            vault = Vault(store, os.path.join(d, "vault"))
            f = os.path.join(d, "a.txt")
            with open(f, "w") as fh:
                fh.write("x" * 1000)
            st = os.stat(f)
            info = FileInfo(st.st_size, st.st_mtime_ns, 1, 4.0, "text")
            self.assertTrue(vault.backup(f, info))
            with mock.patch.object(config, "VAULT_MAX_TOTAL", 1500):
                self.assertTrue(vault.backup(f, info))      # 1000 replaces 1000; it must not count as 2000


class DesktopHelpers(unittest.TestCase):
    def test_single_instance_probe(self):
        with tempfile.TemporaryDirectory() as d:
            store = Store(os.path.join(d, "t.db"))
            engine = Engine(store, Vault(store, os.path.join(d, "v")), cfg=dict(config.DEFAULTS), persist=False)
            port = desktop.free_port()
            self.assertFalse(desktop.already_running(port))
            srv = serve(engine, port)
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            try:
                self.assertTrue(desktop.already_running(port))
                self.assertFalse(desktop.port_free(port))
            finally:
                srv.shutdown()
                srv.server_close()


if __name__ == "__main__":
    unittest.main()
