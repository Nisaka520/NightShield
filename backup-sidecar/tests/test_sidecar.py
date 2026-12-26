"""All test roots live under .lab, including restic's synthetic repository."""
import contextlib
from datetime import date, timedelta
import importlib.util
import io
import os
from pathlib import Path
import secrets
import socket
import struct
import subprocess
import tempfile
import threading
import time
import unittest
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("uvside", ROOT / "sidecar" / "uvside.py")
s = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(s)
GFS_SPEC = importlib.util.spec_from_file_location("gfs", ROOT / "sidecar/linux/gfs.py")
gfs = importlib.util.module_from_spec(GFS_SPEC)
GFS_SPEC.loader.exec_module(gfs)


def fake(archive=False, n=8192):
    overhead = 32 * ((n + s.BLOCK - 1) // s.BLOCK) if archive else 16
    return struct.pack("<8sHH4B4I", b"USBENC01" if archive else b"USBVLT01",
                       1, 80, 1, 19, 1, 1, 262144, 3, 4, s.BLOCK if archive else 0
                       ) + secrets.token_bytes(40) + struct.pack("<Q", n) + secrets.token_bytes(n + overhead)


class Sidecar(unittest.TestCase):
    def setUp(self):
        lab = ROOT / ".lab"
        lab.mkdir(exist_ok=True)
        tmp = tempfile.TemporaryDirectory(dir=lab)
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.data = self.root / "data"
        self.data.mkdir()
        self.main = self.data / s.MAIN
        self.main.write_bytes(fake())
        (self.data / "main.lock").touch()
        self.store = self.root / "cold"
        s.init(self.store)
        quiet = contextlib.redirect_stdout(io.StringIO())
        quiet.__enter__()
        self.addCleanup(quiet.__exit__, None, None, None)

    def test_lock_and_paths(self):
        with s.reader(self.data / "main.lock", True), self.assertRaises((s.Halt, OSError)):
            s.sync(self.data, self.store)
        for p in [self.data / "forbidden", self.data / "backups"]:
            with self.assertRaises(s.Halt):
                s.init(p)
            self.assertFalse(p.exists())
        with self.assertRaises(s.Halt):
            s.checkout(self.store, self.data / "restore")
        (self.data / "main.lock").unlink()
        with self.assertRaises(OSError):
            s.sync(self.data, self.store)
        self.assertFalse((self.data / "main.lock").exists())

    def test_header(self):
        original = self.main.read_bytes()
        for offset, b in [(8, b"\0"), (15, b"\0"), (16, struct.pack("<I", 65536)),
                          (10, b"M"), (14, b"\x02"), (12, b"\0"), (13, b"\0"),
                          (20, b"\1"), (24, b"\1"), (28, b"\1"), (73, b"\0")]:
            with self.subTest(offset=offset):
                self.main.write_bytes(original[:offset] + b + original[offset+len(b):])
                with self.assertRaises(s.Halt):
                    s.sync(self.data, self.store)
        for data in [original[:79], original[:-1], secrets.token_bytes(32)]:
            with self.assertRaises(s.Halt):
                s.header(data[:80], len(data), False)
        enc = fake(True, s.BLOCK + 1)
        s.header(enc[:80], len(enc), True)
        with self.assertRaises(s.Halt):
            s.header(enc[:48] + bytes([255]) * 24 + enc[72:80], len(enc), True)
        self.assertEqual(s.history(self.store), [])

    def test_incremental_and_repair(self):
        backups = self.data / "backups"
        backups.mkdir()
        old = backups / ("a" * 32 + ".vault")
        old.write_bytes(fake())
        arc = self.root / "encrypted"
        arc.mkdir()
        (arc / "pack.uvenc").write_bytes(fake(True))
        for d in [self.data, backups, arc]:
            (d / "excluded.key").write_bytes(secrets.token_bytes(32))
        initial = {p: p.read_bytes() for p in self.data.rglob("*") if p.is_file()}
        s.sync(self.data, self.store, arc)
        first = {p: p.stat().st_mtime_ns for p in self.store.rglob("*") if p.is_file()}
        s.sync(self.data, self.store, arc)
        self.assertTrue(all(p.stat().st_mtime_ns == t for p, t in first.items()))
        self.assertEqual(len(list((self.store / "objects").iterdir())), 3)
        self.assertEqual(len(s.history(self.store)), 1)
        s.audit(self.store)
        obj = self.store / "objects" / s.digest(self.main) / "blob"
        broken = bytearray(obj.read_bytes())
        broken[300] ^= 1
        obj.write_bytes(broken)
        target = self.root / "recover"
        with self.assertRaises(s.Halt):
            s.audit(self.store)
        with self.assertRaises(s.Halt):
            s.checkout(self.store, target)
        self.assertFalse(target.exists())
        s.checkout(self.store, target, repair=True)
        self.assertTrue((target / s.MAIN).read_bytes() == self.main.read_bytes())
        self.assertTrue((target / "backups" / old.name).read_bytes() == old.read_bytes())
        self.assertTrue((target / "archives/pack.uvenc").read_bytes() == (arc / "pack.uvenc").read_bytes())
        self.assertTrue(obj.read_bytes() == broken)
        self.assertFalse(list(target.rglob("*.key")))
        self.assertTrue(initial == {p: p.read_bytes() for p in self.data.rglob("*") if p.is_file()})

    def test_separate_single_factor_store(self):
        isolated = self.root / "single"
        s.init(isolated, single_factor=True)
        content = bytearray(self.main.read_bytes())
        content[15] = 0
        self.main.write_bytes(content)
        s.sync(self.data, isolated)
        s.audit(isolated)
        s.checkout(isolated, self.root / "single-out")
        with self.assertRaises(s.Halt):
            s.sync(self.data, self.store)
        log = isolated / "ledger.log"
        log.write_bytes(log.read_bytes().replace(s.GENESIS[0], s.GENESIS[1]))
        with self.assertRaises(s.Halt):
            s.history(isolated)

    def test_rollback_and_tamper(self):
        old = self.main.read_bytes()
        s.sync(self.data, self.store)
        self.main.write_bytes(fake())
        s.sync(self.data, self.store)
        ledger = self.store / "ledger.log"
        trusted = ledger.read_bytes()
        self.main.write_bytes(old)
        with self.assertRaisesRegex(s.Halt, "ROLLBACK"):
            s.sync(self.data, self.store)
        self.assertTrue(ledger.read_bytes() == trusted)
        ledger.write_bytes(trusted[:-1])
        with self.assertRaises(s.Halt):
            s.audit(self.store)

    def test_untrusted_catalog_and_disguised_file(self):
        for path in ["../main.vault", "archives/CON.uvenc", "data/hidden", "archives/x.key"]:
            with self.assertRaises(s.Halt):
                s.parse(s.encode({path: ["a" * 64, 200], s.MAIN: ["b" * 64, 200]}))
        arc = self.root / "arc"
        arc.mkdir()
        (arc / "fake.uvenc").write_bytes(secrets.token_bytes(32))
        with self.assertRaises(s.Halt):
            s.sync(self.data, self.store, arc)
        os.link(self.main, self.root / "alias")
        with self.assertRaises(s.Halt):
            s.sync(self.data, self.store)

    def test_powershell(self):
        def shell(tool, *args):
            subprocess.run(["pwsh", "-NoProfile", "-File", str(ROOT / "sidecar" / tool),
                            "-Store", self.store, *args], stdout=subprocess.DEVNULL, check=True)
        shell("Sync.ps1", "-Data", self.data)
        shell("Checkout.ps1", "-Target", self.root / "out")
        self.assertTrue(s.digest(self.root / "out/main.vault") == s.digest(self.main))

    def test_failed_acks_and_corrupt_parity(self):
        with patch.object(s, "send", side_effect=s.Halt("denied")), self.assertRaises(s.Halt):
            s.sync(self.data, self.store, host="uvbox")
        self.assertFalse(s.history(self.store))
        s.sync(self.data, self.store)
        arc = self.root / "arc"
        arc.mkdir()
        (arc / "pack.uvenc").write_bytes(fake(True))
        parity = next((self.store / "objects").glob("*/parity/*.vol*.par2"))
        bad = bytearray(parity.read_bytes())
        bad[-1] ^= 1
        parity.write_bytes(bad)
        before = s.history(self.store)
        with self.assertRaises(s.Halt):
            s.sync(self.data, self.store, arc)
        self.assertEqual(before, s.history(self.store))

    def test_gfs(self):
        today = date(2026, 12, 25)
        days = [today-timedelta(days=d) for d in range(2800)]
        expected = set(days[:7])
        for fmt, count in [("%G-W%V", 4), ("%Y-%m", 12), ("%Y", 100)]:
            latest = {day.strftime(fmt): day for day in reversed(days)}
            expected.update(sorted(latest.values(), reverse=True)[:count])
        self.assertEqual(gfs.keep(days), expected)
        self.assertEqual(gfs.keep([]), set())

    def test_append_only_endpoint(self):
        # Local loopback fixture, synthetic data, no production authentication files.
        import http.client
        server = self.root / "rest-server"
        server.mkdir()
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        address = f"127.0.0.1:{port}"
        proc = subprocess.Popen(["rest-server", "--listen", address, "--no-auth",
                                 "--append-only", "--path", server], cwd=self.root,
                                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        try:
            for _ in range(100):
                try:
                    with socket.create_connection(("127.0.0.1", port), timeout=1):
                        break
                except OSError:
                    time.sleep(0.05)
            self.assertIsNone(proc.poll())
            cmd = ["restic", "--no-cache", "--insecure-no-password", "-r",
                   f"rest:http://{address}/lab/"]
            s.run(cmd + ["init"], self.root)
            with patch.object(s, "RESTIC", cmd):
                rows = s.inventory(self.data, None)
                s.receive(self.store, io.BytesIO(s.encode(rows)+self.main.read_bytes()), io.BytesIO())
                s.audit(self.store, weekly=True)
            sid = next((server / "lab/snapshots").iterdir()).name
            conn = http.client.HTTPConnection(address, timeout=5)
            try:
                conn.request("DELETE", f"/lab/snapshots/{sid}")
                self.assertIn(conn.getresponse().status, [401, 403, 405])
            finally:
                conn.close()
            self.assertTrue((server / "lab/snapshots" / sid).is_file())
        finally:
            proc.terminate()
            proc.wait(timeout=10)

    def test_restic_and_remote_protocol(self):
        server = self.root / "server"
        s.init(server)
        cmd = ["restic", "--no-cache", "--insecure-no-password", "-r", str(self.root / "repo")]
        s.run(cmd + ["init"], self.root)
        s.sync(self.data, self.store)
        rows = s.inventory(self.data, None)
        def transfer():
            errors = []
            client, remote = socket.socketpair()
            with client, remote:
                client.settimeout(20)
                remote.settimeout(20)
                def listen():
                    try:
                        with remote.makefile("rwb") as f:
                            s.receive(server, f, f)
                    except Exception as ex:
                        errors.append(ex)
                        remote.shutdown(socket.SHUT_RDWR)
                t = threading.Thread(target=listen)
                t.start()
                with client.makefile("rwb") as f:
                    s.exchange(self.store, rows, f, f)
                t.join()
                self.assertFalse(errors)
        with patch.object(s, "RESTIC", cmd):
            transfer()
            transfer()
            s.audit(server, weekly=True)
            self.assertEqual(len(s.history(server)), 1)
            restored = self.root / "restored"
            s.run(cmd + ["restore", "latest", "--target", str(restored)], self.root)
            sid = s.sha(s.encode(rows))
            man = s.read_small(restored / "sets" / sid / "manifest.sha256")
            self.assertTrue(s.manifest(restored, rows) == man)
            self.main.write_bytes(fake())
            s.sync(self.data, self.store)
            new_rows = s.inventory(self.data, None)
            s.receive(server, io.BytesIO(s.encode(new_rows) + self.main.read_bytes()), io.BytesIO())
            before = s.history(server)
            reply = io.BytesIO()
            with self.assertRaisesRegex(s.Halt, "ROLLBACK"):
                s.receive(server, io.BytesIO(s.encode(rows)), reply)
            self.assertFalse(reply.getvalue())
            self.assertTrue(before == s.history(server))


if __name__ == "__main__":
    unittest.main(verbosity=2)
