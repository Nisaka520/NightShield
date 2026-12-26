"""Self-contained synthetic tests. Run by path with python -I -B."""
import contextlib
import io
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest.mock import patch

TESTS = Path(__file__).resolve().parent
sys.path[:0] = [str(TESTS), str(TESTS.parent)]
import native
import vectors as v
import uv_recover as u


def rebuild(uid, gen, entries):
    raw = bytearray(struct.pack("<4s16sQI", b"VDB1", uid, gen, len(entries)))
    for ident, born, versions in entries:
        raw.extend(struct.pack("<16sQ", ident, born))
        for index, (modified, fields, tags, otp) in enumerate(versions):
            if index == 1:
                raw.append(len(versions) - 1)
            raw.extend(struct.pack("<Q", modified))
            for field in fields:
                raw.extend(v.text(bytes(field)))
            raw.append(len(tags))
            for entry in tags:
                raw.extend(v.text(bytes(entry)))
            raw.append(int(bool(otp)))
            if otp:
                raw.extend(struct.pack("<BBHB", *otp[:3], len(otp[3])))
                raw.extend(otp[3])
        if len(versions) == 1:
            raw.append(0)
    return raw


class Fixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=v.HERE, prefix="case-")
        self.addCleanup(tmp.cleanup)
        self.d = Path(tmp.name)
        self.src, self.out = self.d/"input.bin", self.d/"restored"
        self.factor = self.d/"test.key"
        self.extra = os.urandom(32)
        self.factor.write_bytes(self.extra)
        self.prompt = self.enterContext(patch.object(u.getpass, "getpass", return_value=v.phrase()))
        self.messages = self.enterContext(contextlib.redirect_stderr(io.StringIO()))

    def reject(self, data, archive=True, factor=None):
        self.src.write_bytes(data)
        with patch.object(u, "view") as show, patch.object(u, "output") as start:
            with self.assertRaises((ValueError, OSError)):
                u.recover(self.src, "extract" if archive else "view", self.out if archive else None, factor)
            show.assert_not_called()
            start.assert_not_called()
        self.assertFalse(self.out.exists())
        self.assertTrue(self.src.read_bytes() == data)

    def compare(self, root, records):
        self.assertTrue(root.is_dir())
        paths = {f.relative_to(root).as_posix() for f in root.rglob("*")}
        self.assertTrue(paths == {name for name, _ in records})
        for name, body in records:
            path = root/name
            self.assertTrue(path.is_dir() if body is None else path.read_bytes() == body)

    def check_vault(self, raw, factor):
        held = []
        def show(*parsed):
            self.assertTrue(rebuild(*parsed) == raw)
            if parsed[2]:
                held.append(parsed[2][0][2][0][1][2])
        with patch.object(u, "view", side_effect=show) as viewer:
            u.recover(self.src, "view", factor=factor)
            viewer.assert_called_once()
        self.assertTrue(all(not any(x) for x in held))

class Samples(Fixture):
    def test_headers_before_prompt(self):
        base = v.encode(v.vault(True))
        for index in (0, 7, 8, 9, 10, 12, 13, 14, 16, 20, 24, 28, 72, 79):
            with self.subTest(offset=index):
                self.reject(v.flip(base, index), False)
        self.reject(base[:15]+b"\x02"+base[16:], False)
        for invalid in (base[:79], base[:-1], base+b"x"):
            self.reject(invalid, False)
        a = v.encode(v.package(*v.tree()), archive=True)
        for bad in (a[:-1], a+b"x", v.flip(a,28), a[:48]+b"\xff"*24+a[72:]):
            self.reject(bad)
        self.prompt.assert_not_called()

    def test_short_reads(self):
        class Short(io.BytesIO):
            def readinto(self, target):
                return super().readinto(target[:3])
        sample = os.urandom(90)
        self.assertTrue(u.exact(Short(sample),90) == sample)
        with self.assertRaises(ValueError):
            u.exact(Short(sample),91)

    def test_nonce_boundary(self):
        for i in (1, 3, 10, 23, 24):
            h = bytes(48) + b"\xff"*i + bytes(24-i)
            if i < 24:
                self.assertTrue(u.nonce(h,1) == bytes(i)+b"\x01"+bytes(23-i))
            else:
                with self.assertRaises(ValueError):
                    u.nonce(h,1)

    def test_factors_and_auth(self):
        a = v.encode(v.vault(), factor=self.extra)
        self.reject(a, False)
        for n in (0, 31, 33):
            self.factor.write_bytes(os.urandom(n))
            self.reject(a, False, self.factor)
        bare = v.encode(v.vault())
        self.reject(bare, False, self.factor)
        self.prompt.assert_not_called()
        self.factor.write_bytes(os.urandom(32))
        self.reject(a, False, self.factor)
        for j in (32, 48, 80, -1):
            self.reject(v.flip(bare,j), False)
        for phrase in ("", "x\n", "x\r", "x\x00", "x"*1025, v.phrase().strip()):
            self.prompt.return_value = phrase
            self.reject(bare, False)

    def test_authenticated_bad_vdb(self):
        good = v.vault()
        for i, bad in enumerate((b"BAD!" + good[4:], good[:4]+bytes(16)+good[20:],
                                 good[:20]+bytes(8)+good[28:], good[:32]+bytes(16)+good[48:],
                                 good[:48]+b"\xff"*8+good[56:],good[:-1],good+b"\0",
                                 good[:64]+bytes(4)+good[68:],good[:68]+b"\xff"+good[69:],
                                 good[:68]+b"\0"+good[69:], good[:-21]+bytes(5)+good[-16:])):
            with self.subTest(case=i):
                self.reject(v.encode(bad),False)

    def test_vdb_limits(self):
        def parse(data):
            return u.vault(u.Reader(iter([memoryview(data)]), len(data)))
        header = v.vault(True)[:28]
        entry = v.vault()[32:56]
        snap = struct.pack("<Q",0)+v.text("a")+bytes(20)
        valid = snap+bytes(2)
        small = header+struct.pack("<I",1)+entry+valid+b"\x00"
        self.assertTrue(rebuild(*parse(small)) == small)
        for bad in (b"\x41", b"\1"+v.text(""), b"\2"+v.text("b")+v.text("a"),
                    b"\2"+v.text("a")*2, b"\0\2", b"\0\1\0", b"\0\1\1\7\x1e\0\x10"+bytes(16)):
            with self.assertRaises(ValueError):
                parse(small[:56]+snap+bad+bytes(2))
        for bad in (small[:-1]+b"\x0b"+valid*11, header+struct.pack("<I",2)+small[32:]*2,
                    header+struct.pack("<I",10001),small[:56]+b"\xff"*8+small[64:]):
            with self.assertRaises(ValueError):
                parse(bad)

    def test_path_rules(self):
        def parse(data):
            u.archive(u.Reader(iter([memoryview(data)]), len(data)), [])
        cases = ("", "C:", "/root", "\\root", "x:", "a.", "a ", "a*", "x?", "..", ".",
                 "prn", "com0.T", "LPT³.x", "conin$.a", "CoNouT$ .txt", "aux", "nul",
                 "e\u0301", "x\n", "\x80", "\0", "长"*86, b"\xff", b"\xed\xa0\x80")
        for index, path in enumerate(cases):
            with self.subTest(case=index), self.assertRaises(ValueError):
                parse(v.package((path, b"")))
        root = ("r", None)
        for records in ([root, ("r/a/b", b"")], [root, ("r/a", b""), ("r/a/b", b"")],
                        [root, ("r//x", b"")], [root, ("r/X", None), ("r/x", b"")],
                        [root, ("r/SS", b""), ("r/ß", b"")], [root, ("r/x", b""),("r/a",b"")],
                        [root, ("s/b", b"")], [("r", b""), ("r/x", b"")]):
            with self.assertRaises(ValueError):
                parse(v.package(*records))
        good = v.package(root)
        for bad in [v.flip(good,i) for i in (0,4,5,8,12,13,14,16)] + [good+b"\0",good[:-1]]:
            with self.assertRaises(ValueError):
                parse(bad)

    def test_full_block_and_empty(self):
        for num, n in enumerate((0, v.BLOCK-25, v.BLOCK-24)):
            records = [("a", os.urandom(n))]
            data = v.encode(v.package(*records), archive=True)
            self.assertEqual(len(data), [137,1048688,1048721][num])
            self.src.write_bytes(data)
            dest = self.d/str(num)
            u.recover(self.src, "extract", dest)
            self.compare(dest, records)
        if u.ud.unidata_version != "18.0.0":
            self.assertIn(u.ud.unidata_version, self.messages.getvalue())
            self.assertIn("18.0.0", self.messages.getvalue())

    def test_rollback_and_preflight(self):
        data = v.encode(v.package(*v.tree()), archive=True)
        self.src.write_bytes(data)
        def run():
            u.recover(self.src, "extract", self.out)
        self.out.mkdir()
        (self.out/"sentinel").touch()
        with self.assertRaises(ValueError):
            run()
        self.assertTrue((self.out/"sentinel").is_file())
        (self.out/"sentinel").unlink()
        self.out.rmdir()
        with patch.object(u.shutil,"disk_usage") as space:
            space.return_value.free = 0
            with self.assertRaises(ValueError):
                run()
        self.assertFalse(self.out.exists())
        for fault in (OSError, KeyboardInterrupt):
            with patch.object(os, "fsync", side_effect=fault), self.assertRaises(fault):
                run()
            self.assertFalse(self.out.exists())
        original = u.exact
        hit = []
        def changed(f,n,buf=None):
            x = original(f,n,buf)
            if f.tell() == len(data):
                hit.append(1)
                if len(hit)==2:
                    return v.flip(x,-1)
            return x
        with patch.object(u,"exact",side_effect=changed), self.assertRaises(ValueError):
            run()
        self.assertEqual(len(hit),2)
        self.assertFalse(self.out.exists())
        self.assertTrue(data == self.src.read_bytes())

    def test_links(self):
        self.src.write_bytes(v.encode(v.vault(True)))
        link = self.d/"second"
        os.link(self.src,link)
        with self.assertRaises(ValueError):
            u.recover(self.src)
        link.unlink()
        try:
            link.symlink_to(self.d,target_is_directory=True)
        except OSError:
            self.skipTest("symlink unavailable")
        with self.assertRaises((ValueError,OSError)):
            u.recover(link/self.src.name)
        self.prompt.assert_not_called()

class Interop(Fixture):
    def setUp(self):
        super().setUp()
        if os.name != "nt":
            self.skipTest("Windows reader required")
        native.stage(self.d)

    def exe(self, action, name="", dual=False):
        args = [action, self.src.name]
        if name:
            args.append(name)
        if dual:
            args.extend(["--keyfile", self.factor.name])
        return native.invoke(self.d, *args)

    def test_python_getpass(self):
        data = v.encode(v.vault())
        for sample, code in ((data, 0), (v.flip(data, -1), 1)):
            self.src.write_bytes(sample)
            self.assertEqual(native.invoke(self.d, "python", "verify", self.src.name), code)
            self.assertTrue(self.src.read_bytes() == sample)

    def test_both_writers(self):
        for backend in (False, True):
            for i, (archive, cost, dual) in enumerate([
                    (False,65536,False), (False,262144,True),
                    (True,65536,False), (True,262144,True)]):
                with self.subTest(c_writer=backend, archive=archive, cost=cost):
                    records = v.tree()
                    raw = v.package(*records) if archive else v.vault(empty=i==0 and not backend)
                    data = v.encode(raw, archive=archive, cost=cost, native=backend,
                                    factor=self.extra if dual else b"", carry=archive)
                    self.src.write_bytes(data)
                    factor = self.factor if dual else None
                    u.recover(self.src, factor=factor)
                    if archive:
                        self.assertEqual(data[48],255)
                        dest = f"set{int(backend)}{i}"
                        self.assertEqual(self.exe("extract",dest,dual),0)
                        self.compare(self.d/"out"/dest, records)
                        u.recover(self.src, "extract", self.d/dest, factor)
                        self.compare(self.d/dest, records)
                    else:
                        self.assertEqual(self.exe("verify",dual=dual),0)
                        self.check_vault(raw, factor)
                        self.assertTrue(v.c_vault_matches(data, self.extra if dual else b"", raw))
                    self.assertTrue(self.src.read_bytes()==data)
                    self.assertTrue(self.factor.read_bytes()==self.extra)

    def test_both_reject(self):
        a = v.encode(v.package(*v.tree()), archive=True, carry=True)
        split = 80 + v.BLOCK + 32
        cases = [v.flip(a,-1),v.flip(a,96),a[:-1],a+b"\0",a[:80]+a[split:]+a[80:split],
                 a[:split]+a[80:80+len(a)-split],a[:48]+b"\xff"*24+a[72:]]
        cases += [v.flip(a,i) for i in (80,88,92,93,split+12)]
        cases += [v.encode(v.package((p,b"")),archive=True,native=True)
                  for p in ("CON.txt","../escape")]
        for i, data in enumerate(cases):
            with self.subTest(case=i):
                self.reject(data)
                self.assertEqual(self.exe("extract","bad"),1)
                self.assertFalse((self.d/"out"/"bad").exists())
                self.assertTrue(self.src.read_bytes()==data)
        bad = v.flip(v.encode(v.vault()),80)
        self.reject(bad,False)
        self.assertEqual(self.exe("verify"),1)
        self.assertTrue(self.src.read_bytes()==bad)


if __name__ == "__main__":
    unittest.main(verbosity=2)
