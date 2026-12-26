"""Build into fresh synthetic storage, check manifest, reinstall from wheels without index."""
import hashlib
import html
import re
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parents[1]


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def offline(capsule, deps, root):
    sys.path[:0] = [str(deps), str(capsule)]
    import uv_recover as uv
    import cryptography, Crypto
    for lib in (cryptography, Crypto):
        if not Path(lib.__file__).is_relative_to(deps):
            raise RuntimeError("Dependency isolation failed")
    items = capsule/"vectors"
    guide = (items/"PUBLIC.md").read_text(encoding="utf-8").splitlines()
    uv.getpass.getpass = lambda _: guide[3][1:-1]
    for valid in ("empty.vault","history.vault"):
        uv.recover(items/valid)
    for invalid in ("unsafe.uvenc","corrupt.uvenc","corrupt.vault"):
        try:
            uv.recover(items/invalid, factor=items/"test.key" if invalid=="corrupt.uvenc" else None)
        except ValueError:
            continue
        raise RuntimeError("Invalid capsule vector accepted")
    uv.recover(items/"tree.uvenc", "extract", root, items/"test.key")
    for line in guide[-2:]:
        h, filename = line.split("  ")
        if digest(root/filename) != h:
            raise RuntimeError("Incorrect recovered body")
    if len(list(root.rglob("*"))) != 4:
        raise RuntimeError("Unexpected tree")


class Packaging(unittest.TestCase):
    def test_offline(self):
        with tempfile.TemporaryDirectory(dir=HERE, prefix="case-") as d:
            parent = Path(d)
            dest = parent/"cold copy"
            args = ["pwsh","-NoProfile","-NonInteractive","-File",str(HERE/"pack_time_capsule.ps1"),
                    "-Destination",str(dest),"-WithWheels","-Par2Notes","-Python",sys.executable]
            done = subprocess.run(args, capture_output=True)
            if done.returncode:
                self.fail(done.stderr.decode("utf-8", "replace")[-500:])
            manifest = dest/"SHA256SUMS.txt"
            self.assertIn(digest(manifest).encode(),done.stdout)
            files = {}
            for line in manifest.read_text(encoding="utf8").splitlines():
                h, name = line.split("  ")
                self.assertTrue(digest(dest/name) == h)
                files[name] = h
            self.assertEqual(set(files), {x.relative_to(dest).as_posix() for x in dest.rglob("*")
                                          if x.is_file() and x != manifest})
            self.assertEqual(len(files),27)
            for binary, source in (
                ("usbvault", "crates/app/target/x86_64-pc-windows-msvc/release"),
                ("usbvault-recover", "recovery/target/msvc/release"),
            ):
                self.assertEqual(digest(dest/"bin"/(binary + ".exe")),
                                 digest(HERE.parent/source/(binary + ".exe")))
            sheets = (dest/"uv_recover.print.html").read_text("utf8")
            pages = re.findall(r"<pre><span>(.*?)</span></pre>", sheets, re.S)
            self.assertEqual(len(pages),5)
            self.assertTrue(html.unescape("\n".join(pages))+"\n" ==
                            (dest/"uv_recover.py").read_text("utf8"))
            self.assertEqual([n for n in files if n.endswith(".key")], ["vectors/test.key"])
            self.assertTrue(all(n in files for n in ("bin/usbvault.exe","bin/usbvault-recover.exe",
                                                     "docs/FORMAT.md","docs/USB_GUIDE.md","PAR2.md")))
            self.assertNotEqual(subprocess.run(args, capture_output=True).returncode,0)
            self.assertIn(digest(manifest).encode(),done.stdout)
            deps = parent/"deps"
            result = subprocess.run([sys.executable,"-I","-B","-m","pip","--isolated",
                    "--disable-pip-version-check","--no-cache-dir","install","--no-index",
                    "--no-compile","--ignore-installed","--only-binary=:all:","--require-hashes",
                    "--find-links",str(dest/"wheels"),"--target",str(deps),
                    "-r",str(dest/"requirements-win312.txt")],capture_output=True,
                    env=dict(os.environ, TEMP=d, TMP=d))
            if result.returncode:
                self.fail("Offline pip install failed.")
            subprocess.run([sys.executable,"-I","-B","-S","-X","utf8",__file__,str(dest),str(deps),
                            str(parent/"output")],check=True)
            self.assertTrue(all(digest(dest/name)==h for name,h in files.items()))


if __name__ == "__main__":
    if len(sys.argv) == 4:
        offline(*(Path(s) for s in sys.argv[1:]))
    else:
        unittest.main()
