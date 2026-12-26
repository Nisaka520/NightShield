"""Windows-only v1 release interoperability. All inputs are created here."""
import ctypes as c
import hashlib
import os
from pathlib import Path
import shutil
import struct
import subprocess as sp
import sys
import tempfile
import time
from unittest.mock import patch

HERE = Path(__file__).resolve().parents[1]
ROOT = HERE.parent
sys.path[:0] = [str(HERE / "tests"), str(HERE)]
import vectors as v
import uv_recover as py
from test_recovery import rebuild

TOOLS = {
    "app": ROOT / "crates/app/target/x86_64-pc-windows-msvc/release/usbvault.exe",
    "rust": ROOT / "recovery/target/msvc/release/usbvault-recover.exe",
    "c99": ROOT / "recovery-c/uv_recover.exe",
    "python": HERE / "uv_recover.py",
}
DB = Path("data/main.vault")
ARC = Path("tree.uvenc")
FACTOR = Path("test.key")


def require(ok, context):
    if not ok:
        raise RuntimeError(context)


def digest(path):
    return hashlib.sha256(path.read_bytes()).digest()


def output(folder, name):
    return folder / ("out" if name in ("app", "rust") else ".") / name


def console(name, mode):
    # Invoked as a child with a private console. No test switches in release programs.
    folder = Path.cwd().resolve()
    require(folder.parent == HERE and folder.name.startswith("case-"), "unexpected directory")
    src = TOOLS[name]
    exe = folder / src.name
    require(not exe.is_symlink() and digest(exe) == digest(src), "unexpected reader")
    require(mode in ("vault", "extract", "verify"), "unknown operation")
    cmd = [str(exe)]
    if name == "python":
        cmd = [sys.executable, "-I", "-B", "-X", "utf8", str(exe)]
    factor = ["--keyfile", str(folder / FACTOR)]
    if mode == "vault":
        args = ["open"] if name == "app" else ["verify", str(folder / DB)]
    else:
        args = [mode, str(folder / ARC)]
        if mode == "extract":
            args.append(name)
    cmd += factor + args if name == "app" else args + factor
    kernel = c.WinDLL("kernel32", use_last_error=True)
    kernel.GetStdHandle.restype = c.c_void_p
    handle = c.c_void_p(kernel.GetStdHandle(-10))
    bits, sent = c.c_ulong(), c.c_ulong()

    def echo():
        require(kernel.GetConsoleMode(handle, c.byref(bits)), "console mode")
        return bool(bits.value & 4)

    require(echo(), "unexpected initial echo mode")
    child = sp.Popen(cmd)
    try:
        until = time.monotonic() + 30
        while time.monotonic() < until:
            if child.poll() is not None:
                return 2 if child.returncode == 1 else 91
            if echo():
                time.sleep(.015)
                continue
            time.sleep(.18)
            if echo():
                continue
            text = v.phrase() + "\r"
            if name == "app" and mode == "vault":
                text += "q"
            events = b"".join(struct.pack("<H2xiHHHHI", 1, 1, 1, 13 if ch == "\r" else 0,
                                          0, ord(ch), 0) for ch in text)
            require(kernel.WriteConsoleInputW(handle, events, len(text), c.byref(sent))
                    and sent.value == len(text), "console input")
            rc = child.wait(45)
            return rc if rc in (0, 1) else 92
        return 93
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()


def invoke(folder, name, mode, expected):
    start = sp.STARTUPINFO()
    start.dwFlags |= sp.STARTF_USESHOWWINDOW
    start.wShowWindow = sp.SW_HIDE
    run = sp.run([sys.executable, "-I", "-B", "-X", "utf8", __file__, name, mode],
                 cwd=folder, startupinfo=start, creationflags=sp.CREATE_NEW_CONSOLE, timeout=90)
    require(run.returncode in expected, f"{name} {mode}: unexpected status {run.returncode}")
    if mode == "extract" and 0 not in expected:
        require(not output(folder, name).exists(), f"{name} left rejected output")


def compare_vault(folder, expected, adapters):
    def check(*fields):
        require(rebuild(*fields) == expected, "Python vault mismatch")
    with patch.object(py.getpass, "getpass", return_value=v.phrase()), \
            patch.object(py, "view", side_effect=check) as viewer:
        py.recover(folder / DB, "view", factor=folder / FACTOR)
        viewer.assert_called_once()
    for index, exe in enumerate(adapters):
        args = [] if index == 2 else [
            "--ignored", "--exact", "four_way_payload"]
        # Only the public expected VDB1 bytes go to the test process, never a login.
        result = sp.run([str(exe), *args], cwd=folder, input=expected,
                        capture_output=True, timeout=45)
        require(result.returncode == 0 and (not args or b"1 passed" in result.stdout),
                f"{exe.stem} payload comparison failed")


def exercise(folder, adapters):
    for src in TOOLS.values():
        staged = Path(shutil.copyfile(src, folder / src.name))
        require(digest(staged) == digest(src), "staging error")
    (folder / "data").mkdir()
    factor = os.urandom(32)
    (folder / FACTOR).write_bytes(factor)
    raw = v.vault()
    vault = v.encode(raw, factor=factor)
    records = v.tree()
    records += [("资料/远端.bin", (bytes(range(251)) * 4200)[:v.BLOCK + 1])]
    archive = v.encode(v.package(*records), factor=factor, archive=True, carry=True)
    require(len(archive) > 2*v.BLOCK + 144 and archive[48] == 255, "frame fixture")
    (folder / DB).write_bytes(vault)
    (folder / ARC).write_bytes(archive)
    compare_vault(folder, raw, adapters)
    print("PASS VDB1 payload, four byte comparisons,", len(raw), "bytes", flush=True)
    for name in TOOLS:
        invoke(folder, name, "vault", (0,))
        invoke(folder, name, "verify", (0,))
        invoke(folder, name, "extract", (0,))
        dest = output(folder, name)
        require({p.relative_to(dest).as_posix() for p in dest.rglob("*")} ==
                {p for p, _ in records}, f"{name} tree mismatch")
        for path, data in records:
            p = dest / path
            require(p.is_dir() if data is None else p.read_bytes() == data,
                    f"{name} file mismatch")
        require(dest.resolve().parent in (folder, folder/"out") and not dest.is_symlink(),
                "unsafe synthetic output")
        shutil.rmtree(dest)
        require((folder / DB).read_bytes() == vault and (folder / ARC).read_bytes() == archive
                and (folder / FACTOR).read_bytes() == factor, "input changed")
        print("PASS", name, "vault, verify and extract", flush=True)

    def bad(*items):
        return v.encode(v.package(*items), archive=True, factor=factor)

    for case, path, data in [
        ("vault-tag", DB, v.flip(vault, -1)),
        ("frame-tag", ARC, v.flip(archive, -1)),
        ("header-aad", ARC, v.flip(archive, 32)),
        ("truncated", ARC, archive[:-1]),
        ("device", ARC, bad(("CON.txt", b""))),
        ("traversal", ARC, bad(("tree", None), ("tree/../escape", b"x"))),
        ("collision", ARC, bad(("t", None), ("t/a", b""), ("t/A", b""))),
    ]:
        (folder / path).write_bytes(data)
        for name in TOOLS:
            invoke(folder, name, "vault" if path == DB else "extract",
                   (1, 2) if case == "truncated" else (1,))
            require((folder / path).read_bytes() == data and
                    (folder / FACTOR).read_bytes() == factor, f"{case} input changed")
        print("PASS", case, "rejected by all four", flush=True)
    allowed = {DB, ARC, FACTOR, *(Path(src.name) for src in TOOLS.values())}
    require({p.relative_to(folder) for p in folder.rglob("*") if p.is_file()} == allowed,
            "unexpected file after negative tests")


if __name__ == "__main__":
    if len(sys.argv) == 3:
        try:
            sys.exit(console(*sys.argv[1:]))
        except Exception:
            sys.exit(97)
    require(os.name == "nt" and len(sys.argv) == 4, "use scripts/four-way.ps1")
    with tempfile.TemporaryDirectory(dir=HERE, prefix="case-") as case:
        exercise(Path(case), [Path(x).resolve() for x in sys.argv[1:]])
    print("PASS four release CLIs and", len(sys.argv)-1, "native test adapters")
