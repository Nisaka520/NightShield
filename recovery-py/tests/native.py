"""Run only the staged v1 reader, in its own hidden Windows test console."""
import ctypes as c
import hashlib
import os
from pathlib import Path
import shutil
import subprocess as sp
import sys
import time

BASE = Path(__file__).resolve().parents[1]
EXE = BASE.parent / "recovery/target/msvc/release/usbvault-recover.exe"


def stage(scratch):
    assert scratch.resolve().parent == BASE and not scratch.is_symlink()
    copy = Path(shutil.copyfile(EXE, scratch / EXE.name))
    if hashlib.sha256(copy.read_bytes()).digest() != hashlib.sha256(EXE.read_bytes()).digest():
        raise RuntimeError("EXE copy mismatch")


def invoke(scratch, *args):
    startup = sp.STARTUPINFO()
    startup.dwFlags |= sp.STARTF_USESHOWWINDOW
    startup.wShowWindow = sp.SW_HIDE
    proc = sp.run([sys.executable, "-I", "-B", __file__, *args],
                  cwd=scratch, startupinfo=startup, creationflags=sp.CREATE_NEW_CONSOLE,
                  timeout=45)
    if proc.returncode not in (0, 1):
        raise RuntimeError(f"console harness failed ({proc.returncode})")
    return proc.returncode


def console():
    # No redirection, no public console, no password argument or environment variable.
    sys.path.insert(0, str(BASE / "tests"))
    from vectors import phrase
    k = c.WinDLL("kernel32", use_last_error=True)
    inp = c.c_void_p(k.GetStdHandle(-10))
    mode, sent = c.c_ulong(), c.c_ulong()
    if not k.GetConsoleMode(inp, c.byref(mode)) or not mode.value & 4:
        return 91
    exe = Path.cwd() / EXE.name
    if (Path.cwd().resolve().parent != BASE or exe.is_symlink()
            or hashlib.sha256(exe.read_bytes()).digest() != hashlib.sha256(EXE.read_bytes()).digest()):
        return 92
    args = sys.argv[1:]
    command = [str(exe)]
    if args[0] == "python":
        command = [sys.executable, "-I", "-B", str(BASE / "uv_recover.py")]
        args = [args[1], str(Path.cwd()/args[2])]
    child = sp.Popen(command + args)
    try:
        deadline = time.monotonic() + 25
        while time.monotonic() < deadline:
            if child.poll() is not None:
                return child.returncode
            if k.GetConsoleMode(inp, c.byref(mode)) and not mode.value & 4:
                # Wait through the console reader's input flush after disabling echo.
                time.sleep(.2)
                if not k.GetConsoleMode(inp, c.byref(mode)) or mode.value & 4:
                    continue
                import struct
                data = b"".join(struct.pack("<H2xiHHHHI", 1, 1, 1, 13 if ch == "\r" else 0,
                                            0, ord(ch), 0) for ch in phrase() + "\r")
                n = len(data) // 20
                if not k.WriteConsoleInputW(inp, data, n, c.byref(sent)) or sent.value != n:
                    return 93
                return child.wait(20)
            time.sleep(0.01)
        return 94
    finally:
        if child.poll() is None:
            child.kill()
            child.wait()


if __name__ == "__main__":
    try:
        result = console()
    except sp.TimeoutExpired:
        result = 96
    except Exception:
        result = 95
    sys.exit(result)
