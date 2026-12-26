"""仅消费当前工作区下由测试程序独占创建的合成案例。"""
from pathlib import Path
import ctypes as c
import shutil
import struct
import subprocess as sp
import sys
import time
import uuid

GUI = Path(__file__).resolve().parent.parent
ROOT = GUI.parent
TARGET = GUI / "target"


def run_console(case, variant, kind):
    # 仅独立隐藏控制台，在读取器关闭回显后发送合成字符。
    k = c.WinDLL("kernel32", use_last_error=True)
    k.GetStdHandle.restype = c.c_void_p
    handle = c.c_void_p(k.GetStdHandle(-10))
    mode, sent = c.c_uint(), c.c_uint()
    if not k.GetConsoleMode(handle, c.byref(mode)) or not mode.value & 4:
        return 91
    source = case / "app"
    item = source / "data/main.vault" if kind == "vault" else next((source / "encrypted").glob("*.uvenc"))
    if variant == "python":
        cmd = [sys.executable, "-I", "-B", str(case / "uv_recover.py")]
    else:
        cmd = [str(case / ("usbvault-recover.exe" if variant == "rust" else "uv_recover.exe"))]
    args = ["verify", str(item)]
    if (case / "second.bin").is_file():
        args.extend(["--keyfile", str(case / "second.bin")])
    with sp.Popen(cmd + args, cwd=case) as child:
        try:
            deadline = time.monotonic() + 20
            while time.monotonic() < deadline:
                if child.poll() is not None:
                    return child.returncode
                if k.GetConsoleMode(handle, c.byref(mode)) and not mode.value & 4:
                    time.sleep(.2)
                    if not k.GetConsoleMode(handle, c.byref(mode)) or mode.value & 4:
                        continue
                    units = [97 + (i * 7) % 26 for i in range(24)] + [13]
                    buf = b"".join(struct.pack("<H2xiHHHHI", 1, 1, 1, 13 if u == 13 else 0,
                                               0, u, 0) for u in units)
                    if not k.WriteConsoleInputW(handle, buf, len(units), c.byref(sent)) or sent.value != len(units):
                        return 93
                    return child.wait(45)
                time.sleep(.015)
            return 94
        finally:
            if child.poll() is None:
                child.kill()


def verify():
    import json
    compiled = sp.check_output(["cargo", "test", "--offline", "--locked", "--no-run",
                                "--message-format=json"], cwd=GUI)
    tests = [row["executable"] for line in compiled.splitlines()
             if (row := json.loads(line)).get("executable") and row["profile"]["test"]
             and row["target"]["name"] == "nightshield-gui"]
    assert len(tests) == 1
    info = sp.STARTUPINFO()
    info.dwFlags |= sp.STARTF_USESHOWWINDOW
    info.wShowWindow = sp.SW_HIDE
    for profile in ("standard", "high"):
        case = TARGET / ("readers-" + uuid.uuid4().hex)
        case.mkdir()
        (case / "app").mkdir()
        assert case.resolve().parent == TARGET.resolve()
        for reader in ("recovery/target/msvc/release/usbvault-recover.exe",
                       "recovery-c/uv_recover.exe", "recovery-py/uv_recover.py"):
            shutil.copyfile(ROOT / reader, case / Path(reader).name)
        test = case / "app" / (profile + ".exe")
        shutil.copyfile(tests[0], test)
        sp.run([test, "--exact", "tests::reader_fixture"], check=True, cwd=case,
               stdout=sp.DEVNULL, timeout=90)
        assert (case / "app/data/main.vault").exists()
        print(profile, "core", "vault + archive OK", flush=True)
        for engine in ("rust", "c", "python"):
            for kind in ("vault", "archive"):
                proc = sp.run([sys.executable, "-I", "-B", __file__, engine, kind], cwd=case,
                              startupinfo=info, creationflags=sp.CREATE_NEW_CONSOLE, timeout=75)
                print(profile, engine, kind, proc.returncode, flush=True)
                if proc.returncode:
                    raise SystemExit(1)


if __name__ == "__main__":
    if len(sys.argv) == 1:
        verify()
    else:
        base = Path.cwd().resolve()
        if base.parent != TARGET.resolve() or not base.name.startswith("readers-"):
            raise SystemExit(89)
        raise SystemExit(run_console(base, *sys.argv[1:]))
