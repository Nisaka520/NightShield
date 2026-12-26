"""Ciphertext only. Python 3.11+. One store and one ledger per vault."""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time

BASE = Path(__file__).absolute().parent
HEX = r"[a-f0-9]{64}"
VAULT = r"backups/[0-9a-fA-F]{32}\.vault"
ARCHIVE = r"archives/[A-Za-z0-9][A-Za-z0-9_-]{0,95}\.uvenc"
VOL = r"rescue\.vol[0-9]{1,6}\+[0-9]{1,6}\.par2"
MAIN = "main.vault"
BLOCK = 1 << 20
LIMIT = 4096
MAX_SIZE = 80 + (1 << 40) + 32 * (1 << 20)
MAX_INDEX = 2 << 20
# Fixed local policy, never taken from the USB drive or the sender.
MIN_MEMORY = 262144
GENESIS = (b"UVSIDE1 0\n", b"UVSIDE1 1\n")
RESTIC = ["restic", "--no-cache", "--repository-file", "/etc/uvside/repo",
          "--password-file", "/etc/uvside/unlock"]
PRODUCTION = Path("/srv/uvside/store")


class Halt(Exception):
    pass


def require(ok, reason):
    if not ok:
        raise Halt(reason)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def plain(st, folder):
    require(not getattr(st, "st_file_attributes", 0) & 0x400, "reparse point")
    if folder:
        require(stat.S_ISDIR(st.st_mode), "unsafe directory")
    else:
        require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1, "unsafe file/link")


def directory(path, new=False):
    p = Path(path)
    if not p.is_absolute():
        p = BASE / p
    require(".." not in p.parts and p.anchor and not p.anchor.startswith("\\\\"),
            "local canonical paths only")
    if os.name == "nt":
        require(all(":" not in x and x == x.rstrip(" .") and not Path(x).is_reserved()
                    for x in p.parts[1:]), "unsafe Windows path")
    check = p.parent if new else p
    for d in reversed([check, *check.parents]):
        plain(d.lstat(), True)
    require(check.resolve(strict=True) == check, "non-canonical path")
    if new:
        require(not os.path.lexists(p), "destination must be new")
    return p


def output(path, new=False):
    p = directory(path, new)
    require(all(x.casefold() != "data" for x in p.parts), "no output under data")
    return p


def separate(a, b):
    require(not a.is_relative_to(b) and not b.is_relative_to(a), "overlapping roots")


@contextlib.contextmanager
def reader(p, exclusive=False):
    plain(p.lstat(), False)
    if os.name == "nt":
        import ctypes as c
        import msvcrt
        from ctypes import wintypes as w
        api = c.WinDLL("kernel32", use_last_error=True)
        open_handle = api.CreateFileW
        open_handle.argtypes = [w.LPCWSTR, w.DWORD, w.DWORD, w.LPVOID,
                                w.DWORD, w.DWORD, w.HANDLE]
        open_handle.restype = w.HANDLE
        h = open_handle(str(p), 0x80000000, 0 if exclusive else 1, None,
                        3, 0x00200000, None)
        require(h != w.HANDLE(-1).value, "busy or unreadable file")
        try:
            fd = msvcrt.open_osfhandle(h, os.O_RDONLY | os.O_BINARY)
        except BaseException:
            api.CloseHandle(w.HANDLE(h))
            raise
    else:
        fd = os.open(p, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as f:
        plain(os.fstat(f.fileno()), False)
        if exclusive:
            if os.name != "nt":
                import fcntl
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            require(os.fstat(fd).st_size == 0, "bad lock file")
        yield f


def read_small(p, limit=MAX_INDEX):
    with reader(p) as f:
        b = f.read(limit + 1)
        require(len(b) <= limit, "oversized metadata")
        return b


def digest(p):
    with reader(p) as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def persist(f):
    f.flush()
    os.fsync(f.fileno())


def save(p, data):
    with p.open("xb") as f:
        f.write(data)
        persist(f)


def syncdir(p):
    if os.name != "nt":
        fd = os.open(p, os.O_DIRECTORY | os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def publish(tmp, dest):
    syncdir(tmp)
    require(not os.path.lexists(dest), "destination already exists")
    tmp.rename(dest)
    syncdir(dest.parent)


@contextlib.contextmanager
def scratch(parent):
    tmp = Path(tempfile.mkdtemp(dir=parent, prefix=".pending-"))
    try:
        yield tmp
    finally:
        if tmp.exists():
            shutil.rmtree(tmp)


def header(raw, length, archive, factor=1):
    require(len(raw) == 80, "short public header")
    magic, v, h, k, av, cipher, flags, mem, t, lanes, b, size = struct.unpack(
        "<8sHH4B4I40xQ", raw)
    require(magic == (b"USBENC01" if archive else b"USBVLT01") and
            (v, h, k, av, cipher, t, lanes) == (1, 80, 1, 19, 1, 3, 4),
            "v1 header mismatch")
    require(flags in (0, 1) and mem in (65536, 262144) and
            flags == factor and mem >= MIN_MEMORY, "factor or KDF mismatch")
    if archive:
        require(b == BLOCK and 25 <= size <= 1 << 40, "invalid archive size")
        frames = (size + b - 1) // b
        require(int.from_bytes(raw[48:72], "little") + frames <= 1 << 192,
                "archive counter overflow")
        require(length == 80 + size + 32 * frames, "archive length mismatch")
    else:
        require(b == 0 and 32 <= size <= 16777216 and length == 96 + size,
                "vault length mismatch")


def sources(data, archives):
    yield MAIN, data / MAIN
    for d, category, pattern, suffix in (
        (data / "backups", "backups/", VAULT, ".vault"),
        (archives, "archives/", ARCHIVE, ".uvenc")
    ):
        if d is None or (pattern == VAULT and not os.path.lexists(d)):
            continue
        for p in directory(d).iterdir():
            if p.name.casefold().endswith(suffix):
                require(re.fullmatch(pattern, category + p.name), "unsupported source name")
                yield category + p.name, p


def inventory(data, archives, factor=1):
    rows = {}
    for name, p in sources(data, archives):
        require(len(rows) < LIMIT, "too many objects")
        with reader(p) as f:
            n = os.fstat(f.fileno()).st_size
            require(128 <= n <= MAX_SIZE, "invalid input size")
            header(f.read(80), n, name.endswith(".uvenc"), factor)
            f.seek(0)
            rows[name] = [hashlib.file_digest(f, "sha256").hexdigest(), n]
    return rows


def encode(rows):
    return json.dumps(rows, sort_keys=True, separators=(",", ":")).encode("ascii") + b"\n"


def parse(raw):
    require(0 < len(raw) <= MAX_INDEX, "bad catalog size")
    rows = json.loads(raw.decode("ascii"))
    require(isinstance(rows, dict) and MAIN in rows and 1 <= len(rows) <= LIMIT
            and encode(rows) == raw, "invalid catalog")
    seen = {}
    names = set()
    for name, item in rows.items():
        require(name == MAIN or re.fullmatch(VAULT, name) or re.fullmatch(ARCHIVE, name),
                "path outside allowlist")
        require(name.lower() not in names and not Path(name).is_reserved()
                and not re.match(r"archives/(CON|AUX|PRN|NUL|COM[0-9]|LPT[0-9])\.", name, re.I),
                "ambiguous name")
        names.add(name.lower())
        require(isinstance(item, list) and len(item) == 2 and
                isinstance(item[0], str) and re.fullmatch(HEX, item[0]) and
                type(item[1]) is int and 128 <= item[1] <= MAX_SIZE, "bad object")
        sig = (item[1], name.endswith(".uvenc"))
        require(seen.setdefault(item[0], sig) == sig, "inconsistent object")
    return rows


def unique(rows):
    return {h: (name, n) for name, (h, n) in rows.items()}


def run(cmd, cwd, data=None, capture=False):
    p = subprocess.run(cmd, cwd=cwd, input=data, stdin=subprocess.DEVNULL if data is None else None,
                       stdout=subprocess.PIPE if capture else subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, check=False)
    require(p.returncode == 0, Path(cmd[0]).name + " failed")
    return p.stdout


def par(folder, verb, archive=False):
    cmd = ["par2", verb, "-q", "-q", "-B.", "-m256", "-t2"]
    if verb == "create":
        cmd += ["-n1", "-r18" if archive else "-r75"]
    run(cmd + ["parity/rescue.par2"] + (["blob"] if verb == "create" else []), folder)


def parity_files(d):
    directory(d / "parity")
    files = sorted(p.name for p in (d / "parity").iterdir())
    require(len(files) == 2 and files[0] == "rescue.par2" and re.fullmatch(VOL, files[1]),
            "missing or unexpected parity")
    for name in files:
        p = d / "parity" / name
        plain(p.lstat(), False)
        require(p.stat().st_size > 0, "empty parity")
        yield p


def verify_blob(p, h, n, archive, factor=1):
    with reader(p) as f:
        require(os.fstat(f.fileno()).st_size == n, "wrong object length")
        header(f.read(80), n, archive, factor)
        f.seek(0)
        require(hashlib.file_digest(f, "sha256").hexdigest() == h, "SHA-256 mismatch")


def exact(f, n):
    b = f.read(n)
    require(len(b) == n, "short stream")
    return b


def transfer(src, dst, count):
    while count:
        chunk = exact(src, min(count, BLOCK))
        dst.write(chunk)
        count -= len(chunk)


def receive_blob(store, h, n, archive, src):
    # Inspect before creating a file or accepting any body bytes.
    head = exact(src, 80)
    factor = policy(store)
    header(head, n, archive, factor)
    with scratch(store / "objects") as tmp:
        with (tmp / "blob").open("xb") as f:
            f.write(head)
            transfer(src, f, n - 80)
            persist(f)
        verify_blob(tmp / "blob", h, n, archive, factor)
        (tmp / "parity").mkdir()
        par(tmp, "create", archive)
        for p in parity_files(tmp):
            with p.open("r+b") as f:
                persist(f)
        syncdir(tmp / "parity")
        par(tmp, "verify")
        publish(tmp, store / "objects" / h)


def init(store, single_factor=False):
    store = output(store, True)
    store.mkdir(mode=0o700)
    for d in ["objects", "sets"]:
        (store / d).mkdir()
    save(store / "busy", b"")
    save(store / "ledger.log", GENESIS[0 if single_factor else 1])
    syncdir(store)
    syncdir(store.parent)


def catalog(store, sid):
    d = directory(store / "sets" / sid)
    raw = read_small(d / "catalog.json")
    require(sha(raw) == sid, "catalog changed")
    return parse(raw)


def policy(store):
    with reader(store / "ledger.log") as f:
        first = f.readline(16)
    require(first in GENESIS, "unknown policy")
    return GENESIS.index(first)


def history(store):
    # Each record commits both the catalog and the full file manifest.
    entries = []
    with reader(store / "ledger.log") as f:
        first = f.readline(16)
        require(first in GENESIS, "ledger missing genesis")
        prev = sha(first)
        while line := f.readline(512):
            fields = line.decode("ascii").rstrip("\n").split(" ")
            require(len(fields) == 6 and fields[0] == str(len(entries) + 1)
                    and fields[1] == prev and line.endswith(b"\n")
                    and all(re.fullmatch(HEX, x) for x in fields[1:])
                    and sha(" ".join(fields[:-1]).encode()) == fields[-1], "broken ledger")
            entries.append(fields)
            prev = fields[-1]
    return entries


def gate(store, rows, entries):
    # Validate the previous checkpoint before allowing even an idempotent retry.
    if entries:
        committed(store, entries[-1])
    current = rows[MAIN][0]
    if entries and current != entries[-1][2]:
        require(all(current != e[2] for e in entries), "ROLLBACK: historical main")
        # Also stop promotion of an older generation seen only as a backup.
        for e in reversed(entries):
            old = catalog(store, e[3])
            require(all(h != current for k, (h, _) in old.items() if k.startswith("backups/")),
                    "ROLLBACK: historical backup")


def manifest(store, rows, factor=1, cache=None):
    if cache is None:
        cache = {}
    lines = []
    for h, (name, n) in sorted(unique(rows).items()):
        signature = (h, n, name.endswith(".uvenc"))
        if signature in cache:
            lines.extend(cache[signature])
            continue
        start = len(lines)
        d = directory(store / "objects" / h)
        verify_blob(d / "blob", h, n, name.endswith(".uvenc"), factor)
        lines.append(f"{h}  objects/{h}/blob\n")
        for p in parity_files(d):
            lines.append(f"{digest(p)}  objects/{h}/parity/{p.name}\n")
        par(d, "verify")
        cache[signature] = lines[start:]
    return "".join(lines).encode("ascii")


def commit(store, rows, entries, remote=False, host=None):
    raw = encode(rows)
    sid = sha(raw)
    man = manifest(store, rows, policy(store))
    mid = sha(man)
    # Never establish a fresh baseline for a previously recorded recovery volume.
    looking = set(unique(rows))
    current = {line[66:]: line[:64] for line in man.decode("ascii").splitlines()}
    for previous in reversed(entries):
        if not looking:
            break
        old_rows, old_manifest = committed(store, previous)
        reused = looking.intersection(unique(old_rows))
        for line in old_manifest.decode("ascii").splitlines():
            if line[66:].split("/")[1] in reused:
                require(current.get(line[66:]) == line[:64], "reused object changed")
        looking.difference_update(reused)
    dest = store / "sets" / sid
    if os.path.lexists(dest):
        require(catalog(store, sid) == rows and
                read_small(dest / "manifest.sha256", MAX_INDEX * 2) == man, "set changed")
    else:
        with scratch(store / "sets") as tmp:
            save(tmp / "catalog.json", raw)
            save(tmp / "manifest.sha256", man)
            publish(tmp, dest)
    for record in entries:
        require(record[3] != sid or record[4] == mid, "manifest changed")
    if host:
        send(store, rows, host)
    if entries and entries[-1][3] == sid:
        return sid
    if remote:
        backup(store, sid, man)
    prev = entries[-1][-1] if entries else sha(GENESIS[policy(store)])
    data = f"{len(entries)+1} {prev} {rows[MAIN][0]} {sid} {mid}".encode()
    with (store / "ledger.log").open("ab") as f:
        f.write(data + b" " + sha(data).encode() + b"\n")
        persist(f)
    return sid


def locked(store):
    for d in ("objects", "sets"):
        directory(store / d)
    return reader(store / "busy", True)


def sync(data, store, archives=None, host=None):
    data, store = directory(data), output(store)
    separate(data, store)
    if archives:
        archives = directory(archives)
        separate(data, archives)
        separate(archives, store)
    with locked(store):
        with reader(data / "main.lock", True):
            factor = policy(store)
            rows = parse(encode(inventory(data, archives, factor)))
            entries = history(store)
            gate(store, rows, entries)
            count = 0
            for h, (name, n) in unique(rows).items():
                if not os.path.lexists(store / "objects" / h):
                    source = archives / Path(name).name if name.endswith(".uvenc") else data / name
                    with reader(source) as f:
                        receive_blob(store, h, n, name.endswith(".uvenc"), f)
                    count += 1
            require(inventory(data, archives, factor) == rows, "source changed")
        sid = commit(store, rows, entries, host=host)
    print(f"accepted {sid} new={count}")


def committed(store, e):
    rows = catalog(store, e[3])
    man = read_small(store / "sets" / e[3] / "manifest.sha256", MAX_INDEX * 2)
    require(rows[MAIN][0] == e[2] and sha(man) == e[4], "untrusted set metadata")
    return rows, man


def audit(store, weekly=False):
    store = output(store)
    with locked(store):
        entries = history(store)
        require(entries, "no accepted backup")
        checked = set()
        files = set()
        cache = {}
        factor = policy(store)
        for e in entries:
            if e[3] in checked:
                continue
            rows, man = committed(store, e)
            require(manifest(store, rows, factor, cache) == man, "manifest mismatch")
            if weekly:
                new = set(man.splitlines(keepends=True)) - files
                if new:
                    run(["sha256sum", "--strict", "-c", "-"], store, b"".join(sorted(new)))
                    files.update(new)
            checked.add(e[3])
        if weekly:
            run(RESTIC + ["check", "--read-data"], store)
            age = time.time() - (store / "last-ok").stat().st_mtime
            require(0 <= age < 14 * 86400, "no successful receipt for 14 days")
        print(f"verified {len(checked)} sets")


def checkout(store, target, sid=None, repair=False):
    store, target = output(store), output(target, True)
    separate(store, target)
    with locked(store), scratch(target.parent) as tmp:
        entries = history(store)
        require(entries, "empty ledger")
        record = next((e for e in reversed(entries) if sid is None or e[3] == sid), None)
        require(record, "unknown snapshot")
        rows, man = committed(store, record)
        factor = policy(store)
        expected = {line[66:]: line[:64] for line in man.decode("ascii").splitlines()}
        for name, (h, n) in rows.items():
            obj = directory(store / "objects" / h)
            require(expected.get(f"objects/{h}/blob") == h, "manifest mismatch")
            dst = tmp / name
            dst.parent.mkdir(exist_ok=True)
            with scratch(tmp) as work:
                blob = work / "blob"
                if os.path.lexists(obj / "blob"):
                    with reader(obj / "blob") as src, blob.open("xb") as f:
                        shutil.copyfileobj(src, f, BLOCK)
                        persist(f)
                if repair and (not blob.exists() or digest(blob) != h):
                    (work / "parity").mkdir()
                    for p in parity_files(obj):
                        pp = work / "parity" / p.name
                        with reader(p) as src, pp.open("xb") as f:
                            shutil.copyfileobj(src, f, BLOCK)
                        require(digest(pp) == expected.get(p.relative_to(store).as_posix()),
                                "bad recovery volume")
                    par(work, "repair")
                    with blob.open("r+b") as f:
                        persist(f)
                verify_blob(blob, h, n, name.endswith(".uvenc"), factor)
                blob.rename(dst)
            syncdir(dst.parent)
        publish(tmp, target)
    print("checked out", record[3])


def backup(store, sid, man):
    # No directory recursion, even if an unexpected file appears under store.
    files = [f"sets/{sid}/catalog.json", f"sets/{sid}/manifest.sha256"]
    files += [line[66:] for line in man.decode("ascii").splitlines()]
    run(RESTIC + ["backup", "--tag", "uvside", "--tag", sid,
                  "--files-from-raw", "-"], store, ("\0".join(files) + "\0").encode())


def receive(store, src, dst):
    store = output(store)
    rows = parse(src.readline(MAX_INDEX + 1))
    with locked(store):
        entries = history(store)
        gate(store, rows, entries)
        for h, (name, n) in unique(rows).items():
            if not os.path.lexists(store / "objects" / h):
                dst.write(f"GET {h}\n".encode())
                dst.flush()
                receive_blob(store, h, n, name.endswith(".uvenc"), src)
        sid = commit(store, rows, entries, remote=True)
        stamp = store / "last-ok"
        if not os.path.lexists(stamp):
            save(stamp, b"")
        else:
            plain(stamp.lstat(), False)
            stamp.touch()
        dst.write(f"OK {sid}\n".encode())
        dst.flush()


def exchange(store, rows, src, dst):
    raw = encode(rows)
    dst.write(raw)
    dst.flush()
    available = unique(rows)
    while True:
        line = src.readline(80)
        if line == f"OK {sha(raw)}\n".encode():
            return
        require(re.fullmatch(rb"GET [0-9a-f]{64}\n", line), "receiver refused or offline")
        h = line[4:-1].decode()
        require(h in available, "invalid request")
        name, n = available.pop(h)
        d = directory(store / "objects" / h)
        with reader(d / "blob") as f:
            head = exact(f, 80)
            header(head, n, name.endswith(".uvenc"), policy(store))
            dst.write(head)
            transfer(f, dst, n - 80)
            dst.flush()


def send(store, rows, host):
    require(re.fullmatch(r"[A-Za-z0-9][\w.-]{0,63}", host, re.ASCII), "invalid SSH alias")
    cmd = ["ssh", "-F", str(BASE / "ssh.conf"), "-T", "-oBatchMode=yes",
           "-oStrictHostKeyChecking=yes", "-oUpdateHostKeys=no",
           "-oClearAllForwardings=yes", "-oServerAliveInterval=30",
           "-oServerAliveCountMax=3", host, "receive"]
    with subprocess.Popen(cmd, cwd=BASE, stdin=subprocess.PIPE, stdout=subprocess.PIPE) as p:
        try:
            exchange(store, rows, p.stdout, p.stdin)
            p.stdin.close()
            require(p.wait(timeout=60) == 0, "remote failed")
        except BaseException:
            p.kill()
            raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="action", required=True)
    for name in ["init", "sync", "checkout", "audit"]:
        cli = sub.add_parser(name)
        cli.add_argument("--store", required=True)
        if name == "init":
            cli.add_argument("--single-factor", action="store_true")
        if name == "sync":
            cli.add_argument("--data", required=True)
            cli.add_argument("--archives")
            cli.add_argument("--host")
        if name == "checkout":
            cli.add_argument("--target", required=True)
            cli.add_argument("--snapshot")
            cli.add_argument("--repair", action="store_true")
    sub.add_parser("receive")
    sub.add_parser("weekly")
    a = parser.parse_args()
    if os.name != "nt":
        os.umask(0o077)
    match a.action:
        case "init":
            init(a.store, a.single_factor)
        case "sync":
            sync(a.data, a.store, a.archives, a.host)
        case "checkout":
            checkout(a.store, a.target, a.snapshot, a.repair)
        case "audit":
            audit(a.store)
        case "weekly":
            audit(PRODUCTION, weekly=True)
        case "receive":
            receive(PRODUCTION, sys.stdin.buffer, sys.stdout.buffer)


if __name__ == "__main__":
    try:
        main()
    except Halt as e:
        print("HALT:", e, file=sys.stderr)
        sys.exit(2)
    except Exception as e:
        print("HALT:", type(e).__name__, file=sys.stderr)
        sys.exit(2)
