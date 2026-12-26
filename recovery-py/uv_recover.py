"""USBVault v1 read-only recovery. Run with Python -I -B on a trusted offline host."""
import argparse, base64, codecs, contextlib, ctypes as C, getpass, os, re, shutil
import stat, struct, sys, time, unicodedata as ud, warnings
from pathlib import Path
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from Crypto.Cipher import ChaCha20_Poly1305

B, WIN = 1 << 20, os.name == "nt"
BAD = "解锁失败或数据损坏"
DEVICE = re.compile(r"CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[0-9¹²³]", re.I | re.A)

def check(ok, msg=BAD):
    if not ok:
        raise ValueError(msg)

def wipe(buf):
    if buf:
        C.memset(C.addressof(C.c_char.from_buffer(buf)), 0, len(buf))

def component(s):
    check(0 < len(s.encode()) <= 255 and s[-1] not in " .")
    check(not re.search(r'[\x00-\x1f\x7f-\x9f/\\:<>"|?*]', s))
    check(not DEVICE.fullmatch(s.split(".")[0].rstrip(" ")))

# All paths descend from a held local root, one component per open.
if WIN:
    import msvcrt
    P, ref = C.c_void_p, C.byref
    kernel = C.WinDLL("kernel32", use_last_error=True)
    kernel.CreateFileW.restype = P
    nt = C.WinDLL("ntdll").NtCreateFile
    class Name(C.Structure):
        _fields_ = [("size", C.c_ushort), ("cap", C.c_ushort), ("data", C.c_wchar_p)]
    class Attributes(C.Structure):
        _fields_ = [("size", C.c_ulong), ("root", P), ("name", P),
                    ("flags", C.c_ulong), ("sd", P), ("qos", P)]

    def handle(fd):
        return P(msvcrt.get_osfhandle(fd))
    def win_open(parent, name, folder, new):
        if parent is None:
            check(kernel.GetDriveTypeW(name) in (2, 3, 6), "需要本地卷")
            h = P(kernel.CreateFileW(name, 0x1000a0, 7, None, 3, 0x02200000, None))
            if h.value == P(-1).value:
                raise C.WinError(C.get_last_error())
        else:
            n = len(name.encode("utf-16-le"))
            u = Name(n, n, name)
            obj = Attributes(C.sizeof(Attributes), handle(parent), C.addressof(u), 64)
            h, status = P(), (P * 2)()
            access = (0x1000a0 if folder else 0x80100000) if not new else 0x110080 | (32 if folder else 2)
            # FILE_OPEN_REPARSE_POINT | SYNCHRONOUS_IO_NONALERT | DIRECTORY/NON_DIRECTORY
            rc = nt(ref(h), access, ref(obj), status, None, 0, 1 if new or not folder else 3,
                    2 if new else 1, 0x200020 | (1 if folder else 64), None, 0)
            if rc < 0:
                raise OSError("无法独占创建或打开本地对象")
        try:
            return msvcrt.open_osfhandle(h.value, os.O_BINARY | (os.O_WRONLY if new else 0))
        except BaseException:
            kernel.CloseHandle(h)
            raise

def child(parent, name, folder, new=False):
    if WIN:
        return win_open(parent, name, folder, new)
    if new and folder:
        os.mkdir(name, 0o700, dir_fd=parent)
    flags = os.O_DIRECTORY if folder else (os.O_WRONLY | os.O_CREAT | os.O_EXCL if new else os.O_RDONLY)
    return os.open(name, flags | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600, dir_fd=parent)

def inspect_fd(fd, folder, parent=None):
    s = os.fstat(fd)
    check(stat.S_ISDIR(s.st_mode) if folder else stat.S_ISREG(s.st_mode) and s.st_nlink == 1)
    if WIN:
        info = (C.c_ulong * 2)()
        check(kernel.GetFileInformationByHandleEx(handle(fd), 9, info, 8) and not info[0] & 1024)
    elif parent is not None:
        check(s.st_dev == os.fstat(parent).st_dev)
    return s

def location(path):
    p = Path(path)
    check(".." not in p.parts and (not p.anchor or p.is_absolute()))
    if not p.is_absolute():
        p = Path(__file__).absolute().parent / p
    check(p.name and (not WIN or re.fullmatch(r"[a-zA-Z]:", p.drive)))
    for part in p.parts[1:]:
        component(part)
    return p

@contextlib.contextmanager
def opened(p, directory=False):
    with contextlib.ExitStack() as stack:
        parent = None
        for i, name in enumerate(p.parts):
            folder = directory or i < len(p.parts) - 1
            fd = child(parent, name, folder)
            stack.callback(os.close, fd)
            inspect_fd(fd, folder, parent)
            parent = fd
        if directory:
            yield fd
        else:
            with os.fdopen(fd, "rb", buffering=0, closefd=False) as f:
                yield f

def preflight(p, plan):
    check(not os.path.lexists(p), "输出目录已存在")
    limit = 2**40
    if WIN:
        fs = C.create_unicode_buffer(64)
        check(kernel.GetVolumeInformationW(p.anchor, None, 0, None, None, None, fs, 64))
        if fs.value in ("FAT", "FAT32"):
            limit = 2**32 - 1
    needed, aliases, long_names = 65536, set(), set()
    for name, size, folder in plan:
        parent, _, leaf = name.rpartition("/")
        if WIN and re.fullmatch(r"[^.]{1,6}~[0-9]+(?:\.[^.]{1,3})?", leaf):
            aliases.add(parent)
        elif WIN and not re.fullmatch(r"[A-Za-z0-9_~-]{1,8}(?:\.[A-Za-z0-9_~-]{1,3})?", leaf):
            long_names.add(parent)
        target = str(p / name)
        check(size <= limit and (len(target.encode("utf-16-le")) < 520 if WIN else
                                len(os.fsencode(target)) < os.pathconf(p.parent, "PC_PATH_MAX")))
        needed += ((size + 65535) // 65536 + 1) * 65536
    check(not aliases.intersection(long_names), "目标存在潜在短名冲突")
    check(needed <= shutil.disk_usage(p.parent).free, "目标可用空间不足")

@contextlib.contextmanager
def output(p, plan):
    with opened(p.parent, True) as base:
        preflight(p, plan)
        made, dirs, done = [], {}, False
        def create(path, size, folder):
            directory, _, name = path.rpartition("/")
            parent = dirs[directory] if path else base
            fd = child(parent, name or p.name, folder, True)
            made.append((parent, name or p.name, fd, folder, size))
            inspect_fd(fd, folder, parent)
            if folder:
                dirs[path] = fd
            return fd
        try:
            create("", 0, True)
            yield create
            for parent, name, fd, folder, size in made:
                s = inspect_fd(fd, folder, parent)
                check(folder or s.st_size == size)
                if not WIN:
                    check(os.path.samestat(s, os.stat(name, dir_fd=parent, follow_symlinks=False)))
            done = True
        finally:
            for parent, name, fd, folder, size in reversed(made):
                try:
                    if not done and WIN:
                        check(kernel.SetFileInformationByHandle(handle(fd), 4, ref(C.c_int(1)), 4))
                    elif not done:
                        s = os.stat(name, dir_fd=parent, follow_symlinks=False)
                        check(os.path.samestat(s, os.fstat(fd)))
                        (os.rmdir if folder else os.unlink)(name, dir_fd=parent)
                except (OSError, ValueError):
                    print("未能确认清理，请隔离检查", ascii(str(p)), file=sys.stderr)
                finally:
                    os.close(fd)

def exact(f, n, buf=None):
    b = bytearray(n) if buf is None else buf
    pos = 0
    while pos < n:
        got = f.readinto(memoryview(b)[pos:n])
        check(got)
        pos += got
    return bytes(b) if buf is None else b

def nonce(h, i):
    v = bytearray(h[48:72])
    for j in range(24):
        i, v[j] = divmod(v[j] + i, 256)
    check(not i, "nonce 越界")
    return bytes(v)

def header(f):
    h = exact(f, 80)
    magic, ver, hl, k, av, a, flag, m, t, p, b, length = struct.unpack("<8sHH4B4I40xQ", h)
    check((ver, hl, k, av, a, t, p) == (1, 80, 1, 19, 1, 3, 4) and flag <= 1)
    check(m in (65536, 262144))
    if magic == b"USBENC01":
        check(b == B and 25 <= length <= 2**40)
        q = (length+B-1)//B
        nonce(h, q-1)
        expected = 80 + length + 32*q
    else:
        check(magic == b"USBVLT01" and not b and 32 <= length <= 16*B)
        expected = 96 + length
    check(os.fstat(f.fileno()).st_size == expected)
    return h, length, m, b

def derive(h, m, factor, dk):
    check(bool(factor) == bool(h[15]), "请按头标志提供或移除 --keyfile")
    extra, pw = bytearray(32 if factor else 0), bytearray()
    try:
        if factor:
            with opened(location(factor)) as src:
                exact(src, 32, extra)
                check(not src.read(1))
        with warnings.catch_warnings():
            warnings.simplefilter("error", getpass.GetPassWarning)
            pw = bytearray(getpass.getpass("Master phrase: "), "utf-8")
        check(1 <= len(pw) <= 1024 and not any(c in pw for c in (0, 10, 13)))
        ctx = Argon2id(h[32:48], 32, 3, 4, m, ad=h[:8], secret=bytes(extra) or None)
        check(ctx.derive_into(pw, dk) == 32)
    finally:
        wipe(extra)
        wipe(pw)

def frames(f, h, length, block, dk, tags, again=False):
    step = block or length
    for i, pos in enumerate(range(0, length, step)):
        n = min(step, length-pos)
        r = exact(f, 16) if block else b""
        check(not block or r == struct.pack("<QIB3x", i, n, pos+n == length))
        ciphertext, tag = exact(f, n), exact(f, 16)
        if again:
            check(tags[i] == tag)
        elif block:
            tags.append(tag)
        buf = bytearray(n)
        try:
            cipher = ChaCha20_Poly1305.new(key=dk, nonce=nonce(h, i))
            cipher.update(h + r)
            # Keep the tentative plaintext private until detached verification succeeds.
            cipher.decrypt(ciphertext, output=buf)
            cipher.verify(tag)
            yield memoryview(buf)
        finally:
            wipe(buf)
    check(not f.read(1))

class Reader:
    def __init__(self, chunks, length):
        self.chunks, self.left, self.buf = chunks, length, memoryview(b"")
    def take(self, n, fd=None, skip=False):
        check(0 <= n <= self.left)
        self.left -= n
        pieces = []
        while n:
            if not self.buf:
                self.buf = next(self.chunks, None)
                check(self.buf)
            size = min(n, len(self.buf))
            part, self.buf, n = self.buf[:size], self.buf[size:], n-size
            if fd is not None:
                while part:
                    sent = os.write(fd, part)
                    check(sent > 0)
                    part = part[sent:]
            elif not skip:
                if not n and not pieces:
                    return part
                pieces.append(bytes(part))
        return memoryview(b"".join(pieces))

    def unpack(self, fmt):
        return struct.unpack("<"+fmt, self.take(struct.calcsize("<"+fmt)))
    def number(self, fmt, limit):
        v, = self.unpack(fmt)
        check(v <= limit)
        return v
    def text(self, limit):
        view = self.take(self.number("I", limit))
        check(0 not in view)
        codecs.decode(view, "utf-8")
        return view
    def finish(self):
        check(not self.left and not self.buf and next(self.chunks, None) is None)

def vault(rd):
    def snapshot():
        modified = rd.number("Q", 253402300799)
        fields = [rd.text(n) for n in (1024,4096,65536,8192,B,1024)]
        check(fields[0])
        tags = [rd.text(256) for _ in range(rd.number("B", 64))]
        check(all(tags) and all(bytes(x) < bytes(y) for x,y in zip(tags, tags[1:])))
        otp = None
        if rd.number("B", 1):
            alg, digits, period, n = rd.unpack("BBHB")
            check(1 <= alg <= 3 and digits in (6,8) and period in (30,60) and 16 <= n <= 64)
            otp = (alg, digits, period, rd.take(n))
        return modified, fields, tags, otp

    magic, uid, gen, count = rd.unpack("4s16sQI")
    check(magic == b"VDB1" and any(uid) and gen and count <= 10000)
    entries, prev = [], bytes(16)
    for _ in range(count):
        ident, born = rd.unpack("16sQ")
        check(ident > prev and born <= 253402300799)
        prev = ident
        versions = [snapshot()]
        versions.extend(snapshot() for _ in range(rd.number("B", 10)))
        entries.append((ident, born, versions))
    check(not rd.left)
    return uid, gen, entries

def archive(rd, plan, create=None):
    magic, kind, reserved, count = rd.unpack("4sB3sI")
    check(magic == b"PKG1" and reserved == bytes(3) and 1 <= count <= 100000)
    check(kind == 2 or (kind == 1 and count == 1))
    dirs, names, last, total = set(), set(), b"", 0
    for i in range(count):
        k, zero, n, size = rd.unpack("BBHQ")
        total += n
        check(not zero and (k == 1 or (k == 2 and not size)))
        check(1 <= n <= 4096 and total <= 16*B and n + size <= rd.left)
        path = bytes(rd.take(n))
        check(last < path)
        last = path
        name = path.decode("utf-8")
        parent, _, leaf = name.rpartition("/")
        check(name.count("/") < 64 and ud.is_normalized("NFC", name))
        check((i == 0 and kind == k and "/" not in name) or (i > 0 and parent in dirs))
        component(leaf)
        check(all(ud.category(c) != "Cn" for c in leaf), "当前 Unicode 版本无法确认路径")
        identity = parent, ud.normalize("NFC", leaf.upper())
        check(identity not in names)
        names.add(identity)
        if k == 2:
            dirs.add(name)
        record = name, size, k == 2
        if create:
            check(count == len(plan) and plan[i] == record)
            fd = create(*record)
            if k == 1:
                rd.take(size, fd)
                os.fsync(fd)
        else:
            plan.append(record)
            rd.take(size, skip=True)
    rd.finish()

def press(seconds):
    end = time.monotonic() + seconds
    if WIN:
        while time.monotonic() < end:
            if msvcrt.kbhit():
                return msvcrt.getwch()
            time.sleep(.05)
    else:
        import select, tty, termios
        prev = termios.tcgetattr(0)
        try:
            tty.setcbreak(0)
            if select.select([0], [], [], seconds)[0]:
                return os.read(0, 1).decode("ascii", "ignore")
        finally:
            termios.tcsetattr(0, termios.TCSADRAIN, prev)
    return ""

def view(uid, gen, entries):
    check(sys.stdin.isatty() and sys.stdout.isatty())
    if WIN:
        out, mode = P(kernel.GetStdHandle(-11)), C.c_ulong()
        check(kernel.GetConsoleMode(out, ref(mode)) and kernel.SetConsoleMode(out, mode.value | 4))
    i = j = page = 0
    clear = "\033[2J\033[H"
    try:
        while entries:
            ident, born, versions = entries[i]
            modified, fields, tags, otp = versions[j]
            print(clear, "Entry", i+1, "/", len(entries), "version", j, "/", len(versions)-1,
                  "page", page+1, "\nn/p entry  j/k older/newer  [/] page  q quit",
                  "\n1 title  2 user  3 password  4 URL  5 notes  6 group  7 tags  8 TOTP  9 IDs/time",
                  flush=True)
            c = press(180)
            if not c or c in "q\x1b":
                break
            if c in "np":
                i, j, page = (i+(1 if c == "n" else -1)) % len(entries), 0, 0
            if c in "jk":
                j, page = (j+(1 if c == "j" else -1)) % len(versions), 0
            if c in "[]":
                page = max(0, page+(1 if c == "]" else -1))
            if c in "123456789":
                if c <= "6":
                    value = ascii(codecs.decode(fields[int(c)-1], "utf-8"))
                elif c == "7":
                    value = ascii([codecs.decode(t, "utf-8") for t in tags])
                elif c == "8":
                    value = "none" if not otp else str((("SHA1","SHA256","SHA512")[otp[0]-1],
                            *otp[1:3], base64.b32encode(otp[3]).decode()))
                else:
                    value = str((uid.hex(), gen, ident.hex(), born, modified))
                print(clear + value[page*120:page*120+120], flush=True)
                del value
                press(10)
                print(clear, end="", flush=True)
    finally:
        print(clear, end="", flush=True)
        if WIN:
            kernel.SetConsoleMode(out, mode.value)

def recover(source, action="verify", dest=None, factor=None):
    with opened(location(source)) as f:
        def identity():
            s = inspect_fd(f.fileno(), False)
            return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns
        original = identity()
        h, length, m, block = header(f)
        check(action in (("verify","extract") if block else ("verify","view")))
        check(bool(dest) == (action == "extract"), "仅 extract 需要一个新目录")
        if block and ud.unidata_version != "18.0.0":
            print("警告：本机 Unicode", ud.unidata_version, "与规范 18.0.0 不同，路径判定可能不同。",
                  file=sys.stderr)
        dk, tags, plan = bytearray(32), [], []
        try:
            derive(h, m, factor, dk)
            with contextlib.closing(frames(f, h, length, block, dk, tags)) as chunks:
                if not block:
                    rd = Reader(iter([next(chunks)]), length)
                    result = vault(rd)
                    rd.finish()
                    check(not f.read(1) and original == identity())
                    if action == "view":
                        view(*result)
                    return
                archive(Reader(chunks, length), plan)
            check(original == identity())
            if dest:
                f.seek(0)
                check(header(f)[0] == h and original == identity())
                with output(location(dest), plan) as create:
                    with contextlib.closing(frames(f, h, length, block, dk, tags, True)) as chunks:
                        archive(Reader(chunks, length), plan, create)
                    check(original == identity())
        finally:
            wipe(dk)

if __name__ == "__main__":
    parser = argparse.ArgumentParser(allow_abbrev=False)
    parser.add_argument("action", choices=["verify", "view", "extract"])
    parser.add_argument("source")
    parser.add_argument("dest", nargs="?")
    parser.add_argument("--keyfile")
    args = parser.parse_args()
    try:
        check(sys.stdin.isatty() and sys.stderr.isatty(), "需要本地交互终端")
        recover(args.source, args.action, args.dest, args.keyfile)
        print("OK")
    except (Exception, KeyboardInterrupt) as exc:
        sys.exit(str(exc) if type(exc) is ValueError and exc.args and
                 str(exc).startswith(("需要","请","仅","目标","输出","当前","nonce")) else BAD)
