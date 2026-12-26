"""Synthetic v1 encoder. Independent of all reader code. Never accepts private inputs."""
import hashlib
import os
from pathlib import Path
import struct
import sys

BLOCK = 1 << 20
HERE = Path(__file__).resolve().parents[1]


def phrase():
    return " example-only " + "演练e\u0301 "


def text(s):
    raw = s.encode() if isinstance(s, str) else s
    return struct.pack("<I", len(raw)) + raw


def snapshot(i):
    fields = [f"示例{i}", "示范", f"纸舟 {i} ", "https://example.invalid", "a\nb", "归档"]
    parts = [struct.pack("<Q", 88 - i)] + [text(s) for s in fields]
    parts += [b"\x02", text("demo"), text("中文")]
    seed = bytes(range(i, 16 + i))
    parts += [struct.pack("<BBBHB", 1, i + 1, 6 if i else 8, 30 if i else 60, len(seed)), seed]
    return b"".join(parts)


def vault(empty=False):
    head = struct.pack("<4s16sQI", b"VDB1", os.urandom(16), 7, int(not empty))
    if empty:
        return head
    return (head + os.urandom(16) + struct.pack("<Q", 90) + snapshot(0)
            + b"\x02" + snapshot(1) + snapshot(2))


def package(*records):
    chunks = [struct.pack("<4sB3xI", b"PKG1", 2 if records[0][1] is None else 1, len(records))]
    for name, body in records:
        raw = name.encode() if isinstance(name, str) else name
        chunks += [struct.pack("<BxHQ", 2 if body is None else 1, len(raw), len(body or b"")),
                   raw, body or b""]
    return b"".join(chunks)


def tree():
    # One byte of the first UTF-8 scalar of the third path is in the first frame.
    pad = BLOCK - 1 - (12 + 12 + 6 + 12 + 12 + 12)
    return [("资料", None), ("资料/a.bin", (bytes(range(251)) * (BLOCK // 251 + 1))[:pad]),
            ("资料/中文", "跨块".encode()), ("资料/空", None)]


def raw_c(h, factor, cost):
    # PHC libargon2 and libsodium, separate from the OpenSSL/PyCryptodome writer.
    sys.path.append(str(HERE / ".local"))
    from _argon2_cffi_bindings import ffi, lib
    from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_encrypt as seal
    ctx = ffi.new("argon2_context *")
    keep = []
    for field, data in [("pwd", phrase().encode()), ("secret", factor),
                        ("salt", h[32:48]), ("ad", h[:8]), ("out", bytes(32))]:
        keep.append(ffi.new("uint8_t[]", data))
        setattr(ctx, field, keep[-1])
        setattr(ctx, field + "len", len(data))
    ctx.t_cost, ctx.m_cost, ctx.lanes, ctx.threads, ctx.version = 3, cost, 4, 1, 19
    ctx.flags = lib.ARGON2_FLAG_CLEAR_PASSWORD | lib.ARGON2_FLAG_CLEAR_SECRET
    if lib.argon2_ctx(ctx, lib.Argon2_id) != lib.ARGON2_OK:
        raise RuntimeError("libargon2")
    try:
        return lambda m, a, n: seal(m, a, n, bytes(ffi.buffer(ctx.out, 32))), keep[-1]
    except BaseException:
        ffi.memmove(ctx.out, bytes(32), 32)
        raise


def c_vault_matches(data, factor, expected):
    # Compare the authenticated raw payload without exporting a database from the EXE.
    header = data[:80]
    _, buf = raw_c(header, factor, int.from_bytes(header[16:20], "little"))
    try:
        from _argon2_cffi_bindings import ffi
        from nacl.bindings import crypto_aead_xchacha20poly1305_ietf_decrypt as unseal
        return unseal(data[80:], header, header[48:72], bytes(ffi.buffer(buf, 32))) == expected
    finally:
        for i in range(32):
            buf[i] = 0


def encode(data, *, archive=False, cost=65536, factor=b"", carry=False, native=False):
    magic = b"USBENC01" if archive else b"USBVLT01"
    size = BLOCK if archive else 0
    while True:
        salt, nonce = os.urandom(16), os.urandom(24)
        base = int.from_bytes(nonce, "little")
        if (not carry or nonce[0] == 255) and base + (len(data) - 1) // BLOCK < 2**192:
            break
    h = struct.pack("<8sHHBBBBIIII16s24sQ", magic, 1, 80, 1, 19, 1, bool(factor),
                    cost, 3, 4, size, salt, nonce, len(data))
    if native:
        seal, out = raw_c(h, factor, cost)
    else:
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
        from Crypto.Cipher import ChaCha20_Poly1305
        out = bytearray(32)
        Argon2id(salt, 32, 3, 4, cost, ad=magic, secret=factor or None).derive_into(
            phrase().encode(), out)

        def seal(m, a, n):
            box = ChaCha20_Poly1305.new(key=out, nonce=n)
            box.update(a)
            return b"".join(box.encrypt_and_digest(m))
    try:
        if not archive:
            return h + seal(data, h, nonce)
        chunks = [h]
        for i, pos in enumerate(range(0, len(data), BLOCK)):
            part = data[pos:pos + BLOCK]
            rec = struct.pack("<QIB3x", i, len(part), pos + len(part) == len(data))
            chunks += [rec, seal(part, h + rec, (base + i).to_bytes(24, "little"))]
        return b"".join(chunks)
    finally:
        for j in range(32):
            out[j] = 0


def flip(raw, index):
    data = bytearray(raw)
    data[index] ^= 1
    return bytes(data)


def public(dest):
    dest.mkdir()
    factor = os.urandom(32)
    items = tree()
    v = encode(vault())
    a = encode(package(*items), archive=True, cost=262144, factor=factor, carry=True)
    for name, body in [("test.key", factor), ("empty.vault", encode(vault(True))),
                       ("history.vault", v), ("tree.uvenc", a), ("corrupt.vault", flip(v, 80)),
                       ("corrupt.uvenc", flip(a, -1)),
                       ("unsafe.uvenc", encode(package(("CON.txt", b"")), archive=True))]:
        (dest / name).write_bytes(body)
    lines = ["# 公开合成演练样本", "", "仅供演练。反引号内首尾各有一个 ASCII 空格，末尾字母为 e 加 U+0301。",
             "\x60" + phrase() + "\x60", "UTF-8 十六进制 " + phrase().encode().hex(" "), "",
             "empty.vault 为空库。history.vault 为第 7 代、一个条目、两个历史。二者均为单因子。",
             "tree.uvenc 使用本目录随机生成的公开 test.key。恢复后另有空目录 资料/空。",
             "corrupt.vault、corrupt.uvenc（也需 test.key）、unsafe.uvenc 均须拒绝。",
             "成功恢复的正文 SHA-256 如下。", ""]
    lines += [hashlib.sha256(body).hexdigest() + "  " + name for name, body in items if body]
    (dest / "PUBLIC.md").write_text("\n".join(lines) + "\n", encoding="utf-8")


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("Provide a new synthetic vector directory")
    public(Path(sys.argv[1]))
