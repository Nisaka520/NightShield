"""Assemble a fresh Windows delivery. Never merge with a previous release."""
from pathlib import Path
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

ROOT = Path(__file__).resolve().parents[1]
DIST = ROOT / "release"
DESKTOP = "01-主力电脑部署"
USB = "02-便携U盘包"
COLD = "03-异地冷备与十年应急包"
LAB = "04-算法与协议研究台"
APP = "crates/app/target/x86_64-pc-windows-msvc/release/usbvault.exe"
REC = "recovery/target/msvc/release/usbvault-recover.exe"
SIDECAR = (
    "Checkout.ps1", "Sync.ps1", "ssh.conf.example", "uvside.py",
    "linux/DEPLOY.md", "linux/gfs.py", "linux/receive.sh", "linux/sshd-match.conf",
    "linux/uv-alert.service", "linux/uv-gfs.service", "linux/uv-gfs.timer",
    "linux/uv-rest.service", "linux/uv-weekly.service", "linux/uv-weekly.timer",
)
C_FILES = (
    ".build/downloads/phc.tar.gz", ".build/downloads/sodium.tar.gz", "README.md",
    "scripts/build_and_test.ps1", "scripts/test.ps1", "scripts/unicode_tables.rs",
    "tests/checks.c", "tests/console.c", "tests/fixture.h", "tests/posix_console.c",
    "tests/vectors.c", "THIRD_PARTY.txt", "uv_recover.c", "uv_recover.exe",
)
PACKS = {
    DESKTOP: [APP, "dongle/target/x86_64-pc-windows-msvc/release/usbvault-dongle.exe",
              "proxy/target/x86_64-pc-windows-msvc/release/usbvault-proxy.exe",
              "gui/nightshield-gui.exe",
              "proxy/examples/proxy-routes.toml",
              ("scripts/nightshield-harness.ps1", "nightshield-harness.ps1"),
              ("gui/README.md", "NIGHTSHIELD_GUI_README.md"),
              "docs/WORKFLOW_GUIDE.md",
              ("dongle/README.md", "dongle/README.md"), ("proxy/README.md", "proxy/README.md"),
              ("dongle/DESIGN.md", "dongle/DESIGN.md"), "docs/USB_GUIDE.md"],
    USB: [APP, "docs/FORMAT.md", "docs/USB_GUIDE.md", "docs/WORKFLOW_GUIDE.md"],
    COLD: [REC, "recovery-c/uv_recover.exe", "recovery-c/uv_recover.c",
           "recovery-py/uv_recover.py", "recovery-py/requirements-win312.txt",
           "backup-sidecar/paper-kit/target/release/uv-paper.exe",
           "backup-sidecar/paper-kit/emergency.html", "docs/FORMAT.md", "docs/USB_GUIDE.md",
           ("backup-sidecar/README.md", "backup-sidecar/README.md"),
           *((f"backup-sidecar/sidecar/{p}", f"backup-sidecar/sidecar/{p}") for p in SIDECAR),
           *((f"{p}/README.md", f"{p}/README.md") for p in ("recovery", "recovery-c", "recovery-py")),
           *((f"{p}/THIRD_PARTY.txt", f"{p}/THIRD_PARTY.txt") for p in ("recovery", "recovery-c"))],
    LAB: ["cipher-lab/target/release/cipher-lab.exe", "cipher-lab/target/release/lab-read.exe",
          "cipher-lab/docs/CUSTOM_CIPHER_HANDBOOK.md", "cipher-lab/BUILD_MANIFEST.json",
          "cipher-lab/profile.lock", "cipher-lab/profile.toml", "cipher-lab/Cargo.lock",
          ("v2-proto/FORMAT_V2.md", "v2-proto/FORMAT_V2.md")],
}


def check(ok, msg):
    if not ok:
        raise RuntimeError(msg)


def digest(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()


def source(path):
    f = ROOT / path
    check(f.resolve() == f and f.is_file() and f.is_relative_to(ROOT), f"Unsafe source {path}")
    return f


def manifest(folder, name):
    files = sorted(p for p in folder.rglob("*") if p.is_file() and p != folder / name)
    return "".join(f"{digest(p)}  {p.relative_to(folder).as_posix()}\n" for p in files)


def inspect_archive(path, name, required):
    with zipfile.ZipFile(path) as z:
        check(z.testzip() is None, "ZIP CRC mismatch")
        rows = z.read(name).decode("utf-8").splitlines()
        paths = set()
        for row in rows:
            h, item = row.split("  ", 1)
            check(item not in paths and item != name and "\\" not in item and ":" not in item
                  and not item.startswith("/") and ".." not in item.split("/"), "Unsafe ZIP member")
            check(hashlib.sha256(z.read(item)).hexdigest() == h, f"ZIP digest mismatch {item}")
            paths.add(item)
        check(len(z.namelist()) == len(paths)+1 and set(z.namelist()) == paths | {name},
              "Missing or extra ZIP member")
        for item, original in required.items():
            check(z.read(item) == source(original).read_bytes(), f"Stale ZIP member {item}")
        print(path.name, len(paths), "verified members plus manifest")


def archives(cold):
    c_zip = cold / "USBVault-v1-C99.zip"
    required = {n: "recovery-c/" + n for n in C_FILES}
    with zipfile.ZipFile(c_zip, "x", compression=zipfile.ZIP_DEFLATED) as z:
        for name in (*C_FILES, "SHA256SUMS"):
            z.write(source("recovery-c/" + name), name)
    inspect_archive(c_zip, "SHA256SUMS", required)
    py_zip = cold / "USBVault-v1-capsule-win312.zip"
    with tempfile.TemporaryDirectory(dir=ROOT / "recovery-py", prefix="case-") as tmp:
        capsule = Path(tmp) / "capsule"
        subprocess.run(["pwsh", "-NoProfile", "-NonInteractive", "-File",
                        str(source("recovery-py/pack_time_capsule.ps1")),
                        "-Destination", str(capsule), "-Python", sys.executable,
                        "-WithWheels", "-Par2Notes"], check=True)
        with zipfile.ZipFile(py_zip, "x", compression=zipfile.ZIP_DEFLATED) as z:
            for item in sorted(capsule.rglob("*")):
                if item.is_file():
                    z.write(item, item.relative_to(capsule).as_posix())
    inspect_archive(py_zip, "SHA256SUMS.txt", {"bin/usbvault.exe": APP,
                    "bin/usbvault-recover.exe": REC, "uv_recover.py": "recovery-py/uv_recover.py",
                    "docs/FORMAT.md": "docs/FORMAT.md", "THIRD_PARTY.txt": "THIRD_PARTY.txt"})


def verify(folder):
    listing = folder / "SHA256SUMS.txt"
    check(listing.read_bytes() == manifest(folder, listing.name).encode(), "Delivery mismatch")
    for pack in PACKS:
        items = [p for p in (folder / pack).rglob("*") if p.is_file()]
        print(pack, len(items), sum(p.stat().st_size for p in items), "bytes")
    print("SHA256SUMS.txt", digest(listing))


def assemble():
    check(os.name == "nt" and not os.path.lexists(DIST), "Requires Windows and a fresh release path")
    build = ROOT / "target"
    build.mkdir(exist_ok=True)
    check(build.resolve() == build, "Linked build directory")
    with tempfile.TemporaryDirectory(prefix="publish-", dir=build) as tmp:
        stage = Path(tmp) / "delivery"
        for pack, entries in PACKS.items():
            for item in [*entries, "LICENSE", "LICENSE-APACHE", "THIRD_PARTY.txt"]:
                src, name = item if isinstance(item, tuple) else (item, Path(item).name)
                origin = source(src)
                dest = stage / pack / name
                dest.parent.mkdir(exist_ok=True, parents=True)
                if dest.name in ("usbvault.exe", "usbvault-dongle.exe"):
                    check(0 < origin.stat().st_size < 1572864, "Size limit")
                check(not dest.exists(), "Duplicate delivery path")
                shutil.copyfile(origin, dest)
                check(digest(dest) == digest(origin), "Copy failed")
        archives(stage / COLD)
        name = "SHA256SUMS.txt"
        (stage / name).write_bytes(manifest(stage, name).encode())
        check((stage / name).read_bytes() == manifest(stage, name).encode(), "Preflight mismatch")
        stage.rename(DIST)
    verify(DIST)


if __name__ == "__main__":
    assemble()
