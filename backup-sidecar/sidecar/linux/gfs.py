"""Root-only daily job. Never accepts paths from the network."""
from datetime import date, datetime, timezone
from pathlib import Path
import os
import re
import shutil
import subprocess
import sys

HOME = Path("/srv/uvside")
LIVE = HOME / "live"
GFS = HOME / "gfs"
REMOTE = "offsite:uvside"
RCLONE = ["rclone", "--config", "/etc/uvside/offsite.conf", "copyto", "--immutable",
          "--no-update-modtime", "--retries", "3"]


def keep(dates):
    """Latest available date in each of 7 days, 4 ISO weeks, 12 months and all years."""
    days = sorted(set(dates), reverse=True)
    selected = set(days[:7])
    for maximum, key in ((4, lambda d: d.isocalendar()[:2]),
                         (12, lambda d: (d.year, d.month)),
                         (None, lambda d: d.year)):
        buckets = set()
        for day in days:
            group = key(day)
            if group not in buckets:
                buckets.add(group)
                selected.add(day)
                if len(buckets) == maximum:
                    break
    return selected


def run(*args):
    subprocess.run(args, check=True, stdin=subprocess.DEVNULL,
                   stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def snapshots():
    result = {}
    for p in GFS.iterdir():
        if re.fullmatch(r"uv-\d{4}-\d\d-\d\d", p.name):
            if p.is_symlink() or not p.is_dir():
                raise RuntimeError("Unsafe snapshot")
            day = date.fromisoformat(p.name[3:])
            result[day] = p
    return result


def readonly(p):
    result = subprocess.check_output(["btrfs", "property", "get", "-ts", p, "ro"])
    if result.strip() != b"ro=true":
        raise RuntimeError("Not read-only")


def main():
    import fcntl
    os.umask(0o077)
    if os.geteuid() != 0 or sys.argv[1:] not in [[], ["--prune"]]:
        raise RuntimeError("Run via daily unit")
    today = datetime.now(timezone.utc).date()
    snap = GFS / f"uv-{today}"
    with (HOME / "gfs.lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if any(day > today for day in snapshots()):
            raise RuntimeError("Clock moved backwards")
        if not snap.exists():
            # The store root, busy and ledger names are protected by root.
            with (HOME / "store/busy").open("rb") as busy:
                fcntl.flock(busy, fcntl.LOCK_EX)
                with (HOME / "store/ledger.log").open("rb") as src:
                    if src.readline(16) not in (b"UVSIDE1 0\n", b"UVSIDE1 1\n") or not src.read(1):
                        raise RuntimeError("No accepted backup")
                    src.seek(0)
                    with (LIVE / ".anchor.new").open("wb") as dst:
                        shutil.copyfileobj(src, dst)
                        dst.flush()
                        os.fsync(dst.fileno())
                os.replace(LIVE / ".anchor.new", LIVE / "anchor.log")
                run("btrfs", "subvolume", "snapshot", "-r", LIVE, snap)
        readonly(snap)
        # Repo is append-only. Upload its immutable files first and publish the
        # dated ledger last. There is no delete/sync operation against the remote.
        copy = RCLONE.copy()
        copy[3] = "copy"
        repo = "repo/uvrecv/vault"
        run(*copy, "--exclude", "/locks/**", snap / repo, REMOTE + "/" + repo)
        run(*RCLONE, snap / "anchor.log", REMOTE + f"/anchors/{today}.log")
        all_days = snapshots()
        expired = sorted(set(all_days) - keep(all_days))
        for day in expired:
            p = all_days[day]
            readonly(p)
            if "--prune" in sys.argv:
                run("btrfs", "subvolume", "delete", p)
            else:
                print("eligible", p.name)


if __name__ == "__main__":
    main()
