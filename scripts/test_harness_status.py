"""Exercise the status wrapper with an isolated synthetic CLI, never a real vault."""
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time


STUB = r"""
use std::{env, process::Command, thread, time::Duration};
fn main() {
    match env::args().nth(1).as_deref() {
        Some("hold") => thread::sleep(Duration::from_secs(5)),
        Some("harness-status") => {
            if std::path::Path::new("inherit").exists() {
                // Simulate a legacy daemon retaining both inherited pipe handles.
                let _child = Command::new(env::current_exe().unwrap())
                    .arg("hold").spawn().unwrap();
            }
            eprint!("{}", "x".repeat(128 * 1024));
            println!("{{\"reason\":\"\u{6d4b}\u{8bd5}\"}}");
        }
        _ => std::process::exit(2),
    }
}
"""


def main():
    here = Path(__file__).resolve().parent
    target = here.parent / "target"
    target.mkdir(exist_ok=True)
    shells = [shutil.which(name) for name in ("powershell.exe", "pwsh.exe")]
    if not shells[0]:
        raise RuntimeError("Windows PowerShell required")
    with tempfile.TemporaryDirectory(prefix="status-test-", dir=target) as case:
        root = Path(case)
        script = root / "nightshield-harness.ps1"
        shutil.copyfile(here / script.name, script)
        # Only override scratch locations in this standalone test process.
        os.environ["TEMP"] = os.environ["TMP"] = case
        subprocess.run(
            ["rustc", "--edition=2024", "-", "-o", "usbvault-dongle.exe"],
            input=STUB.encode(), cwd=root, check=True,
        )
        try:
            for inherited in (False, True):
                if inherited:
                    (root / "inherit").touch()
                for shell in filter(None, shells):
                    start = time.monotonic()
                    proc = subprocess.Popen(
                        [shell, "-NoProfile", "-ExecutionPolicy", "Bypass",
                         "-File", str(script), "status"],
                        cwd=root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                        creationflags=subprocess.CREATE_NO_WINDOW,
                    )
                    # A legacy grandchild can hold the test runner's own handles,
                    # independently of PowerShell's redirected streams. Measure
                    # wrapper exit here. The Rust test checks handle isolation.
                    with proc:
                        try:
                            proc.wait(timeout=4)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                            raise
                        elapsed = time.monotonic() - start
                        output, _ = proc.communicate(timeout=7)
                    if inherited:
                        ok = proc.returncode == 124 and not output.strip()
                    else:
                        ok = (proc.returncode == 0 and
                              output.decode("utf-8-sig").strip() == '{"reason":"测试"}')
                    if not ok:
                        raise AssertionError(f"Unexpected status result ({proc.returncode})")
                    print(f"{Path(shell).name} inherited={inherited} passed {elapsed:.2f}s")
        finally:
            # Allow the last synthetic descendant to release its executable.
            if (root / "inherit").exists():
                for _ in range(60):
                    try:
                        (root / "usbvault-dongle.exe").unlink()
                        break
                    except PermissionError:
                        time.sleep(0.1)


if __name__ == "__main__":
    main()
