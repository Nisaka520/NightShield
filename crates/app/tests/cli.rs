use std::{fs, process::Command};
const BIN: &str = env!("CARGO_BIN_EXE_usbvault");
#[test]
fn scan_reports_only_relative_metadata() {
    let dir = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .join(format!("fixture-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let file = dir.join(".env");
    fs::File::create_new(&file).unwrap();
    let result = Command::new(BIN).arg("scan").arg(&dir).output().unwrap();
    fs::remove_file(file).unwrap();
    fs::remove_dir(dir).unwrap();
    assert_eq!(result.status.code(), Some(2));
    let out = String::from_utf8(result.stdout).unwrap();
    assert!(out.contains("\".env\" 1 Environment ***") && !out.contains("fixture-"));
}
#[test]
fn init_rejects_redirected_input() {
    let result = Command::new(BIN).arg("init").output().unwrap();
    assert_eq!(result.status.code(), Some(1));
}
#[test]
fn private_child_environment() {
    let name = "VAULT_SYNTHETIC_PROBE";
    if std::env::args().any(|s| s == "--exact") && std::env::args().any(|s| s == "--show-output") {
        assert!(std::env::var(name).is_ok_and(|v| v == "synthetic-only"));
        return;
    }
    assert!(std::env::var_os(name).is_none());
    let child = usbvault_platform::launch::start(
        &std::env::current_exe().unwrap(),
        &["--exact", "private_child_environment", "--show-output"],
        &[(name, "synthetic-only")],
    )
    .unwrap();
    assert_eq!(child.wait().unwrap(), 0);
    assert!(std::env::var_os(name).is_none());
}

struct Fixture(std::path::PathBuf);
impl Fixture {
    fn new(name: &str) -> Self {
        let path = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .join(format!("phase1-{name}-{}", std::process::id()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn run(&self, exe: &str, args: &[&str]) -> std::process::Output {
        Command::new(exe)
            .current_dir(&self.0)
            .args(args)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env(
                "GIT_CONFIG_GLOBAL",
                if cfg!(windows) { "NUL" } else { "/dev/null" },
            )
            .env("HOME", &self.0)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .env_remove("GIT_WORK_TREE")
            .output()
            .unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if self
            .0
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("phase1-")
        {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
}
fn synthetic() -> String {
    ["pass", "word", "=", "synthetic-fixture"].concat()
}
#[test]
fn staged_blobs_are_not_worktree_files() {
    let f = Fixture::new("index");
    let git = |args: &[&str]| assert!(f.run("git", args).status.success());
    git(&["init", "--quiet"]);
    let file = f.0.join("sample.txt");
    fs::write(&file, synthetic()).unwrap();
    git(&["add", "sample.txt"]);
    fs::write(&file, "clean").unwrap();
    let check = || f.run(BIN, &["scan", "--staged"]);
    let result = check();
    assert_eq!(result.status.code(), Some(2));
    assert!(!String::from_utf8_lossy(&result.stdout).contains("synthetic-fixture"));
    git(&["add", "sample.txt"]);
    fs::write(file, synthetic()).unwrap();
    assert!(check().status.success());
}
#[cfg(windows)]
#[test]
fn ignores_exemptions_binary_and_salted_baseline() {
    let f = Fixture::new("scan");
    let dir = f.0.to_str().unwrap();
    let run = || f.run(BIN, &["scan", dir]);
    for sub in [".git", ".venv", "node_modules", "target", "local"] {
        fs::create_dir(f.0.join(sub)).unwrap();
        fs::write(f.0.join(sub).join(".env"), synthetic()).unwrap();
    }
    for name in [".env.example", ".env.sample", ".env.template", "skip.log"] {
        fs::write(
            f.0.join(name),
            if name.ends_with("log") {
                synthetic()
            } else {
                String::new()
            },
        )
        .unwrap();
    }
    fs::write(f.0.join(".vaultignore"), "local/\n*.log\n").unwrap();
    fs::write(
        f.0.join("data.bin"),
        [b"\0".as_slice(), synthetic().as_bytes()].concat(),
    )
    .unwrap();
    assert!(run().status.success());
    let file = f.0.join("demo.txt");
    fs::write(&file, synthetic()).unwrap();
    assert_eq!(
        f.run(BIN, &["scan", "--write-baseline", dir]).status.code(),
        Some(2)
    );
    let base = fs::read_to_string(f.0.join(".vault-scan-baseline.json")).unwrap();
    assert!(!base.contains("synthetic-fixture") && base.contains("Assignment"));
    assert!(run().status.success());
    fs::write(file, synthetic() + "-changed").unwrap();
    assert_eq!(run().status.code(), Some(2));
}
#[test]
fn redact_pipeline() {
    use std::io::Write;
    use std::process::Stdio;
    let mut cmd = Command::new(BIN)
        .args(["redact", "--stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    cmd.stdin
        .take()
        .unwrap()
        .write_all(synthetic().as_bytes())
        .unwrap();
    let out = cmd.wait_with_output().unwrap();
    assert!(out.status.success() && out.stdout == b"[REDACTED]");
}
