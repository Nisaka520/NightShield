use super::{
    baseline::{Baseline, NAME},
    *,
};
use crate::fs_guard::{self as guard, Mode};
use std::{
    fs::File,
    path::Path,
    process::{Command, Stdio},
};
const IGNORE: &str = ".vaultignore";
const CONFIG_MAX: usize = 4 << 20;
fn bounded(source: impl Read, max: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(Vec::with_capacity(max + 1));
    source.take((max + 1) as u64).read_to_end(&mut bytes)?;
    if bytes.len() > max {
        return Err(invalid());
    }
    Ok(bytes)
}
fn config(root: &File, name: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    match guard::at(root, name, Mode::Read) {
        Ok(f) => bounded(f, CONFIG_MAX).map(Some),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}
fn glob(p: &str, text: &str) -> bool {
    let (mut p, mut t) = (p.as_bytes(), text.as_bytes());
    let mut star = None;
    while !t.is_empty() {
        if p.first() == Some(&b'*') {
            p = &p[1..];
            star = Some((p, t));
        } else if p.first() == Some(&b'?') || p.first() == t.first() {
            p = &p[1..];
            t = &t[1..];
        } else if let Some((suffix, rest)) = star
            && !rest.is_empty()
        {
            p = suffix;
            t = &rest[1..];
            star = Some((suffix, t));
        } else {
            return false;
        }
    }
    p.iter().all(|c| *c == b'*')
}
fn risky(name: &str) -> bool {
    let name = name.to_ascii_lowercase();
    if [".example", ".template", ".sample"]
        .iter()
        .any(|s| name.ends_with(s))
    {
        return false;
    }
    matches!(
        name.as_str(),
        ".env"
            | ".npmrc"
            | ".pypirc"
            | ".netrc"
            | "id_rsa"
            | "id_ed25519"
            | "id_ecdsa"
            | "credentials"
            | "credentials.json"
            | "service-account.json"
    ) || name.starts_with(".env.")
        || [".pem", ".p12", ".pfx", ".key", ".jks", ".kdbx"]
            .iter()
            .any(|s| name.ends_with(s))
}
struct Scan<'a, 'b> {
    summary: Summary,
    baseline: Baseline,
    patterns: Vec<String>,
    report: &'a mut Report<'b>,
}
impl<'a, 'b> Scan<'a, 'b> {
    fn new(ignore: &[u8], baseline: Baseline, report: &'a mut Report<'b>) -> io::Result<Self> {
        let mut patterns = Vec::new();
        for p in std::str::from_utf8(ignore)
            .map_err(|_| invalid())?
            .lines()
            .map(str::trim)
        {
            if p.is_empty() || p.starts_with('#') {
                continue;
            }
            if p.len() > 512
                || patterns.len() >= 1024
                || p.starts_with('!')
                || p.contains(['\0', '\\'])
            {
                return Err(invalid());
            }
            patterns.push(p.trim_matches('/').to_owned());
        }
        Ok(Self {
            summary: Summary::default(),
            baseline,
            patterns,
            report,
        })
    }
    fn skip(&self, path: &str) -> bool {
        if [NAME, IGNORE].iter().any(|n| path.eq_ignore_ascii_case(n)) {
            return true;
        }
        let mut end = 0;
        for part in path.split('/') {
            end += part.len();
            if [".git", ".venv", "node_modules", "target"]
                .iter()
                .any(|n| part.eq_ignore_ascii_case(n))
                || self
                    .patterns
                    .iter()
                    .any(|p| glob(p, if p.contains('/') { &path[..end] } else { part }))
            {
                return true;
            }
            end += 1;
        }
        false
    }
    fn file(&mut self, path: &str, file: impl Read) -> io::Result<()> {
        self.summary.files += 1;
        let display = display_path(path);
        let mut hit = |line, kind, bytes: &[u8]| {
            if !self.baseline.suppress(path, kind, bytes)? {
                self.summary.findings += 1;
                (self.report)(display, line, kind);
            }
            Ok(())
        };
        if risky(path.rsplit('/').next().unwrap_or("")) {
            hit(1, Category::Environment, b"")?;
        }
        inspect(file, &mut hit)
    }
    fn walk(&mut self, dir: &File, rel: &str, depth: u8) -> io::Result<()> {
        guard::list(dir, |name| {
            if depth >= 64 || rel.len() + name.len() > 4095 {
                self.summary.unreadable += 1;
                return Ok(());
            }
            let mut path = Zeroizing::new(String::with_capacity(rel.len() + name.len() + 1));
            if !rel.is_empty() {
                path.push_str(rel);
                path.push('/');
            }
            path.push_str(name);
            if self.skip(&path) {
                return Ok(());
            }
            let result = (|| {
                let f = guard::at(dir, name, Mode::Any)?;
                if f.metadata()?.is_dir() {
                    self.walk(&f, &path, depth + 1)
                } else {
                    self.file(&path, f)
                }
            })();
            if result.is_err() {
                self.summary.unreadable += 1;
            }
            Ok(())
        })
    }
}
pub fn scan(path: &Path, report: &mut Report<'_>) -> io::Result<Summary> {
    scan_with(path, false, report)
}
pub fn scan_with(path: &Path, write: bool, report: &mut Report<'_>) -> io::Result<Summary> {
    let dir = if path.is_absolute() {
        path.to_owned()
    } else {
        guard::home()?.join(path)
    };
    let dirs = guard::chain(&dir)?;
    let root = dirs.last().unwrap();
    let old = config(root, NAME)?;
    let baseline = Baseline::new(write, old.as_ref().map(|b| b.as_slice()))?;
    let mut scan = Scan::new(&config(root, IGNORE)?.unwrap_or_default(), baseline, report)?;
    scan.walk(root, "", 0)?;
    if scan.summary.unreadable == 0 {
        scan.baseline.save(root)?;
    }
    Ok(scan.summary)
}

// Always consume the index blob by immutable object ID. Never invoke a
// repository's textconv, external diff or lazy network fetch.
fn git(args: &[&str]) -> io::Result<std::process::Child> {
    Command::new("git")
        .args([
            "--no-pager",
            "--no-replace-objects",
            "-c",
            "core.fsmonitor=false",
        ])
        .args(args)
        .env("GIT_NO_LAZY_FETCH", "1")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .env("GIT_TERMINAL_PROMPT", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
}
fn output(args: &[&str], max: usize) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut child = git(args)?;
    let data = bounded(child.stdout.take().unwrap(), max);
    if data.is_err() {
        let _ = child.kill();
    }
    if !child.wait()?.success() {
        return Err(invalid());
    }
    data
}
fn staged_config(name: &str) -> io::Result<Option<Zeroizing<Vec<u8>>>> {
    let info = output(&["ls-files", "--stage", "-z", "--", name], 8192)?;
    if info.is_empty() {
        return Ok(None);
    }
    let s = std::str::from_utf8(&info).map_err(|_| invalid())?;
    let (meta, path) = s.split_once('\t').ok_or_else(invalid)?;
    let fields = meta.split(' ').collect::<Vec<_>>();
    if path.strip_suffix('\0') != Some(name)
        || !matches!(fields.as_slice(), ["100644" | "100755", _, "0"])
    {
        return Err(invalid());
    }
    output(&["cat-file", "blob", fields[1]], CONFIG_MAX).map(Some)
}
pub fn staged(report: &mut Report<'_>) -> io::Result<Summary> {
    if !output(&["rev-parse", "--show-prefix"], 4096)?
        .trim_ascii()
        .is_empty()
    {
        return Err(invalid());
    }
    let old = staged_config(NAME)?;
    let baseline = Baseline::new(false, old.as_ref().map(|b| b.as_slice()))?;
    let mut scan = Scan::new(
        &staged_config(IGNORE)?.unwrap_or_default(),
        baseline,
        report,
    )?;
    let raw = output(
        &[
            "diff",
            "--cached",
            "--raw",
            "-z",
            "--no-abbrev",
            "--no-renames",
            "--no-textconv",
            "--no-ext-diff",
            "--diff-filter=ACMTU",
            "--",
        ],
        16 << 20,
    )?;
    let mut records = std::str::from_utf8(&raw)
        .map_err(|_| invalid())?
        .split_terminator('\0');
    while let Some(header) = records.next() {
        let path = records.next().ok_or_else(invalid)?;
        if scan.skip(path) {
            continue;
        }
        let fields = header.split(' ').collect::<Vec<_>>();
        let [_, "100644" | "100755", _, oid, "A" | "M" | "C" | "T"] = fields.as_slice() else {
            scan.summary.unreadable += 1;
            continue;
        };
        if !matches!(oid.len(), 40 | 64) || !oid.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(invalid());
        }
        let mut child = git(&["cat-file", "blob", oid])?;
        let result = scan.file(path, child.stdout.take().unwrap());
        if !child.wait()?.success() || result.is_err() {
            scan.summary.unreadable += 1;
        }
    }
    Ok(scan.summary)
}
