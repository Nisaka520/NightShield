//! Deliberately narrow TOML subset. Fail closed on unknown or duplicate keys.
use crate::{
    ERR, Result,
    command::{self, Policy},
    device, ensure, protection,
};
use std::{collections::BTreeMap, fs::File, io::Read, path::Path};
use usbvault_core::{credentials::Text, vault::Vault};
use usbvault_platform::launch;
use zeroize::Zeroizing;

pub fn identifier(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}
fn scalar(s: &str) -> Result<(String, &str)> {
    let s = s.trim_start();
    let q = s.chars().next().ok_or(ERR)?;
    ensure(matches!(q, '\'' | '"'))?;
    let mut out = String::new();
    let mut iter = s[1..].char_indices();
    while let Some((i, c)) = iter.next() {
        if c == q {
            return Ok((out, s[2 + i..].trim_start()));
        }
        ensure(!c.is_control())?;
        if q == '"' && c == '\\' {
            let (_, next) = iter.next().ok_or(ERR)?;
            ensure(matches!(next, '\\' | '"'))?;
            out.push(next);
        } else {
            out.push(c);
        }
    }
    Err(ERR)
}
fn string(s: &str) -> Result<String> {
    let (value, tail) = scalar(s)?;
    ensure(tail.is_empty() || tail.starts_with('#'))?;
    Ok(value)
}
fn list(s: &str) -> Result<Vec<String>> {
    let mut rest = s.trim_start().strip_prefix('[').ok_or(ERR)?.trim_start();
    let mut items = Vec::new();
    while !rest.starts_with(']') {
        let (value, tail) = scalar(rest)?;
        items.push(value);
        ensure(items.len() <= 64)?;
        rest = if tail.starts_with(']') {
            tail
        } else {
            tail.strip_prefix(',').ok_or(ERR)?.trim_start()
        };
    }
    let tail = rest[1..].trim();
    ensure(tail.is_empty() || tail.starts_with('#'))?;
    Ok(items)
}
struct Mapping {
    name: String,
    parts: Vec<Part>,
}
enum Part {
    Reference(String, String, String),
    Separator(String),
}
fn reference(s: &str, default: &str) -> Result<Part> {
    let (group, tail) = s
        .strip_prefix("uvref://")
        .and_then(|v| v.split_once('/'))
        .ok_or(ERR)?;
    let group = if group == "." { default } else { group };
    let (title, field) = tail.split_once('#').unwrap_or((tail, "password"));
    ensure([group, title].iter().all(|n| {
        n.len() <= 1024
            && !n.is_empty()
            && !n.contains(['#', '/', '{', '}'])
            && !n.chars().any(char::is_control)
    }))?;
    ensure(matches!(
        field,
        "password" | "username" | "url" | "notes" | "title" | "group"
    ))?;
    Ok(Part::Reference(group.into(), title.into(), field.into()))
}
fn template(mut raw: &str, default: &str) -> Result<Vec<Part>> {
    if raw.starts_with("uvref://") {
        return Ok(vec![reference(raw, default)?]);
    }
    let mut parts = Vec::new();
    while let Some((sep, tail)) = raw.split_once("${") {
        ensure(sep.bytes().all(|c| b":/@-_. +,".contains(&c)) && parts.len() < 16)?;
        let (r, rest) = tail.split_once('}').ok_or(ERR)?;
        parts.push(Part::Separator(sep.to_owned()));
        parts.push(reference(r, default)?);
        raw = rest;
    }
    ensure(!parts.is_empty() && raw.is_empty())?;
    Ok(parts)
}

pub struct Target {
    pub exe: String,
    pub cwd: String,
    pub args: Vec<String>,
    pub host: Vec<String>,
    script: Option<(String, String)>,
    env: Vec<Mapping>,
    pub ssh: Vec<(String, String)>,
    approval: String,
}
fn parse(source: &str, name: &str) -> Result<Target> {
    ensure(identifier(name))?;
    let mut default = None;
    let mut table = "";
    let mut env = Vec::<Mapping>::new();
    let mut sections = BTreeMap::new();
    let mut saw_env = false;
    let mut saw_ssh = false;
    let mut ssh = Vec::new();
    for row in source.trim_start_matches('\u{feff}').lines().map(str::trim) {
        if row.is_empty() || row.starts_with('#') {
            continue;
        }
        if let Some(t) = row.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
            table = t;
            if t == "ssh" {
                ensure(!saw_ssh)?;
                saw_ssh = true;
            } else if t == "env" {
                ensure(!saw_env)?;
                saw_env = true;
            } else {
                let key = t.strip_prefix("targets.").ok_or(ERR)?;
                ensure(
                    identifier(key)
                        && sections.len() < 64
                        && sections.insert(t, BTreeMap::new()).is_none(),
                )?;
            }
            continue;
        }
        let (k, v) = row.split_once('=').ok_or(ERR)?;
        let k = k.trim();
        match table {
            "" if k == "default_group" && default.is_none() => default = Some(string(v)?),
            "ssh" if k == "keys" && ssh.is_empty() => {
                for item in list(v)? {
                    let (g, t) = item.split_once('/').ok_or(ERR)?;
                    ensure(
                        !g.is_empty()
                            && !t.is_empty()
                            && g.len() <= 1024
                            && t.len() <= 1024
                            && !t.contains('/'),
                    )?;
                    let pair = (g.to_owned(), t.to_owned());
                    ensure(!ssh.contains(&pair))?;
                    ssh.push(pair);
                }
                ensure(!ssh.is_empty())?;
            }
            "env" => {
                ensure(
                    launch::valid_name(k)
                        && !k.eq_ignore_ascii_case("SSH_AUTH_SOCK")
                        && env.len() < 64
                        && !env.iter().any(|m| m.name.eq_ignore_ascii_case(k)),
                )?;
                env.push(Mapping {
                    name: k.into(),
                    parts: template(&string(v)?, default.as_deref().unwrap_or(""))?,
                });
            }
            _ => {
                let t = sections.get_mut(table).ok_or(ERR)?;
                ensure(
                    matches!(
                        k,
                        "exe" | "cwd" | "script" | "script_sha256" | "args" | "passthrough"
                    ) && t.insert(k, v).is_none(),
                )?;
            }
        }
    }
    ensure(if saw_ssh {
        !ssh.is_empty() && !saw_env
    } else {
        !env.is_empty()
    })?;
    let t = sections
        .remove(format!("targets.{name}").as_str())
        .ok_or(ERR)?;
    let field = |k: &str| t.get(k).map(|v| string(v)).transpose();
    let exe = field("exe")?.ok_or(ERR)?;
    command::executable(&exe)?;
    let cwd = field("cwd")?.ok_or(ERR)?;
    command::absolute(&cwd)?;
    let host = list(t.get("passthrough").unwrap_or(&"[]"))?;
    ensure(ssh.is_empty() || host.is_empty())?;
    launch::validate_host(
        &host,
        &env.iter().map(|e| e.name.as_str()).collect::<Vec<_>>(),
    )
    .map_err(|_| ERR)?;
    let mut args = list(t.get("args").unwrap_or(&"[]"))?;
    check_args(&args.iter().map(String::as_str).collect::<Vec<_>>())?;
    let kind = interpreter(&exe);
    let script = match (field("script")?, field("script_sha256")?) {
        (Some(path), Some(hash)) => {
            command::absolute(&path)?;
            ensure(hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))?;
            let ext = Path::new(&path)
                .extension()
                .and_then(|s| s.to_str())
                .ok_or(ERR)?
                .to_ascii_lowercase();
            let prefix = match (kind, ext.as_str()) {
                ("python", "py") => vec!["-I".into(), "-B".into(), path.clone()],
                ("node", "js" | "mjs" | "cjs") => vec![path.clone()],
                ("powershell", "ps1") => vec![
                    "-NoProfile".into(),
                    "-NonInteractive".into(),
                    "-File".into(),
                    path.clone(),
                ],
                _ => return Err(ERR),
            };
            args.splice(0..0, prefix);
            Some((path, hash))
        }
        (None, None) if kind.is_empty() => None,
        _ => return Err(ERR),
    };
    ensure(args.len() <= 64)?;
    Ok(Target {
        exe,
        cwd,
        host,
        args,
        script,
        env,
        ssh,
        approval: String::new(),
    })
}
pub fn interpreter(exe: &str) -> &'static str {
    let lower = exe.rsplit('\\').next().unwrap_or("").to_ascii_lowercase();
    let stem = lower.trim_end_matches(".exe");
    if stem.starts_with("python") {
        return "python";
    }
    match stem {
        "node" | "nodejs" => "node",
        "pwsh" | "powershell" => "powershell",
        "cmd" | "wscript" | "cscript" | "mshta" | "py" | "pyw" | "bash" | "sh" | "wsl" | "perl"
        | "ruby" | "php" | "lua" | "deno" | "bun" | "dotnet" | "java" | "javaw" | "rundll32"
        | "regsvr32" | "powershell_ise" => "blocked",
        _ => "",
    }
}
pub fn check_args(args: &[&str]) -> Result<()> {
    ensure(
        args.len() <= 64
            && args.iter().all(|a| {
                let lower = a.trim().to_ascii_lowercase();
                let opt = lower.split(['=', ':', ' ']).next().unwrap_or("");
                !a.chars().any(char::is_control)
                    && !["-c", "-i", "/c", "/k"].iter().any(|p| opt.starts_with(p))
                    && !matches!(
                        opt,
                        "-" | "-c"
                            | "/c"
                            | "/k"
                            | "-i"
                            | "-e"
                            | "-m"
                            | "-p"
                            | "-command"
                            | "-commandwithargs"
                            | "-enc"
                            | "-encodedcommand"
                            | "-noexit"
                            | "--command"
                            | "--interactive"
                            | "--eval"
                            | "--print"
                            | "--inspect"
                            | "--inspect-brk"
                            | "--require"
                            | "--import"
                            | "--loader"
                            | "--repl"
                    )
            }),
    )
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        write!(s, "{b:02x}").unwrap();
    }
    s
}
fn read(pin: &mut [File], max: u64) -> Result<Zeroizing<Vec<u8>>> {
    let f = pin.last_mut().ok_or(ERR)?;
    let len = f.metadata().map_err(|_| ERR)?.len();
    ensure((1..=max).contains(&len))?;
    let mut data = Zeroizing::new(vec![0; len as usize]);
    f.read_exact(&mut data).map_err(|_| ERR)?;
    Ok(data)
}
pub fn load(path: &str, name: &str) -> Result<Target> {
    command::absolute(path)?;
    device::fixed(path)?;
    let mut pin = launch::pin(Path::new(path)).map_err(|_| ERR)?;
    let bytes = read(&mut pin, 128 << 10)?;
    let mut target = parse(std::str::from_utf8(&bytes).map_err(|_| ERR)?, name)?;
    // Older readers reject this tag as a non-executable rather than granting access.
    let hash = protection::digest(
        b"usbvault-dongle/manifest/v1\0",
        &[path.as_bytes(), b"\0", name.as_bytes(), b"\0", &bytes],
    )?;
    target.approval = format!("@{}", hex(&hash[..]));
    Ok(target)
}
pub fn approve(spec: &str) -> Result<String> {
    let (path, name) = spec.rsplit_once('#').ok_or(ERR)?;
    let target = load(path, name)?;
    target.pin()?;
    Ok(target.approval)
}
impl Target {
    pub fn check(&self, policy: &Policy) -> Result<()> {
        ensure(policy.images.contains(&self.approval))?;
        for (g, _) in &self.ssh {
            ensure(policy.allows(g, None))?;
        }
        for m in &self.env {
            for part in &m.parts {
                if let Part::Reference(g, _, _) = part {
                    ensure(policy.allows(g, None))?;
                }
            }
        }
        Ok(())
    }
    pub fn pin(&self) -> Result<Vec<File>> {
        device::fixed(&self.exe)?;
        device::fixed(&self.cwd)?;
        let mut pins = launch::pin(Path::new(&self.exe)).map_err(|_| ERR)?;
        if let Some((path, expected)) = &self.script {
            device::fixed(path)?;
            let mut script = launch::pin(Path::new(path)).map_err(|_| ERR)?;
            let data = read(&mut script, 16 << 20)?;
            let digest = protection::digest(b"", &[&data])?;
            ensure(hex(&digest[..]).eq_ignore_ascii_case(expected))?;
            pins.append(&mut script);
        }
        Ok(pins)
    }
    pub fn resolve<'a>(&'a self, vault: &Vault<'_>) -> Result<Vec<(&'a str, Text)>> {
        self.env
            .iter()
            .map(|m| {
                let mut out = Text::new(String::with_capacity(32768));
                for part in &m.parts {
                    let value = match part {
                        Part::Separator(s) => s.as_str(),
                        Part::Reference(g, t, f) => {
                            let mut rows = vault
                                .entries
                                .iter()
                                .map(|e| &e.current)
                                .filter(|s| s.group == g && s.title == t);
                            let s = rows.next().ok_or(ERR)?;
                            ensure(rows.next().is_none())?;
                            match f.as_str() {
                                "username" => s.username,
                                "password" => s.password,
                                "notes" => s.notes,
                                "url" => s.url,
                                "title" => s.title,
                                "group" => s.group,
                                _ => return Err(ERR),
                            }
                        }
                    };
                    crate::agent::ordinary(value)?;
                    ensure(out.len() + value.len() <= 32767)?;
                    out.push_str(value);
                }
                Ok((m.name.as_str(), out))
            })
            .collect()
    }
}
#[test]
fn script_policy_and_templates() {
    let sample = r#"default_group = "blue"
[env]
DEMO = '${uvref://./demo#username}:${uvref://blue/demo}'
[targets.demo]
exe = 'C:\tools\python.exe'
cwd = 'C:\tools'
script = 'C:\tools\demo.py'
script_sha256 = 'DIGEST'
passthrough = ['PATH']
"#
    .replace("DIGEST", &"0".repeat(64));
    let mut t = parse(&sample, "demo").unwrap();
    assert!(t.args[2].ends_with("demo.py"));
    t.approval = "fixture".into();
    let mut p = Policy {
        images: vec![t.approval.clone()],
        groups: vec!["red".into()],
    };
    assert!(t.check(&p).is_err());
    p.groups[0] = "blue".into();
    t.check(&p).unwrap();
    let mut v = Vault {
        id: [2; 16],
        generation: 1,
        entries: vec![],
    };
    let row = usbvault_core::vault::Snapshot {
        group: "blue",
        title: "demo",
        username: "demo",
        ..Default::default()
    };
    v.add(row.clone()).unwrap();
    assert!(t.resolve(&v).unwrap()[0].1.as_str() == "demo:");
    v.add(row).unwrap();
    assert!(t.resolve(&v).is_err());
    for bad in ["args = ['-c']", "cwd = 'x'", "extra = 'x'"] {
        assert!(parse(&(sample.clone() + bad), "demo").is_err());
    }
    for bad in ["-i", "-Command", "--eval=x", "-c", "/K", "--interactive"] {
        assert!(check_args(&[bad]).is_err());
    }
    assert!(parse(&sample.replace("PATH", "PYTHONPATH"), "demo").is_err());
    assert!(parse(&sample.replace("demo.py", "demo.cmd"), "demo").is_err());
    assert!(parse(&sample.replace(&"0".repeat(64), "0"), "demo").is_err());
}

#[test]
fn ssh_targets_are_exclusive_and_scoped() {
    let spec = r#"[ssh]
keys = ["one/title", "two/client"]
[targets.demo]
exe = 'C:\tools\demo.exe'
cwd = 'C:\tools'
"#;
    let mut t = parse(spec, "demo").unwrap();
    t.approval = "test".into();
    let mut policy = Policy {
        images: vec!["test".into()],
        groups: vec!["one".into()],
    };
    assert!(t.check(&policy).is_err());
    policy.groups.push("two".into());
    t.check(&policy).unwrap();
    assert!(parse(&spec.replace("two/client", "one/title"), "demo").is_err());
    assert!(parse(&spec.replace("two/client", "missing"), "demo").is_err());
    assert!(parse(&format!("{spec}passthrough = ['PATH']"), "demo").is_err());
    assert!(parse(&format!("{spec}[env]\nDEMO = 'uvref://one/title'"), "demo").is_err());
}
