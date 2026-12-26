use crate::{ERR, Result, ensure};
use usbvault_core::archive;
use usbvault_platform::launch;

pub const MAX: usize = 32768;
pub const USAGE: &str = "usbvault-dongle
  (bind | add-device) [--backend tpm|fido2|fido2-uv|dpapi] --vault <本地库绝对路径> --keyfile <USB 文件绝对路径> [--allow-group <组>]... [--allow-exe <程序绝对路径>]... [--allow-target <清单绝对路径>#<目标名>]...
  devices | revoke-device <id>
  daemon [--hotkey Ctrl+Alt+V] [--presence-consent] | status | lock | unlock [id] | stop | unbind
  harness-status | harness-proxy
  ingest --group <组> --title <标题> [--username <账号>] [--url <地址>] [--notes <备注>] [--tags <t1,t2>]  (密钥仅从 stdin 读取，只增不读不覆盖)
  run --manifest <清单> --target <目标> [--wait] [-- 公开参数...]
  run [--wait] --group <组> --map <变量名=条目标题> ... -- <程序绝对路径> [公开参数...]
  clip --group <组> <条目标题>
  extract <归档.uvenc> <新目录名>";

pub fn relative(s: &str) -> Result<()> {
    ensure(!s.is_empty() && s.len() <= 8192 && !s.contains('/'))?;
    for name in s.split('\\') {
        archive::normalize(name).map_err(|_| ERR)?;
    }
    Ok(())
}

pub fn absolute(s: &str) -> Result<u8> {
    let b = s.as_bytes();
    ensure(b.len() > 3 && b[0].is_ascii_alphabetic() && &b[1..3] == b":\\")?;
    relative(&s[3..])?;
    Ok(b[0].to_ascii_uppercase())
}

pub fn executable(path: &str) -> Result<()> {
    absolute(path)?;
    ensure(path.to_ascii_lowercase().ends_with(".exe"))
}

fn group(s: &str) -> Result<()> {
    ensure(s.len() <= 1024 && !s.contains('\0'))
}
fn title(s: &str) -> Result<()> {
    group(s)?;
    ensure(!s.is_empty())
}

#[derive(Default, Clone)]
pub struct Policy {
    pub groups: Vec<String>,
    pub images: Vec<String>,
}
impl Policy {
    pub fn validate(&self) -> Result<()> {
        ensure(self.groups.len() <= 64 && self.images.len() <= 64)?;
        for g in &self.groups {
            group(g)?;
        }
        for p in &self.images {
            if let Some(hash) = p.strip_prefix('@') {
                ensure(hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()))?;
            } else {
                executable(p)?;
            }
        }
        Ok(())
    }
    pub fn allows(&self, g: &str, image: Option<&str>) -> bool {
        (self.groups.is_empty() || self.groups.iter().any(|v| v == g))
            && image.is_none_or(|p| self.images.iter().any(|v| v == p))
    }
}

pub struct Pair {
    pub vault: String,
    pub file: String,
    pub policy: Policy,
}
pub fn number(v: &str) -> Result<u128> {
    ensure(v.len() == 32 && v.bytes().all(|b| b.is_ascii_hexdigit()))?;
    u128::from_str_radix(v, 16).map_err(|_| ERR)
}
pub fn pair(args: &[String]) -> Result<(Pair, crate::hardware::Mode)> {
    let mut mode = None;
    let (mut vault, mut file) = (None, None);
    let mut policy = Policy::default();
    ensure(args.len().is_multiple_of(2))?;
    for pair in args.as_chunks::<2>().0 {
        let value = pair[1].clone();
        match pair[0].as_str() {
            "--backend" if mode.is_none() => mode = Some(crate::hardware::Mode::parse(&value)?),
            "--vault" if vault.is_none() => vault = Some(value),
            "--keyfile" if file.is_none() => file = Some(value),
            "--allow-group" => policy.groups.push(value),
            "--allow-exe" => {
                executable(&value)?;
                ensure(crate::manifest::interpreter(&value).is_empty())?;
                policy.images.push(value);
            }
            "--allow-target" => policy.images.push(crate::manifest::approve(&value)?),
            _ => return Err(USAGE),
        }
    }
    let vault = vault.ok_or(USAGE)?;
    let file = file.ok_or(USAGE)?;
    ensure(absolute(&vault)? != absolute(&file)?)?;
    policy.validate()?;
    Ok((
        Pair {
            vault,
            file,
            policy,
        },
        mode.unwrap_or(crate::hardware::Mode::Tpm),
    ))
}

pub enum Request<'a> {
    Status,
    Lock,
    Stop,
    Unlock(Option<u128>),
    Plan {
        path: &'a str,
        name: &'a str,
        args: &'a [&'a str],
        wait: bool,
    },
    Run {
        wait: bool,
        group: &'a str,
        map: Vec<(&'a str, &'a str)>,
        exe: &'a str,
        args: &'a [&'a str],
    },
    Clip(&'a str, &'a str),
    Extract(&'a str, &'a str),
}
impl<'a> Request<'a> {
    pub fn parse(args: &'a [&'a str]) -> Result<Self> {
        use Request::*;
        let mut wait = false;
        match args {
            ["status"] => Ok(Status),
            ["lock"] => Ok(Lock),
            ["stop"] => Ok(Stop),
            ["unlock"] => Ok(Unlock(None)),
            ["unlock", id] => Ok(Unlock(Some(number(id)?))),
            ["clip", "--group", g, t] => {
                group(g)?;
                title(t)?;
                Ok(Clip(g, t))
            }
            ["extract", path, name] => {
                if absolute(path).is_err() {
                    relative(path)?;
                }
                ensure(path.to_ascii_lowercase().ends_with(".uvenc"))?;
                archive::component(name).map_err(|_| ERR)?;
                Ok(Extract(path, name))
            }
            ["run", "--group", g, rest @ ..] | ["run", "--wait", "--group", g, rest @ ..] => {
                wait = args[1] == "--wait";
                group(g)?;
                let mut map = Vec::new();
                let mut tail = rest;
                while let ["--map", value, more @ ..] = tail {
                    let (n, t) = value.split_once('=').ok_or(USAGE)?;
                    ensure(
                        launch::valid_name(n)
                            && !n.eq_ignore_ascii_case("SSH_AUTH_SOCK")
                            && map.len() < 64
                            && !map.iter().any(|&(old, _)| n.eq_ignore_ascii_case(old)),
                    )?;
                    title(t)?;
                    map.push((n, t));
                    tail = more;
                }
                if let ["--wait", more @ ..] = tail {
                    ensure(!wait)?;
                    wait = true;
                    tail = more;
                }
                let ["--", exe, public @ ..] = tail else {
                    return Err(USAGE);
                };
                executable(exe)?;
                ensure(!map.is_empty() && public.len() <= 64)?;
                crate::manifest::check_args(public)?;
                Ok(Run {
                    wait,
                    group: g,
                    map,
                    exe,
                    args: public,
                })
            }
            ["run", fields @ ..] => {
                let (mut path, mut name, mut rest) = (None, None, fields);
                let mut args: &[&str] = &[];
                while !rest.is_empty() {
                    match rest {
                        ["--manifest", v, tail @ ..] if path.is_none() => {
                            path = Some(*v);
                            rest = tail;
                        }
                        ["--target", v, tail @ ..] if name.is_none() => {
                            name = Some(*v);
                            rest = tail;
                        }
                        ["--wait", tail @ ..] if !wait => {
                            wait = true;
                            rest = tail;
                        }
                        ["--", tail @ ..] => {
                            args = tail;
                            break;
                        }
                        _ => return Err(USAGE),
                    }
                }
                let (path, name) = (path.ok_or(USAGE)?, name.ok_or(USAGE)?);
                if absolute(path).is_err() {
                    relative(path)?;
                }
                ensure(crate::manifest::identifier(name))?;
                crate::manifest::check_args(args)?;
                Ok(Plan {
                    path,
                    name,
                    args,
                    wait,
                })
            }
            _ => Err(USAGE),
        }
    }
    pub fn wait(&self) -> bool {
        matches!(
            self,
            Self::Run { wait: true, .. } | Self::Plan { wait: true, .. }
        )
    }
    pub fn control(&self) -> bool {
        matches!(self, Self::Status | Self::Lock | Self::Stop)
    }
    pub fn check(&self, policy: &Policy) -> Result<()> {
        match self {
            Self::Run { group, exe, .. } => ensure(
                crate::manifest::interpreter(exe).is_empty() && policy.allows(group, Some(exe)),
            ),
            Self::Clip(g, _) => ensure(policy.allows(g, None)),
            _ => Ok(()),
        }
    }
}

pub fn frame(args: &[&str]) -> Result<Vec<u8>> {
    ensure(args.iter().all(|s| !s.contains('\0')))?;
    let data = args.join("\0").into_bytes();
    ensure(!data.is_empty() && data.len() <= MAX)?;
    Ok(data)
}

pub fn decode(bytes: &[u8]) -> Result<Vec<&str>> {
    ensure(!bytes.is_empty() && bytes.len() <= MAX)?;
    let words: Vec<_> = std::str::from_utf8(bytes)
        .map_err(|_| ERR)?
        .split('\0')
        .take(201)
        .collect();
    ensure(words.len() <= 200)?;
    Ok(words)
}

#[test]
fn hardware_cli_no_implicit_downgrade() {
    let mut args = ["--vault", r"C:\lab\mock.vault", "--keyfile", r"Q:\mock.key"]
        .map(str::to_owned)
        .to_vec();
    use crate::hardware::Mode;
    assert!(pair(&args).unwrap().1 == Mode::Tpm);
    args.push("--backend".into());
    args.push("dpapi".into());
    assert!(pair(&args).unwrap().1 == Mode::Dpapi);
    args.push("--backend".into());
    args.push("fido2".into());
    assert!(pair(&args).is_err());
    assert!(Request::parse(&["unlock", "1"]).is_err());
    assert!(matches!(
        Request::parse(&["unlock", &format!("{:032x}", 8)]),
        Ok(Request::Unlock(Some(8)))
    ));
}
