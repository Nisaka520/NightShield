mod dashboard;
use super::{Failure, R, Ui};
use std::{
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use usbvault_core::{
    credentials::{self, Text},
    crypto::{Factors, Header, Secret},
    vault::{Snapshot, Totp, Vault},
};
use usbvault_platform::security::LockedSecret;
use usbvault_platform::{launch, storage::Store};

pub(crate) fn now() -> R<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| ())?
        .as_secs())
}
fn index(s: &str, n: usize) -> R<usize> {
    s.parse::<usize>()
        .ok()
        .filter(|&i| i > 0 && i <= n)
        .map(|i| i - 1)
        .ok_or(())
}
fn optional(s: &str) -> Option<&str> {
    (!s.is_empty()).then_some(s)
}
fn field<'a>(s: &'a str, old: &'a str) -> &'a str {
    match s {
        "" => old,
        "-" => "",
        _ => s,
    }
}
fn list(v: &Vault<'_>, query: &str, group: &str, tag: &str) {
    for (i, e) in v.entries.iter().enumerate() {
        let s = &e.current;
        if credentials::matches(s, query, optional(group), optional(tag)) {
            print!("{}  {:?}  {:?}  {:?}\r\n", i + 1, s.title, s.group, s.tags)
        }
    }
}
fn generate(ui: &mut Ui) -> R<Text> {
    let phrase = *ui.ask("w 生成词组，回车生成随机字符")? == "w";
    let len = ui.ask("长度或单词数（默认 24 字符 / 8 词）")?;
    let count = if len.is_empty() {
        if phrase { 8 } else { 24 }
    } else {
        len.parse().map_err(|_| ())?
    };
    credentials::generate(phrase, count).map_err(|_| ())
}
fn edit(ui: &mut Ui, b: &[u8], pos: Option<usize>) -> R<Secret> {
    let mut v = Vault::parse(b).map_err(|_| ())?;
    let old = pos
        .map(|i| v.entries[i].current.clone())
        .unwrap_or_default();
    print!("回车保留旧字段，单个 - 清除普通字段。\r\n");
    let title = ui.ask("标题")?;
    let username = ui.input("用户名（隐藏）", true)?;
    let pass = match ui.ask("g 生成，p 手输，d 清除，回车保留")?.as_str() {
        "g" => Some(generate(ui)?),
        "p" => Some(ui.input("条目密码", true)?),
        "d" => Some(Text::default()),
        "" => None,
        _ => return Err(()),
    };
    let url = ui.input("网址（隐藏）", true)?;
    let notes = ui.input("备注（隐藏）", true)?;
    let group = ui.ask("分组")?;
    let tags = ui.ask("标签，以逗号分隔")?;
    let mut labels = if tags.is_empty() {
        old.tags
    } else {
        field(&tags, "")
            .split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .collect()
    };
    labels.sort_unstable();
    labels.dedup();
    let raw = ui.input("TOTP Base32（隐藏，- 清除）", true)?;
    let bytes;
    let totp = match raw.as_str() {
        "" => old.totp,
        "-" => None,
        _ => {
            bytes = credentials::seed(&raw).map_err(|_| ())?;
            let params = ui.ask("算法 1/2/3 对应 SHA1/256/512，位数、周期（默认 1 6 30）")?;
            let [a, d, p] = if params.is_empty() {
                ["1", "6", "30"]
            } else {
                params
                    .split_whitespace()
                    .collect::<Vec<_>>()
                    .try_into()
                    .map_err(|_| ())?
            };
            Some(Totp {
                algorithm: a.parse().map_err(|_| ())?,
                digits: d.parse().map_err(|_| ())?,
                period: p.parse().map_err(|_| ())?,
                seed: &bytes,
            })
        }
    };
    let s = Snapshot {
        modified: now()?,
        title: field(&title, old.title),
        username: field(&username, old.username),
        password: pass.as_deref().map_or(old.password, String::as_str),
        url: field(&url, old.url),
        notes: field(&notes, old.notes),
        group: field(&group, old.group),
        tags: labels,
        totp,
    };
    if let Some(i) = pos {
        v.entries[i].replace(s)
    } else {
        v.add(s).map_err(|_| ())?;
    }
    v.encode().map_err(|_| ())
}
fn launch_job(ui: &mut Ui, v: &Vault<'_>, path: &str, args: &[&str]) -> R<launch::Child> {
    let group = ui.ask("分组（空为全部）")?;
    list(v, "", &group, "");
    let mut mappings = Vec::new();
    loop {
        let n = ui.ask("条目编号，回车结束选择")?;
        if n.is_empty() {
            break;
        }
        let i = index(&n, v.entries.len())?;
        let name = ui.ask("变量名")?;
        if !launch::valid_name(&name)
            || (!group.is_empty() && v.entries[i].current.group != *group)
            || mappings.len() >= 64
        {
            return Err(());
        }
        mappings.push((i, name));
    }
    print!(
        "子进程和后代可读取、保存或传递值。仅启动可信程序。\r\n{:?} {:?}\r\n",
        path, args
    );
    let mut vars = Vec::new();
    for (i, name) in &mappings {
        let s = &v.entries[*i].current;
        print!("{:?} -> {:?}\r\n", s.title, name.as_str());
        if s.password.starts_with("ed25519:") {
            return Err(());
        }
        vars.push((name.as_str(), s.password))
    }
    ui.confirm()?;
    ui.clear()?;
    ui.check()?;
    launch::start(Path::new(path), args, &vars).map_err(|_| ())
}
pub fn open(
    ui: &mut Ui,
    store: Store,
    header: &Header,
    f: LockedSecret<Factors>,
    run: Option<(&str, &[&str])>,
) -> Result<Option<launch::Child>, Failure> {
    let (mut rev, raw) = store.read_checked(header, &f)?;
    let mut b = LockedSecret::bytes(raw);
    ui.check()?;
    if let Some((path, args)) = run {
        drop(f);
        let child = launch_job(ui, &Vault::parse(&b).map_err(|_| ())?, path, args)?;
        drop(b);
        return Ok(Some(child));
    }
    use dashboard::{Action, Board};
    let mut board = Board::default();
    loop {
        store.check_live().map_err(|_| ())?;
        ui.check()?;
        let mut v = Vault::parse(&b).map_err(|_| ())?;
        let next = match board.run(ui, &store, &v)? {
            Action::Lock => break,
            Action::Filter => {
                board.advanced(ui)?;
                continue;
            }
            Action::Generate => {
                let value = generate(ui)?;
                ui.copy(&value)?;
                continue;
            }
            Action::Add => edit(ui, &b, None)?,
            Action::Restore(i, j) => {
                print!("恢复所选版本并保留当前快照，历史最多 5 代。\r\n");
                ui.confirm()?;
                v.entries[i].restore(j, now()?).map_err(|_| ())?;
                v.encode().map_err(|_| ())?
            }
            Action::Entry(cmd, i) => {
                let s = &v.entries[i].current;
                match cmd {
                    'e' => edit(ui, &b, Some(i))?,
                    'd' => {
                        print!("删除该条目及全部历史。旧备份仍保留。\r\n");
                        ui.confirm()?;
                        v.entries.remove(i);
                        v.encode().map_err(|_| ())?
                    }
                    'u' | 'c' | 's' => {
                        let value = if cmd == 'u' { s.username } else { s.password };
                        if value.starts_with("ed25519:") {
                            board.notice = "SSH 私钥仅供 Agent 使用";
                        } else if value.is_empty() {
                            board.notice = "字段为空";
                        } else if cmd == 's' {
                            ui.show(value)?;
                        } else {
                            ui.copy(value)?;
                        }
                        continue;
                    }
                    't' => {
                        if let Some(t) = s.totp {
                            let code = credentials::code(t, now()?).map_err(|_| ())?;
                            ui.copy(&code)?;
                        } else {
                            board.notice = "未配置 TOTP";
                        }
                        continue;
                    }
                    'v' => {
                        let label = ui.ask("1 用户名 2 密码 3 网址 4 备注 5 动态码")?;
                        if let Ok(j) = index(&label, 5) {
                            if j == 4 {
                                if let Some(t) = s.totp {
                                    ui.show(&credentials::code(t, now()?).map_err(|_| ())?)?;
                                } else {
                                    board.notice = "未配置 TOTP";
                                }
                            } else {
                                let value = [s.username, s.password, s.url, s.notes][j];
                                if value.starts_with("ed25519:") {
                                    board.notice = "SSH 私钥仅供 Agent 使用";
                                } else {
                                    ui.show(value)?;
                                }
                            }
                        }
                        continue;
                    }
                    _ => return Err(Failure::General),
                }
            }
        };
        ui.check()?;
        super::groups::writable()?;
        let result = store.save_checked(&rev, next, &f, || ui.check().is_ok())?;
        ui.written();
        ui.check()?;
        ui.clear()?;
        board.saved(result.rotation_warning);
        let (revision, raw) = store.read(&f).map_err(|_| ())?;
        rev = revision;
        b = LockedSecret::bytes(raw);
        if rev != result.revision {
            return Err(Failure::General);
        }
    }
    Ok(None)
}
#[test]
fn selection_bounds() {
    assert!(index("0", 2).is_err() && index("3", 2).is_err() && index("2", 2) == Ok(1))
}
#[test]
fn blank_keeps_field() {
    assert!(field("", "old") == "old" && field("-", "old").is_empty())
}
