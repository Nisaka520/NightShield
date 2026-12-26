use crate::{Failure, R, Ui, audit, book::now};
use std::{
    fs::{self, File},
    io::{self, Read, Seek, Write},
    path::Path,
};
use usbvault_core::{
    archive,
    credentials::{self, Text},
    crypto::{self, Cost, Factors, Header, Secret},
    vault::{Entry, Snapshot, Vault},
};
use usbvault_platform::{files::Files, security::LockedSecret, storage::Store};

const DAY: u64 = 86400;

pub fn writable() -> Result<(), Failure> {
    let file = Files::portable()?.input(Path::new("data/main.vault"))?;
    if file.metadata().map_err(|_| ())?.permissions().readonly() {
        return Err(Failure::ReadOnly);
    }
    Ok(())
}

fn due(e: &Entry<'_>, time: u64) -> Option<(&'static str, u64, u64)> {
    let s = &e.current;
    let mut limit = None;
    let mut invalid = false;
    for t in &s.tags {
        if let Some(v) = t.strip_prefix("rotate:") {
            if let Some(d) = v
                .strip_suffix('d')
                .filter(|v| v.bytes().all(|b| b.is_ascii_digit()))
                .and_then(|n| n.parse::<u32>().ok())
                .filter(|&n| n > 0)
            {
                limit = Some(limit.unwrap_or(u32::MAX).min(d))
            } else {
                invalid = true
            }
        }
    }
    let days = u64::from(limit.unwrap_or(180));
    let age = time.saturating_sub(audit::since(s, &e.history)) / DAY;
    let state = if invalid {
        "标签异常"
    } else if s.modified > time {
        "时间异常"
    } else if age >= days {
        "到期"
    } else if days - age <= 14 {
        "临期"
    } else {
        return None;
    };
    Some((state, age, days))
}

fn rotate(
    raw: &[u8],
    group: &str,
    time: u64,
    mut choose: impl FnMut(&Snapshot<'_>) -> R<Option<Text>>,
) -> R<(Secret, usize)> {
    let mut changes = Vec::new();
    let mut found = false;
    for (i, e) in Vault::parse(raw)
        .map_err(|_| ())?
        .entries
        .iter()
        .enumerate()
    {
        let s = &e.current;
        if s.group == group {
            found = true;
            if let Some(v) = choose(s)? {
                if v.is_empty() || v.len() > 65536 {
                    return Err(());
                }
                if v.as_str() != s.password {
                    changes.push((i, v))
                }
            }
        }
    }
    if !found {
        return Err(());
    }
    let mut vault = Vault::parse(raw).map_err(|_| ())?;
    for (i, v) in &changes {
        let entry = &mut vault.entries[*i];
        entry.replace(Snapshot {
            modified: time,
            password: v,
            ..entry.current.clone()
        });
    }
    Ok((vault.encode().map_err(|_| ())?, changes.len()))
}

fn random_id() -> R<[u8; 16]> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| ())?;
    Ok(id)
}
fn subset(v: &Vault<'_>, group: &str) -> R<Secret> {
    let mut out = Vault {
        id: random_id()?,
        generation: 1,
        entries: vec![],
    };
    for e in &v.entries {
        if e.current.group == group {
            out.add(e.current.clone()).map_err(|_| ())?;
        }
    }
    if out.entries.is_empty() {
        return Err(());
    }
    out.encode().map_err(|_| ())
}

// Pin both freshly created directories without following junctions on Windows.
fn new_dir(dir: &Path) -> io::Result<File> {
    fs::create_dir(dir)?;
    let mut opts = fs::OpenOptions::new();
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // BACKUP_SEMANTICS | OPEN_REPARSE_POINT, no sharing for delete.
        opts.custom_flags(0x02200000).share_mode(3);
    }
    let f = opts.read(true).open(dir)?;
    let meta = f.metadata()?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
    }
    if !meta.is_dir() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    Ok(f)
}
#[cfg(windows)]
fn publish(temp: &Path, dest: &Path) -> io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn MoveFileExW(from: *const u16, to: *const u16, flags: u32) -> i32;
    }
    let wide = |s: &Path| s.as_os_str().encode_wide().chain([0]).collect::<Vec<_>>();
    // SAFETY: both paths are NUL terminated and in the pinned directory.
    // MOVEFILE_WRITE_THROUGH, deliberately no REPLACE_EXISTING.
    if unsafe { MoveFileExW(wide(temp).as_ptr(), wide(dest).as_ptr(), 8) } == 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
#[cfg(not(windows))]
fn publish(temp: &Path, dest: &Path) -> io::Result<()> {
    fs::hard_link(temp, dest)?;
    fs::remove_file(temp)
}

fn export(
    base: &Path,
    dir: &str,
    plain: Secret,
    cost: Cost,
    f: &Factors,
    live: impl Fn() -> bool,
) -> Result<(), Failure> {
    archive::component(dir)?;
    let sealed = crypto::seal_vault(plain, cost, f, None).map_err(|_| ())?;
    if !live() {
        return Err(Failure::General);
    }
    let dest = base.join(dir);
    let data = dest.join("data");
    let temp = data.join(format!(".{:032x}.tmp", u128::from_le_bytes(random_id()?)));
    let _outer = new_dir(&dest).map_err(|_| ())?;
    let _inner = new_dir(&data).map_err(|_| Failure::Cleanup)?;
    let save = || -> io::Result<()> {
        let mut candidate = File::options()
            .create_new(true)
            .read(true)
            .write(true)
            .open(&temp)?;
        candidate.write_all(&sealed)?;
        candidate.sync_all()?;
        candidate.rewind()?;
        let mut check = vec![0; sealed.len()];
        candidate.read_exact(&mut check)?;
        if check != sealed
            || candidate.metadata()?.len() != sealed.len() as u64
            || crypto::open_vault(&check, f).is_err()
            || !live()
        {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut mode = candidate.metadata()?.permissions();
        mode.set_readonly(true);
        candidate.set_permissions(mode)?;
        candidate.sync_all()?;
        drop(candidate);
        publish(&temp, &data.join("main.vault"))?;
        #[cfg(unix)]
        {
            _inner.sync_all()?;
            _outer.sync_all()?;
        }
        Ok(())
    };
    let result = save();
    if result.is_err()
        && let Ok(meta) = fs::symlink_metadata(&temp)
        && !meta.file_type().is_symlink()
    {
        let mut perms = meta.permissions();
        if perms.readonly() {
            #[cfg(windows)]
            {
                // Windows only clears FILE_ATTRIBUTE_READONLY; Unix sets 0o600 below.
                #[allow(clippy::permissions_set_readonly_false)]
                perms.set_readonly(false);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                perms.set_mode(0o600);
            }
            let _ = fs::set_permissions(&temp, perms);
        }
        let _ = fs::remove_file(&temp);
    }
    result.map_err(|_| Failure::Cleanup)
}

pub fn execute(
    ui: &mut Ui,
    args: &[&str],
    store: &Store,
    header: &Header,
    f: &Factors,
    travel: Option<&Factors>,
) -> Result<String, Failure> {
    let (rev, raw) = store.read_checked(header, f)?;
    let raw = LockedSecret::bytes(raw);
    let vault = Vault::parse(&raw).map_err(|_| ())?;
    ui.check()?;
    let time = now()?;
    match args {
        ["audit-age"] => {
            let mut count = 0;
            for e in &vault.entries {
                if let Some((state, age, days)) = due(e, time) {
                    print!(
                        "{state}  {age}/{days} 天  {:?} / {:?}\r\n",
                        e.current.group, e.current.title
                    );
                    count += 1;
                    if count % 12 == 0 {
                        ui.ask("回车继续")?;
                        ui.clear()?;
                    }
                }
            }
            ui.ask("盘点结束，回车锁定")?;
            Ok(format!("需检查 {count} 项"))
        }
        ["rotate", "--group", group] => {
            writable()?;
            let (next, n) = rotate(&raw, group, time, |s| {
                if s.password.starts_with("ed25519:") {
                    print!("已跳过 SSH 私钥条目 {:?}\r\n", s.title);
                    return Ok(None);
                }
                print!("{:?} / {:?}\r\n", s.group, s.title);
                match ui
                    .ask("p 隐藏输入，g 随机生成 24 字符，回车跳过，Esc 取消整批")?
                    .as_str()
                {
                    "" => Ok(None),
                    "g" => credentials::generate(false, 24).map(Some).map_err(|_| ()),
                    "p" => {
                        let v = ui.input("新值", true)?;
                        if ui.input("再次输入", true)? != v {
                            return Err(());
                        }
                        Ok(Some(v))
                    }
                    _ => Err(()),
                }
            })?;
            if n == 0 {
                return Ok("没有更改".into());
            }
            print!("仅更新本地库的 {n} 项。不会更新远端服务，旧值进入历史。\r\n");
            ui.confirm()?;
            let saved = store.save_checked(&rev, next, f, || ui.check().is_ok())?;
            ui.written();
            if store.read(f).map_err(|_| Failure::Unconfirmed)?.0 != saved.revision {
                return Err(Failure::Unconfirmed);
            }
            let warning = if saved.rotation_warning {
                "，请检查备份轮转"
            } else {
                ""
            };
            Ok(format!(
                "已更新 {n} 项，当前第 {} 代{warning}",
                saved.revision.generation()
            ))
        }
        ["export-group", "--group", group, dir] => {
            let out = subset(&vault, group)?;
            let path = std::env::current_exe().map_err(|_| ())?;
            print!(
                "导出 {:?} 当前条目（含备注和动态码种子），不带历史，仅用新主密码保护。\r\n",
                group
            );
            ui.confirm()?;
            export(
                path.parent().ok_or(())?,
                dir,
                out,
                rev.cost(),
                travel.ok_or(())?,
                || ui.check().is_ok() && store.check_live().is_ok(),
            )?;
            ui.written();
            Ok("已创建只读出行库，文件位于新目录的 data/main.vault".into())
        }
        _ => Err(Failure::General),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn sample() -> Secret {
        let mut v = Vault {
            id: random_id().unwrap(),
            generation: 8,
            entries: vec![],
        };
        for group in ["one", "two", "one"] {
            v.add(Snapshot {
                title: "fixture",
                group,
                modified: DAY,
                tags: vec!["rotate:90d"],
                ..Default::default()
            })
            .unwrap();
        }
        v.encode().unwrap()
    }
    #[test]
    fn policy_dates_and_batch_history() {
        let raw = sample();
        let v = Vault::parse(&raw).unwrap();
        let e = &v.entries[0];
        assert!(due(e, 76 * DAY).is_none());
        assert_eq!(due(e, 77 * DAY).unwrap().0, "临期");
        assert_eq!(due(e, 91 * DAY).unwrap().0, "到期");
        let mut calls = 0;
        assert!(
            rotate(&raw, "one", 100, |_| {
                calls += 1;
                if calls == 2 {
                    Err(())
                } else {
                    Ok(Some(credentials::generate(false, 24).unwrap()))
                }
            })
            .is_err()
        );
        assert!(v.entries.iter().all(|e| e.history.is_empty()));
        let mut raw = raw;
        for t in 2..9 {
            let (next, n) = rotate(&raw, "one", t * DAY, |_| {
                Ok(Some(credentials::generate(false, 24).unwrap()))
            })
            .unwrap();
            assert_eq!(n, 2);
            raw = next;
        }
        let mut v = Vault::parse(&raw).unwrap();
        assert_eq!(v.generation, 8);
        for e in &mut v.entries {
            if e.current.group == "one" {
                assert_eq!(e.history.len(), 5);
                let old = e.history[4].password;
                e.restore(4, 10 * DAY).unwrap();
                assert!(e.current.password == old);
            } else {
                assert!(e.history.is_empty())
            }
        }
    }
    #[test]
    fn batch_uses_one_commit_and_one_backup() {
        let exe = std::env::current_exe().unwrap();
        if exe.file_stem().unwrap() != "synthetic-rotation" {
            let dir = exe
                .parent()
                .unwrap()
                .join(format!("batch-{}", getrandom::u64().unwrap()));
            fs::create_dir(&dir).unwrap();
            let child = dir.join(format!(
                "synthetic-rotation{}",
                std::env::consts::EXE_SUFFIX
            ));
            fs::copy(&exe, &child).unwrap();
            let status = std::process::Command::new(child)
                .current_dir(&dir)
                .args([
                    "--exact",
                    "groups::tests::batch_uses_one_commit_and_one_backup",
                ])
                .status()
                .unwrap();
            assert!(dir.parent() == exe.parent());
            fs::remove_dir_all(dir).unwrap();
            assert!(status.success());
            return;
        }
        let store = Store::portable().unwrap();
        let f = Factors::new(
            crate::take_input(credentials::generate(false, 24).unwrap()),
            Some(crypto::new_keyfile().unwrap()),
        )
        .unwrap();
        let raw = sample();
        let mut v = Vault::parse(&raw).unwrap();
        v.generation = 1;
        fs::write(
            "data/main.vault",
            crypto::seal_vault(v.encode().unwrap(), Cost::Standard, &f, None).unwrap(),
        )
        .unwrap();
        writable().unwrap();
        let (rev, snapshot) = store.read(&f).unwrap();
        let (next, n) = rotate(&snapshot, "one", 2 * DAY, |_| {
            Ok(Some(credentials::generate(false, 24).unwrap()))
        })
        .unwrap();
        assert_eq!(n, 2);
        assert!(
            store
                .save_checked(&rev, next.clone(), &f, || false)
                .is_err()
        );
        assert!(store.read(&f).unwrap().0 == rev);
        let saved = store.save_checked(&rev, next, &f, || true).unwrap();
        let (actual, plain) = store.read(&f).unwrap();
        assert!(actual == saved.revision && actual.generation() == 2);
        assert_eq!(fs::read_dir("data/backups").unwrap().count(), 1);
        let db = Vault::parse(&plain).unwrap();
        for e in db.entries {
            if e.current.group == "one" {
                assert!(e.current.password.len() == 24 && e.history.len() == 1)
            } else {
                assert!(e.history.is_empty() && e.current.password.is_empty())
            }
        }
    }

    #[test]
    fn travel_fresh_identity_no_prior_groups_no_overwrite() {
        let raw = sample();
        let mut v = Vault::parse(&raw).unwrap();
        for e in &mut v.entries {
            e.history.push(Snapshot {
                group: "private",
                title: "past",
                ..Default::default()
            })
        }
        let base = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .to_owned();
        let dest = format!("trip-{}", getrandom::u64().unwrap());
        let f = Factors::new(
            crate::take_input(credentials::generate(false, 24).unwrap()),
            None,
        )
        .unwrap();
        let save = |name: &str| {
            export(
                &base,
                name,
                subset(&v, "one").unwrap(),
                Cost::Standard,
                &f,
                || true,
            )
        };
        assert!(subset(&v, "missing").is_err());
        assert!(save("../trip").is_err());
        save(&dest).unwrap();
        assert!(save(&dest).is_err());
        let path = base.join(dest).join("data/main.vault");
        assert!(path.metadata().unwrap().permissions().readonly());
        let bytes = fs::read(&path).unwrap();
        let (_, clear) = crypto::open_vault(&bytes, &f).unwrap();
        let out = Vault::parse(&clear).unwrap();
        assert!(v.id != out.id && out.generation == 1 && out.entries.len() == 2);
        assert!(out.entries.iter().all(|e| e.history.is_empty()
            && e.current.group == "one"
            && !v.entries.iter().any(|p| p.id == e.id)));
        fs::set_permissions(
            &path,
            std::env::current_exe()
                .unwrap()
                .metadata()
                .unwrap()
                .permissions(),
        )
        .unwrap();
        fs::remove_file(&path).unwrap();
        fs::remove_dir(path.parent().unwrap()).unwrap();
        fs::remove_dir(path.parent().unwrap().parent().unwrap()).unwrap();
    }
}
