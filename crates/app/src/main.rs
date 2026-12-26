use usbvault_platform::security::LockedSecret;
mod audit;
mod book;
mod groups;
mod ui;
use std::{path::Path, process::ExitCode};
use ui::Ui;
use usbvault_core::{
    archive,
    crypto::{Cost, Header, Secret},
};
use usbvault_platform::{
    files::{Archive, Files},
    launch::Child,
    scan,
    storage::{self, Store},
};
type R<T> = Result<T, ()>;

#[derive(Debug, PartialEq, Eq)]
enum Failure {
    ReadOnly,
    General,
    Unconfirmed,
    Cleanup,
}
impl From<()> for Failure {
    fn from(_: ()) -> Self {
        Self::General
    }
}
impl From<storage::Error> for Failure {
    fn from(e: storage::Error) -> Self {
        match e {
            storage::Error::Unconfirmed => Self::Unconfirmed,
            _ => Self::General,
        }
    }
}
impl From<archive::Error> for Failure {
    fn from(e: archive::Error) -> Self {
        match e {
            archive::Error::Cleanup => Self::Cleanup,
            _ => Self::General,
        }
    }
}
impl Failure {
    fn message(&self) -> &'static str {
        match self {
            Self::ReadOnly => "此库为只读，未保存更改。",
            Self::Unconfirmed => {
                "提交状态未确认。请停止写入，保留主库、候选与备份，重新打开并验证。"
            }
            Self::Cleanup => {
                "清理未完成。指定输出目录、密钥文件或加密目录可能留有未完成的文件，请检查并仅移除本次残留。"
            }
            Self::General => {
                "操作取消、超时或失败。请核对终端、路径、解锁因子和文件完整性。写入中断后请重新验证目标。"
            }
        }
    }
}

enum Job<'a> {
    Init,
    Encrypt(&'a str),
    ReadArchive(Archive, Option<&'a str>),
    Open(Store, Header),
}
fn prepare<'a>(files: &Files, args: &[&'a str], with_key: bool) -> Result<Job<'a>, Failure> {
    let job = match args {
        ["init"] => return Ok(Job::Init),
        ["encrypt", p] => return Ok(Job::Encrypt(p)),
        ["verify", p] | ["extract", p, _] => {
            Job::ReadArchive(files.archive(Path::new(p))?, args.get(2).copied())
        }
        []
        | ["open"]
        | ["passwd"]
        | ["audit-age"]
        | ["rotate", "--group", _]
        | ["export-group", "--group", _, _]
        | ["import-env", _]
        | ["import-env", _, "--group", _]
        | ["run", _, ..] => {
            let store = Store::read_only()?;
            let header = store.header()?;
            Job::Open(store, header)
        }
        _ => return Err(Failure::General),
    };
    let header = match &job {
        Job::ReadArchive(a, _) => a.header(),
        Job::Open(_, h) => h,
        _ => unreachable!(),
    };
    if header.requires_keyfile() != with_key {
        return Err(Failure::General);
    }
    Ok(job)
}

#[cfg(windows)]
const HELP: &str = "usbvault [--keyfile PATH] [--high] COMMAND
  init | open (default) | passwd | keygen
  encrypt PATH | verify ARCHIVE | extract ARCHIVE NEW_DIR
  run ABSOLUTE_EXE [ARGS...]
  import-env PATH [--group NAME]
  audit-age | rotate --group NAME | export-group --group NAME NEW_DIR
  scan [--write-baseline] DIR | scan --staged | redact --stdin | redact --clip
  open: / search, Tab health, u username, c password, t TOTP, s reveal, h history, q lock
  Only enter secrets at hidden prompts. Relative paths use the executable directory.";
#[cfg(not(windows))]
const HELP: &str = "usbvault [--keyfile PATH] [--high] COMMAND
  init | open (default) | passwd | keygen
  encrypt PATH | verify ARCHIVE | extract ARCHIVE NEW_DIR
  run ABSOLUTE_EXE [ARGS...]
  import-env PATH [--group NAME]
  audit-age | rotate --group NAME | export-group --group NAME NEW_DIR
  scan [--write-baseline] DIR | scan --staged | redact --stdin
  open: / search, Tab health, u username, c password, t TOTP, s reveal, h history, q lock
  Only enter secrets at hidden prompts. Relative paths use the executable directory.";
fn take_input(mut text: usbvault_core::credentials::Text) -> Secret {
    Secret::new(std::mem::take(&mut *text).into_bytes())
}
fn execute(
    ui: &mut Ui,
    args: &[&str],
    key: Option<&str>,
    cost: Cost,
) -> Result<(Option<Child>, String), Failure> {
    let files = Files::portable()?;
    let job = prepare(&files, args, key.is_some())?;
    let key = key
        .map(|p| files.key_source(Path::new(p)))
        .transpose()
        .map_err(|_| ())?;
    if key.as_ref().is_some_and(|k| k.same_volume) {
        print!("警告：Keyfile 与程序同卷，请分开保管。\r\n")
    }
    let create = matches!(job, Job::Init | Job::Encrypt(_));
    let pass = ui.locked_input("主密码（隐藏，Esc 取消）", true)?;
    if create && ui.input("再次输入", true)? != *pass {
        return Err(Failure::General);
    }
    let travel = if let ["export-group", "--group", _, dir] = args {
        archive::component(dir)?;
        let new = ui.locked_input("出行库独立新主密码（隐藏）", true)?;
        if *new == *pass || new.is_empty() || *new != ui.input("再次输入新主密码", true)? {
            return Err(Failure::General);
        }
        Some(LockedSecret::factors(take_input(new.release()), None).map_err(|_| ())?)
    } else {
        None
    };
    let raw = key.as_ref().map(|k| k.read()).transpose().map_err(|_| ())?;
    let pass_bytes = if matches!(args, ["passwd"]) {
        Some(zeroize::Zeroizing::new(pass.as_bytes().to_vec()))
    } else {
        None
    };
    let f = LockedSecret::factors(take_input(pass.release()), raw).map_err(|_| ())?;
    ui.check()?;
    let mut progress = |stage, n, total| ui.progress(stage, n, total);
    let msg = match job {
        Job::Init => {
            Store::portable()?.create(&f, cost)?;
            ui.written();
            "已建库".into()
        }
        Job::Encrypt(p) => {
            let name = files.encrypt(Path::new(p), &f, cost, key.as_ref(), &mut progress)?;
            ui.written();
            format!("encrypted/{name}")
        }
        Job::ReadArchive(mut a, dest) => {
            if let Some(name) = dest {
                files.extract(&mut a, &f, name, &mut progress)?;
                ui.written();
                "已解密至 out 下指定目录".into()
            } else {
                a.verify(&f, &mut progress)?;
                "认证通过".into()
            }
        }
        Job::Open(store, header) => {
            if matches!(args, ["passwd"]) {
                groups::writable()?;
                let (rev, raw_plain) = store.read_checked(&header, &f)?;
                let _ = usbvault_core::vault::Vault::parse(&raw_plain).map_err(|_| ())?;
                let new_pass = ui.locked_input("新主密码（隐藏，Esc 取消）", true)?;
                if new_pass.is_empty()
                    || new_pass.len() > 1024
                    || new_pass.bytes().any(|b| b < 0x20 || b == 0x7f)
                {
                    return Err(Failure::General);
                }
                if pass_bytes
                    .as_deref()
                    .is_some_and(|old| old.as_slice() == new_pass.as_bytes())
                {
                    return Err(Failure::General);
                }
                drop(pass_bytes);
                if ui.input("再次输入新主密码", true)? != *new_pass {
                    return Err(Failure::General);
                }
                let raw_key = key.as_ref().map(|k| k.read()).transpose().map_err(|_| ())?;
                let new_factors = LockedSecret::factors(take_input(new_pass.release()), raw_key)
                    .map_err(|_| ())?;
                let writer = Store::portable()?;
                let saved = writer.rekey_checked(&rev, raw_plain, &f, &new_factors, || true)?;
                ui.written();
                if saved.rotation_warning {
                    print!("备份轮转异常，请检查备份。\r\n");
                }
                return Ok((
                    None,
                    format!(
                        "已更新主密码至第 {} 代。若已配对 U 盘伴侣请重新绑定；此前导出的历史备份仍使用旧主密码。",
                        saved.revision.generation()
                    ),
                ));
            }
            if matches!(args, ["audit-age"] | ["rotate" | "export-group", ..]) {
                let msg = groups::execute(ui, args, &store, &header, &f, travel.as_deref())?;
                return Ok((None, msg));
            }
            if let ["import-env", source, ..] = args {
                groups::writable()?;
                let group = args.get(3).copied().unwrap_or("imported");
                let saved = usbvault_platform::migration::import(
                    &store,
                    &header,
                    &f,
                    Path::new(source),
                    group,
                    |preview| {
                        if ui.check().is_err() {
                            return false;
                        }
                        if let Some(names) = preview {
                            print!(
                                "分组 {group}，共 {} 项，仅显示变量名。原文件将保留。\r\n",
                                names.len()
                            );
                            for name in names {
                                print!("{name}\r\n");
                            }
                            print!("将在源文件旁新建 .vault-map.toml 和 .env.example。\r\n");
                            return ui.confirm().is_ok() && ui.clear().is_ok();
                        }
                        true
                    },
                )?;
                ui.written();
                if saved.rotation_warning {
                    print!("备份轮转异常，请检查备份。\r\n");
                }
                return Ok((
                    None,
                    format!(
                        "已导入并保存至第 {} 代。原文件仍在，请妥善保管。",
                        saved.revision.generation()
                    ),
                ));
            }
            let launch = if let ["run", path, rest @ ..] = args {
                Some((*path, rest))
            } else {
                None
            };
            let child = book::open(ui, store, &header, f, launch)?;
            return Ok((child, "已锁定".into()));
        }
    };
    Ok((None, msg))
}
fn status(hits: u64, missed: u64) -> u8 {
    if missed > 0 {
        3
    } else if hits > 0 {
        2
    } else {
        0
    }
}
fn parse_flags<'a, 'b>(
    args: &'a [&'b str],
) -> Result<(Option<&'b str>, Cost, &'a [&'b str]), Failure> {
    let mut key: Option<&'b str> = None;
    let mut high = false;
    let mut rest = args;
    loop {
        match rest {
            ["--keyfile", path, tail @ ..] => {
                if key.is_some() {
                    return Err(Failure::General);
                }
                key = Some(*path);
                rest = tail;
            }
            ["--high", tail @ ..] => {
                if high {
                    return Err(Failure::General);
                }
                high = true;
                rest = tail;
            }
            _ => break,
        }
    }
    if high && !matches!(rest, ["init"] | ["encrypt", _]) {
        return Err(Failure::General);
    }
    let cost = if high { Cost::High } else { Cost::Standard };
    Ok((key, cost, rest))
}
fn dispatch(args: &[&str]) -> Result<u8, Failure> {
    match args {
        ["--help"] | ["help"] => {
            println!("{HELP}");
            return Ok(0);
        }
        ["scan", rest @ ..] => {
            let mut report = |name: &str, line: u64, kind: scan::Category| {
                println!("{name:?} {line} {kind:?} ***")
            };
            let result = match rest {
                ["--staged"] => scan::staged(&mut report),
                ["--write-baseline", dir] => scan::scan_with(Path::new(dir), true, &mut report),
                [dir] if !dir.starts_with('-') => scan::scan(Path::new(dir), &mut report),
                _ => return Err(Failure::General),
            };
            let Ok(result) = result else {
                eprintln!("扫描不完整，请核对目录、Git 索引或基线。");
                return Ok(3);
            };
            println!(
                "文件 {} 命中 {} 未读 {}",
                result.files, result.findings, result.unreadable
            );
            return Ok(status(result.findings, result.unreadable));
        }
        ["redact", "--stdin"] => {
            use std::io::{self, IsTerminal, Read, Write};
            let mut source = io::stdin().lock();
            if source.is_terminal() {
                return Err(Failure::General);
            }
            let mut data = zeroize::Zeroizing::new(vec![0u8; scan::REDACT_LIMIT + 1]);
            let mut used = 0;
            while used < data.len() {
                let n = source.read(&mut data[used..]).map_err(|_| ())?;
                if n == 0 {
                    break;
                }
                used += n;
            }
            let out = scan::redact(std::str::from_utf8(&data[..used]).map_err(|_| ())?)
                .map_err(|_| ())?;
            io::stdout()
                .lock()
                .write_all(out.as_bytes())
                .map_err(|_| ())?;
            return Ok(0);
        }
        #[cfg(windows)]
        ["redact", "--clip"] => {
            let changed = usbvault_platform::session::Clipboard::redact().map_err(|_| ())?;
            println!(
                "{}",
                if changed {
                    "已替换剪贴板文本"
                } else {
                    "未命中规则，剪贴板未修改"
                }
            );
            return Ok(0);
        }
        ["keygen"] => {
            println!("{}", Files::portable()?.create_keyfile()?);
            ui::durability_notice();
            return Ok(0);
        }
        _ => (),
    }
    let (key, cost, args) = parse_flags(args).inspect_err(|_| eprintln!("{HELP}"))?;
    if !matches!(
        args,
        [] | ["init"]
            | ["open"]
            | ["audit-age"]
            | ["rotate", "--group", _]
            | ["export-group", "--group", _, _]
            | ["encrypt", _]
            | ["verify", _]
            | ["extract", _, _]
            | ["run", _, ..]
            | ["import-env", _]
            | ["import-env", _, "--group", _]
    ) {
        eprintln!("{HELP}");
        return Err(Failure::General);
    }
    let (child, msg) = ui::session(|ui| execute(ui, args, key, cost))?;
    println!("{msg}");
    if let Some(c) = child {
        let exit = c.wait().map_err(|_| ())?;
        println!("子进程退出码 {exit}");
        return Ok(exit.try_into().unwrap_or(1));
    }
    Ok(0)
}
fn main() -> ExitCode {
    usbvault_platform::security::harden();
    let args: Vec<_> = std::env::args().skip(1).collect();
    match dispatch(&args.iter().map(String::as_str).collect::<Vec<_>>()) {
        Ok(n) => ExitCode::from(n),
        Err(e) => {
            eprintln!("{}", e.message());
            ExitCode::FAILURE
        }
    }
}
#[test]
fn parse_flags_accepts_any_order_and_rejects_duplicates() {
    let (k1, c1, r1) = parse_flags(&["--keyfile", "k.bin", "--high", "init"]).unwrap();
    let (k2, c2, r2) = parse_flags(&["--high", "--keyfile", "k.bin", "init"]).unwrap();
    assert_eq!((k1, c1, r1), (Some("k.bin"), Cost::High, &["init"][..]));
    assert_eq!((k2, c2, r2), (Some("k.bin"), Cost::High, &["init"][..]));
    let (k3, c3, r3) = parse_flags(&["--high", "--keyfile", "k.bin", "encrypt", "a"]).unwrap();
    assert_eq!(
        (k3, c3, r3),
        (Some("k.bin"), Cost::High, &["encrypt", "a"][..])
    );
    assert!(parse_flags(&["--high", "open"]).is_err());
    assert!(parse_flags(&["--keyfile", "a", "--keyfile", "b", "init"]).is_err());
    assert!(parse_flags(&["--high", "--high", "init"]).is_err());
}
#[test]
fn scan_exit_codes() {
    assert_eq!([status(0, 0), status(1, 0), status(1, 1)], [0, 2, 3])
}
#[test]
fn actionable_errors_survive_ui_boundary() {
    assert!(
        Failure::from(storage::Error::Unconfirmed)
            .message()
            .contains("提交状态未确认")
    );
    assert!(
        Failure::from(archive::Error::Cleanup)
            .message()
            .contains("清理未完成")
    );
    assert_eq!(Failure::from(archive::Error::Cancelled), Failure::General);
}
#[test]
fn password_transfer_reuses_the_input_buffer() {
    let text = usbvault_core::credentials::Text::new("test-only".to_owned());
    let ptr = text.as_ptr();
    let input = take_input(text);
    assert!(ptr == input.as_ptr());
}
#[test]
fn preflight_rejects_wrong_factor_mode_or_bad_length() {
    use std::{fs, io::Write};
    use usbvault_core::crypto::{Factors, Kind, Writer};
    let base = std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .join(format!("preflight-{}", std::process::id()));
    fs::create_dir(&base).unwrap();
    let path = base.join("sample.uvenc");
    let f = Factors::new(Secret::new(b"test-only".to_vec()), None).unwrap();
    let mut w = Writer::new(Kind::Archive, 25, Cost::Standard, &f, None).unwrap();
    let mut file = fs::File::create_new(&path).unwrap();
    file.write_all(w.header().as_bytes()).unwrap();
    file.write_all(&w.header().frame(0).unwrap()).unwrap();
    let mut empty = Secret::new(vec![0; 25]);
    empty[..4].copy_from_slice(b"PKG1");
    for ix in [4, 8, 12, 14] {
        empty[ix] = 1;
    }
    empty[24] = b'a';
    let tag = w.seal_next(&mut empty).unwrap();
    w.finish().unwrap();
    file.write_all(&empty).unwrap();
    file.write_all(&tag).unwrap();
    drop(file);
    let files = Files::portable().unwrap();
    let args = ["verify", path.to_str().unwrap()];
    assert!(prepare(&files, &args, false).is_ok());
    assert!(prepare(&files, &args, true).is_err());
    fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(136)
        .unwrap();
    assert!(prepare(&files, &args, false).is_err());
    fs::remove_file(path).unwrap();
    fs::remove_dir(base).unwrap();
}
#[test]
fn passwd_rekey_updates_factor_and_increments_generation() {
    use std::fs;
    use usbvault_core::crypto::{Factors, Kind};
    use usbvault_core::vault::{Snapshot, Vault};
    let exe = std::env::current_exe().unwrap();
    if exe.file_name().unwrap() != "rekey-isolated-test.exe" {
        let base = exe
            .parent()
            .unwrap()
            .join(format!("rekey-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let bin = base.join("rekey-isolated-test.exe");
        fs::copy(&exe, &bin).unwrap();
        let status = std::process::Command::new(&bin)
            .current_dir(&base)
            .args([
                "--exact",
                "passwd_rekey_updates_factor_and_increments_generation",
                "--nocapture",
            ])
            .status()
            .unwrap();
        let _ = fs::remove_dir_all(&base);
        assert!(status.success());
        return;
    }
    let old_f = Factors::new(Secret::new(b"old-synth-pass-123".to_vec()), None).unwrap();
    let new_f = Factors::new(Secret::new(b"new-synth-pass-456".to_vec()), None).unwrap();
    let store = Store::portable().unwrap();
    let created = store.create(&old_f, Cost::Standard).unwrap();
    let h0 = store.header().unwrap();
    assert_eq!(h0.kind(), Kind::Vault);
    let (rev0, empty_plain) = store.read_checked(&h0, &old_f).unwrap();
    assert!(rev0 == created.revision);
    let mut vault = Vault::parse(&empty_plain).unwrap();
    vault
        .add(Snapshot {
            title: "synth-entry",
            group: "demo",
            password: "demo-value",
            ..Default::default()
        })
        .unwrap();
    let plain = vault.encode().unwrap();
    let saved1 = store.save_checked(&rev0, plain, &old_f, || true).unwrap();
    let h1 = store.header().unwrap();
    let (rev1, read1) = store.read_checked(&h1, &old_f).unwrap();
    assert!(rev1 == saved1.revision);
    let saved2 = store
        .rekey_checked(&rev1, read1, &old_f, &new_f, || true)
        .unwrap();
    assert!(saved2.revision.generation() > rev1.generation());
    let h2 = store.header().unwrap();
    assert!(store.read_checked(&h2, &old_f).is_err());
    let (_, read2) = store.read_checked(&h2, &new_f).unwrap();
    let parsed = Vault::parse(&read2).unwrap();
    assert_eq!(parsed.entries.len(), 1);
    assert_eq!(parsed.entries[0].current.title, "synth-entry");
}
