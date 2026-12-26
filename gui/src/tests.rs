use crate::{
    jobs::{self, Job, Mode, Outcome, Pipe},
    model::*,
    native, picker,
};
use std::{
    fs,
    path::Path,
    time::{Duration, Instant},
};
use usbvault_core::{
    credentials,
    crypto::{self, Cost},
    vault::{Snapshot, Vault},
};
use usbvault_platform::scan;
use zeroize::Zeroize;

fn sample() -> Vault<'static> {
    Vault {
        id: [1; 16],
        generation: 1,
        entries: vec![],
    }
}
#[test]
fn wizard_and_master_validation() {
    assert_eq!(Step::start(false), Step::Media);
    assert_eq!(Step::start(true), Step::Unlock);
    assert!(Step::Media.next(true, false).is_err());
    assert_eq!(Step::Media.next(false, false).unwrap(), Step::Master);
    assert_eq!(Step::Media.next(true, true).unwrap(), Step::Master);
    assert_eq!(Step::Master.next(true, true).unwrap(), Step::Finish);
    assert_eq!(Step::Finish.next(true, true).unwrap(), Step::Home);
    assert_eq!(Step::Unlock.next(false, false).unwrap(), Step::Home);
    let a = credentials::generate(false, 32).unwrap();
    assert!(master(&a, Some(&a)).is_ok());
    assert!(master(&a, Some(&a[1..])).is_err());
    assert!(master("", None).is_err());
    assert!(master("\n", None).is_err());
    assert!(master(&"云".repeat(342), None).is_err());
    assert_eq!(strength(""), 0);
    assert_eq!(strength(&"林".repeat(21)), 1);
    assert_eq!(strength(&a), 3);
}
#[test]
fn usb_filter_and_paths() {
    assert!(usb_candidate(2, Some(7)) && usb_candidate(3, Some(7)));
    assert!(usb_candidate(2, None));
    assert!(!usb_candidate(3, None) && !usb_candidate(4, Some(7)) && !usb_candidate(3, Some(17)));
    assert!(usb_priority("uvkey", true) < usb_priority("桌面", true));
    assert!(usb_priority("桌面", true) < usb_priority("UVKEY", false));
    let d = native::Drive {
        letter: 'D',
        ..Default::default()
    };
    assert!(d.same(&d));
    assert!(!d.same(&native::Drive {
        volume: 1,
        ..d.clone()
    }));
    assert_eq!(d.key_path(), Path::new(r"D:\Private\vault.key"));
    for s in [
        r"\\server\folder",
        r"D:folder",
        r"C:\..\outside",
        r"\\?\C:\ab",
    ] {
        assert!(!picker::local(Path::new(s)));
    }
    assert!(picker::local(Path::new(r"D:\演练")));
}
#[test]
fn timeouts_clipboard_and_reveal() {
    assert!(!must_lock(Duration::from_millis(179999), false, true));
    assert!(must_lock(Duration::from_secs(180), false, true));
    assert!(must_lock(Duration::ZERO, true, true));
    assert!(must_lock(Duration::ZERO, false, false));
    assert_eq!(remaining(Duration::from_secs(11), CLIP), 4);
    assert_eq!(remaining(Duration::from_secs(10), PEEK), 0);
    assert_eq!(remaining(Duration::MAX, IDLE), 0);
}
#[test]
fn combined_filter_and_health() {
    let a = credentials::generate(false, 24).unwrap();
    let mut v = sample();
    let t = 500 * 86400;
    for (name, days, p) in [
        ("演练记录", 366, a.as_str()),
        ("演练二", 181, a.as_str()),
        ("空白", 12, ""),
        ("未填写", 12, ""),
    ] {
        v.add(Snapshot {
            title: name,
            group: "分区",
            tags: vec!["出行"],
            password: p,
            modified: t - days * 86400,
            ..Default::default()
        })
        .unwrap();
    }
    let e = v
        .entries
        .iter_mut()
        .find(|e| e.current.title == "演练记录")
        .unwrap();
    let mut newer = e.current.clone();
    newer.modified = t;
    e.replace(newer);
    let mut f = Filter {
        query: field("演录 出"),
        group: Some(field("分区")),
        tag: Some(field("出行")),
    };
    assert!(f.found(&e.current));
    f.tag = Some(field("其他"));
    assert!(!f.found(&e.current));
    let found = audit(&v, t).unwrap();
    assert_eq!(found.iter().filter(|f| f.weak).count(), 2);
    assert_eq!(found.iter().filter(|f| f.cluster == 1).count(), 2);
    assert_eq!(found.iter().filter(|f| f.age > 365).count(), 1);
    assert_eq!(found.iter().filter(|f| f.age > 180).count(), 2);
    assert!(found.iter().all(|f| f.missing));
}
#[test]
fn edits_totp_history_and_delete() {
    let mut d = Draft::load(None);
    let mut raw = sample().encode().unwrap();
    assert!(d.save(&raw).is_err());
    d.title = field("演练记录");
    d.use_otp = true;
    assert!(d.save(&raw).is_err());
    d.seed = field(&"A".repeat(32));
    d.tags = field("蓝, 绿，蓝");
    d.pass = credentials::generate(true, 8).unwrap();
    let (init, id) = d.save(&raw).unwrap();
    raw = init;
    for n in 0..7 {
        let vault = Vault::parse(&raw).unwrap();
        let mut draft = Draft::load(Some(&vault.entries[0]));
        draft.title = field(&format!("版本 {n}"));
        raw = draft.save(&raw).unwrap().0;
    }
    let v = Vault::parse(&raw).unwrap();
    assert_eq!(v.entries[0].history.len(), 5);
    assert_eq!(v.entries[0].current.tags.len(), 2);
    let otp = v.entries[0].current.totp.unwrap();
    assert_eq!(credentials::code(otp, 123).unwrap().len(), 6);
    assert!(change(&raw, id, Some(5)).is_err());
    let previous = change(&raw, id, Some(0)).unwrap();
    assert!(Vault::parse(&previous).unwrap().entries[0].current.title == "版本 5");
    let deleted = change(&previous, id, None).unwrap();
    assert!(Vault::parse(&deleted).unwrap().entries.is_empty());
}
#[test]
fn only_redacted_lines_can_reach_publisher() {
    let sample = ["注释\n", "pass", "word", "=", "云朵与纸飞机", "\n结束"].concat();
    let mut calls = 0;
    let clean = scrub(&sample, |v| {
        calls += 1;
        assert!(!v.contains("纸飞机") && v.contains("[REDACTED]"));
        Ok(())
    })
    .unwrap();
    assert_eq!(calls, 1);
    assert!(clean.starts_with("注释") && clean.ends_with("结束"));
    for input in ["", "普通说明", "文本\0"] {
        assert!(scrub(input, |_| panic!("不应复制")).is_err());
    }
}
fn opened(result: Outcome) -> Box<jobs::Session> {
    let Outcome::Opened(session, warning, _) = result else {
        panic!("非预期状态")
    };
    assert!(!warning);
    session
}
#[test]
fn portable_transactions() {
    // 在独占的测试程序副本中使用真实的 EXE 相对路径，禁止在开发目录直接建库。
    let exe = std::env::current_exe().unwrap();
    if exe.file_name().unwrap() != "isolated-test.exe" {
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("case-{:016x}", getrandom::u64().unwrap()));
        fs::create_dir(&base).unwrap();
        let app = base.join("app");
        fs::create_dir(&app).unwrap();
        let bin = app.join("isolated-test.exe");
        fs::copy(exe, &bin).unwrap();
        let result = std::process::Command::new(&bin)
            .current_dir(&base)
            .args(["--exact", "tests::portable_transactions", "--nocapture"])
            .status()
            .unwrap();
        assert!(result.success());
        return;
    }
    let dir = native::home();
    let case = dir.parent().unwrap();
    assert!(case.starts_with(Path::new(env!("CARGO_MANIFEST_DIR")).join("target")));
    assert!(
        case.file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("case-")
    );
    assert!(jobs::probe().unwrap().is_none());
    let local = case.join("材料");
    fs::create_dir(&local).unwrap();
    let name = local.join("练习.txt");
    let bytes = "纸飞机与树".repeat(82000);
    fs::write(&name, &bytes).unwrap();
    let file = case.join("fixture.bin");
    let factor = crypto::new_keyfile().unwrap();
    fs::write(&file, &factor[..]).unwrap();
    let p = Pipe::default();
    let text = credentials::generate(true, 8).unwrap();
    let mut session =
        opened(jobs::open(text.clone(), Some(file.clone()), Some(Cost::Standard), &p).unwrap());
    assert!(jobs::probe().unwrap().unwrap().requires_keyfile());
    assert!(session.auth.live());
    let mut draft = Draft::load(None);
    draft.title = field("纸飞机");
    draft.pass = credentials::generate(false, 24).unwrap();
    let (data, id) = draft.save(&session.raw).unwrap();
    let stale = session.context();
    session = opened(session.context().save(data, Some(id), &p).unwrap());
    assert!(
        stale
            .save(session.data().encode().unwrap(), Some(id), &p)
            .is_err()
    );
    assert!(
        session
            .context()
            .archive(local.clone(), Mode::Encrypt, field(""), &p)
            .is_ok()
    );
    let archive = fs::read_dir(dir.join("encrypted"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    assert!(
        session
            .context()
            .archive(archive.clone(), Mode::Verify, field(""), &p)
            .is_ok()
    );
    assert!(
        session
            .context()
            .archive(archive.clone(), Mode::Extract, field("取出"), &p)
            .is_ok()
    );
    assert!(
        session
            .context()
            .archive(archive.clone(), Mode::Extract, field("取出"), &p)
            .is_err()
    );
    assert!(fs::read(dir.join("out/取出/材料/练习.txt")).unwrap() == bytes.as_bytes());
    let mut damaged = fs::read(&archive).unwrap();
    damaged.pop();
    let broken = case.join("partial.uvenc");
    fs::write(&broken, damaged).unwrap();
    assert!(
        session
            .context()
            .archive(broken, Mode::Extract, field("不应存在"), &p)
            .is_err()
    );
    assert!(!dir.join("out/不应存在").exists());
    let env = local.join(".env");
    let fixture = ["COLOR", "=", "blue"].concat();
    fs::write(&env, &fixture).unwrap();
    for (write, n) in [(false, 1), (true, 1), (false, 0), (true, 1)] {
        let Outcome::Report(r) = jobs::scan_dir(local.clone(), write, &p).unwrap() else {
            panic!()
        };
        assert_eq!(r.summary.unreadable, 0);
        assert_eq!(r.summary.findings, n);
        if n > 0 {
            assert!(r.hits[0].kind == scan::Category::Environment);
        }
    }
    for accept in [false, true] {
        let target = env.clone();
        let cx = session.context();
        let job = Job::start("迁移测试", false, move |pipe| {
            cx.import(target, field("演练"), pipe)
        });
        let start = Instant::now();
        loop {
            assert!(start.elapsed() < Duration::from_secs(30) && !job.finished());
            if let Some((names, answer)) = job.pipe.consent.lock().unwrap().take() {
                assert!(names.len() == 1 && names[0].as_str() == "COLOR");
                answer.send(accept).unwrap();
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        if !accept {
            assert!(job.finish().is_err());
            assert!(!local.join(".vault-map.toml").exists());
        } else {
            session = opened(job.finish().unwrap());
        }
    }
    assert_eq!(session.revision.generation(), 3);
    assert_eq!(session.data().entries.len(), 2);
    assert!(fs::read_to_string(&env).unwrap() == fixture);
    assert!(local.join(".vault-map.toml").exists() && local.join(".env.example").exists());
    assert!(session.context().cold(case.to_owned(), &p).is_ok());
    let Outcome::Backups(versions) = session.context().backups(&p).unwrap() else {
        panic!()
    };
    assert_eq!(versions, vec![Some(2), Some(1)]);
    for _ in 0..4 {
        let raw = session.data().encode().unwrap();
        session = opened(session.context().save(raw, None, &p).unwrap());
    }
    let Outcome::Backups(rows) = session.context().backups(&p).unwrap() else {
        panic!()
    };
    assert_eq!(rows, vec![Some(6), Some(5), Some(4), Some(3), Some(2)]);
    crate::app::lock_regression(session);
    let mut wrong = credentials::generate(false, 19).unwrap();
    assert!(jobs::open(wrong.clone(), Some(file.clone()), None, &p).is_err());
    wrong.zeroize();
    let final_state = opened(jobs::open(text.clone(), Some(file.clone()), None, &p).unwrap());
    assert_eq!(final_state.revision.generation(), 7);
    let new_master = credentials::generate(false, 24).unwrap();
    let raw_copy = usbvault_platform::security::LockedSecret::bytes(crypto::Secret::new(
        final_state.raw.as_slice().to_vec(),
    ));
    let rekeyed = opened(
        final_state
            .context()
            .rekey(
                raw_copy,
                text.clone(),
                new_master.clone(),
                new_master.clone(),
                &p,
            )
            .unwrap(),
    );
    assert_eq!(rekeyed.revision.generation(), 8);
    assert_eq!(rekeyed.data().entries.len(), 2);
    drop(rekeyed);
    assert!(jobs::open(text, Some(file.clone()), None, &p).is_err());
    let reopened = opened(jobs::open(new_master, Some(file), None, &p).unwrap());
    assert_eq!(reopened.revision.generation(), 8);
    assert_eq!(reopened.data().entries.len(), 2);
}

#[test]
fn reader_fixture() {
    let dir = native::home();
    let exe = std::env::current_exe().unwrap();
    let case = dir.parent().unwrap();
    if !case
        .file_name()
        .unwrap()
        .to_string_lossy()
        .starts_with("readers-")
    {
        let text = credentials::generate(false, 24).unwrap();
        let auth =
            crypto::Factors::new(crypto::Secret::new(text.as_bytes().to_vec()), None).unwrap();
        let data = sample().encode().unwrap();
        let blob = crypto::seal_vault(data.clone(), Cost::Standard, &auth, None).unwrap();
        let (header, recovered) = crypto::open_vault(&blob, &auth).unwrap();
        assert!(!header.requires_keyfile() && recovered == data);
        return;
    }
    assert_eq!(
        case.parent().unwrap(),
        Path::new(env!("CARGO_MANIFEST_DIR")).join("target")
    );
    assert!(!dir.join("data").exists());
    let p = Pipe::default();
    let high = exe.file_name().unwrap() == "high.exe";
    let second = high.then(|| {
        let path = case.join("second.bin");
        fs::write(&path, &crypto::new_keyfile().unwrap()[..]).unwrap();
        path
    });
    let cost = if high { Cost::High } else { Cost::Standard };
    let synthetic = (0..24).map(|i| char::from(b'a' + (i * 7) % 26)).collect();
    let mut state = opened(
        jobs::open(
            usbvault_core::credentials::Text::new(synthetic),
            second,
            Some(cost),
            &p,
        )
        .unwrap(),
    );
    let mut d = Draft::load(None);
    d.title = field("中文演练");
    d.use_otp = true;
    d.seed = field(&"C".repeat(32));
    d.tags = field("资料,演练");
    d.pass = credentials::generate(false, 24).unwrap();
    let (raw, id) = d.save(&state.raw).unwrap();
    state = opened(state.context().save(raw, Some(id), &p).unwrap());
    assert_eq!(state.data().entries.len(), 1);
    let source = case.join("演练目录");
    fs::create_dir(&source).unwrap();
    fs::create_dir(source.join("空目录")).unwrap();
    fs::write(source.join("练习.txt"), "纸飞机".repeat(120000)).unwrap();
    state
        .context()
        .archive(source, Mode::Encrypt, field(""), &p)
        .unwrap();
    let archive = fs::read_dir(dir.join("encrypted"))
        .unwrap()
        .next()
        .unwrap()
        .unwrap()
        .path();
    state
        .context()
        .archive(archive, Mode::Verify, field(""), &p)
        .unwrap();
}

#[test]
fn cancelled_worker_stops_before_file_io() {
    let job = Job::start("取消测试", true, |p| {
        while p.live() {
            std::thread::yield_now();
        }
        p.check()?;
        panic!("不应继续")
    });
    job.cancel();
    assert!(matches!(job.finish(), Err(jobs::CANCEL)));
}

#[test]
fn vault_path_uses_native_separators_and_probes_are_safe() {
    let path = native::vault_path();
    let text = path.to_string_lossy();
    assert!(!text.contains('/'), "unexpected forward slash in {text}");
    assert!(
        text.ends_with(r"data\main.vault"),
        "unexpected vault path suffix: {text}"
    );
    let _ = native::has_binding();
    let _ = native::tpm_ready();
}

#[test]
fn dongle_reply_parser_validates_bounds_and_path() {
    let mut frame = vec![1u8];
    let p = br"D:\Private\vault.key";
    let pw = b"synthetic-test-only";
    frame.extend_from_slice(&(p.len() as u16).to_le_bytes());
    frame.extend_from_slice(p);
    frame.extend_from_slice(&(pw.len() as u16).to_le_bytes());
    frame.extend_from_slice(pw);
    let (decoded_path, decoded_secret) = native::parse_dongle_reply(&frame).unwrap();
    assert_eq!(decoded_path, Path::new(r"D:\Private\vault.key"));
    assert_eq!(decoded_secret.as_slice(), pw);
    assert!(native::parse_dongle_reply(&[0]).is_err());
    assert!(native::parse_dongle_reply(&frame[..frame.len() - 1]).is_err());
    let mut bad_path = vec![1u8];
    let unc = br"\\server\share\vault.key";
    bad_path.extend_from_slice(&(unc.len() as u16).to_le_bytes());
    bad_path.extend_from_slice(unc);
    bad_path.extend_from_slice(&(pw.len() as u16).to_le_bytes());
    bad_path.extend_from_slice(pw);
    assert!(native::parse_dongle_reply(&bad_path).is_err());
}

#[test]
fn ui_meta_roundtrip_and_sanitization() {
    let mut aliases = std::collections::BTreeMap::new();
    aliases.insert("dev-a".to_owned(), "主力白盘".to_owned());
    aliases.insert("dev-b".to_owned(), "备用黑盘\r\n注入行".to_owned());
    let original = native::UiMeta {
        last_cold_backup: 1_700_000_000,
        paper_confirmed: true,
        last_drill: 1_700_086_400,
        light_theme: true,
        aliases,
    };
    let encoded = native::encode_ui_meta(&original);
    assert!(
        encoded.contains("checksum="),
        "encoded ui-meta must include SHA-256 checksum line"
    );
    assert!(
        encoded.contains("light_theme=1"),
        "encoded ui-meta must include light_theme=1"
    );
    let decoded = native::decode_ui_meta(&encoded);
    assert_eq!(decoded.last_cold_backup, 1_700_000_000);
    assert!(decoded.paper_confirmed);
    assert_eq!(decoded.last_drill, 1_700_086_400);
    assert!(decoded.light_theme);
    assert_eq!(
        decoded.aliases.get("dev-a").map(String::as_str),
        Some("主力白盘")
    );
    for (k, v) in &decoded.aliases {
        assert!(!k.contains(['\r', '\n']) && !v.contains(['\r', '\n']));
    }
    // 篡改任意 1 字符（字段值或校验和）都必须回退为默认空 UiMeta
    for (orig, repl) in [
        ("1700000000", "1700000001"),
        ("paper_confirmed=1", "paper_confirmed=0"),
        ("1700086400", "1700086401"),
        ("light_theme=1", "light_theme=0"),
        ("主力白盘", "主力黑盘"),
    ] {
        let pos = encoded.find(orig).expect("expected field in encoded meta");
        let mut tampered = encoded.clone();
        tampered.replace_range(pos..pos + orig.len(), repl);
        assert_eq!(
            native::decode_ui_meta(&tampered),
            native::UiMeta::default(),
            "tampering {orig} -> {repl} must fall back to default UiMeta"
        );
    }
    let trimmed = encoded.trim_end();
    let (prefix, last_ch) = {
        let mut chars = trimmed.char_indices();
        let (idx, ch) = chars.next_back().unwrap();
        (&trimmed[..idx], ch)
    };
    let flipped = if last_ch == '0' { '1' } else { '0' };
    let bad_checksum = format!("{prefix}{flipped}\n");
    assert_eq!(
        native::decode_ui_meta(&bad_checksum),
        native::UiMeta::default(),
        "tampering checksum must fall back to default UiMeta"
    );
    let without_checksum: String = encoded
        .lines()
        .filter(|l| !l.starts_with("checksum="))
        .map(|l| format!("{l}\n"))
        .collect();
    assert_eq!(
        native::decode_ui_meta(&without_checksum),
        native::UiMeta::default(),
        "missing checksum must fall back to default UiMeta"
    );
    let empty = native::decode_ui_meta("");
    assert_eq!(empty.last_cold_backup, 0);
    assert!(!empty.paper_confirmed);
    assert_eq!(empty.last_drill, 0);
    assert!(!empty.light_theme);
    assert!(empty.aliases.is_empty());
}

#[test]
fn otpauth_uri_parsing() {
    let parsed = crate::app::book::parse_otpauth(
        "otpauth://totp/Example:alice@example.com?secret=JBSWY3DPEHPK3PXP&algorithm=SHA256&digits=8&period=60",
    )
    .unwrap();
    assert_eq!(parsed, ("JBSWY3DPEHPK3PXP".to_owned(), 2, 8, 60));

    let defaults =
        crate::app::book::parse_otpauth("otpauth://totp/Service?secret=jbswy3dpehpk3pxp").unwrap();
    assert_eq!(defaults.1, 1);
    assert_eq!(defaults.2, 6);
    assert_eq!(defaults.3, 30);
    assert!(defaults.0.eq_ignore_ascii_case("JBSWY3DPEHPK3PXP"));

    assert!(crate::app::book::parse_otpauth("https://example.com").is_none());
    assert!(
        crate::app::book::parse_otpauth("otpauth://hotp/Svc?secret=JBSWY3DPEHPK3PXP").is_none()
    );
    assert!(crate::app::book::parse_otpauth("otpauth://totp/Svc").is_none());
    assert!(crate::app::book::parse_otpauth("otpauth://totp/Svc?secret=").is_none());
}

#[test]
fn dashed_segments_terminates_for_large_and_degenerate_rects() {
    use eframe::egui::{Pos2, Rect, Vec2};
    let sizes = [
        (0.0_f32, 0.0_f32),
        (100.0, 40.0),
        (974.0, 220.0),
        (1920.0, 1080.0),
        (4000.0, 3000.0),
    ];
    let widths = [1.0_f32, 1.4, 1.8, 3.0];
    for (w, h) in sizes {
        let rect = Rect::from_min_size(Pos2::ZERO, Vec2::new(w, h));
        for sw in widths {
            let segs = crate::style::dashed_segments(rect, 13.0, sw);
            if w <= 1.0 || h <= 1.0 {
                assert!(segs.is_empty(), "degenerate rect must return empty");
            } else {
                assert!(
                    !segs.is_empty(),
                    "valid rect ({w}x{h}, {sw}) must draw dashes"
                );
                for [p0, p1] in segs {
                    assert!(p0.x.is_finite() && p0.y.is_finite());
                    assert!(p1.x.is_finite() && p1.y.is_finite());
                }
            }
        }
    }
    let nan_rect = Rect::from_min_size(Pos2::new(f32::NAN, 0.0), Vec2::new(100.0, 40.0));
    assert!(crate::style::dashed_segments(nan_rect, 10.0, 1.5).is_empty());
    let valid_rect = Rect::from_min_size(Pos2::ZERO, Vec2::new(974.0, 220.0));
    assert!(crate::style::dashed_segments(valid_rect, 10.0, 0.0).is_empty());
    assert!(crate::style::dashed_segments(valid_rect, 10.0, f32::NAN).is_empty());
    assert!(crate::style::dashed_segments(valid_rect, f32::NAN, 1.4).is_empty());
}

#[test]
fn proxy_routes_parser_and_plaintext_health_probe() {
    let valid_toml = r#"
idle_seconds = 300
lifetime_seconds = 3600
max_streams = 4

[[routes]]
route_id = "openai-chat"
scheme = "https"
host = "api.openai.com"
port = 443
paths = ["/v1/chat/completions", "/v1/responses"]
header = "Authorization"
prefix = "Bearer "
reference = "uvref://AI/OpenAI"
allow_stream = true
pass_headers = ["Accept"]

[[routes]]
route_id = "anthropic-msg"
scheme = "https"
host = "api.anthropic.com"
port = 443
paths = ['/v1/messages']
header = "x-api-key"
prefix = ""
reference = "uvref://AI/Claude"
allow_stream = true
pass_headers = ["Accept", "anthropic-version"]
"#;
    let parsed = native::parse_proxy_routes_toml(valid_toml).unwrap();
    assert_eq!(parsed.len(), 2);
    assert_eq!(parsed[0].route_id, "openai-chat");
    assert_eq!(parsed[0].host, "api.openai.com");
    assert_eq!(
        parsed[0].paths,
        vec!["/v1/chat/completions", "/v1/responses"]
    );
    assert_eq!(parsed[0].prefix, "Bearer ");
    assert_eq!(parsed[0].reference, "uvref://AI/OpenAI");
    assert!(parsed[0].allow_stream);
    assert_eq!(parsed[1].route_id, "anthropic-msg");
    assert_eq!(parsed[1].pass_headers, vec!["Accept", "anthropic-version"]);

    let health_ok = native::inspect_proxy_routes_text(valid_toml);
    assert_eq!(health_ok.routes_count, 2);
    assert!(!health_ok.plaintext_suspect);
    assert!(health_ok.error.is_none());

    // 疑似明文：伪造的 sk- 样式占位串
    let fake_sk = ["sk-", "0123456789abcdef0123"].concat();
    let bad_prefix = format!(
        "[[routes]]\nroute_id = \"r1\"\nhost = \"api.openai.com\"\npaths = [\"/v1/chat/completions\"]\nheader = \"Authorization\"\nprefix = \"Bearer {fake_sk}\"\nreference = \"uvref://AI/OpenAI\"\nallow_stream = true\n"
    );
    let h1 = native::inspect_proxy_routes_text(&bad_prefix);
    assert!(
        h1.plaintext_suspect,
        "plaintext token in prefix must be flagged"
    );

    // 疑似明文：reference 不是 uvref://
    let bad_ref = r#"
[[routes]]
route_id = "r2"
host = "api.openai.com"
paths = ["/v1/chat/completions"]
header = "Authorization"
prefix = "Bearer "
reference = "plain-secret-value"
allow_stream = true
"#;
    let h2 = native::inspect_proxy_routes_text(bad_ref);
    assert!(h2.plaintext_suspect, "non-uvref reference must be flagged");

    // 非法 allow_stream 值
    let bad_bool = r#"
[[routes]]
route_id = "r3"
allow_stream = maybe
"#;
    let h3 = native::inspect_proxy_routes_text(bad_bool);
    assert!(h3.error.is_some());

    // 真实只读探针不 panic
    let _ = native::morning_health_probe();
    // json_value_start 末尾单独反斜杠不越界
    assert!(native::json_value_start(r#"{"a":"\"#, "k").is_none());
    assert_eq!(
        native::json_value_start(r#"{"k":true}"#, "k"),
        Some("true}")
    );
}

#[test]
fn light_theme_contrast_group_accent_and_kpi_scaling() {
    use eframe::egui::Color32;
    let [dark, light] = crate::style::test_palettes();
    assert_eq!(light.mint, Color32::from_rgb(138, 95, 20)); // #8A5F14
    assert_eq!(light.ok, Color32::from_rgb(15, 118, 110)); // #0F766E

    // WCAG 相对亮度对比度计算（vs #FFFFFF）
    let lum = |c: Color32| {
        let ch = |v: u8| {
            let s = v as f64 / 255.0;
            if s <= 0.03928 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        };
        0.2126 * ch(c.r()) + 0.7152 * ch(c.g()) + 0.0722 * ch(c.b())
    };
    let mint_contrast = (1.0 + 0.05) / (lum(light.mint) + 0.05);
    let ok_contrast = (1.0 + 0.05) / (lum(light.ok) + 0.05);
    assert!(
        mint_contrast >= 4.5,
        "LIGHT.mint contrast {mint_contrast:.2} must be >= 4.5"
    );
    assert!(
        ok_contrast >= 4.5,
        "LIGHT.ok contrast {ok_contrast:.2} must be >= 4.5"
    );

    // 第 4 组色主题感知
    assert_eq!(
        crate::style::group_fourth_accent(light),
        Color32::from_rgb(109, 40, 217)
    );
    for p in [dark, light] {
        for background in [p.bg, p.card, p.elevated, p.rail, p.active] {
            for foreground in [p.ink, p.dim, p.mint] {
                let (a, b) = (lum(background), lum(foreground));
                let ratio = (a.max(b) + 0.05) / (a.min(b) + 0.05);
                assert!(ratio >= 4.5, "text contrast {ratio:.2}");
            }
        }
    }
    assert_eq!(
        crate::style::group_fourth_accent(dark),
        Color32::from_rgb(168, 148, 255)
    );

    // KPI 长文本自适配缩字
    let short = crate::style::kpi_font_size("42", 160.0);
    let long = crate::style::kpi_font_size("128.4 MiB / 96.2 MiB", 120.0);
    assert_eq!(short, 21.0);
    assert!((12.0..=14.0).contains(&long), "got long font size {long}");
}

#[test]
fn obsidian_gold_shield_icon_renders_valid_pixels() {
    for size in [16u32, 24, 32, 48, 64, 128, 256] {
        let px = crate::icon::shield_pixels(size);
        assert_eq!(px.len(), (size * size * 4) as usize);
        let at = |x: u32, y: u32| px[((y * size + x) * 4) as usize];
        assert!(at(size / 2, size * 53 / 128) > 180);
        assert!(at(size * 33 / 100, size * 53 / 128) < 115);
        assert_eq!(px[3], 0);
        let mut opaque = 0usize;
        let mut gold = 0usize;
        for chunk in px.as_chunks::<4>().0 {
            if chunk[3] > 200 {
                opaque += 1;
            }
            if chunk[3] > 200 && chunk[0] >= 180 && chunk[1] >= 140 && chunk[2] < chunk[0] {
                gold += 1;
            }
        }
        assert!(
            opaque > (size * size / 2) as usize,
            "size {size} opaque={opaque}"
        );
        assert!(
            gold > 4,
            "size {size} must contain champagne gold pixels, got {gold}"
        );
    }
}
