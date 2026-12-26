use crate::{
    Result,
    binding::{self, Binding},
    command::{self, Pair, Policy, Request},
    daemon::event,
    device::{Found, Id, Media},
    ensure,
    ipc::{self, DENIED, OK, Server},
    protection,
    session::{Reason, Session},
};
use std::{
    env, fs,
    path::PathBuf,
    sync::{
        Arc, Barrier,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use usbvault_core::{
    archive::{self, Index, Record},
    crypto::{self, Cost, Factors, Keyfile, Secret},
    vault::{Snapshot, Vault},
};
use windows_sys::Win32::UI::WindowsAndMessaging::*;

struct Sandbox(PathBuf);
impl Sandbox {
    fn new() -> Self {
        let path = binding::home()
            .unwrap()
            .join(format!("case-{:016x}", getrandom::u64().unwrap()));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
    fn file(&self, leaf: &str) -> String {
        self.0.join(leaf).to_str().unwrap().to_owned()
    }
}
impl Drop for Sandbox {
    fn drop(&mut self) {
        if self.0.parent() == binding::home().ok().as_deref()
            && self
                .0
                .file_name()
                .unwrap()
                .to_str()
                .unwrap()
                .starts_with("case-")
        {
            for _ in 0..50 {
                if fs::remove_dir_all(&self.0).is_ok() {
                    return;
                }
                thread::sleep(Duration::from_millis(20));
            }
        }
    }
}

struct Synthetic {
    id: Id,
    raw: Keyfile,
    present: AtomicBool,
    block: AtomicBool,
    barrier: Barrier,
}
impl Media for Arc<Synthetic> {
    fn find(&self, id: &Id, drive: Option<u8>, watch: Option<isize>) -> Result<Found> {
        ensure(
            id == &self.id
                && self.present.load(Ordering::SeqCst)
                && drive.is_none_or(|d| d == b'Q'),
        )?;
        if watch.is_some() && self.block.swap(false, Ordering::SeqCst) {
            self.barrier.wait();
            self.barrier.wait();
        }
        Ok(Found {
            drive: b'Q',
            raw: self.raw.clone(),
            watch: None,
        })
    }
    fn detached(&self, _: u8) -> bool {
        !self.present.load(Ordering::SeqCst)
    }
}

fn phrase() -> Secret {
    Secret::new(b"synthetic-test-only".to_vec())
}
fn factors(usb: &Synthetic) -> Factors {
    Factors::new(phrase(), Some(usb.raw.clone())).unwrap()
}
fn value() -> String {
    ["test", "only", "sample"].join("-")
}
fn prepare(s: &Sandbox) -> (Binding, Arc<Synthetic>) {
    let raw = crypto::new_keyfile().unwrap();
    let id = Id {
        device: [1; 32],
        volume: 71,
        fingerprint: protection::fingerprint(&raw[..]).unwrap(),
        path: "mock.key".into(),
    };
    let usb = Arc::new(Synthetic {
        id: id.clone(),
        raw,
        present: AtomicBool::new(true),
        block: AtomicBool::new(false),
        barrier: Barrier::new(2),
    });
    let clear = value();
    let mut vault = Vault {
        id: [2; 16],
        generation: 1,
        entries: vec![],
    };
    for (group, title) in [
        ("blue", "demo"),
        ("red", "demo"),
        ("blue", "dup"),
        ("blue", "dup"),
    ] {
        vault
            .add(Snapshot {
                group,
                title,
                password: &clear,
                ..Default::default()
            })
            .unwrap();
    }
    let bytes = crypto::seal_vault(
        vault.encode().unwrap(),
        Cost::Standard,
        &factors(&usb),
        None,
    )
    .unwrap();
    let db = s.file("mock.vault");
    fs::write(&db, bytes).unwrap();
    let mut pair = Pair {
        vault: db,
        file: "Q:\\mock.key".into(),
        policy: Policy {
            groups: vec!["blue".into()],
            images: vec![s.file("receiver.exe")],
        },
    };
    if s.0.join(".vault-map.toml").is_file() {
        pair.policy.images =
            vec![crate::manifest::approve(&format!("{}#demo", s.file(".vault-map.toml"))).unwrap()];
    }
    let b = Binding::create(pair, id, usb.raw.clone(), || Ok(phrase())).unwrap();
    (b, usb)
}

fn session(b: Binding, usb: &Arc<Synthetic>) -> Session {
    Session::new(b, Box::new(usb.clone()), 0, || true)
}

#[test]
fn binding_identity_policy_and_exact_format() {
    let s = Sandbox::new();
    let (b, usb) = prepare(&s);
    let data = b.encode().unwrap();
    binding::publish(&s.0, &data).unwrap();
    assert!(binding::publish(&s.0, b"synthetic replacement").is_err());
    assert!(fs::read(s.file("binding.dat")).unwrap() == data);
    assert!(
        !fs::read_dir(&s.0)
            .unwrap()
            .flatten()
            .any(|entry| entry.file_name().to_string_lossy().ends_with(".tmp"))
    );
    assert!(!data.windows(32).any(|v| v == &usb.raw[..]));
    assert!(
        !data
            .windows(phrase().len())
            .any(|v| v == phrase().as_slice())
    );
    for i in 0..data.len() {
        assert!(Binding::decode(&data[..i]).is_err())
    }
    let mut changed = Binding::decode(&data).unwrap();
    changed.policy.groups.clear();
    assert!(changed.authenticate(usb.raw.clone()).is_err());
    let mut changed = Binding::decode(&data).unwrap();
    changed.id.volume += 1;
    assert!(session(changed, &usb).unlock(None).is_err());
    assert!(b.authenticate(crypto::new_keyfile().unwrap()).is_err());
    assert!(Binding::decode(&[data.as_slice(), &[0]].concat()).is_err());
}

#[test]
fn popup_rechecks_policy_generation_and_cancellation() {
    let s = Sandbox::new();
    let (b, usb) = prepare(&s);
    let state = session(b, &usb);
    assert!(state.index(0, || true).is_err());
    state.unlock(None).unwrap();
    let generation = state.status().0;
    let rows = state.index(generation, || true).unwrap();
    assert!(rows.len() == 3);
    let denied = (0..4)
        .find(|&id| rows.iter().all(|row| row.position() != id))
        .unwrap();
    // Denied group, missing TOTP and cancelled window never reach the clipboard.
    assert!(state.quick_copy(generation, denied, 0, || true).is_err());
    assert!(
        state
            .quick_copy(generation, rows[0].position(), 1, || true)
            .is_err()
    );
    assert!(state.quick_copy(generation, 0, 0, || false).is_err());
    assert!(
        state
            .quick_copy(generation, rows[0].position(), 2, || true)
            .is_err()
    );
    assert!(
        state
            .quick_copy(generation, rows[0].position(), 9, || true)
            .is_err()
    );
    state.revoke(Reason::Manual);
    assert!(state.unlock_if(None, Some(generation)).is_err());
    state.unlock(None).unwrap();
    assert!(state.status().2 == Reason::Manual);
    assert!(state.index(generation, || true).is_err());
    assert!(state.quick_copy(generation, 0, 0, || true).is_err());
    fs::write(s.file("mock.vault"), b"changed synthetic file").unwrap();
    state.check_stamp();
    assert!(state.status().1 == Reason::Failed);
}

#[test]
fn updated_library_requires_fresh_authorization() {
    let s = Sandbox::new();
    let (b, usb) = prepare(&s);
    let state = session(b, &usb);
    state.poll();
    // A restarted daemon must not bypass the lock with an already mounted key.
    assert_eq!(state.control(Request::Status)[1], 1);
    state.unlock(None).unwrap();
    let vault = Vault {
        id: [2; 16],
        generation: 2,
        entries: vec![],
    };
    let next = crypto::seal_vault(
        vault.encode().unwrap(),
        Cost::Standard,
        &factors(&usb),
        None,
    )
    .unwrap();
    fs::write(s.file("mock.vault"), next).unwrap();
    assert!(state.job(Request::Clip("blue", "demo")).is_err());
    assert_eq!(state.control(Request::Status), [2, 1, Reason::Failed as u8]);
    state.unlock(None).unwrap();
    assert_eq!(state.control(Request::Status)[1], 3);
}

#[test]
fn policy_rejects_foreign_group_image_and_unsafe_commands() {
    let p = Policy {
        groups: vec!["blue".into()],
        images: vec![r"C:\tools\app.exe".into()],
    };
    let run = |g: &str, exe: &str| {
        Request::parse(&["run", "--group", g, "--map", "DEMO=one", "--", exe])
            .and_then(|r| r.check(&p))
    };
    assert!(run("blue", &p.images[0]).is_ok());
    assert!(run("red", &p.images[0]).is_err());
    assert!(run("blue", r"C:\other\app.exe").is_err());
    assert!(
        Request::parse(&["clip", "--group", "red", "one"])
            .unwrap()
            .check(&p)
            .is_err()
    );
    for bad in [
        r"\\server\share\app.exe",
        r"C:\a\..\b.exe",
        "app.exe",
        r"C:\a.exe:link.exe",
    ] {
        assert!(run("blue", bad).is_err());
    }
    assert!(
        Request::parse(&[
            "run",
            "--group",
            "blue",
            "--map",
            "PATH=a",
            "--",
            &p.images[0]
        ])
        .is_err()
    );
    assert!(
        Request::parse(&[
            "run",
            "--group",
            "blue",
            "--map",
            "DEMO=a",
            "--map",
            "demo=b",
            "--",
            &p.images[0]
        ])
        .is_err()
    );
    assert!(Request::parse(&["extract", "a.uvenc", ".."]).is_err());
    assert!(command::decode(&[0xff]).is_err());
    assert!(command::decode(&vec![0u8; command::MAX + 1]).is_err());
}

#[test]
fn revoke_on_device_screen_power_and_stale_completion() {
    let s = Sandbox::new();
    let (b, usb) = prepare(&s);
    let state = session(b, &usb);
    usb.present.store(false, Ordering::SeqCst);
    state.poll();
    usb.present.store(true, Ordering::SeqCst);
    event(&state, WM_DEVICECHANGE, DBT_DEVICEARRIVAL);
    state.poll();
    for (msg, code, why) in [
        (WM_DEVICECHANGE, DBT_DEVICEQUERYREMOVE, Reason::Eject),
        (WM_DEVICECHANGE, DBT_DEVICEREMOVECOMPLETE, Reason::Removed),
        (WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK, Reason::Screen),
        (WM_POWERBROADCAST, PBT_APMSUSPEND, Reason::Suspend),
    ] {
        assert_eq!(state.control(Request::Status)[1], 3);
        let start = Instant::now();
        event(&state, msg, code);
        assert_eq!(state.control(Request::Status)[1] & 2, 0);
        assert_eq!(state.control(Request::Status)[2], why as u8);
        eprintln!(
            "synthetic notification to locked state {:?}",
            start.elapsed()
        );
        event(&state, WM_DEVICECHANGE, DBT_DEVICEARRIVAL);
        state.poll();
        assert_eq!(state.control(Request::Status)[1] & 2, 0);
        state.unlock(None).unwrap();
    }
    state.control(Request::Lock);
    state.poll();
    assert_eq!(state.control(Request::Status)[1], 1);
    usb.block.store(true, Ordering::SeqCst);
    thread::scope(|scope| {
        let work = scope.spawn(|| state.unlock(None));
        usb.barrier.wait();
        event(&state, WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK);
        usb.barrier.wait();
        assert!(work.join().unwrap().is_err());
    });
    assert_eq!(state.control(Request::Status)[1] & 2, 0);
    usb.present.store(false, Ordering::SeqCst);
    state.poll();
    usb.present.store(true, Ordering::SeqCst);
    state.poll();
    assert_eq!(state.control(Request::Status)[1], 3);
    usb.present.store(false, Ordering::SeqCst);
    assert!(state.job(Request::Clip("blue", "demo")).is_err());
    assert_eq!(state.control(Request::Status)[1] & 2, 0);
}

// The launcher starts a copy of this test binary in the synthetic directory.
// Only a success marker is created. No environment data is printed or saved.
#[test]
fn synthetic_receiver() {
    if env::current_exe().unwrap().file_name().unwrap() != "receiver.exe" {
        return;
    }
    let received = env::var("MOCK_DONGLE_INPUT");
    assert!(received.is_ok_and(|v| v == value()));
    assert!(env::var_os("PATH").is_none());
    fs::create_dir("received").unwrap();
}

#[test]
fn win32_hidden_window_delivers_revoke() {
    let s = Sandbox::new();
    let (b, usb) = prepare(&s);
    crate::daemon::exercise_window(Arc::new(session(b, &usb))).unwrap();
}

#[test]
fn actual_pipes_and_private_child_environment() {
    if let Ok(path) = env::var("DONGLE_SYNTHETIC_PEER") {
        if path == "self" {
            assert!(matches!(ipc::client(true, b"status"), Ok([2, _, _])));
        } else {
            ipc::test_foreign_client(path);
        }
        return;
    }
    let sandbox = Sandbox::new();
    let (b, usb) = prepare(&sandbox);
    let exe = sandbox.file("receiver.exe");
    fs::copy(env::current_exe().unwrap(), &exe).unwrap();
    let state = session(b, &usb);
    let control = Server::new(true).unwrap();
    let jobs = Server::new(false).unwrap();
    assert!(Server::new(false).is_err());
    let before = env::var_os("MOCK_DONGLE_INPUT");
    let done = AtomicBool::new(false);
    struct Stop<'a>(&'a AtomicBool);
    impl Drop for Stop<'_> {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst)
        }
    }
    thread::scope(|scope| {
        let _done = Stop(&done);
        scope.spawn(|| control.listen(|| done.load(Ordering::SeqCst), |r| state.control(r)));
        scope.spawn(|| {
            jobs.listen(
                || done.load(Ordering::SeqCst),
                |r| match state.job(r) {
                    Ok(Some(code)) => ipc::Response::Exit(code),
                    Ok(None) => OK.into(),
                    Err(_) => DENIED.into(),
                },
            )
        });
        for (image, path) in [
            (env::current_exe().unwrap(), String::from("self")),
            (PathBuf::from(&exe), ipc::test_path()),
        ] {
            let result = std::process::Command::new(image)
                .args([
                    "--exact",
                    "tests::actual_pipes_and_private_child_environment",
                ])
                .env("DONGLE_SYNTHETIC_PEER", path)
                .current_dir(&sandbox.0)
                .output()
                .unwrap();
            assert!(result.status.success());
        }
        let rpc = |ctrl, args: &[&str]| ipc::client(ctrl, &command::frame(args).unwrap()).unwrap();
        let run = [
            "run",
            "--group",
            "blue",
            "--map",
            "MOCK_DONGLE_INPUT=demo",
            "--",
            &exe,
            "--exact",
            "tests::synthetic_receiver",
        ];
        assert_eq!(rpc(false, &run), DENIED);
        assert_eq!(rpc(false, &["export"]), DENIED);
        assert_eq!(rpc(true, &["unlock"]), DENIED);
        assert_eq!(rpc(false, &["status"]), DENIED);
        assert_eq!(rpc(false, &["unlock"]), OK);
        assert_eq!(rpc(true, &["status"])[1], 3);
        assert_eq!(rpc(false, &["clip", "--group", "red", "demo"]), DENIED);
        let mut wrong = run;
        wrong[4] = "MOCK_DONGLE_INPUT=dup";
        assert_eq!(rpc(false, &wrong), DENIED);
        wrong = run;
        wrong[6] = r"C:\other.exe";
        assert_eq!(rpc(false, &wrong), DENIED);
        assert_eq!(rpc(false, &run), OK);
        let end = Instant::now() + Duration::from_secs(5);
        while !sandbox.0.join("received").is_dir() && Instant::now() < end {
            thread::sleep(Duration::from_millis(25));
        }
        assert!(sandbox.0.join("received").is_dir());
        assert!(env::var_os("MOCK_DONGLE_INPUT") == before);
        let mut wait_run = run;
        wait_run[8] = "tests::receiver_exit_code";
        let mut words = wait_run.to_vec();
        words.insert(1, "--wait");
        assert!(matches!(
            ipc::exchange(false, &command::frame(&words).unwrap()),
            Ok(ipc::Response::Exit(67777))
        ));
        assert_eq!(rpc(true, &["lock"]), OK);
        assert_eq!(rpc(false, &run), DENIED);
        // Pause the final media check on the job pipe. The control pipe
        // must revoke before that authentication is allowed to return.
        usb.block.store(true, Ordering::SeqCst);
        let pending = scope.spawn(|| ipc::client(false, b"unlock"));
        usb.barrier.wait();
        let locked = ipc::client(true, b"lock");
        usb.barrier.wait();
        assert_eq!(locked, Ok(OK));
        assert_eq!(pending.join().unwrap(), Ok(DENIED));
        assert_eq!(rpc(true, &["status"])[1], 1);
    })
}

#[test]
fn authenticated_archive_new_directory_only() {
    let s = Sandbox::new();
    let (b, usb) = prepare(&s);
    let state = session(b, &usb);
    state.unlock(None).unwrap();
    let contents = b"synthetic archive record";
    let mut index = Index::new(1).unwrap();
    index
        .push(Record::new(
            "note.txt".to_owned().into(),
            false,
            contents.len() as u64,
        ))
        .unwrap();
    let mut bytes = Vec::new();
    archive::encode(
        &index,
        &factors(&usb),
        Cost::Standard,
        &mut bytes,
        |_, feed| feed(contents),
        &mut |_, _, _| Ok(()),
    )
    .unwrap();
    let path = s.file("input.uvenc");
    let name = s.0.file_name().unwrap().to_str().unwrap();
    let out = binding::home().unwrap().join("out").join(name);
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&path, &bytes).unwrap();
    assert!(state.job(Request::Extract(&path, name)).is_err());
    assert!(!out.exists());
    *bytes.last_mut().unwrap() ^= 1;
    fs::write(&path, &bytes).unwrap();
    state.job(Request::Extract(&path, name)).unwrap();
    assert!(fs::read(out.join("note.txt")).unwrap() == contents);
    assert!(state.job(Request::Extract(&path, name)).is_err());
    fs::remove_file(out.join("note.txt")).unwrap();
    fs::remove_dir(out).unwrap();
}

#[test]
fn receiver_exit_code() {
    if env::current_exe().unwrap().file_name().unwrap() == "receiver.exe" {
        std::process::exit(67777)
    }
}
#[test]
fn manifest_pin_rejects_both_script_and_policy_changes() {
    let s = Sandbox::new();
    let exe = s.file("python.exe");
    let script = s.file("demo.py");
    let file = s.file(".vault-map.toml");
    fs::write(&exe, []).unwrap();
    fs::write(&script, b"abc").unwrap();
    let src = format!(
        r#"[env]
DEMO = "uvref://blue/demo"
[targets.demo]
exe = '{exe}'
cwd = '{}'
script = '{script}'
script_sha256 = 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
"#,
        s.0.display()
    );
    fs::write(&file, &src).unwrap();
    let policy = Policy {
        images: vec![crate::manifest::approve(&format!("{file}#demo")).unwrap()],
        groups: vec![],
    };
    let target = crate::manifest::load(&file, "demo").unwrap();
    target.check(&policy).unwrap();
    let pins = target.pin().unwrap();
    assert!(fs::write(&script, b"change").is_err());
    drop(pins);
    fs::write(&script, b"change").unwrap();
    assert!(target.pin().is_err());
    fs::write(&file, src + "args = ['other']").unwrap();
    assert!(
        crate::manifest::load(&file, "demo")
            .unwrap()
            .check(&policy)
            .is_err()
    );
    assert!(
        Request::parse(&[
            "run",
            "--manifest",
            &file,
            "--target",
            "demo",
            "--wait",
            "--",
            "-c"
        ])
        .is_err()
    );
    assert!(
        Request::parse(&["run", "--manifest", &file, "--target", "demo", "--wait"])
            .unwrap()
            .wait()
    );
}

#[test]
fn approved_manifest_private_environment_and_wait() {
    if env::current_exe().unwrap().file_name().unwrap() == "receiver.exe" {
        assert!(env::current_dir().unwrap().ends_with("child"));
        assert!(env::var("DEMO").is_ok_and(|v| v == value()));
        assert!(env::var_os("TEMP").is_some() && env::var_os("PATH").is_none());
        std::process::exit(43);
    }
    let s = Sandbox::new();
    let path = s.file(".vault-map.toml");
    let exe = s.file("receiver.exe");
    let cwd = s.file("child");
    fs::create_dir(&cwd).unwrap();
    fs::copy(env::current_exe().unwrap(), &exe).unwrap();
    let contents = format!(
        r#"[env]
DEMO = 'uvref://blue/demo'
[targets.demo]
exe = '{exe}'
cwd = '{cwd}'
args = ['--exact','tests::approved_manifest_private_environment_and_wait']
passthrough = ['TEMP']
"#
    );
    fs::write(&path, &contents).unwrap();
    let (b, usb) = prepare(&s);
    let binding = Binding::decode(&b.encode().unwrap()).unwrap();
    let state = session(binding, &usb);
    state.unlock(None).unwrap();
    let words = ["run", "--manifest", &path, "--target", "demo", "--wait"];
    assert!(matches!(
        state.job(Request::parse(&words).unwrap()),
        Ok(Some(43))
    ));
    fs::write(&path, contents.replace("TEMP", "PATH")).unwrap();
    assert!(state.job(Request::parse(&words).unwrap()).is_err());
}

#[test]
fn ssh_manifest_real_pipe_and_revoke() {
    use ed25519_dalek::{Signature, SigningKey};
    use std::io::{Read, Write};
    use zeroize::Zeroizing;
    fn connect(path: &str) -> std::io::Result<fs::File> {
        fs::OpenOptions::new().read(true).write(true).open(path)
    }
    fn field(p: &mut Vec<u8>, data: &[u8]) {
        p.extend_from_slice(&(data.len() as u32).to_be_bytes());
        p.extend_from_slice(data);
    }
    fn call(pipe: &mut fs::File, body: &[u8]) -> Vec<u8> {
        let mut frame = Vec::new();
        field(&mut frame, body);
        pipe.write_all(&frame[..2]).unwrap();
        pipe.write_all(&frame[2..]).unwrap();
        let mut len = [0; 4];
        pipe.read_exact(&mut len).unwrap();
        let n = u32::from_be_bytes(len) as usize;
        assert!(n <= 16384);
        let mut out = vec![0; n];
        pipe.read_exact(&mut out).unwrap();
        out
    }
    if env::current_exe().unwrap().file_name().unwrap() == "receiver.exe" {
        let path = env::var("SSH_AUTH_SOCK").unwrap();
        assert!(path.starts_with(r"\\.\pipe\usbvault-ssh-") && env::var_os("DEMO").is_none());
        assert_eq!(call(&mut connect(&path).unwrap(), &[11])[0], 12);
        std::process::exit(44)
    }
    let s = Sandbox::new();
    let path = s.file(".vault-map.toml");
    let exe = s.file("receiver.exe");
    let cwd = s.file("child");
    fs::create_dir(&cwd).unwrap();
    fs::copy(env::current_exe().unwrap(), &exe).unwrap();
    let spec = format!(
        r#"[ssh]
keys = ["blue/client"]
[targets.demo]
exe = '{exe}'
cwd = '{cwd}'
args = ['--exact','tests::ssh_manifest_real_pipe_and_revoke']
"#
    );
    fs::write(&path, &spec).unwrap();
    let (b, usb) = prepare(&s);
    let seed = crypto::new_keyfile().unwrap();
    let verifying = SigningKey::from_bytes(&seed).verifying_key();
    let mut text = Zeroizing::new(String::with_capacity(80));
    text.push_str("ed25519:");
    for b in seed.iter() {
        use std::fmt::Write;
        write!(text, "{b:02x}").unwrap();
    }
    assert!(crate::agent::ordinary(&text).is_err());
    let mut v = Vault {
        id: [2; 16],
        generation: 2,
        entries: vec![],
    };
    v.add(Snapshot {
        group: "blue",
        title: "client",
        password: &text,
        ..Default::default()
    })
    .unwrap();
    let bytes =
        crypto::seal_vault(v.encode().unwrap(), Cost::Standard, &factors(&usb), None).unwrap();
    fs::write(s.file("mock.vault"), bytes).unwrap();
    let state = session(b, &usb);
    state.unlock(None).unwrap();
    thread::scope(|scope| {
        struct Stop<'a>(&'a Session);
        impl Drop for Stop<'_> {
            fn drop(&mut self) {
                self.0.revoke(Reason::Stop)
            }
        }
        let _stop = Stop(&state);
        scope.spawn(|| state.ssh());
        let words = ["run", "--manifest", &path, "--target", "demo", "--wait"];
        assert!(matches!(
            state.job(Request::parse(&words).unwrap()),
            Ok(Some(44))
        ));
        let path = state.socket().unwrap();
        let until = Instant::now() + Duration::from_secs(2);
        let mut pipe = loop {
            if let Ok(f) = connect(&path) {
                break f;
            }
            assert!(Instant::now() < until);
            thread::sleep(Duration::from_millis(10))
        };
        let ids = call(&mut pipe, &[11]);
        assert!(ids[..9] == [12, 0, 0, 0, 1, 0, 0, 0, 51]);
        let blob = &ids[9..60];
        assert!(blob[19..] == verifying.as_bytes()[..]);
        let data = b"synthetic challenge";
        let mut request = vec![13];
        field(&mut request, blob);
        field(&mut request, data);
        request.extend_from_slice(&[0; 4]);
        let reply = call(&mut pipe, &request);
        assert!(reply[0] == 14 && reply.len() == 88);
        verifying
            .verify_strict(data, &Signature::from_slice(&reply[24..]).unwrap())
            .unwrap();
        request[6] ^= 1;
        assert!(call(&mut pipe, &request) == [5]);
        request[6] ^= 1;
        request.push(1);
        assert!(call(&mut pipe, &request) == [5]);
        request.pop();
        assert!(call(&mut pipe, &[17]) == [5]);
        assert_eq!(state.control(Request::Lock), OK);
        assert!(state.socket().is_none() && connect(&path).is_err());
        let mut frame = vec![];
        field(&mut frame, &request);
        assert!(pipe.write_all(&frame).is_err() || pipe.read_exact(&mut [0]).is_err());
        for (msg, code) in [
            (WM_DEVICECHANGE, DBT_DEVICEREMOVECOMPLETE),
            (WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK),
            (WM_POWERBROADCAST, PBT_APMSUSPEND),
            (WM_DEVICECHANGE, DBT_DEVICEQUERYREMOVE),
        ] {
            state.unlock(None).unwrap();
            assert!(matches!(
                state.job(Request::parse(&words).unwrap()),
                Ok(Some(44))
            ));
            let socket = state.socket().unwrap();
            event(&state, msg, code);
            assert!(state.socket().is_none() && connect(&socket).is_err());
        }
    });
}

#[test]
fn legacy_upgrade_persists_rollback_alarm_and_rejects_auto_unlock() {
    let s = Sandbox::new();
    let (b, usb) = prepare(&s);
    let legacy = b.encode().unwrap();
    assert!(legacy.starts_with(b"UVBIND01"));
    binding::publish(&s.0, &legacy).unwrap();
    let db = s.file("mock.vault");
    let old = fs::read(&db).unwrap();
    let open = || {
        let bytes = fs::read(s.file("binding.dat")).unwrap();
        let c = binding::Catalog::decode(&bytes, Some(s.0.clone())).unwrap();
        Session::new(c, Box::new(usb.clone()), 0, || true)
    };
    let state = open();
    state.unlock(None).unwrap();
    assert!(
        fs::read(s.file("binding.dat"))
            .unwrap()
            .starts_with(b"UVBIND02")
    );
    let v = Vault {
        id: [2; 16],
        generation: 9,
        entries: vec![],
    };
    let next =
        crypto::seal_vault(v.encode().unwrap(), Cost::Standard, &factors(&usb), None).unwrap();
    fs::write(&db, next).unwrap();
    state.unlock(None).unwrap();
    drop(state);
    fs::write(&db, old).unwrap();
    let state = open();
    usb.present.store(false, Ordering::SeqCst);
    state.poll();
    usb.present.store(true, Ordering::SeqCst);
    state.poll();
    assert!(state.status().1 == Reason::Rollback);
    assert!(state.unlock(None) == Err(binding::ROLLBACK));
    assert!(state.job(Request::Clip("blue", "demo")).is_err());
}

#[test]
fn gui_reply_and_unseal_roundtrip() {
    let encoded = ipc::encode_gui_reply(r"D:\Private\vault.key", b"synthetic-test-only").unwrap();
    assert_eq!(encoded[0], 1);
    let path_len = u16::from_le_bytes([encoded[1], encoded[2]]) as usize;
    assert_eq!(&encoded[3..3 + path_len], br"D:\Private\vault.key");
    let phrase_off = 3 + path_len;
    let phrase_len = u16::from_le_bytes([encoded[phrase_off], encoded[phrase_off + 1]]) as usize;
    assert_eq!(
        &encoded[phrase_off + 2..phrase_off + 2 + phrase_len],
        b"synthetic-test-only"
    );
    assert!(ipc::encode_gui_reply("", b"abc").is_err());
    assert!(ipc::encode_gui_reply(r"D:\a.key", b"").is_err());
    assert!(ipc::encode_gui_reply(r"D:\a.key", &vec![b'x'; 4096]).is_err());

    let s = Sandbox::new();
    let (b, usb) = prepare(&s);
    let (unsealed, _, generation) = b.unseal_gui(usb.raw.clone()).unwrap();
    assert_eq!(unsealed.as_slice(), b"synthetic-test-only");
    assert_eq!(generation, 1);
    let wrong = crypto::new_keyfile().unwrap();
    assert!(b.unseal_gui(wrong).is_err());
}

#[test]
fn quick_prefix_sort_and_username_copy() {
    let make = |id, title, group, username| {
        crate::quick::Row::new(
            id,
            &Snapshot {
                title,
                group,
                username,
                ..Default::default()
            },
        )
    };
    let rows = vec![
        make(0, "My Bank", "finance", "acct"),
        make(1, "Mail", "git-ops", "dev"),
        make(2, "GitHub", "work", "octocat"),
        make(3, "Portal", "core", "g_i_t_user"),
    ];
    // Query "git": prefix match (2) > title contains > group/user contains (1) > fuzzy (3).
    assert_eq!(crate::quick::rank_positions(rows, "git"), vec![2, 1, 3]);

    let s = Sandbox::new();
    let (b, usb) = prepare(&s);
    let mut vault = Vault {
        id: [2; 16],
        generation: 2,
        entries: vec![],
    };
    let clear = value();
    vault
        .add(Snapshot {
            group: "blue",
            title: "has-user",
            username: "synthetic-user",
            password: &clear,
            ..Default::default()
        })
        .unwrap();
    vault
        .add(Snapshot {
            group: "blue",
            title: "empty-user",
            username: "",
            password: &clear,
            ..Default::default()
        })
        .unwrap();
    let bytes = crypto::seal_vault(
        vault.encode().unwrap(),
        Cost::Standard,
        &factors(&usb),
        None,
    )
    .unwrap();
    fs::write(s.file("mock.vault"), bytes).unwrap();
    assert_eq!(
        crate::session::quick_value(
            &Snapshot {
                username: "synthetic-user",
                password: &clear,
                ..Default::default()
            },
            2,
        ),
        Ok("synthetic-user")
    );
    assert!(
        crate::session::quick_value(
            &Snapshot {
                username: "",
                password: &clear,
                ..Default::default()
            },
            2,
        )
        .is_err()
    );
    assert!(
        crate::session::quick_value(
            &Snapshot {
                username: "synthetic-user",
                password: &clear,
                ..Default::default()
            },
            9,
        )
        .is_err()
    );

    let state = session(b, &usb);
    state.unlock(None).unwrap();
    let epoch = state.status().0;
    assert!(state.quick_copy(epoch, 1, 2, || true).is_err());
    assert!(state.quick_copy(epoch, 0, 2, || false).is_err());
    // Clipboard::copy_if requires an owning console HWND; assert Ok when present.
    let has_console = unsafe { !windows_sys::Win32::System::Console::GetConsoleWindow().is_null() };
    let res = state.quick_copy(epoch, 0, 2, || true);
    if has_console {
        res.unwrap();
    }
    state.revoke(Reason::Manual);
    assert!(state.quick_copy(epoch, 0, 2, || true).is_err());
}

#[test]
fn gui_sync_refreshes_generation_and_rejects_locked_states() {
    let s = Sandbox::new();
    let (b, usb) = prepare(&s);
    let encoded = b.encode().unwrap();
    binding::publish(&s.0, &encoded).unwrap();
    let db = s.file("mock.vault");
    let v1_bytes = fs::read(&db).unwrap();
    let catalog =
        binding::Catalog::decode(&fs::read(s.file("binding.dat")).unwrap(), Some(s.0.clone()))
            .unwrap();
    let state = Session::new(catalog, Box::new(usb.clone()), 0, || true);

    // Startup state must reject gui_sync.
    assert!(state.gui_sync().is_err());

    state.unlock(None).unwrap();
    let e1 = state.status().0;

    // Upgrade vault generation to 2; check_stamp moves state to Failed.
    let v2 = Vault {
        id: [2; 16],
        generation: 2,
        entries: vec![],
    };
    let v2_bytes =
        crypto::seal_vault(v2.encode().unwrap(), Cost::Standard, &factors(&usb), None).unwrap();
    fs::write(&db, &v2_bytes).unwrap();
    state.check_stamp();
    assert!(state.status().1 == Reason::Failed);

    // gui_sync recovers Ready and bumps epoch.
    state.gui_sync().unwrap();
    let e2 = state.status().0;
    assert!(e2 != e1 && state.status().1 == Reason::Ready);
    assert!(!state.current(e1) && state.current(e2));

    // Manual lock must reject gui_sync.
    state.gui_lock(false);
    assert!(state.status().1 == Reason::Manual);
    assert!(state.gui_sync().is_err());
    assert!(state.status().1 == Reason::Manual);

    // Re-unlock on generation 2, then upgrade to generation 3 while Ready.
    state.unlock(None).unwrap();
    let e3 = state.status().0;
    let v3 = Vault {
        id: [2; 16],
        generation: 3,
        entries: vec![],
    };
    let v3_bytes =
        crypto::seal_vault(v3.encode().unwrap(), Cost::Standard, &factors(&usb), None).unwrap();
    fs::write(&db, &v3_bytes).unwrap();
    state.gui_sync().unwrap();
    let e4 = state.status().0;
    assert!(e4 != e3 && state.status().1 == Reason::Ready);

    // Rollback to v1 triggers Rollback alarm and subsequent gui_sync stays rejected.
    fs::write(&db, &v1_bytes).unwrap();
    assert!(state.gui_sync() == Err(binding::ROLLBACK));
    assert!(state.status().1 == Reason::Rollback);
    fs::write(&db, &v3_bytes).unwrap();
    assert!(state.gui_sync().is_err());
    assert!(state.status().1 == Reason::Rollback);
}

#[test]
fn idle_timeout_revokes_permit_and_sets_reason() {
    assert_eq!(Reason::Idle as u8, 11);
    assert_eq!(
        crate::session::label(Reason::Idle as u8),
        "系统长时间无操作已自动锁定"
    );

    let s = Sandbox::new();
    let (b, usb) = prepare(&s);
    let mut state = session(b, &usb);
    state.set_idle_probe(|| 899_999);
    state.unlock(None).unwrap();
    state.poll();
    assert_eq!(state.control(Request::Status), [2, 3, Reason::Ready as u8]);

    state.set_idle_probe(|| 900_000);
    state.poll();
    let status = state.control(Request::Status);
    assert_eq!(status[0], 2);
    assert_eq!(status[1] & 2, 0);
    assert_eq!(status[2], Reason::Idle as u8);
    assert!(state.status().1 == Reason::Idle);
    assert!(state.status().2 == Reason::Idle);
}

#[test]
fn gui_control_status_and_lock_wire_format() {
    let s = Sandbox::new();
    let (b, usb) = prepare(&s);
    let state = session(b, &usb);
    let mut handler = |req| match req {
        ipc::GuiControlRequest::Lock => {
            state.gui_lock(false);
            ipc::GuiControlReply::Ok
        }
        ipc::GuiControlRequest::Eject => {
            state.gui_lock(true);
            ipc::GuiControlReply::Ok
        }
        ipc::GuiControlRequest::Status => {
            ipc::GuiControlReply::Status(state.control(Request::Status))
        }
    };

    let locked = ipc::dispatch_gui_control(b"gui-status-v1", &mut handler).unwrap();
    assert_eq!(locked.as_slice(), &[2, 0, Reason::Startup as u8]);

    state.unlock(None).unwrap();
    let ready = ipc::dispatch_gui_control(b"gui-status-v1", &mut handler).unwrap();
    assert_eq!(ready.as_slice(), &[2, 3, Reason::Ready as u8]);

    let lock_ack = ipc::dispatch_gui_control(b"gui-lock-v1", &mut handler).unwrap();
    assert_eq!(lock_ack.as_slice(), &[1]);
    let after_lock = ipc::dispatch_gui_control(b"gui-status-v1", &mut handler).unwrap();
    assert_eq!(after_lock.as_slice(), &[2, 1, Reason::Manual as u8]);

    state.unlock(None).unwrap();
    let eject_ack = ipc::dispatch_gui_control(b"gui-eject-v1", &mut handler).unwrap();
    assert_eq!(eject_ack.as_slice(), &[1]);
    let after_eject = ipc::dispatch_gui_control(b"gui-status-v1", &mut handler).unwrap();
    assert_eq!(after_eject.as_slice(), &[2, 1, Reason::Eject as u8]);

    assert!(ipc::dispatch_gui_control(b"gui-unlock-v1", &mut handler).is_err());
    assert!(ipc::dispatch_gui_control(b"gui-sync-v1", &mut handler).is_err());
}

#[test]
fn verify_pinned_hash_accepts_match_and_rejects_tamper() {
    let s = Sandbox::new();
    let path = s.file("synthetic-gui.bin");
    let mut data = b"abc".to_vec();
    fs::write(&path, &data).unwrap();
    let expected = [
        0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae, 0x22,
        0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61, 0xf2, 0x00,
        0x15, 0xad,
    ];
    ipc::verify_pinned_hash(&path, &expected).unwrap();

    data[1] ^= 0x01;
    fs::write(&path, &data).unwrap();
    assert!(ipc::verify_pinned_hash(&path, &expected).is_err());
}

#[test]
fn presence_consent_auto_unlocks_on_startup_and_skips_idle_lock() {
    let s = Sandbox::new();
    let (b, usb) = prepare(&s);
    let mut state = Session::new_with_consent(b, Box::new(usb.clone()), 0, || true, true);
    state.set_idle_probe(|| 9_999_999);
    state.poll();
    assert_eq!(state.control(Request::Status), [2, 3, Reason::Ready as u8]);
    state.poll();
    assert_eq!(state.control(Request::Status), [2, 3, Reason::Ready as u8]);
}

#[test]
fn presence_consent_revokes_on_screen_lock_and_rearms_on_unlock_but_not_manual_lock() {
    let s = Sandbox::new();
    let (b, usb) = prepare(&s);
    let state = Session::new_with_consent(b, Box::new(usb.clone()), 0, || true, true);
    state.poll();
    assert_eq!(state.control(Request::Status), [2, 3, Reason::Ready as u8]);

    event(&state, WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK);
    assert_eq!(state.status().1 as u8, Reason::Screen as u8);
    assert_eq!(state.control(Request::Status)[1] & 2, 0);

    event(&state, WM_WTSSESSION_CHANGE, WTS_SESSION_UNLOCK);
    state.poll();
    assert_eq!(state.control(Request::Status), [2, 3, Reason::Ready as u8]);

    state.gui_lock(false);
    assert_eq!(state.status().1 as u8, Reason::Manual as u8);
    state.resume_if_consent();
    state.poll();
    assert_eq!(state.status().1 as u8, Reason::Manual as u8);
    assert_eq!(state.control(Request::Status)[1] & 2, 0);
}

#[test]
fn harness_json_status_omits_token_and_proxy_tracks_epoch() {
    let s = Sandbox::new();
    let (b, usb) = prepare(&s);
    let state = Session::new_with_consent(b, Box::new(usb.clone()), 0, || true, true);
    state.poll();
    let ep = state.ready_epoch().unwrap();

    let hs = crate::harness::HarnessState::default();
    let sample_token = "uvpx-ephemeral-0123456789abcdef";
    let ready_line = format!(
        "{{\"event\":\"ready\",\"addr\":\"127.0.0.1:43210\",\"token\":\"{sample_token}\",\"routes\":[\"openai-chat\"]}}"
    );
    let info = crate::harness::parse_ready_line(&ready_line).unwrap();
    hs.set_ready(ep, info);

    let status = hs.status_json(&state);
    assert!(status.contains("\"proxy_ready\":true"));
    assert!(status.contains("\"proxy_addr\":\"127.0.0.1:43210\""));
    assert!(!status.contains(sample_token));

    let proxy = hs.proxy_json(&state);
    assert!(proxy.contains("\"ready\":true"));
    assert!(proxy.contains(sample_token));

    state.gui_lock(false);
    let locked_proxy = hs.proxy_json(&state);
    assert!(locked_proxy.contains("\"ready\":false"));
    assert!(!locked_proxy.contains(sample_token));
}

#[test]
fn hard_locked_blocks_screen_lock_unlock_bypass() {
    let s = Sandbox::new();
    let (b, usb) = prepare(&s);
    let state = Session::new_with_consent(b, Box::new(usb.clone()), 0, || true, true);
    state.poll();
    assert_eq!(state.control(Request::Status), [2, 3, Reason::Ready as u8]);

    // Manual lock followed by screen lock/unlock and suspend/resume must stay Manual.
    state.gui_lock(false);
    assert_eq!(state.status().1 as u8, Reason::Manual as u8);
    assert_eq!(state.status().2 as u8, Reason::Manual as u8);
    event(&state, WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK);
    assert_eq!(state.status().1 as u8, Reason::Manual as u8);
    assert_eq!(state.status().2 as u8, Reason::Manual as u8);
    event(&state, WM_WTSSESSION_CHANGE, WTS_SESSION_UNLOCK);
    state.poll();
    assert_eq!(state.status().1 as u8, Reason::Manual as u8);
    assert_eq!(state.control(Request::Status)[1] & 2, 0);

    event(&state, WM_POWERBROADCAST, PBT_APMSUSPEND);
    assert_eq!(state.status().1 as u8, Reason::Manual as u8);
    event(&state, WM_POWERBROADCAST, PBT_APMRESUMESUSPEND);
    state.poll();
    assert_eq!(state.status().1 as u8, Reason::Manual as u8);

    // Explicit unlock resets hard_locked and grants Ready.
    state.unlock(None).unwrap();
    assert_eq!(state.control(Request::Status), [2, 3, Reason::Ready as u8]);

    // Eject also holds hard_locked against Screen/Suspend.
    state.gui_lock(true);
    assert_eq!(state.status().1 as u8, Reason::Eject as u8);
    event(&state, WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK);
    event(&state, WM_WTSSESSION_CHANGE, WTS_SESSION_UNLOCK);
    state.poll();
    assert_eq!(state.status().1 as u8, Reason::Eject as u8);
    assert_eq!(state.control(Request::Status)[1] & 2, 0);
    // Cancel pending eject; hard_locked still blocks automatic unlock until explicit unlock.
    event(&state, WM_DEVICECHANGE, DBT_DEVICEARRIVAL);
    state.poll();
    assert_eq!(state.status().1 as u8, Reason::Eject as u8);
    assert_eq!(state.control(Request::Status)[1] & 2, 0);

    // PBT_APMRESUMEAUTOMATIC must not re-arm after Suspend.
    state.unlock(None).unwrap();
    event(&state, WM_POWERBROADCAST, PBT_APMSUSPEND);
    assert_eq!(state.status().1 as u8, Reason::Suspend as u8);
    event(&state, WM_POWERBROADCAST, PBT_APMRESUMEAUTOMATIC);
    state.poll();
    assert_eq!(state.status().1 as u8, Reason::Suspend as u8);
    event(&state, WM_POWERBROADCAST, PBT_APMRESUMESUSPEND);
    state.poll();
    assert_eq!(state.control(Request::Status), [2, 3, Reason::Ready as u8]);
}

#[test]
fn parse_ready_line_enforces_loopback_routes_and_json_structure() {
    let ok = "{\"event\":\"ready\",\"addr\":\"127.0.0.1:43210\",\"token\":\"tok-1\",\"routes\":[\"openai-chat\",\"claude_v2\"]}";
    let info = crate::harness::parse_ready_line(ok).unwrap();
    assert_eq!(info.addr, "127.0.0.1:43210");
    assert_eq!(info.routes, vec!["openai-chat", "claude_v2"]);

    // Non-loopback or zero port addresses must be rejected.
    for bad_addr in [
        "0.0.0.0:8080",
        "192.168.1.10:8080",
        "127.0.0.1:0",
        "localhost:8080",
        "[::1]:8080",
        "127.0.0.1",
    ] {
        let line = format!(
            "{{\"event\":\"ready\",\"addr\":\"{bad_addr}\",\"token\":\"t\",\"routes\":[\"ok\"]}}"
        );
        assert!(
            crate::harness::parse_ready_line(&line).is_none(),
            "addr should be rejected: {bad_addr}"
        );
    }

    // Invalid route names must be rejected.
    let too_long = "a".repeat(49);
    for bad_route in ["", "a/b", "a b", "a.b", "a$b", too_long.as_str()] {
        let line = format!(
            "{{\"event\":\"ready\",\"addr\":\"127.0.0.1:1234\",\"token\":\"t\",\"routes\":[\"{bad_route}\"]}}"
        );
        assert!(
            crate::harness::parse_ready_line(&line).is_none(),
            "route should be rejected: {bad_route}"
        );
    }

    // Spoofed key inside string or nested object must not fool top-level parser.
    let spoofed = "{\"msg\":\"{\\\"event\\\":\\\"ready\\\",\\\"addr\\\":\\\"127.0.0.1:1234\\\",\\\"token\\\":\\\"x\\\",\\\"routes\\\":[]}\",\"nested\":{\"event\":\"ready\"},\"event\":\"log\"}";
    assert!(crate::harness::parse_ready_line(spoofed).is_none());
    assert_eq!(
        crate::harness::json_str(spoofed, "event").as_deref(),
        Some("log")
    );
    assert_eq!(
        crate::harness::json_bool(
            "{\"nested\":{\"proxy_ready\":true},\"proxy_ready\":false}",
            "proxy_ready"
        ),
        Some(false)
    );
    assert_eq!(
        crate::harness::json_u64("{\"reason_code\":1}", "reason_code"),
        Some(1)
    );
    assert!(crate::harness::json_is_null(
        "{\"proxy_error\":null}",
        "proxy_error"
    ));
    assert!(!crate::harness::json_is_null(
        "{\"proxy_error\":\"boom\"}",
        "proxy_error"
    ));
}

#[test]
fn open_regular_rejects_hardlink_tracks_change_time_and_parses_sha256_strictly() {
    let s = Sandbox::new();
    let orig = s.file("orig.bin");
    let link = s.file("link.bin");
    fs::write(&orig, b"hello").unwrap();

    let (f1, st1) = ipc::open_regular_no_write_share(&orig).unwrap();
    drop(f1);

    // Ensure NTFS ChangeTime clock advances past the write tick before link mutation.
    thread::sleep(Duration::from_millis(25));
    // Creating a hard link makes nNumberOfLinks == 2 and must be rejected.
    fs::hard_link(&orig, &link).unwrap();
    assert!(ipc::open_regular_no_write_share(&orig).is_err());
    assert!(ipc::open_regular_no_write_share(&link).is_err());
    fs::remove_file(&link).unwrap();

    // After removing the link, reopening succeeds and ChangeTime reflects metadata mutation.
    let (f2, st2) = ipc::open_regular_no_write_share(&orig).unwrap();
    drop(f2);
    assert_ne!(st1, st2);
    let (f3, st3) = ipc::open_regular_no_write_share(&orig).unwrap();
    drop(f3);
    assert_eq!(st2, st3);

    let hex = b"ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    assert!(ipc::parse_hex_sha256(hex).is_ok());
    assert!(ipc::parse_hex_sha256(&[hex.as_slice(), b"  proxy.exe\r\n"].concat()).is_ok());
    assert!(ipc::parse_hex_sha256(&[hex.as_slice(), b"   \n"].concat()).is_ok());
    assert!(ipc::parse_hex_sha256(&[hex.as_slice(), b"trailing-junk"].concat()).is_err());
    assert!(ipc::parse_hex_sha256(&[hex.as_slice(), b"  bad\x01name"].concat()).is_err());

    // Fail-closed: missing pin file must return None instead of TOFU fallback.
    let missing_pin = s.0.join("missing.sha256");
    assert!(ipc::load_pinned_hash(&missing_pin, &orig).is_none());
}

#[test]
fn quick_substring_beats_scattered_subsequence() {
    let make = |id, title, group, username| {
        crate::quick::Row::new(
            id,
            &Snapshot {
                title,
                group,
                username,
                ..Default::default()
            },
        )
    };
    let rows = vec![
        make(0, "a_b_c_portal", "misc", "none"),
        make(1, "other", "misc", "xx_abc_yy"),
        make(2, "z_abc_title", "misc", "none"),
        make(3, "abc-first", "misc", "none"),
    ];
    // title prefix (3) > title substring (2) > user/group substring (1) > scattered subsequence (0).
    assert_eq!(crate::quick::rank_positions(rows, "abc"), vec![3, 2, 1, 0]);
}

#[test]
fn status_snapshot_is_atomic_across_transitions() {
    let s = Sandbox::new();
    let (b, usb) = prepare(&s);
    let state = session(b, &usb);

    let (present, granted, reason, ready_epoch) = state.status_snapshot();
    assert!(!present && !granted && reason == Reason::Startup as u8 && ready_epoch.is_none());

    state.unlock(None).unwrap();
    let (present, granted, reason, ready_epoch) = state.status_snapshot();
    assert!(present && granted && reason == Reason::Ready as u8 && ready_epoch.is_some());
    assert_eq!(ready_epoch, state.ready_epoch());

    state.gui_lock(false);
    let (present, granted, reason, ready_epoch) = state.status_snapshot();
    assert!(present && !granted && reason == Reason::Manual as u8 && ready_epoch.is_none());

    state.revoke(Reason::Removed);
    let (present, granted, reason, ready_epoch) = state.status_snapshot();
    assert!(!present && !granted && reason == Reason::Removed as u8 && ready_epoch.is_none());
}

#[test]
fn ingest_packet_roundtrip_and_rejects_malformed() {
    let input = crate::session::IngestInput {
        group: "中转站".into(),
        title: "demo-node".into(),
        username: "admin".into(),
        url: "https://example.invalid".into(),
        notes: "synthetic note".into(),
        tags: vec!["api".into(), "demo".into()],
        secret: zeroize::Zeroizing::new("synthetic-token-value-123".into()),
    };
    let packet = crate::harness::encode_ingest_packet(&input).unwrap();
    let decoded = crate::harness::decode_ingest_packet(&packet).unwrap();
    assert_eq!(decoded.group, "中转站");
    assert_eq!(decoded.title, "demo-node");
    assert_eq!(decoded.username, "admin");
    assert_eq!(decoded.url, "https://example.invalid");
    assert_eq!(decoded.notes, "synthetic note");
    assert_eq!(decoded.tags, vec!["api", "demo"]);
    assert_eq!(decoded.secret.as_str(), "synthetic-token-value-123");

    let mut truncated = packet.to_vec();
    truncated.pop();
    assert!(crate::harness::decode_ingest_packet(&truncated).is_err());

    let mut trailing = packet.to_vec();
    trailing.push(0);
    assert!(crate::harness::decode_ingest_packet(&trailing).is_err());

    assert!(crate::harness::decode_ingest_packet(b"bad-prefix").is_err());
}

#[test]
fn ingest_validation_blocks_ssh_prefix_and_bad_uvref_chars() {
    let base = || crate::session::IngestInput {
        group: "demo".into(),
        title: "item".into(),
        username: String::new(),
        url: String::new(),
        notes: String::new(),
        tags: vec![],
        secret: zeroize::Zeroizing::new("synthetic-value".into()),
    };
    assert!(crate::session::validate_ingest(&base()).is_ok());

    for bad_secret in ["", "ed25519:001122", "  ED25519:deadbeef", "a\0b"] {
        let mut x = base();
        x.secret = zeroize::Zeroizing::new(bad_secret.into());
        assert!(crate::session::validate_ingest(&x).is_err());
    }
    for bad_part in ["", "a/b", "a\\b", "a?b", "a#b", "a{b", "a}b", "a\nb"] {
        let mut x = base();
        x.group = bad_part.into();
        assert!(crate::session::validate_ingest(&x).is_err());
        let mut y = base();
        y.title = bad_part.into();
        assert!(crate::session::validate_ingest(&y).is_err());
    }
    let mut dup_tags = base();
    dup_tags.tags = vec!["b".into(), "a".into()];
    assert!(crate::session::validate_ingest(&dup_tags).is_err());
}

#[test]
fn ingest_appends_entry_blocks_duplicates_and_keeps_session_ready() {
    let exe = env::current_exe().unwrap();
    if exe.file_name().unwrap() != "ingest-test.exe" {
        let s = Sandbox::new();
        let app = s.0.join("app");
        fs::create_dir(&app).unwrap();
        let bin = app.join("ingest-test.exe");
        fs::copy(&exe, &bin).unwrap();
        let status = std::process::Command::new(&bin)
            .current_dir(&app)
            .args([
                "--exact",
                "tests::ingest_appends_entry_blocks_duplicates_and_keeps_session_ready",
                "--nocapture",
            ])
            .status()
            .unwrap();
        assert!(status.success());
        return;
    }

    let home = binding::home().unwrap();
    let data_dir = home.join("data");
    fs::create_dir_all(&data_dir).unwrap();
    let raw = crypto::new_keyfile().unwrap();
    let id = Id {
        device: [7; 32],
        volume: 99,
        fingerprint: protection::fingerprint(&raw[..]).unwrap(),
        path: "mock.key".into(),
    };
    let usb = Arc::new(Synthetic {
        id: id.clone(),
        raw,
        present: AtomicBool::new(true),
        block: AtomicBool::new(false),
        barrier: Barrier::new(2),
    });
    let vault = Vault {
        id: [9; 16],
        generation: 1,
        entries: vec![],
    };
    let bytes = crypto::seal_vault(
        vault.encode().unwrap(),
        Cost::Standard,
        &factors(&usb),
        None,
    )
    .unwrap();
    let vault_file = data_dir.join("main.vault");
    fs::write(&vault_file, &bytes).unwrap();
    let pair = Pair {
        vault: vault_file.to_str().unwrap().to_owned(),
        file: r"Z:\mock.key".into(),
        policy: Policy {
            groups: vec!["relay".into()],
            images: vec![],
        },
    };
    let b = Binding::create(pair, id, usb.raw.clone(), || Ok(phrase())).unwrap();
    let state = session(b, &usb);

    let make_input = |group: &str, title: &str, secret: &str| crate::session::IngestInput {
        group: group.into(),
        title: title.into(),
        username: "bot".into(),
        url: "https://relay.example.invalid".into(),
        notes: "blind".into(),
        tags: vec!["auto".into()],
        secret: zeroize::Zeroizing::new(secret.into()),
    };

    // Locked session must reject ingest.
    assert!(
        state
            .ingest(make_input("relay", "node-1", "syn-one"))
            .is_err()
    );

    state.unlock(None).unwrap();
    // Policy-disallowed group must be rejected.
    assert!(
        state
            .ingest(make_input("other", "node-1", "syn-one"))
            .is_err()
    );

    // First ingest succeeds and advances generation while keeping session Ready.
    let (uvref, gen_after) = state
        .ingest(make_input("relay", "node-1", "syn-secret-alpha"))
        .unwrap();
    assert_eq!(uvref, "uvref://relay/node-1");
    assert_eq!(gen_after, 2);
    assert_eq!(state.control(Request::Status), [2, 3, Reason::Ready as u8]);

    // Duplicate (group, title) must be rejected without overwriting.
    assert!(
        state
            .ingest(make_input("relay", "node-1", "syn-secret-beta"))
            .is_err()
    );

    // Handle_ingest JSON must never echo the secret value.
    let pkt =
        crate::harness::encode_ingest_packet(&make_input("relay", "node-2", "syn-never-echo"))
            .unwrap();
    let reply = crate::harness::handle_ingest(&state, &pkt);
    let reply_str = std::str::from_utf8(&reply).unwrap();
    assert!(reply_str.contains("\"ok\":true"));
    assert!(reply_str.contains("\"uvref\":\"uvref://relay/node-2\""));
    assert!(reply_str.contains("\"generation\":3"));
    assert!(!reply_str.contains("syn-never-echo"));

    // Verify both entries exist with original untouched value.
    let store = usbvault_platform::storage::Store::portable().unwrap();
    let (_, plain) = store.read(&factors(&usb)).unwrap();
    let parsed = Vault::parse(&plain).unwrap();
    assert_eq!(parsed.generation, 3);
    assert_eq!(parsed.entries.len(), 2);
    assert_eq!(
        parsed
            .entries
            .iter()
            .find(|e| e.current.title == "node-1")
            .unwrap()
            .current
            .password,
        "syn-secret-alpha"
    );
    assert_eq!(
        parsed
            .entries
            .iter()
            .find(|e| e.current.title == "node-2")
            .unwrap()
            .current
            .password,
        "syn-never-echo"
    );
}
