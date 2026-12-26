use super::*;
use crypto::{BLOCK, Secret};
use std::fs as disk;
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let p = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .join(format!("uv-files-{}", token().unwrap()));
        disk::create_dir(&p).unwrap();
        disk::create_dir(p.join("app")).unwrap();
        Self(p)
    }
    fn app(&self) -> Files {
        Files::open(self.0.join("app")).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        if self
            .0
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("uv-files-")
        {
            disk::remove_dir_all(&self.0).unwrap()
        }
    }
}
fn factors() -> Factors {
    Factors::new(Secret::new(b"test-only-files".to_vec()), None).unwrap()
}
fn quiet(_: Stage, _: u64, _: u64) -> Result<()> {
    Ok(())
}
#[test]
fn folder_roundtrip_and_rollback() {
    let fx = Fixture::new();
    let app = fx.app();
    let src = fx.0.join("目录");
    disk::create_dir(&src).unwrap();
    disk::create_dir(src.join("空")).unwrap();
    disk::write(src.join("a"), []).unwrap();
    // Synthetic source, no credentials. A sparse zero-filled body spans three frames.
    let data = src.join("中文");
    File::create(&data).unwrap().set_len(BLOCK * 2 + 1).unwrap();
    let f = factors();
    let name = app
        .encrypt(&src, &f, Cost::Standard, None, &mut quiet)
        .unwrap();
    assert!(name.ends_with(".uvenc"));
    let path = app.base.join("encrypted").join(name);
    let mut archive = app.archive(&path).unwrap();
    #[cfg(windows)]
    {
        // An archive kept open for both passes denies writes and delete sharing.
        let blocked = disk::OpenOptions::new().write(true).open(&path);
        assert!(blocked.is_err());
        assert!(disk::rename(&path, app.base.join("moved.uvenc")).is_err());
        archive.check().unwrap();
    }
    let out = app.base.join("out");
    for phase in [Stage::Extract, Stage::Sync] {
        let failed = app.extract(&mut archive, &f, "cancel", &mut |s, n, _| {
            if s == phase && (s == Stage::Sync || n > BLOCK) {
                return Err(Error::Cancelled);
            }
            Ok(())
        });
        assert!(matches!(failed, Err(Error::Cancelled)), "{failed:?}");
        assert!(!out.exists());
    }
    let other = factors();
    let wrong = Factors::new(Secret::new(b"test-only-bad".to_vec()), None).unwrap();
    assert!(
        app.extract(&mut archive, &wrong, "wrong", &mut quiet)
            .is_err()
    );
    assert!(!out.exists());
    app.extract(&mut archive, &other, "new", &mut quiet)
        .unwrap();
    let recovered = out.join("new/目录");
    assert!(recovered.join("空").is_dir());
    assert_eq!(recovered.join("a").metadata().unwrap().len(), 0);
    assert!(disk::read(recovered.join("中文")).unwrap() == disk::read(data).unwrap());
    assert!(app.extract(&mut archive, &f, "new", &mut quiet).is_err());
    assert!(app.extract(&mut archive, &f, "..", &mut quiet).is_err());
    drop(archive);
    let mut damaged = disk::read(&path).unwrap();
    *damaged.last_mut().unwrap() ^= 1;
    disk::write(&path, damaged).unwrap();
    assert!(
        app.extract(&mut app.archive(&path).unwrap(), &f, "bad", &mut quiet)
            .is_err()
    );
    assert!(!out.join("bad").exists());
    assert!(recovered.join("中文").is_file());
}
#[test]
fn input_boundary_keyfile_and_change() {
    let fx = Fixture::new();
    let app = fx.app();
    let keys = fx.0.join("keys");
    disk::create_dir(&keys).unwrap();
    let keyname = Files::open(keys.clone()).unwrap().create_keyfile().unwrap();
    let key = app.key_source(&keys.join(keyname)).unwrap();
    let f = Factors::new(
        Secret::new(b"test-only-keyfile".to_vec()),
        Some(key.read().unwrap()),
    )
    .unwrap();
    assert!(key.same_volume);
    for path in [&fx.0, &keys, &app.base] {
        assert!(
            app.encrypt(path, &f, Cost::Standard, Some(&key), &mut quiet)
                .is_err()
        )
    }
    let src = fx.0.join("source");
    disk::create_dir(&src).unwrap();
    let a = src.join("a");
    disk::write(&a, []).unwrap();
    disk::hard_link(&a, src.join("b")).unwrap();
    assert!(
        app.encrypt(&src, &f, Cost::Standard, Some(&key), &mut quiet)
            .is_err()
    );
    disk::remove_file(src.join("b")).unwrap();
    let fail = app.encrypt(&src, &f, Cost::Standard, Some(&key), &mut |s, _, _| {
        if s == Stage::Encrypt {
            disk::write(src.join("extra"), [])?
        }
        Ok(())
    });
    assert!(fail.is_err());
    assert_eq!(
        disk::read_dir(app.base.join("encrypted")).unwrap().count(),
        0
    );
    let name = app
        .encrypt(&a, &f, Cost::Standard, Some(&key), &mut quiet)
        .unwrap();
    let mut archive = app.archive(&Path::new("encrypted").join(name)).unwrap();
    app.extract(&mut archive, &f, "empty", &mut quiet).unwrap();
    assert!(app.base.join("out/empty/a").is_file());
}
#[test]
fn space_check_accounts_for_rounding() {
    let s = fs::Space {
        unit: 4096,
        available: 8,
        fat: true,
        limit: 255,
        short_names: true,
        #[cfg(windows)]
        acls: false,
    };
    assert!(s.check([4097, 4097]).is_ok());
    assert_eq!(
        s.check([4097, 4097, 0]).unwrap_err().kind(),
        io::ErrorKind::StorageFull
    );
    assert_eq!(
        s.check([1 << 32]).unwrap_err().kind(),
        io::ErrorKind::FileTooLarge
    );
}
