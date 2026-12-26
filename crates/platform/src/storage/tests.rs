use super::*;

struct Fixture {
    store: Store,
    base: TestRoot,
    factors: Factors,
}
impl Fixture {
    fn new() -> Self {
        let base = std::env::current_exe()
            .unwrap()
            .parent()
            .unwrap()
            .join(format!("usbvault-test-{}", token().unwrap()));
        fs::create_dir(&base).unwrap();
        let store = Store::at(&base).unwrap();
        let factors = Factors::new(Secret::new(b"test-only-storage".to_vec()), None).unwrap();
        Self {
            base: TestRoot(base),
            store,
            factors,
        }
    }
}
struct TestRoot(PathBuf);
impl std::ops::Deref for TestRoot {
    type Target = Path;
    fn deref(&self) -> &Path {
        &self.0
    }
}
impl Drop for TestRoot {
    fn drop(&mut self) {
        if self
            .0
            .file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with("usbvault-test-")
        {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
}
#[test]
fn interruptions_preserve_a_verified_generation() {
    let fixture = Fixture::new();
    let store = &fixture.store;
    let f = &fixture.factors;
    store.create(f, Cost::Standard).unwrap();
    assert!(matches!(
        store.create(f, Cost::Standard),
        Err(Error::Conflict)
    ));
    for phase in [
        Phase::PartialWrite,
        Phase::BeforeSync,
        Phase::BackupSync,
        Phase::Prepared,
        Phase::BackedUp,
        Phase::BeforePublish,
        Phase::Replaced,
        Phase::PublishedSync,
        Phase::DirectorySync,
        Phase::Verified,
    ] {
        let store = Store::at(&fixture.base).unwrap();
        let (prev, plain) = store.read(f).unwrap();
        let fail = store.transaction(Some(&prev), plain, f, None, Cost::Standard, |step| {
            if step == phase {
                Err(Error::Conflict)
            } else {
                Ok(())
            }
        });
        let after = matches!(
            phase,
            Phase::Replaced | Phase::PublishedSync | Phase::DirectorySync | Phase::Verified
        );
        if after {
            assert!(matches!(fail, Err(Error::Unconfirmed)));
            assert!(matches!(store.lock(), Err(Error::Unconfirmed)))
        } else {
            assert!(matches!(fail, Err(Error::Conflict)))
        }
        let other = Store::at(&fixture.base).unwrap();
        let (current, _) = other.read(f).unwrap();
        assert_eq!(current.generation(), prev.generation() + u64::from(after));
        for item in fs::read_dir(&store.root).unwrap() {
            let path = item.unwrap().path();
            if path.extension().is_some_and(|ext| ext == "tmp")
                && path.metadata().unwrap().len() >= 128
            {
                assert!(decode(&fs::read(&path).unwrap(), f).is_ok());
            }
        }
    }
}
#[test]
fn lock_conflict_and_rolling_backups() {
    let fixture = Fixture::new();
    let store = &fixture.store;
    let f = &fixture.factors;
    let lock = store.lock().unwrap();
    assert!(matches!(store.lock(), Err(Error::Conflict)));
    drop(lock);
    store.create(f, Cost::Standard).unwrap();
    let (stale, stale_plain) = store.read(f).unwrap();
    for generation in 2..=7 {
        let (prev, plain) = store.read(f).unwrap();
        let saved = store.save(&prev, plain, f).unwrap();
        assert_eq!(saved.revision.generation(), generation);
        assert!(!saved.rotation_warning);
    }
    assert!(matches!(
        store.save(&stale, stale_plain, f),
        Err(Error::Conflict)
    ));
    let mut found = Vec::new();
    for item in fs::read_dir(store.root.join("backups")).unwrap() {
        let blob = fs::read(item.unwrap().path()).unwrap();
        found.push(decode(&blob, f).unwrap().0.generation());
    }
    found.sort();
    assert_eq!(found, vec![2, 3, 4, 5, 6]);
}
#[test]
fn rekey_rejects_an_edited_snapshot_and_cancelled_commit() {
    use usbvault_core::vault::{Snapshot, Vault};
    let fx = Fixture::new();
    let store = &fx.store;
    let old = &fx.factors;
    let new = Factors::new(
        Secret::new([b"test-".as_slice(), b"changed"].concat()),
        None,
    )
    .unwrap();
    assert!(new.is_password_change_from(old));
    assert!(!old.is_password_change_from(old));
    store.create(old, Cost::Standard).unwrap();
    let (revision, original) = store.read(old).unwrap();
    let mut edited = Vault::parse(&original).unwrap();
    edited
        .add(Snapshot {
            title: "synthetic",
            ..Default::default()
        })
        .unwrap();
    let altered = edited.encode().unwrap();
    assert!(matches!(
        store.rekey_checked(&revision, altered, old, &new, || true),
        Err(Error::Conflict)
    ));
    let mut first = true;
    assert!(matches!(
        store.rekey_checked(&revision, original.clone(), old, &new, || {
            std::mem::take(&mut first)
        }),
        Err(Error::Conflict)
    ));
    let (current, data) = store.read(old).unwrap();
    assert!(revision == current && data == original);
    assert!(store.read(&new).is_err());
}

#[test]
fn liveness_failure_stops_writes_or_defers_rotation() {
    let fx = Fixture::new();
    let s = &fx.store;
    let f = &fx.factors;
    s.create(f, Cost::Standard).unwrap();
    let (rev, p) = s.read(f).unwrap();
    assert!(s.save_checked(&rev, p, f, || false).is_err());
    let (same, p) = s.read(f).unwrap();
    assert!(rev == same);
    let saved = s
        .transaction(Some(&rev), p, f, None, rev.cost(), |phase| {
            if phase == Phase::Rotating {
                return Err(Error::Conflict);
            }
            Ok(())
        })
        .unwrap();
    assert!(saved.rotation_warning);
    assert!(s.read(f).unwrap().0 == saved.revision);
    assert_eq!(fs::read_dir(s.root.join("backups")).unwrap().count(), 1);
}

#[test]
fn preflight_binds_header_and_rotation_preserves_ambiguous_or_foreign_copies() {
    let fx = Fixture::new();
    let s = &fx.store;
    let f = &fx.factors;
    s.create(f, Cost::Standard).unwrap();
    let h = s.header().unwrap();
    let (rev, p) = s.read_checked(&h, f).unwrap();
    let mut alternate = p.clone();
    let mut book = usbvault_core::vault::Vault::parse(&alternate).unwrap();
    book.add(usbvault_core::vault::Snapshot {
        title: "synthetic",
        ..Default::default()
    })
    .unwrap();
    alternate = book.encode().unwrap();
    let branch = crypto::seal_vault(alternate, Cost::Standard, f, None).unwrap();
    let mut other = p.clone();
    other[4] ^= 1;
    let foreign = crypto::seal_vault(other, Cost::Standard, f, None).unwrap();
    let mut broken = branch.clone();
    *broken.last_mut().unwrap() ^= 1;
    let backups = s.root.join("backups");
    let mut keep = vec![];
    for data in [branch, foreign, broken] {
        let path = backups.join(format!("{}.vault", token().unwrap()));
        fs::write(&path, &data).unwrap();
        keep.push((path, data));
    }
    assert!(s.save(&rev, p, f).unwrap().rotation_warning);
    assert!(matches!(s.read_checked(&h, f), Err(Error::Conflict)));
    assert_eq!(fs::read_dir(backups).unwrap().count(), 4);
    for (path, data) in keep {
        assert!(fs::read(path).unwrap() == data);
    }
}
#[test]
fn recovery_is_read_only_and_non_destructive() {
    let fx = Fixture::new();
    let s = &fx.store;
    let f = &fx.factors;
    s.create(f, Cost::Standard).unwrap();
    let (rev, p) = s.read(f).unwrap();
    let main = s.root.join("main.vault");
    let first = fs::read(&main).unwrap();
    let bad = s
        .root
        .join("backups")
        .join(format!("{}.vault", token().unwrap()));
    fs::write(&bad, &first[..40]).unwrap();
    assert!(s.save(&rev, p, f).unwrap().rotation_warning);
    assert!(bad.is_file());
    let latest = fs::read(&main).unwrap();
    let pending = s.root.join(format!(".{}.tmp", token().unwrap()));
    fs::write(&pending, &latest).unwrap();
    fs::write(
        s.root.join(format!(".{}.tmp", token().unwrap())),
        &first[..64],
    )
    .unwrap();
    fs::write(&main, &latest[..96]).unwrap();
    fs::remove_file(s.root.join("main.lock")).unwrap();
    let ro = Store::open(&fx.base, false).unwrap();
    let list = ro.candidates(f).unwrap();
    assert!(!s.root.join("main.lock").exists());
    assert_eq!(list.len(), 5);
    assert_eq!(list.iter().filter(|v| v.revision().is_some()).count(), 2);
    assert!(ro.read(f).is_err());
    let chosen = list
        .iter()
        .find(|c| c.origin == Origin::Pending && c.revision().is_some())
        .unwrap();
    let name = s.recover_copy(chosen, f).unwrap();
    assert_eq!(load(&s.data, &name).unwrap(), latest);
    assert_eq!(fs::read(&main).unwrap(), &latest[..96]);
    assert_eq!(fs::read(&pending).unwrap(), latest);
    fs::write(&pending, first).unwrap();
    assert!(matches!(s.recover_copy(chosen, f), Err(Error::Conflict)));
    fs::remove_file(main).unwrap();
    assert!(
        s.candidates(f)
            .unwrap()
            .iter()
            .all(|v| v.origin != Origin::Main)
    );
    assert!(matches!(s.create(f, Cost::Standard), Err(Error::Conflict)));
}
#[test]
fn rejects_hard_links_and_malformed_authenticated_data() {
    let fx = Fixture::new();
    let f = &fx.factors;
    let s = &fx.store;
    s.create(f, Cost::Standard).unwrap();
    let (_, mut p) = s.read(f).unwrap();
    p[28] = 1;
    let blob = crypto::seal_vault(p, Cost::Standard, f, None).unwrap();
    assert!(matches!(decode(&blob, f), Err(Error::InvalidSnapshot)));
    fs::hard_link(s.root.join("main.vault"), s.root.join("alias")).unwrap();
    assert!(s.read(f).is_err());
}

#[test]
fn import_is_one_generation_never_overwrites_and_keeps_source() {
    let fixture = Fixture::new();
    let f = &fixture.factors;
    let store = &fixture.store;
    let start = store.create(f, Cost::Standard).unwrap();
    let h = store.header().unwrap();
    let src = fixture.base.join(".env");
    let map = fixture.base.join(".vault-map.toml");
    let example = fixture.base.join(".env.example");
    let sample = [
        "ALPHA",
        "=",
        "synthetic-only\n",
        "BETA",
        "=",
        "'fixture-value'\n",
    ]
    .concat();
    fs::write(&src, &sample).unwrap();
    let run = |yes: bool| {
        crate::migration::import(store, &h, f, &src, "blue", |names| {
            if let Some(items) = names {
                assert!(items == ["ALPHA", "BETA"]);
            }
            yes
        })
    };
    assert!(run(false).is_err() && !map.exists());
    fs::write(&example, "keep").unwrap();
    assert!(run(true).is_err() && !map.exists() && fs::read_to_string(&example).unwrap() == "keep");
    fs::remove_file(&example).unwrap();
    let saved = run(true).unwrap();
    assert!(saved.revision.generation() == start.revision.generation() + 1);
    let (_, data) = store.read(f).unwrap();
    let vault = usbvault_core::vault::Vault::parse(&data).unwrap();
    assert!(
        vault.entries.len() == 2
            && vault
                .entries
                .iter()
                .all(|e| e.current.group == "blue" && !e.current.password.is_empty())
    );
    for file in [map, example] {
        let output = fs::read_to_string(file).unwrap();
        assert!(
            output.contains("uvref://blue/ALPHA")
                && !output.contains("synthetic-only")
                && !output.contains("fixture-value")
        );
    }
    assert!(fs::read_to_string(src).unwrap() == sample);
}
