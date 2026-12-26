//! Independent v1 writer, compiled only into this integration test.
//! All inputs are synthetic. The recovery executable has no writer or embedded password.
mod writer;
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
use usbvault_recover::{Error, Source, Unlocked};
use writer::*;
use zeroize::Zeroizing;
type Result<T> = std::result::Result<T, Error>;

fn pwd() -> Zeroizing<Vec<u8>> {
    Zeroizing::new(PASSWORD.as_bytes().to_vec())
}
fn open(path: &Path, key: Option<&Path>) -> Result<Unlocked> {
    Source::open(path)?.unlock(pwd(), key)
}
fn verify(path: &Path, key: Option<&Path>) -> Result<()> {
    open(path, key)?.verify(&mut |_| Ok(()))
}
fn local() -> PathBuf {
    std::env::current_exe()
        .unwrap()
        .parent()
        .unwrap()
        .to_owned()
}
struct Case {
    base: PathBuf,
    name: String,
    out: PathBuf,
}
impl Case {
    fn new() -> Self {
        let name = format!("test-{:016x}", u64::from_le_bytes(random()));
        let base = local().join(&name);
        fs::create_dir(&base).unwrap();
        let out = local().join("out").join(&name);
        assert!(!out.exists());
        Self { base, name, out }
    }
    fn save(&self, name: &str, data: &[u8]) -> PathBuf {
        let path = self.base.join(name);
        fs::write(&path, data).unwrap();
        path
    }
    fn reject(&self, ct: &[u8]) {
        let path = self.save("bad.uvenc", ct);
        let result = open(&path, None).and_then(|u| u.extract(&self.name, &mut |_| Ok(())));
        assert!(
            matches!(
                result,
                Err(Error::Auth | Error::Header | Error::Path | Error::Format)
            ),
            "{result:?}"
        );
        assert!(!self.out.exists());
        assert!(fs::read(path).unwrap() == ct);
    }
}
impl Drop for Case {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.base).unwrap();
        if self.out.exists() {
            fs::remove_dir_all(&self.out).unwrap()
        }
    }
}
fn check_vault(path: &Path, key: Option<&Path>) {
    open(path, key)
        .unwrap()
        .vault(|v| {
            assert_eq!(v.len(), 1);
            assert_eq!(v.generation, 7);
            let e = v.entry(0)?;
            assert_eq!(e.created, 11);
            assert_eq!(e.history.len(), 2);
            for (i, s) in std::iter::once(&e.current).chain(&e.history).enumerate() {
                assert_eq!(s.modified, [12, 16, 13][i]);
                assert_eq!(s.title, TITLES[i]);
                assert_eq!(s.username, "合成测试");
                assert_eq!(s.password, VALUES[i]);
                assert_eq!(s.url, "https://example.invalid/");
                assert_eq!(s.notes, "e\u{301}\n\x1b[31m\u{202e}");
                assert_eq!(s.group, "实验");
                assert_eq!(s.tags, ["a", "标签"]);
                let t = s.totp.as_ref().unwrap();
                assert_eq!(
                    (t.algorithm, t.digits, t.period, t.seed.len()),
                    (1 + i as u8, 8, 30, 20)
                );
                assert!(t.seed == seed(i));
            }
            Ok(())
        })
        .unwrap()
}
#[test]
fn vault_and_factors() {
    let c = Case::new();
    let k = random::<32>();
    let key = c.save("test.key", &k);
    for (m, secret) in [(LOW, None), (HIGH, Some(&k)), (LOW, Some(&k)), (HIGH, None)] {
        let ct = seal(false, &vault(false), m, secret, false);
        let path = c.save("opaque", &ct);
        check_vault(&path, secret.map(|_| key.as_path()));
        assert!(fs::read(&path).unwrap() == ct);
        if secret.is_some() {
            assert!(matches!(verify(&path, None), Err(Error::Auth)))
        } else {
            assert!(matches!(verify(&path, Some(&key)), Err(Error::Auth)))
        }
    }
    let ct = seal(false, &vault(true), LOW, None, false);
    assert_eq!(ct.len(), 128);
    let path = c.save("empty.vault", &ct);
    open(&path, None)
        .unwrap()
        .vault(|v| {
            assert!(v.is_empty());
            Ok(())
        })
        .unwrap();
    let wrong = Source::open(&path)
        .unwrap()
        .unlock(Zeroizing::new(b"test-only-wrong".to_vec()), None)
        .unwrap();
    assert_eq!(wrong.verify(&mut |_| Ok(())), Err(Error::Auth));
    for bad in [
        vec![],
        vec![0],
        vec![b'\r'],
        vec![b'\n'],
        vec![0xff],
        vec![1; 1025],
    ] {
        assert!(matches!(
            Source::open(&path)
                .unwrap()
                .unlock(Zeroizing::new(bad), None),
            Err(Error::Auth)
        ));
    }
    for at in [32, 48, 80, 127] {
        let mut x = ct.clone();
        x[at] ^= 1;
        let p = c.save("flip.vault", &x);
        assert_eq!(verify(&p, None), Err(Error::Auth));
    }
    let path = c.save(
        "two.vault",
        &seal(false, &vault(true), LOW, Some(&k), false),
    );
    for n in [0, 31, 32, 33, 64] {
        let wrong = c.save("wrong.key", &random::<64>()[..n]);
        assert_eq!(verify(&path, Some(&wrong)), Err(Error::Auth))
    }
}
#[test]
fn vault_rejects_authenticated_invalid_data_before_display() {
    let c = Case::new();
    let mut samples = Vec::new();
    for at in [4..20, 20..28, 32..48, 64..68] {
        let mut v = vault(false);
        v[at].fill(0);
        samples.push(v)
    }
    let mut v = vault(false);
    v[48..56].fill(0xff);
    samples.push(v);
    let mut v = vault(false);
    v[68] = 0xff;
    samples.push(v);
    let mut v = vault(false);
    v[68] = 0;
    samples.push(v);
    let mut v = vault(true);
    v.push(0);
    samples.push(v);
    let mut v = vault(false);
    v.pop();
    samples.push(v);
    let mut v = vault(false);
    v[28] = 2;
    v.extend_from_within(32..);
    samples.push(v);
    for sample in samples {
        let p = c.save("bad.vault", &seal(false, &sample, LOW, None, false));
        let ret: Result<()> = open(&p, None)
            .unwrap()
            .vault(|_| panic!("unexpected display"));
        assert_eq!(ret, Err(Error::Format))
    }
}
#[test]
fn boundary_and_two_pass() {
    let c = Case::new();
    let k = random::<32>();
    let key = c.save("archive.key", &k);
    for (i, n) in [0, B - 26, B - 25, B - 24, 2 * B + 11]
        .into_iter()
        .enumerate()
    {
        let data = body(n);
        let pkg = package(&[(1, "a", &data)]);
        let secret = if i % 2 == 1 { Some(&k) } else { None };
        let ct = seal(true, &pkg, if i == 3 { HIGH } else { LOW }, secret, i == 3);
        if i == 3 {
            assert_eq!(ct[48], 255);
            assert_eq!(ct.len(), 1048721)
        }
        assert_eq!(ct.len(), 80 + pkg.len() + 32 * pkg.len().div_ceil(B));
        let path = c.save("frame.uvenc", &ct);
        let name = format!("{}-{i}", c.name);
        let dest = local().join("out").join(&name);
        let mut passes = [false; 3];
        open(&path, secret.map(|_| key.as_path()))
            .unwrap()
            .extract(&name, &mut |p| {
                passes[p.pass as usize - 1] = true;
                if p.pass == 1 {
                    assert!(!dest.exists())
                }
                Ok(())
            })
            .unwrap();
        assert!(passes.iter().all(|b| *b));
        assert!(fs::read(dest.join("a")).unwrap() == data);
        assert!(fs::read(&path).unwrap() == ct);
        fs::remove_file(dest.join("a")).unwrap();
        fs::remove_dir(dest).unwrap();
    }
}
#[test]
fn split_utf8_and_empty_directories() {
    let c = Case::new();
    let data = body(B - 12 - 13 - 15 - 12 - 3);
    let pkg = package(&[
        (2, "a", &[]),
        (1, "a/b", &data),
        (1, "a/中", &[]),
        (2, "a/空", &[]),
    ]);
    assert_eq!(pkg[B - 1], 0xe4);
    let ct = seal(true, &pkg, LOW, None, true);
    let path = c.save("split.uvenc", &ct);
    verify(&path, None).unwrap();
    assert!(!c.out.exists());
    open(&path, None)
        .unwrap()
        .extract(&c.name, &mut |_| Ok(()))
        .unwrap();
    assert!(c.out.join("a/空").is_dir());
    assert_eq!(fs::metadata(c.out.join("a/中")).unwrap().len(), 0);
    assert!(fs::read(c.out.join("a/b")).unwrap() == data);
    assert!(
        open(&path, None)
            .unwrap()
            .extract(&c.name, &mut |_| Ok(()))
            .is_err()
    );
    assert!(fs::read(c.out.join("a/b")).unwrap() == data);
}
#[test]
fn damage_and_reordering() {
    let c = Case::new();
    let data = body(2 * B + 23);
    let ct = seal(true, &package(&[(1, "a", &data)]), LOW, None, false);
    let stride = B + 32;
    for i in [
        0,
        8,
        10,
        12,
        13,
        14,
        15,
        16,
        20,
        24,
        28,
        72,
        40,
        65,
        80,
        88,
        92,
        93,
        96,
        80 + stride - 1,
        ct.len() - 1,
    ] {
        let mut x = ct.clone();
        x[i] ^= 2;
        c.reject(&x)
    }
    for n in [0, 79, 80, 95, 80 + stride, ct.len() - 1] {
        c.reject(&ct[..n])
    }
    let mut x = ct.clone();
    x.push(0);
    c.reject(&x);
    let mut x = ct.clone();
    x[48..72].fill(255);
    c.reject(&x);
    let mut x = ct.clone();
    x[80..80 + 2 * stride].rotate_left(stride);
    c.reject(&x);
    let mut x = ct.clone();
    x.copy_within(80..80 + stride, 80 + stride);
    c.reject(&x);
    x[80 + stride] = 1;
    c.reject(&x);
    let mut x = ct.clone();
    x[80 + stride * 2 + 12] = 0;
    c.reject(&x);
    let mut x = ct.clone();
    x[92] = 1;
    c.reject(&x);
}
#[test]
fn unsafe_names_authenticated() {
    let c = Case::new();
    for bad in [
        "../x",
        "CON.txt",
        "conin$.md",
        "COM0",
        "Lpt² .txt",
        "a/..",
        "/abs",
        "a:b",
        "a\\b",
        "a?",
        "a ",
        "a.",
        "e\u{301}",
        "a\u{81}",
        "a\0",
        "a//b",
        "a/",
        "a/b",
    ] {
        c.reject(&seal(true, &package(&[(1, bad, &[])]), LOW, None, false));
    }
    for (first, second) in [
        ("a/SS", "a/ß"),
        ("a/É", "a/é"),
        ("a/x", "a/x/y"),
        ("a/x", "a/x"),
        ("a/c", "a/b"),
        ("a/b", "b/d"),
        ("a/b", "a/c/d"),
    ] {
        c.reject(&seal(
            true,
            &package(&[(2, "a", &[]), (1, first, &[]), (1, second, &[])]),
            LOW,
            None,
            false,
        ));
    }
    for at in [4, 5, 8, 12, 13, 14, 16, 24] {
        let mut pkg = package(&[(2, "a", &[])]);
        pkg[at] = 255;
        c.reject(&seal(true, &pkg, LOW, None, false));
    }
}
#[test]
fn cancellation_rollback_and_source_lock() {
    let c = Case::new();
    let ct = seal(
        true,
        &package(&[(2, "a", &[]), (1, "a/b", &body(B * 2))]),
        LOW,
        None,
        false,
    );
    let path = c.save("archive.uvenc", &ct);
    for cancel in [1, 2, 3] {
        let mut caught = false;
        let res = open(&path, None).unwrap().extract(&c.name, &mut |p| {
            if p.pass == cancel && p.done > 0 {
                caught = true;
                assert!(fs::OpenOptions::new().write(true).open(&path).is_err());
                if cancel == 1 {
                    assert!(!c.out.exists())
                }
                return Err(Error::Cancelled);
            }
            Ok(())
        });
        assert!(caught, "{res:?}");
        assert_eq!(res, Err(Error::Cancelled));
        assert!(!c.out.exists());
    }
    assert!(fs::read(&path).unwrap() == ct);
    let alias = c.base.join("hardlink");
    fs::hard_link(&path, &alias).unwrap();
    assert!(Source::open(&path).is_err());
    fs::remove_file(alias).unwrap();
    for name in [".", "..", "CON", "a/b", "C:\\", "x:y", "x ", "a."] {
        assert!(
            open(&path, None)
                .unwrap()
                .extract(name, &mut |_| Ok(()))
                .is_err()
        );
    }
}
#[test]
fn redirected_cli_denied() {
    let c = Case::new();
    let path = c.save("opaque", &seal(false, &vault(true), LOW, None, false));
    let child = Command::new(env!("CARGO_BIN_EXE_usbvault-recover"))
        .arg("view")
        .arg(path)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(!child.status.success());
    assert!(child.stdout.is_empty());
    assert!(String::from_utf8_lossy(&child.stderr).contains("控制台"));
}

#[test]
fn strict_headers_and_directory_root() {
    let c = Case::new();
    let ct = seal(true, &package(&[(2, "空", &[])]), LOW, None, false);
    let path = c.save("empty.uvenc", &ct);
    open(&path, None)
        .unwrap()
        .extract(&c.name, &mut |_| Ok(()))
        .unwrap();
    assert!(c.out.join("空").is_dir());
    for i in 8..32 {
        let mut x = ct.clone();
        x[i] ^= 128;
        assert!(matches!(
            Source::open(&c.save("bad", &x)),
            Err(Error::Header)
        ));
    }
    let mut x = ct.clone();
    x[72..80].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(matches!(
        Source::open(&c.save("bad", &x)),
        Err(Error::Header)
    ));
    let mut v = vault(true);
    v[20..28].copy_from_slice(&0u64.to_le_bytes());
    let invalid = seal(false, &v, LOW, None, false);
    assert_eq!(
        verify(&c.save("invalid", &invalid), None),
        Err(Error::Format)
    );
}

#[test]
fn reparse_point_and_preserved_output() {
    let c = Case::new();
    let folder = c.base.join("real");
    fs::create_dir(&folder).unwrap();
    let link = c.base.join("junction");
    let ct = seal(true, &package(&[(1, "x", b"synthetic")]), LOW, None, false);
    let path = folder.join("x.uvenc");
    fs::write(&path, &ct).unwrap();
    // No paths enter a command string. The working directory is the synthetic test case.
    let status = Command::new("cmd.exe")
        .args(["/d", "/c", "mklink", "/J", "junction", "real"])
        .current_dir(&c.base)
        .stdout(Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
    assert!(Source::open(&link.join("x.uvenc")).is_err());
    fs::remove_dir(link).unwrap();
    fs::create_dir_all(&c.out).unwrap();
    let marker = c.out.join("marker");
    fs::write(&marker, b"test-only-marker").unwrap();
    assert!(
        open(&path, None)
            .unwrap()
            .extract(&c.name, &mut |_| Ok(()))
            .is_err()
    );
    assert!(fs::read(&marker).unwrap() == b"test-only-marker");
    assert!(!c.out.join("x").exists());
}

fn emit(dir: &Path) {
    let k = Zeroizing::new(random::<32>());
    fs::write(dir.join("test.key"), &k[..]).unwrap();
    let v = seal(false, &vault(false), LOW, None, false);
    fs::write(dir.join("history.vault"), &v).unwrap();
    let mut bad = v;
    bad[80] ^= 1;
    fs::write(dir.join("corrupt.vault"), bad).unwrap();
    let pkg = package(&[
        (2, "资料", &[]),
        (1, "资料/a.bin", &body(B + 1)),
        (2, "资料/空", &[]),
    ]);
    let mut ct = seal(true, &pkg, HIGH, Some(&k), true);
    fs::write(dir.join("tree.uvenc"), &ct).unwrap();
    *ct.last_mut().unwrap() ^= 1;
    fs::write(dir.join("corrupt.uvenc"), ct).unwrap();
    let unsafe_pkg = package(&[(1, "CON.txt", &[])]);
    fs::write(
        dir.join("unsafe.uvenc"),
        seal(true, &unsafe_pkg, LOW, None, false),
    )
    .unwrap();
}
fn check_case(dir: &Path) {
    let c = Case::new();
    let key = dir.join("test.key");
    let tree = dir.join("tree.uvenc");
    let header = fs::read(&tree).unwrap();
    assert!(
        header[..8] == *b"USBENC01"
            && header[15] == 1
            && header[16..20] == HIGH.to_le_bytes()
            && header[48] == 255
    );
    check_vault(&dir.join("history.vault"), None);
    open(&tree, Some(&key))
        .unwrap()
        .extract(&c.name, &mut |_| Ok(()))
        .unwrap();
    assert!(fs::read(c.out.join("资料/a.bin")).unwrap() == body(B + 1));
    assert!(c.out.join("资料/空").is_dir());
    assert_eq!(verify(&dir.join("corrupt.vault"), None), Err(Error::Auth));
    assert_eq!(
        verify(&dir.join("corrupt.uvenc"), Some(&key)),
        Err(Error::Auth)
    );
    assert_eq!(verify(&dir.join("unsafe.uvenc"), None), Err(Error::Path));
}
fn inputs(dir: &Path) -> Zeroizing<Vec<Vec<u8>>> {
    Zeroizing::new(
        [
            "test.key",
            "tree.uvenc",
            "history.vault",
            "corrupt.vault",
            "corrupt.uvenc",
            "unsafe.uvenc",
        ]
        .into_iter()
        .map(|name| fs::read(dir.join(name)).unwrap())
        .collect(),
    )
}

#[test]
#[ignore = "scripts/interop_check.ps1 selects a trusted main test adapter or the explicit self-test"]
fn interop() {
    let driver = std::env::var_os("USBVAULT_VECTOR_DRIVER").unwrap();
    let invoke = |action: &str, dir: &Path| {
        let result = Command::new(&driver)
            .arg(action)
            .arg(dir)
            .stdin(Stdio::null())
            .status()
            .unwrap();
        assert!(result.success(), "main adapter failed {action}")
    };
    let main = Case::new();
    if driver == "SELF" {
        emit(&main.base)
    } else {
        invoke("emit-v1", &main.base)
    }
    let original = inputs(&main.base);
    check_case(&main.base);
    assert!(*original == *inputs(&main.base));
    let recovery = Case::new();
    emit(&recovery.base);
    let original = inputs(&recovery.base);
    if driver == "SELF" {
        check_case(&recovery.base)
    } else {
        invoke("check-v1", &recovery.base)
    }
    assert!(*original == *inputs(&recovery.base));
}
