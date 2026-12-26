use std::{fs::File, io::Write, path::PathBuf};
use usbvault_core::{
    archive::{self, Record},
    crypto::*,
    vault::*,
};
fn factors(k: Option<Keyfile>) -> Factors {
    Factors::new(
        Secret::new(
            [" test-only-", "password 龙e\u{301} "]
                .concat()
                .into_bytes(),
        ),
        k,
    )
    .unwrap()
}
fn sample(id: Id, item: Id) -> Secret {
    let seeds: [[u8; 20]; 3] = std::array::from_fn(|i| std::array::from_fn(|j| (i + j) as u8));
    let snapshot = |i: usize| Snapshot {
        modified: [12, 16, 13][i],
        title: ["当前", "历史二", "历史一"][i],
        username: "合成测试",
        password: [
            "test-only-value-3",
            "test-only-value-2",
            "test-only-value-1",
        ][i],
        url: "https://example.invalid/",
        notes: "e\u{301}\n\x1b[31m\u{202e}",
        group: "实验",
        tags: vec!["a", "标签"],
        totp: Some(Totp {
            algorithm: i as u8 + 1,
            digits: 8,
            period: 30,
            seed: &seeds[i],
        }),
    };
    Vault {
        id,
        generation: 7,
        entries: vec![Entry {
            id: item,
            created: 11,
            current: snapshot(0),
            history: vec![snapshot(1), snapshot(2)],
        }],
    }
    .encode()
    .unwrap()
}
const N: usize = 1048577;
fn package(f: &Factors, tree: bool) -> Vec<u8> {
    let mut b = Secret::new(b"PKG1".to_vec());
    let records: &[(u8, &str, usize)] = if tree {
        &[(2, "资料", 0), (1, "资料/a.bin", N), (2, "资料/空", 0)]
    } else {
        &[(1, "CON.txt", 0)]
    };
    b.extend([records[0].0, 0, 0, 0, records.len() as u8, 0, 0, 0]);
    for &(kind, name, len) in records {
        b.extend([kind, 0]);
        b.extend((name.len() as u16).to_le_bytes());
        b.extend((len as u64).to_le_bytes());
        b.extend(name.as_bytes());
        b.extend((0..len).map(|i| (i % 251) as u8));
    }
    let len = b.len() as u64;
    let mut w = if tree {
        Writer::carry_vector(len, f)
    } else {
        Writer::new(Kind::Archive, len, Cost::Standard, f, None)
    }
    .unwrap();
    let mut out = w.header().as_bytes().to_vec();
    for (i, part) in b.chunks_mut(BLOCK as usize).enumerate() {
        out.extend(w.header().frame(i as u64).unwrap());
        let tag = w.seal_next(part).unwrap();
        out.extend_from_slice(part);
        out.extend(tag);
    }
    w.finish().unwrap();
    out
}
struct Compare(usize);
impl archive::Output for Compare {
    fn begin(&mut self, i: usize, r: &Record) -> archive::Result<()> {
        assert!(
            *r.path == ["资料", "资料/a.bin", "资料/空"][i]
                && r.dir == (i != 1)
                && r.size == [0, N as u64, 0][i]
        );
        Ok(())
    }
    fn write(&mut self, b: &[u8]) -> archive::Result<()> {
        for &v in b {
            assert!(v == (self.0 % 251) as u8);
            self.0 += 1;
        }
        Ok(())
    }
    fn end(&mut self, _: &Record) -> archive::Result<()> {
        Ok(())
    }
}
fn main() {
    let [_, action, path]: [String; 3] = std::env::args().collect::<Vec<_>>().try_into().unwrap();
    let dir = PathBuf::from(path);
    let single = factors(None);
    if action == "emit-v1" {
        let put = |name: &str, b: &[u8]| {
            File::create_new(dir.join(name))
                .unwrap()
                .write_all(b)
                .unwrap()
        };
        let k = new_keyfile().unwrap();
        put("test.key", &k[..]);
        let id = || {
            let mut x = [0; 16];
            getrandom::fill(&mut x).unwrap();
            x
        };
        let mut v = seal_vault(sample(id(), id()), Cost::Standard, &single, None).unwrap();
        put("history.vault", &v);
        v[80] ^= 1;
        put("corrupt.vault", &v);
        let mut a = package(&factors(Some(k)), true);
        put("tree.uvenc", &a);
        *a.last_mut().unwrap() ^= 1;
        put("corrupt.uvenc", &a);
        put("unsafe.uvenc", &package(&single, false));
    } else {
        assert!(action == "check-v1");
        let file = |n: &str| File::open(dir.join(n)).unwrap();
        let dual = factors(Some(read_keyfile(file("test.key")).unwrap()));
        let open = |n: &str| open_vault(&std::fs::read(dir.join(n)).unwrap(), &single);
        let (h, b) = open("history.vault").unwrap();
        let v = Vault::parse(&b).unwrap();
        assert!(h.cost() == Cost::Standard && b == sample(v.id, v.entries[0].id));
        assert!(matches!(open("corrupt.vault"), Err(Error::Authentication)));
        let mut p = |_, _, _| Ok(());
        let mut a = file("tree.uvenc");
        let ok = archive::verify(&mut a, &dual, &mut p).unwrap();
        assert!(
            ok.records().len() == 3
                && ok.header().cost() == Cost::High
                && ok.header().as_bytes()[48] == 255
        );
        let mut cmp = Compare(0);
        ok.replay(&mut a, &dual, &mut cmp, &mut p).unwrap();
        assert!(cmp.0 == N);
        assert!(matches!(
            archive::verify(&mut file("corrupt.uvenc"), &dual, &mut p),
            Err(archive::Error::Crypto(Error::Authentication))
        ));
        assert!(matches!(
            archive::verify(&mut file("unsafe.uvenc"), &single, &mut p),
            Err(archive::Error::Path)
        ));
    }
}

#[test]
fn v1_in_memory_adapter_roundtrip() {
    use std::io::Cursor;
    let single = factors(None);
    let mut id = [0u8; 16];
    let mut item = [0u8; 16];
    getrandom::fill(&mut id).unwrap();
    getrandom::fill(&mut item).unwrap();
    let mut sealed = seal_vault(sample(id, item), Cost::Standard, &single, None).unwrap();
    let (_, plain) = open_vault(&sealed, &single).unwrap();
    let vault = Vault::parse(&plain).unwrap();
    assert!(plain == sample(vault.id, vault.entries[0].id));
    sealed[80] ^= 1;
    assert!(matches!(
        open_vault(&sealed, &single),
        Err(Error::Authentication)
    ));
    let dual = factors(Some(new_keyfile().unwrap()));
    let mut archive = Cursor::new(package(&dual, true));
    let mut progress = |_, _, _| Ok(());
    let verified = archive::verify(&mut archive, &dual, &mut progress).unwrap();
    assert!(verified.records().len() == 3 && verified.header().as_bytes()[48] == 255);
    let mut cmp = Compare(0);
    verified
        .replay(&mut archive, &dual, &mut cmp, &mut progress)
        .unwrap();
    assert_eq!(cmp.0, N);
    *archive.get_mut().last_mut().unwrap() ^= 1;
    archive.set_position(0);
    assert!(matches!(
        archive::verify(&mut archive, &dual, &mut progress),
        Err(archive::Error::Crypto(Error::Authentication))
    ));
    let mut unsafe_archive = Cursor::new(package(&single, false));
    assert!(matches!(
        archive::verify(&mut unsafe_archive, &single, &mut progress),
        Err(archive::Error::Path)
    ));
}
