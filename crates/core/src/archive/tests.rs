use super::*;
use crate::crypto::{BLOCK, Cost, Factors, Kind, Secret, Writer, new_keyfile};
use std::io::Cursor;
use zeroize::Zeroizing;
fn factors(key: bool) -> Factors {
    Factors::new(
        Secret::new(b"test-only-archive".to_vec()),
        key.then(|| new_keyfile().unwrap()),
    )
    .unwrap()
}
fn record(path: &str, dir: bool, n: u64) -> Record {
    Record::new(Zeroizing::new(path.to_owned()), dir, n)
}
fn pack(index: &Index, f: &Factors, cost: Cost) -> Vec<u8> {
    let mut bytes = vec![];
    let data = Zeroizing::new([17; 13001]);
    encode(
        index,
        f,
        cost,
        &mut bytes,
        |i, feed| {
            let mut n = index.records()[i].size;
            while n > 0 {
                let len = n.min(data.len() as u64);
                feed(&data[..len as usize])?;
                n -= len;
            }
            Ok(())
        },
        &mut |_, _, _| Ok(()),
    )
    .unwrap();
    bytes
}
#[derive(Default)]
struct Sink(u64, usize);
impl Output for Sink {
    fn begin(&mut self, i: usize, _: &Record) -> Result<()> {
        assert_eq!(i, self.1);
        self.1 += 1;
        Ok(())
    }
    fn write(&mut self, b: &[u8]) -> Result<()> {
        assert!(b.iter().all(|&v| v == 17));
        self.0 += b.len() as u64;
        Ok(())
    }
    fn end(&mut self, _: &Record) -> Result<()> {
        Ok(())
    }
}

#[test]
fn exact_v1_layouts_and_split_utf8() {
    for (records, physical) in [
        (vec![record("a", false, 0)], 137),
        (vec![record("a", true, 0)], 137),
        (vec![record("a", true, 0), record("a/b", false, 0)], 152),
        (vec![record("a", false, BLOCK - 25)], 1048688),
        (vec![record("a", false, BLOCK - 24)], 1048721),
        (vec![record("a", false, BLOCK - 26)], 1048687),
        (
            vec![
                record("a", true, 0),
                record("a/b", false, BLOCK - 55),
                record("a/文", false, 5),
            ],
            BLOCK + 112 + 32 + 7,
        ),
        (
            vec![
                record("a", true, 0),
                record("a/b", false, BLOCK - 43),
                record("a/文", false, 5),
            ],
            BLOCK + 112 + 32 + 19,
        ),
    ] {
        let mut index = Index::new(records.len()).unwrap();
        for r in records {
            index.push(r).unwrap()
        }
        let f = factors(physical == 152);
        let cost = if physical == 152 {
            Cost::High
        } else {
            Cost::Standard
        };
        let mut bytes = Cursor::new(pack(&index, &f, cost));
        assert_eq!(bytes.get_ref().len() as u64, physical);
        let v = verify(&mut bytes, &f, &mut |_, _, _| Ok(())).unwrap();
        assert!(v.records() == index.records());
        let mut out = Sink::default();
        v.replay(&mut bytes, &f, &mut out, &mut |_, _, _| Ok(()))
            .unwrap();
        assert_eq!(out.0, index.records().iter().map(|r| r.size).sum::<u64>());
    }
}
#[test]
fn truncation_reorder_tag_substitution_and_replay() {
    let mut index = Index::new(1).unwrap();
    index.push(record("a", false, 2 * BLOCK)).unwrap();
    let f = factors(false);
    let data = pack(&index, &f, Cost::Standard);
    let second = 80 + BLOCK as usize + 32;
    let mut variants = vec![];
    for i in [15, 48, 80, 88, 92, 93, 96, second + 12, data.len() - 1] {
        let mut v = data.clone();
        v[i] ^= 1;
        variants.push(v);
    }
    let mut extra = data.clone();
    extra.push(0);
    variants.push(extra);
    variants.push(data[..data.len() - 1].to_owned());
    let mut duplicate = data.clone();
    duplicate.copy_within(80..second, second);
    variants.push(duplicate);
    let mut swap = data.clone();
    let (first, rest) = swap[80..].split_at_mut(second - 80);
    first.swap_with_slice(&mut rest[..second - 80]);
    variants.push(swap);
    for bytes in variants {
        assert!(verify(&mut Cursor::new(bytes), &f, &mut |_, _, _| Ok(())).is_err());
    }
    let mut bytes = Cursor::new(data);
    let v = verify(&mut bytes, &f, &mut |_, _, _| Ok(())).unwrap();
    bytes.get_mut()[second - 1] ^= 1;
    let mut sink = Sink::default();
    assert!(matches!(
        v.replay(&mut bytes, &f, &mut sink, &mut |_, _, _| Ok(())),
        Err(Error::Changed)
    ));
    assert_eq!(sink.1, 0);
    let mut changed = Cursor::new(pack(&index, &f, Cost::Standard));
    assert!(matches!(
        v.replay(&mut changed, &f, &mut sink, &mut |_, _, _| Ok(())),
        Err(Error::Changed)
    ));
    assert_eq!(sink.1, 0);
}
#[test]
fn paths_and_authenticated_invalid_records() {
    for name in [
        "",
        "..",
        ".",
        "A.",
        "a ",
        "/",
        "C:",
        "a\\b",
        "con.txt",
        "NUL .dat",
        "COM0",
        "lPt³.dat",
        "aux",
        "conin$",
        "CONOUT$",
        "a\u{0080}",
        "e\u{301}",
    ] {
        assert!(component(name).is_err())
    }
    assert_eq!(normalize("e\u{301}").unwrap().as_str(), "é");
    for bad in [
        "a/../b",
        "/a",
        "a//b",
        "a/COM¹.txt",
        "a/con",
        "a/e\u{301}",
        "a/b/c",
        "A/b",
        "a/b:secret",
        "a/b\\c",
    ] {
        let mut index = Index::new(2).unwrap();
        index.push(record("a", true, 0)).unwrap();
        assert!(index.push(record(bad, false, 0)).is_err());
    }
    for (a, b) in [("a/Foo", "a/foo"), ("a/SS", "a/ß"), ("a/x", "a/x/y")] {
        let mut index = Index::new(3).unwrap();
        index.push(record("a", true, 0)).unwrap();
        index.push(record(a, false, 0)).unwrap();
        assert!(index.push(record(b, false, 0)).is_err());
    }
    let f = factors(false);
    for name in ["..", "CON.txt", "x:y", "a/b", "e\u{301}"] {
        let mut payload = Secret::new(vec![0; 24 + name.len()]);
        payload[..4].copy_from_slice(b"PKG1");
        payload[4] = 1;
        payload[8] = 1;
        payload[12] = 1;
        payload[14] = name.len() as u8;
        payload[24..].copy_from_slice(name.as_bytes());
        let mut w = Writer::new(
            Kind::Archive,
            payload.len() as u64,
            Cost::Standard,
            &f,
            None,
        )
        .unwrap();
        let tag = w.seal_next(&mut payload).unwrap();
        let mut raw = w.header().as_bytes().to_vec();
        raw.extend_from_slice(&w.header().frame(0).unwrap());
        raw.extend_from_slice(&payload);
        raw.extend_from_slice(&tag);
        w.finish().unwrap();
        assert!(matches!(
            verify(&mut Cursor::new(raw), &f, &mut |_, _, _| Ok(())),
            Err(Error::Path)
        ));
    }
}
