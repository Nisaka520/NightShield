#![forbid(unsafe_code)]
use proptest::prelude::*;
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use usbvault_v2_proto::{
    BLOCK, Change, Factor, Kind, Slot, open, open_stream, padded_len, recovery, rewrite,
    rewrite_stream, seal, seal_stream,
};
use zeroize::Zeroizing;

fn phrase(i: u8) -> Zeroizing<String> {
    Zeroizing::new(format!("{}-{}-{}", "test", "only", i))
}
fn emergency(id: u8, s: &str) -> Slot<'_> {
    Slot {
        id,
        factor: Factor::Emergency(s),
    }
}
fn generated(len: usize) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(
        (0..len)
            .map(|j| (j ^ (j >> 13) ^ (j >> 18)) as u8)
            .collect(),
    )
}
fn rescue(bytes: &[u8], magic: &[u8; 8], id: u8, s: &str) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut dst = Zeroizing::new(Vec::with_capacity(bytes.len()));
    recovery::recover(Cursor::new(bytes), magic, id, s, &mut *dst)?;
    Ok(dst)
}

#[test]
fn eight_independent_slots_and_recovery_is_restricted() {
    let words: Vec<_> = (1..=8).map(phrase).collect();
    let mut prf = Zeroizing::new([[0u8; 32]; 4]);
    for block in &mut *prf {
        getrandom::fill(block).unwrap()
    }
    let mut slots: Vec<_> = (1..=8)
        .map(|id| {
            let k = id as usize - 1;
            let word = words[k].as_str();
            let factor = match id {
                1 | 2 => Factor::Device(word, &prf[k]),
                3 | 4 => Factor::Keyfile(word, &prf[k]),
                5..=7 => Factor::Password(word),
                _ => Factor::Emergency(word),
            };
            Slot { id, factor }
        })
        .collect();
    slots.reverse();
    let msg = generated(729);
    let bytes = seal(Kind::Vault, &msg, &slots).unwrap();
    assert_eq!(u16::from_le_bytes([bytes[10], bytes[11]]), 816);
    for s in &slots {
        let out = open(&bytes, Kind::Vault, *s).unwrap();
        assert!(out[..] == msg[..]);
        let result = rescue(&bytes, b"USBVLT02", s.id, &words[s.id as usize - 1]);
        assert_eq!(result.is_ok(), s.id == 8);
        if let Ok(out) = result {
            assert!(out[..] == msg[..])
        }
    }
    for bad in [
        Slot {
            id: 1,
            factor: Factor::Device(&words[0], &prf[1]),
        },
        Slot {
            id: 3,
            factor: Factor::Keyfile(&words[2], &prf[3]),
        },
        Slot {
            id: 3,
            factor: Factor::Password(&words[2]),
        },
        emergency(8, &words[0]),
        emergency(5, &words[4]),
    ] {
        assert!(open(&bytes, Kind::Vault, bad).is_err());
    }
    assert!(rescue(&bytes, b"USBVLT02", 8, &words[1]).is_err());
    assert!(open(&bytes, Kind::File, slots[0]).is_err());
    assert!(rewrite(&bytes, slots[0], Change::Add(slots[0])).is_err());
    slots.push(slots[0]);
    assert!(seal(Kind::Vault, &[], &slots).is_err());
}

#[test]
fn invalid_inputs_and_operations_fail_closed() {
    let text = phrase(2);
    let first = emergency(1, &text);
    for list in [
        &[][..],
        &[first, first],
        &[emergency(0, &text)],
        &[emergency(9, &text)],
        &[emergency(1, "")],
        &[emergency(1, "\n")],
        &[emergency(1, "\0")],
        &[emergency(1, &"x".repeat(1025))],
    ] {
        assert!(seal(Kind::Vault, &[], list).is_err());
    }
    for (kind, len) in [
        (Kind::Vault, (1 << 24) - 8),
        (Kind::File, (1 << 40) - 8),
        (Kind::File, u64::MAX),
    ] {
        assert!(seal_stream(kind, len, io::empty(), &[first], io::sink()).is_err());
    }
    for declared in [2, 4] {
        assert!(seal_stream(Kind::File, declared, &[0u8; 3][..], &[first], io::sink()).is_err());
    }
    let bytes = seal(Kind::Vault, &[], &[first]).unwrap();
    let other = phrase(3);
    for op in [
        Change::Add(first),
        Change::Revoke { id: 1, keep: &[] },
        Change::Revoke {
            id: 2,
            keep: &[first],
        },
        Change::Rekey(&[]),
        Change::Rekey(&[emergency(1, &other)]),
    ] {
        let mut out = Vec::new();
        assert!(rewrite_stream(Cursor::new(&bytes), first, op, &mut out).is_err());
        assert!(out.is_empty());
    }
}

#[test]
fn buckets_hide_adjacent_lengths_and_each_write_is_fresh() {
    let text = phrase(7);
    let slot = emergency(7, &text);
    let a = seal(Kind::Vault, &[], &[slot]).unwrap();
    let b = seal(Kind::Vault, &[1], &[slot]).unwrap();
    let c = seal(Kind::Vault, &[], &[slot]).unwrap();
    for item in [b, c] {
        assert_eq!(a.len(), item.len());
        assert!(a[..32] == item[..32] && a[72..84] == item[72..84]);
        for part in [32..48, 48..72, 84..100, 100..124, 124..172, 172..a.len()] {
            assert!(a[part.clone()] != item[part]);
        }
    }
}

proptest! {
    #![proptest_config(ProptestConfig {cases:5, failure_persistence:None,..ProptestConfig::default()})]
    #[test]
    fn add_revoke_and_rekey_preserve_data(n in 0usize..16384, id in 1u8..=8, is_file in any::<bool>()) {
        let kind=if is_file {Kind::File} else {Kind::Vault};
        let text=phrase(id);
        let aux=phrase(id+8);
        let keep=emergency(id,&text);
        let mut prf=Zeroizing::new([0;32]);
        getrandom::fill(&mut *prf).unwrap();
        let lost=Slot{id:id%8+1,factor:Factor::Device(&aux,&prf)};
        let msg=generated(n);
        let a=seal(kind,&msg,&[keep]).unwrap();
        let b=rewrite(&a,keep,Change::Add(lost)).unwrap();
        prop_assert!(a[32..72]!=b[32..72]);
        for s in [keep,lost] {prop_assert!(open(&b,kind,s).unwrap()[..]==msg[..]);}
        let c=rewrite(&b,keep,Change::Revoke{id:lost.id,keep:&[keep]}).unwrap();
        let d=rewrite(&c,keep,Change::Rekey(&[keep])).unwrap();
        prop_assert!(d[32..72]!=c[32..72] && d[84..172]!=c[84..172]);
        for item in [c,d] {
            prop_assert!(open(&item,kind,lost).is_err());
            prop_assert!(open(&item,kind,keep).unwrap()[..]==msg[..]);
        }
    }
}

struct Short<R>(R);
impl<R: Read> Read for Short<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = buf.len().min(137);
        self.0.read(&mut buf[..n])
    }
}
impl<R: Seek> Seek for Short<R> {
    fn seek(&mut self, p: SeekFrom) -> io::Result<u64> {
        self.0.seek(p)
    }
}

#[test]
fn full_frames_partial_frames_short_reads_and_streaming_rekey() {
    let text = phrase(4);
    let s = emergency(4, &text);
    for n in [BLOCK - 9, BLOCK - 8, 2 * BLOCK + 103] {
        let msg = generated(n);
        let mut bytes = Vec::new();
        seal_stream(Kind::File, n as u64, Short(&msg[..]), &[s], &mut bytes).unwrap();
        let p = padded_len(n as u64).unwrap() as usize;
        assert_eq!(bytes.len(), 172 + p + 32 * p.div_ceil(BLOCK));
        let mut next = Vec::new();
        rewrite_stream(
            Short(Cursor::new(&bytes)),
            s,
            Change::Rekey(&[s]),
            &mut next,
        )
        .unwrap();
        let mut out = Zeroizing::new(Vec::with_capacity(n));
        open_stream(Short(Cursor::new(&next)), Kind::File, s, &mut *out).unwrap();
        assert!(out[..] == msg[..]);
        assert!(rescue(&next, b"USBENC02", s.id, &text).unwrap()[..] == msg[..]);
    }
}

#[test]
fn rejects_tampering_truncation_reordering_and_grafts_before_emission() {
    let text = phrase(6);
    let s = emergency(6, &text);
    let other = phrase(3);
    let spare = emergency(3, &other);
    let msg = generated(BLOCK * 2 + 99);
    let bytes = seal(Kind::File, &msg, &[s, spare]).unwrap();
    let foreign = seal(Kind::File, &msg, &[s, spare]).unwrap();
    let offset = 264;
    let step = BLOCK + 32;
    let reject = |bad: &[u8]| {
        let mut dst = Zeroizing::new(Vec::new());
        assert!(open_stream(Cursor::new(bad), Kind::File, s, &mut *dst).is_err());
        assert!(dst.is_empty());
        assert!(recovery::recover(Cursor::new(bad), b"USBENC02", s.id, &text, &mut *dst).is_err());
        assert!(dst.is_empty());
    };
    for len in [0, 79, 80, offset - 1, offset + step, bytes.len() - 1] {
        reject(&bytes[..len]);
    }
    let mut tail = bytes.clone();
    tail.push(0);
    reject(&tail);
    for at in [
        0,
        7,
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
        32,
        48,
        72,
        80,
        81,
        82,
        84,
        124,
        171,
        offset,
        offset + step,
        bytes.len() - 1,
    ] {
        let mut bad = bytes.clone();
        bad[at] ^= if at == 7 { 3 } else { 1 };
        reject(&bad);
    }
    let mut bad = bytes.clone();
    bad[offset..offset + step * 2].rotate_left(step);
    reject(&bad);
    bad.copy_from_slice(&bytes);
    bad.copy_within(offset..offset + step, offset + step);
    reject(&bad);
    bad[offset + step..offset + 2 * step]
        .copy_from_slice(&foreign[offset + step..offset + 2 * step]);
    reject(&bad);
    let mut dst = Vec::new();
    assert!(rewrite_stream(Cursor::new(bad), s, Change::Rekey(&[s, spare]), &mut dst).is_err());
    assert!(dst.is_empty());
}
