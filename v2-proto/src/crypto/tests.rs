use super::*;
use crate::{Factor, padded_len};
use proptest::prelude::*;

fn synthetic(p: u64) -> (Header, Secret) {
    let mut h = Header::new(Kind::Vault, p, 2).unwrap();
    fresh(&mut h.raw[32..72]).unwrap();
    let mut root = Secret::default();
    fresh(&mut root[..]).unwrap();
    (h, root)
}

fn must_reject(h: &Header, root: &Secret, mut f: Vec<u8>) {
    assert!(decrypt(h, root, 0, &mut f).is_err());
    assert!(f.iter().all(|&x| x == 0));
}

#[test]
fn every_header_and_outer_bit_is_authenticated_and_wiped() {
    let (mut h, root) = synthetic(26);
    let mut valid = vec![1; 58];
    encrypt(&h, &root, 0, &mut valid).unwrap();
    for j in 0..valid.len() * 8 {
        let mut f = valid.clone();
        f[j / 8] ^= 1 << (j % 8);
        must_reject(&h, &root, f);
    }
    for j in 0..h.raw.len() * 8 {
        h.raw[j / 8] ^= 1 << (j % 8);
        must_reject(&h, &root, valid.clone());
        h.raw[j / 8] ^= 1 << (j % 8);
    }
}

// Seal each synthetic damaged inner record exactly once under a fresh outer key.
fn inner_bit(p: usize, j: usize) {
    let (h, root) = synthetic(p as u64);
    let m = material(&h, &root, 0).unwrap();
    let aad = h.aad(0);
    let mut f = vec![1; p + 32];
    let (nested, outer) = f.split_at_mut(p + 16);
    let (msg, it) = nested.split_at_mut(p);
    it.copy_from_slice(
        &Inner::new((&*m.inner).into())
            .encrypt_in_place_detached((&m.g).into(), &aad, msg)
            .unwrap(),
    );
    nested[j / 8] ^= 1 << (j % 8);
    outer.copy_from_slice(
        &XChaCha20Poly1305::new((&*m.outer).into())
            .encrypt_in_place_detached((&m.x).into(), &aad, nested)
            .unwrap(),
    );
    must_reject(&h, &root, f);
}
#[test]
fn every_inner_bit_fails_under_valid_outer_and_wipes() {
    for j in 0..(26 + 16) * 8 {
        inner_bit(26, j)
    }
}
proptest! {
    #![proptest_config(ProptestConfig {cases:128,failure_persistence:None,..ProptestConfig::default()})]
    #[test]
    fn inner_and_outer_random_position(n in 0u64..8192, bit in any::<u32>()) {
        let p=padded_len(n).unwrap();
        inner_bit(p as usize,bit as usize % ((p as usize+16)*8));
        let (h,root)=synthetic(p);
        let mut f=vec![1;p as usize +32];
        encrypt(&h,&root,0,&mut f).unwrap();
        let pos=bit as usize % (f.len()*8);
        f[pos/8]^=1<<(pos%8);
        must_reject(&h,&root,f);
    }
}

#[test]
fn separate_domains_and_frame_indices() {
    let (h, root) = synthetic(10);
    let m = material(&h, &root, 0).unwrap();
    let n = material(&h, &root, 1).unwrap();
    assert!(m.outer[..] != m.inner[..] && n.outer[..] != m.outer[..] && n.inner[..] != m.inner[..]);
    assert!(m.x[..12] != m.g && m.x != n.x && m.g != n.g);
}

#[test]
fn rotation_replaces_vmk_and_retired_material_cannot_open_new_body() {
    let words = Zeroizing::new((65..81).map(char::from).collect::<String>());
    let one = Slot {
        id: 1,
        factor: Factor::Emergency(&words),
    };
    let two = Slot {
        id: 2,
        factor: Factor::Password(&words[..9]),
    };
    let (h, root) = create(Kind::Vault, 10, &[one, two]).unwrap();
    let (next, updated) = change(
        &h,
        &root,
        Change::Revoke {
            id: 2,
            keep: &[one],
        },
    )
    .unwrap();
    let (last, rotated) = change(&next, &updated, Change::Rekey(&[one])).unwrap();
    assert!(root[..] != updated[..] && updated[..] != rotated[..]);
    assert!(unlock(&next, two).is_err());
    for (header, new, old) in [(&next, &updated, &root), (&last, &rotated, &updated)] {
        let mut f = vec![0; 42];
        encrypt(header, new, 0, &mut f).unwrap();
        must_reject(header, old, f);
    }
}
