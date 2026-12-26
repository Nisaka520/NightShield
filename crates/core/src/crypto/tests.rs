use super::*;

#[test]
fn factor_transfer_keeps_both_allocations_in_place() {
    let k = new_keyfile().unwrap();
    let location = k.as_ptr();
    let input = Secret::new(b"test-only-session".to_vec());
    let address = input.as_ptr();
    let f = Factors::new(input, Some(k)).unwrap();
    assert!(f.password.as_ptr() == address);
    assert!(f.key.as_ref().unwrap().as_ptr() == location);
}

#[test]
fn counter_bounds_and_aad_layout_without_encryption() {
    let mut h = Header::fresh(Kind::Archive, BLOCK + 1, Cost::Standard, false, None).unwrap();
    // Arithmetic and parser fixtures only. Never pass these to a cipher.
    h.bytes[48..71].fill(u8::MAX);
    h.bytes[71] = 7;
    let carried = h.nonce(1).unwrap();
    assert!(carried[..23].iter().all(|b| *b == 0) && carried[23] == 8);
    let (_, aad, n) = context(&h, 1, 1).unwrap();
    assert!(n == 96 && aad[..80] == h.bytes && aad[80..] == h.frame(1).unwrap());
    h.bytes[71] = u8::MAX;
    assert!(h.nonce(1).is_err());
    assert!(Header::parse(h.bytes, BLOCK + 145).is_err());
    let v = Header::fresh(Kind::Vault, 32, Cost::Standard, false, None).unwrap();
    let (_, aad, n) = context(&v, 0, 32).unwrap();
    assert!(n == 80 && aad[..n] == v.bytes);
}

#[test]
fn session_rejects_old_salt_or_overlapping_ranges() {
    let mut used = header::Reservations::default();
    let mut first = Header::fresh(Kind::Archive, 3 * BLOCK, Cost::Standard, false, None).unwrap();
    // Simulate a counter carry in reservation metadata only. No encryption.
    first.bytes[48] = 255;
    let next = Header::fresh(Kind::Vault, 32, Cost::Standard, false, None).unwrap();
    used.reserve(&first, None).unwrap();
    used.reserve(&next, None).unwrap();
    let mut bad = next.clone();
    random(&mut bad.bytes[32..48]).unwrap();
    bad.bytes[48..72].copy_from_slice(&first.nonce(1).unwrap());
    assert_eq!(used.reserve(&bad, Some(&next)), Err(Error::Random));
    bad.bytes[32..48].copy_from_slice(first.salt());
    random(&mut bad.bytes[48..72]).unwrap();
    assert_eq!(used.reserve(&bad, None), Err(Error::Random));
}

#[test]
fn zeroizes_workspace_and_failed_decryption() {
    let mut work = Workspace(vec![Block::new(); 3]);
    for b in &mut work.0 {
        b.as_mut().fill(17)
    }
    work.wipe();
    assert!(work.0.iter().all(|b| b.as_ref().iter().all(|v| *v == 0)));
    let factors = input("test-only-wipe", None);
    let blob = seal_vault(sample(), Cost::Standard, &factors, None).unwrap();
    let mut reader = Reader::new(vault_header(&blob).unwrap(), &factors).unwrap();
    let mut body = Secret::new(blob[80..112].to_vec());
    let mut tag: [u8; 16] = blob[112..].try_into().unwrap();
    tag[0] ^= 1;
    assert!(reader.open_next(&[], &mut body, tag).is_err());
    assert!(body.iter().all(|v| *v == 0));
    assert!(reader.finish().is_err());
}

#[test]
fn entropy_failure_or_repeated_draw_is_fatal() {
    let prev = Header::fresh(Kind::Vault, 32, Cost::Standard, false, None).unwrap();
    for fail_at in [0, 1] {
        let mut position = 0;
        let failed = Header::generate(
            Kind::Vault,
            32,
            Cost::Standard,
            false,
            Some(&prev),
            |bytes| {
                if position == fail_at {
                    return Err(Error::Random);
                }
                position += 1;
                random(bytes)
            },
        );
        assert_eq!(failed, Err(Error::Random));
    }
    for repeated_len in [16, 24] {
        let result = Header::generate(
            Kind::Vault,
            32,
            Cost::Standard,
            false,
            Some(&prev),
            |bytes| {
                if bytes.len() != repeated_len {
                    return random(bytes);
                }
                let offset = if repeated_len == 16 { 32 } else { 48 };
                bytes.copy_from_slice(&prev.as_bytes()[offset..offset + repeated_len]);
                Ok(())
            },
        );
        assert_eq!(result, Err(Error::Random));
    }
}

#[test]
fn high_cost_roundtrip_and_authenticated_cost_field() {
    let factors = input("test-only-high-cost", Some(new_keyfile().unwrap()));
    let snapshot = sample();
    let mut blob = seal_vault(snapshot.clone(), Cost::High, &factors, None).unwrap();
    assert!(open_vault(&blob, &factors).unwrap().1 == snapshot);
    blob[16..20].copy_from_slice(&(Cost::Standard as u32).to_le_bytes());
    assert!(matches!(
        open_vault(&blob, &factors),
        Err(Error::Authentication)
    ));
}
fn input(p: &str, k: Option<Keyfile>) -> Factors {
    Factors::new(Secret::new(p.as_bytes().to_vec()), k).unwrap()
}
fn sample() -> Secret {
    let mut v = Secret::new(vec![0u8; 32]);
    v[..4].copy_from_slice(b"VDB1");
    random(&mut v[4..20]).unwrap();
    v[20] = 1;
    v
}

#[test]
fn header_sizes_and_limits() {
    assert_eq!(Header::disk_size(Kind::Vault, 32), Ok(128));
    for (l, n) in [(25, 137), (40, 152), (BLOCK, 1048688), (BLOCK + 1, 1048721)] {
        assert_eq!(Header::disk_size(Kind::Archive, l), Ok(n));
    }
    for (kind, n) in [
        (Kind::Vault, 31),
        (Kind::Vault, MAX_LIBRARY + 1),
        (Kind::Archive, 24),
        (Kind::Archive, u64::MAX),
    ] {
        assert_eq!(Header::disk_size(kind, n), Err(Error::Format));
    }
    let h = Header::fresh(Kind::Vault, 32, Cost::High, false, None).unwrap();
    for i in [0, 8, 10, 12, 13, 14, 16, 20, 24, 28, 72] {
        let mut bad = h.bytes;
        bad[i] ^= 1;
        assert_eq!(Header::parse(bad, 128), Err(Error::Format));
    }
    assert!(Header::parse(h.bytes, 129).is_err());
}

#[test]
fn random_nonces_and_sequence() {
    let mut salts = std::collections::HashSet::new();
    let mut used = std::collections::HashSet::new();
    for _ in 0..512 {
        let h = Header::fresh(Kind::Archive, 259 * BLOCK, Cost::Standard, false, None).unwrap();
        assert!(salts.insert(h.salt().to_vec()));
        for i in 0..h.chunks() {
            assert!(used.insert(h.nonce(i).unwrap()));
        }
        assert!(h.nonce(h.chunks()).is_err());
        assert_eq!(h.frame(258).unwrap()[12], 1);
    }
}

#[test]
fn strict_inputs() {
    for p in ["", "\n", "x\0", "x\r"] {
        assert!(Factors::new(Secret::new(p.as_bytes().to_vec()), None).is_err());
    }
    let raw = new_keyfile().unwrap();
    assert!(read_keyfile(&raw[..31]).is_err());
    assert!(read_keyfile(&raw[..]).is_ok());
    assert!(read_keyfile((&raw[..]).chain(&raw[..1])).is_err());
}

#[test]
fn vault_wrong_password_keyfile_and_tampering() {
    let pw = "test-only-password";
    let good = input(pw, Some(new_keyfile().unwrap()));
    let plain = sample();
    let blob = seal_vault(plain.clone(), Cost::Standard, &good, None).unwrap();
    let (h, restored) = open_vault(&blob, &good).unwrap();
    assert!(plain == restored);
    let bad_pw = input("test-only-wrong", good.key.clone());
    for wrong in [
        bad_pw,
        input(pw, None),
        input(pw, Some(new_keyfile().unwrap())),
    ] {
        assert!(matches!(
            open_vault(&blob, &wrong),
            Err(Error::Authentication)
        ));
    }
    for i in [32, 48, 80, 127] {
        let mut tampered = blob.clone();
        tampered[i] ^= 1;
        assert!(matches!(
            open_vault(&tampered, &good),
            Err(Error::Authentication)
        ));
    }
    let again = seal_vault(plain, Cost::Standard, &good, Some(&h)).unwrap();
    assert_ne!(blob[32..48], again[32..48]);
    assert_ne!(blob[48..72], again[48..72]);
}

#[test]
fn standard_single_factor_and_identity() {
    let f = input("test-only-single", None);
    let plain = sample();
    let blob = seal_vault(plain.clone(), Cost::Standard, &f, None).unwrap();
    assert!(open_vault(&blob, &f).unwrap().1 == plain);
    let mut buf = sample();
    let ptr = buf.as_ptr();
    assert_eq!(V1::before_seal(&mut buf).as_ptr(), ptr);
    assert_eq!(V1::after_open(&mut buf).as_ptr(), ptr);
}

#[test]
fn password_change_preserves_the_original_second_factor() {
    let keyfile = new_keyfile().unwrap();
    let factors = |suffix: u8, key| {
        let input = [b"synthetic-".as_slice(), &[suffix]].concat();
        Factors::new(Secret::new(input), key).unwrap()
    };
    let old = factors(b'a', Some(keyfile.clone()));
    assert!(!factors(b'a', Some(keyfile.clone())).is_password_change_from(&old));
    assert!(!factors(b'b', None).is_password_change_from(&old));
    assert!(!factors(b'b', Some(new_keyfile().unwrap())).is_password_change_from(&old));
    assert!(factors(b'b', Some(keyfile)).is_password_change_from(&old));
}
