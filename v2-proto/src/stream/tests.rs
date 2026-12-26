use super::*;
use proptest::prelude::*;

fn corrupt_padding(n: u64, pos: usize, value: u8) {
    let p = padded_len(n).unwrap();
    let h = Header::new(Kind::Vault, p, 1).unwrap();
    let mut frame = vec![0; p as usize + 32];
    frame[..8].copy_from_slice(&n.to_le_bytes());
    let offset = 8 + n as usize;
    frame[offset + pos % (p as usize - offset)] = value;
    assert!(check(&h, 0, &mut frame, &mut 0).is_err());
    assert!(frame.iter().all(|&b| b == 0));
}
#[test]
fn all_nonzero_values_at_each_padding_position_wipe() {
    for pos in 0..16 {
        for value in 1..=255 {
            corrupt_padding(248, pos, value)
        }
    }
}
proptest! {
    #![proptest_config(ProptestConfig{cases:256,failure_persistence:None,..ProptestConfig::default()})]
    #[test]
    fn nonzero_padding(n in 0u64..65536, offset in 0usize..8192, value in 1u8..=255) {
        corrupt_padding(n,offset,value);
    }
}
#[test]
fn invalid_length_is_rejected_and_wiped() {
    let h = Header::new(Kind::Vault, 26, 1).unwrap();
    for n in [0u64, 18, 19, 26, u64::MAX] {
        let mut frame = vec![0; 58];
        frame[..8].copy_from_slice(&n.to_le_bytes());
        assert!(check(&h, 0, &mut frame, &mut 0).is_err());
        assert!(frame.iter().all(|&b| b == 0));
    }
}
