#![forbid(unsafe_code)]
use proptest::prelude::*;
use usbvault_v2_proto::{padded_len, padme};

const LIMIT: u64 = 1 << 40;

#[test]
fn buckets_and_boundaries() {
    for (input, out) in [
        (0, 0),
        (1, 1),
        (8, 8),
        (9, 10),
        (10, 10),
        (15, 16),
        (16, 16),
        (17, 18),
        (257, 272),
    ] {
        assert_eq!(padme(input).unwrap(), out);
    }
    let mut last = 0;
    for n in 0..=1_048_576 {
        let p = padded_len(n).unwrap();
        assert!(p >= last && p >= n + 9 && 100 * (p - n - 9) <= 12 * (n + 9));
        assert!(last == p || padded_len(n + 1).unwrap() == p);
        last = p;
    }
    for e in 4..=40 {
        let x = 1u64 << e;
        assert_eq!(padme(x - 1).unwrap(), x);
        assert_eq!(padme(x).unwrap(), x);
        assert!(padme(x + 1).unwrap() > x);
    }
    assert!(padme(u64::MAX).is_err());
    assert!(padded_len(u64::MAX - 4).is_err());
}

proptest! {
    #![proptest_config(ProptestConfig {cases:2048, failure_persistence:None,..ProptestConfig::default()})]
    #[test]
    fn monotone_canonical_bounded_and_nonunique(n in 0..=LIMIT-9, other in 0..=LIMIT-9) {
        let p=padded_len(n).unwrap();
        prop_assert!(p>=n+9 && p<=LIMIT);
        prop_assert!(100*(p-n-9)<=12*(n+9));
        prop_assert_eq!(padme(p).unwrap(),p);
        prop_assert!(n>other || p<=padded_len(other).unwrap());
        prop_assert!((n>0 && padded_len(n-1).unwrap()==p) || padded_len(n+1).unwrap()==p);
    }
}
