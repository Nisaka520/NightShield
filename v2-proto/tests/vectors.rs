#![forbid(unsafe_code)]
use std::io::Cursor;
use usbvault_v2_proto::{Factor, Kind, Slot, open_stream, recovery};
use zeroize::Zeroizing;

#[test]
fn independent_libsodium_and_openssl_vectors() {
    let text = Zeroizing::new((65..81).map(char::from).collect::<String>());
    let s = Slot {
        id: 7,
        factor: Factor::Emergency(&text),
    };
    let cases: &[(&[u8], Kind, Option<usize>)] = &[
        (include_bytes!("vectors/empty.bin"), Kind::Vault, Some(0)),
        (include_bytes!("vectors/file.bin"), Kind::File, Some(257)),
        (include_bytes!("vectors/inner.bin"), Kind::Vault, None),
        (include_bytes!("vectors/padding.bin"), Kind::Vault, None),
        (include_bytes!("vectors/length.bin"), Kind::Vault, None),
    ];
    for &(bytes, k, len) in cases {
        let magic = if k == Kind::File {
            b"USBENC02"
        } else {
            b"USBVLT02"
        };
        let mut normal = Zeroizing::new(Vec::with_capacity(bytes.len()));
        let mut rescue = Zeroizing::new(Vec::with_capacity(bytes.len()));
        assert_eq!(
            open_stream(Cursor::new(bytes), k, s, &mut *normal).is_ok(),
            len.is_some()
        );
        assert_eq!(
            recovery::recover(Cursor::new(bytes), magic, s.id, &text, &mut *rescue).is_ok(),
            len.is_some()
        );
        for out in [normal, rescue] {
            assert_eq!(out.len(), len.unwrap_or(0));
            assert!(
                out.iter()
                    .enumerate()
                    .all(|(i, &x)| x == (29 * i + 7) as u8)
            );
        }
    }
}
