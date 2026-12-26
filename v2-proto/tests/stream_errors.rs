#![forbid(unsafe_code)]
use std::io::{self, Cursor, Read, Seek, SeekFrom, Write};
use usbvault_v2_proto::{
    Change, Error, Factor, Kind, Slot, open, open_stream, recovery, rewrite, seal, seal_stream,
};
use zeroize::Zeroizing;

struct ChangeOnRewind {
    src: Cursor<Vec<u8>>,
    passes: usize,
    at: usize,
}
impl Read for ChangeOnRewind {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.src.read(buf)
    }
}
impl Seek for ChangeOnRewind {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        if pos == SeekFrom::Start(0) {
            self.passes += 1;
            if self.passes == 2 {
                self.src.get_mut()[self.at] ^= 1;
            }
        }
        self.src.seek(pos)
    }
}
struct Refuse;
impl Write for Refuse {
    fn write(&mut self, _: &[u8]) -> io::Result<usize> {
        Err(io::ErrorKind::WriteZero.into())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

#[test]
fn recheck_input_and_propagate_output_failure() {
    let fixture = include_bytes!("vectors/file.bin");
    let text = Zeroizing::new((65..81).map(char::from).collect::<String>());
    let s = Slot {
        id: 7,
        factor: Factor::Emergency(&text),
    };
    for at in [32, fixture.len() - 1] {
        let src = || ChangeOnRewind {
            src: Cursor::new(fixture.to_vec()),
            passes: 0,
            at,
        };
        let mut out = Zeroizing::new(Vec::new());
        assert!(open_stream(src(), Kind::File, s, &mut *out).is_err());
        assert!(out.is_empty());
        assert!(recovery::recover(src(), b"USBENC02", 7, &text, &mut *out).is_err());
        assert!(out.is_empty());
    }
    assert_eq!(
        open_stream(Cursor::new(fixture), Kind::File, s, Refuse),
        Err(Error::Io(io::ErrorKind::WriteZero))
    );
    assert!(recovery::recover(Cursor::new(fixture), b"USBENC02", 7, &text, Refuse).is_err());
    assert_eq!(
        seal_stream(Kind::Vault, 0, io::empty(), &[s], Refuse),
        Err(Error::Io(io::ErrorKind::WriteZero))
    );
}

#[test]
fn revoke_requires_all_survivors_but_no_lost_factor() {
    let text = Zeroizing::new((65..81).map(char::from).collect::<String>());
    let spare = Slot {
        id: 1,
        factor: Factor::Emergency(&text),
    };
    let mut a = Zeroizing::new([0; 32]);
    let mut b = Zeroizing::new([0; 32]);
    getrandom::fill(&mut *a).unwrap();
    getrandom::fill(&mut *b).unwrap();
    let lost = Slot {
        id: 3,
        factor: Factor::Device(&text[..12], &a),
    };
    let main = Slot {
        id: 5,
        factor: Factor::Device(&text[..12], &b),
    };
    let old = seal(Kind::Vault, &[9], &[spare, lost, main]).unwrap();
    assert!(
        rewrite(
            &old,
            main,
            Change::Revoke {
                id: 3,
                keep: &[main]
            }
        )
        .is_err()
    );
    let current = rewrite(
        &old,
        spare,
        Change::Revoke {
            id: 3,
            keep: &[main, spare],
        },
    )
    .unwrap();
    for s in [spare, main] {
        assert!(open(&current, Kind::Vault, s).unwrap()[..] == [9]);
    }
    assert!(open(&current, Kind::Vault, lost).is_err());
    assert!(open(&current, Kind::Vault, Slot { id: 5, ..lost }).is_err());
    let mut graft = old[..356].to_vec();
    graft.extend(&current[264..]);
    assert!(open(&graft, Kind::Vault, lost).is_err());
    assert!(open(&old, Kind::Vault, lost).is_ok());
}
