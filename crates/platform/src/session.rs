//! Session liveness and guarded, foreground-only clipboard export.
use crate::fs_guard::{self as guard, Identity};
use std::{fs::File, io};
fn denied() -> io::Error {
    io::ErrorKind::PermissionDenied.into()
}
pub struct Monitor {
    dirs: Vec<File>,
    id: Identity,
    #[cfg(windows)]
    power: windows::Power,
}
impl Monitor {
    pub fn new() -> io::Result<Self> {
        let dirs = guard::chain(&guard::home()?)?;
        let id = guard::identity(dirs.last().unwrap(), true)?;
        Ok(Self {
            dirs,
            id,
            #[cfg(windows)]
            power: windows::Power::new()?,
        })
    }
    pub fn check(&self) -> io::Result<()> {
        #[cfg(windows)]
        self.power.check()?;
        if guard::identity(self.dirs.last().unwrap(), true)? != self.id {
            return Err(denied());
        }
        Ok(())
    }
}
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::Clipboard;

fn escaped(out: &mut impl std::fmt::Write, text: &str) -> std::fmt::Result {
    write!(out, "{text:?}")
}

pub fn show_escaped(text: &str) -> io::Result<()> {
    #[cfg(windows)]
    {
        windows::show(text)
    }
    #[cfg(unix)]
    {
        use std::io::Write;
        let mut buf = zeroize::Zeroizing::new(String::with_capacity(2 + 12 * text.len()));
        escaped(&mut *buf, text).map_err(|_| denied())?;
        io::stdout().write_all(buf.as_bytes())
    }
}
#[cfg(unix)]
pub struct Clipboard;
#[cfg(unix)]
impl Clipboard {
    pub fn copy(_: &str) -> io::Result<Self> {
        Err(io::ErrorKind::Unsupported.into())
    }
    pub fn clear(&mut self) -> io::Result<bool> {
        Ok(false)
    }
}

#[cfg(any(windows, test))]
fn matches(
    seq: u32,
    current: u32,
    tag: &[u8],
    found: &[u8],
    text: &[u16],
    contents: &[u16],
) -> bool {
    seq != 0 && seq == current && tag == found && text == contents
}
#[cfg(test)]
mod tests {
    #[test]
    fn display_escapes_control_and_direction_overrides() {
        let mut buf = String::new();
        super::escaped(
            &mut buf,
            "\x1b[31m\r\n\u{009b}\u{061c}\u{200e}\u{200f}\u{202e}\u{2066}\u{2069}",
        )
        .unwrap();
        assert!(buf.is_ascii() && !buf.chars().any(char::is_control));
    }
    #[test]
    fn respects_same_text_recopied_by_user() {
        let tag = [1; 16];
        let txt = [70, 0];
        assert!(super::matches(12, 12, &tag, &tag, &txt, &txt));
        assert!(!super::matches(12, 13, &tag, &tag, &txt, &txt));
        assert!(!super::matches(12, 12, &tag, &[2; 16], &txt, &txt));
        assert!(!super::matches(12, 12, &tag, &tag, &txt, &[65, 0]));
    }
}
