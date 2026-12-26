#![forbid(unsafe_code)]
//! Experimental byte containers. Only the portable vault store touches the filesystem.
//! Supply stable, rewindable ciphertext and a transactional destination to streaming APIs.
mod crypto;
pub mod recovery;
pub mod store;
mod stream;
mod wire;

use std::{fmt, io};
pub use stream::{open, open_stream, rewrite, rewrite_stream, seal, seal_stream};
pub use wire::{BLOCK, Kind, padded_len, padme};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    Invalid,
    Io(io::ErrorKind),
    Random,
    Resource,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Invalid => "invalid input, unlock failure or damaged container",
            Self::Io(_) => "container I/O failure",
            Self::Random => "system randomness unavailable",
            Self::Resource => "insufficient resources",
        })
    }
}
impl std::error::Error for Error {}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            Self::Invalid
        } else {
            Self::Io(e.kind())
        }
    }
}
pub type Result<T> = std::result::Result<T, Error>;

/// Caller owns and wipes the borrowed material. Device input is a stable PRF result.
#[derive(Clone, Copy)]
pub enum Factor<'a> {
    Password(&'a str),
    Keyfile(&'a str, &'a [u8; 32]),
    Device(&'a str, &'a [u8; 32]),
    Emergency(&'a str),
}
impl<'a> Factor<'a> {
    fn parts(self) -> (u8, &'a str, &'a [u8]) {
        match self {
            Self::Password(s) => (0, s, &[]),
            Self::Keyfile(s, b) => (1, s, b),
            Self::Device(s, b) => (2, s, b),
            Self::Emergency(s) => (3, s, &[]),
        }
    }
}
#[derive(Clone, Copy)]
pub struct Slot<'a> {
    pub id: u8,
    pub factor: Factor<'a>,
}
impl Slot<'_> {
    fn validate(self) -> Result<()> {
        let (_, s, _) = self.factor.parts();
        if !(1..=8).contains(&self.id)
            || !(1..=1024).contains(&s.len())
            || s.contains(['\0', '\r', '\n'])
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}
/// Revoke and rekey require proof of every retained slot, in any order.
pub enum Change<'a> {
    Add(Slot<'a>),
    Revoke { id: u8, keep: &'a [Slot<'a>] },
    Rekey(&'a [Slot<'a>]),
}
