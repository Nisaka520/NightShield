//! PKG1 archive index and authenticated streaming I/O.
mod index;
mod stream;
#[cfg(test)]
mod tests;
use crate::crypto;
pub use index::*;
pub use stream::*;

#[derive(Debug)]
pub enum Error {
    Crypto(crypto::Error),
    Io(std::io::Error),
    Path,
    Format,
    Memory,
    Changed,
    Cancelled,
    Cleanup,
    Space,
}
impl From<crypto::Error> for Error {
    fn from(v: crypto::Error) -> Self {
        Self::Crypto(v)
    }
}
impl From<std::io::Error> for Error {
    fn from(v: std::io::Error) -> Self {
        Self::Io(v)
    }
}
pub type Result<T> = std::result::Result<T, Error>;
