//! Handle-relative I/O shared by the main application's vault and file jobs.
use std::{
    fs::File,
    io::{self, Result},
    path::Path,
};
#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub(crate) use windows::*;
#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub(crate) use unix::*;

fn invalid() -> io::Error {
    io::ErrorKind::InvalidInput.into()
}
fn valid(name: &str) -> Result<()> {
    // Decomposed source names must be opened exactly as enumerated. NFC applies
    // to the serialized name, never to the lookup on the source filesystem.
    usbvault_core::archive::normalize(name).map_err(|_| invalid())?;
    Ok(())
}
#[derive(Clone, Copy)]
pub enum Mode {
    Dir,
    Read,
    Any,
    Create(bool),
    Lock,
    Remove,
}
pub struct Space {
    pub short_names: bool,
    pub unit: u64,
    pub available: u64,
    pub fat: bool,
    pub limit: usize,
    #[cfg(windows)]
    pub acls: bool,
}
impl Space {
    pub fn check(&self, sizes: impl IntoIterator<Item = u64>) -> Result<()> {
        let mut units = 2u64;
        for size in sizes {
            if self.fat && size > u32::MAX as u64 {
                return Err(io::ErrorKind::FileTooLarge.into());
            }
            units = units
                .checked_add(size.div_ceil(self.unit))
                .and_then(|v| v.checked_add(1))
                .ok_or_else(invalid)?;
            if units > self.available {
                return Err(io::ErrorKind::StorageFull.into());
            }
        }
        Ok(())
    }
}
pub fn chain(path: &Path) -> Result<Vec<File>> {
    let (drive, rest) = root(path)?;
    let mut files = vec![drive];
    for name in rest.split(['\\', '/']).filter(|s| !s.is_empty()) {
        let parent = files.last().unwrap();
        files.push(at(parent, name, Mode::Dir)?);
    }
    Ok(files)
}
pub fn ensure(base: &File, name: &str) -> Result<File> {
    match at(base, name, Mode::Dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            drop(at(base, name, Mode::Create(true))?);
            sync_dir(base)?;
            at(base, name, Mode::Dir)
        }
        r => r,
    }
}
pub fn home() -> Result<std::path::PathBuf> {
    let exe = std::env::current_exe()?;
    let base = exe.parent().ok_or_else(invalid)?;
    let s = base.to_str().ok_or_else(invalid)?;
    let base = Path::new(s.strip_prefix(r"\\?\").unwrap_or(s));
    let upper = base.to_string_lossy().to_uppercase();
    if Path::new(&upper).starts_with(std::env::temp_dir().to_string_lossy().to_uppercase())
        || Path::new(&upper).components().any(|s| {
            matches!(
                s.as_os_str().to_str(),
                Some("TEMP" | "TMP" | "APPDATA" | ".CONFIG")
            )
        })
    {
        return Err(invalid());
    }
    Ok(base.to_owned())
}
