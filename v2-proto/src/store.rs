#![forbid(unsafe_code)]
//! Single-writer store in a private, trusted portable directory. Never follows a v1 path.
use crate::{Change, Error, Kind, Result, Slot, crypto, open_stream, rewrite, seal, wire::Header};
use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{self, Read, Seek, Write},
    path::{Path, PathBuf},
};
use subtle::ConstantTimeEq;

const LIVE: &str = "usbvault-v2-proto.vault";
const PENDING: &str = "usbvault-v2-proto.pending";
const HIST: &str = "usbvault-v2-proto.history-pending";

fn home() -> Result<PathBuf> {
    let exe = env::current_exe()?;
    Ok(exe.parent().ok_or(Error::Invalid)?.to_owned())
}
fn backup(dir: &Path, n: usize) -> PathBuf {
    dir.join(format!("{LIVE}.bak{n}"))
}
fn regular(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_file() => Ok(true),
        Ok(_) => Err(Error::Invalid),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}
fn staged(path: &Path, run: impl FnOnce(File) -> Result<()>) -> Result<()> {
    let f = OpenOptions::new().write(true).create_new(true).open(path)?;
    let result = run(f);
    if result.is_err() {
        let _ = fs::remove_file(path);
    }
    result
}
fn sync_dir(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    File::open(dir)?.sync_all()?;
    #[cfg(not(unix))]
    let _ = dir;
    Ok(())
}
fn read_previous(path: &Path) -> Result<Option<Vec<u8>>> {
    if !regular(path)? {
        return Ok(None);
    }
    let mut f = File::open(path)?;
    let h = Header::read(&mut f)?;
    if h.kind != Kind::Vault {
        return Err(Error::Invalid);
    }
    f.rewind()?;
    let mut bytes = vec![0; h.disk_len() as usize];
    f.read_exact(&mut bytes)?;
    if f.read(&mut [0])? != 0 {
        return Err(Error::Invalid);
    }
    Ok(Some(bytes))
}

enum Operation<'a> {
    Save(&'a [u8], &'a [Slot<'a>]),
    Edit(Slot<'a>, Change<'a>),
}
fn prepare(previous: Option<&[u8]>, op: Operation<'_>) -> Result<Vec<u8>> {
    match op {
        Operation::Save(input, slots) => {
            if let Some(old) = previous {
                let h = Header::read(&mut io::Cursor::new(old))?;
                if slots.len() != h.records().count() {
                    return Err(Error::Invalid);
                }
                // Saving content must not silently replace or drop a retained factor.
                let first = slots[0];
                open_stream(io::Cursor::new(old), Kind::Vault, first, io::sink())?;
                let root = crypto::unlock(&h, first)?;
                for d in h.records() {
                    let &s = slots.iter().find(|s| s.id == d[0]).ok_or(Error::Invalid)?;
                    if s.id != first.id && !bool::from(crypto::unlock(&h, s)?[..].ct_eq(&root[..]))
                    {
                        return Err(Error::Invalid);
                    }
                }
            }
            seal(Kind::Vault, input, slots)
        }
        Operation::Edit(s, op) => rewrite(previous.ok_or(Error::Invalid)?, s, op),
    }
}
fn commit(dir: &Path, op: Operation<'_>) -> Result<()> {
    let pending = dir.join(PENDING);
    let live = dir.join(LIVE);
    staged(&pending, |mut tmp| {
        let prev = read_previous(&live)?;
        let next = prepare(prev.as_deref(), op)?;
        tmp.write_all(&next)?;
        tmp.sync_all()?;
        drop(tmp);
        if let Some(old) = prev {
            let hist = dir.join(HIST);
            for n in 1..=5 {
                regular(&backup(dir, n))?;
            }
            staged(&hist, |mut copy| {
                copy.write_all(&old)?;
                copy.sync_all()?;
                drop(copy);
                for n in (1..5).rev() {
                    let src = backup(dir, n);
                    if regular(&src)? {
                        fs::rename(src, backup(dir, n + 1))?;
                    }
                }
                fs::rename(&hist, backup(dir, 1))?;
                Ok(())
            })?;
            sync_dir(dir)?;
        }
        fs::rename(&pending, &live)?;
        sync_dir(dir)
    })
}
/// Create or replace a snapshot. Supply the complete existing slot set when updating.
pub fn save_vault(input: &[u8], slots: &[Slot<'_>]) -> Result<()> {
    commit(&home()?, Operation::Save(input, slots))
}
/// Authenticated, atomic add/revoke/rekey for the portable snapshot.
pub fn change_slots(proof: Slot<'_>, change: Change<'_>) -> Result<()> {
    commit(&home()?, Operation::Edit(proof, change))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Factor, open};
    use zeroize::Zeroizing;
    #[test]
    fn five_encrypted_backups_busy_path_and_failed_save_preserve_current() {
        let mut id = [0; 16];
        getrandom::fill(&mut id).unwrap();
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join("tmp");
        fs::create_dir_all(&root).unwrap();
        let dir = root.join(format!("synthetic-{:x}", u128::from_le_bytes(id)));
        fs::create_dir(&dir).unwrap();
        let text = Zeroizing::new((65..81).map(char::from).collect::<String>());
        let s = Slot {
            id: 5,
            factor: Factor::Emergency(&text),
        };
        for generation in 0u8..=6 {
            commit(&dir, Operation::Save(&[generation], &[s])).unwrap();
        }
        let live = dir.join(LIVE);
        let before = fs::read(&live).unwrap();
        let other = Slot {
            id: 5,
            factor: Factor::Emergency(&text[..8]),
        };
        assert!(commit(&dir, Operation::Save(&[7], &[other])).is_err());
        assert!(fs::read(&live).unwrap() == before);
        let busy = dir.join(PENDING);
        File::create_new(&busy).unwrap();
        assert!(commit(&dir, Operation::Save(&[7], &[s])).is_err());
        assert!(busy.exists() && fs::read(&live).unwrap() == before);
        fs::remove_file(busy).unwrap();
        commit(&dir, Operation::Edit(s, Change::Rekey(&[s]))).unwrap();
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 6);
        let now = fs::read(&live).unwrap();
        assert!(now != before && open(&now, Kind::Vault, s).unwrap()[..] == [6]);
        for i in 1..=5 {
            let name = backup(&dir, i);
            let bytes = fs::read(&name).unwrap();
            assert!(open(&bytes, Kind::Vault, s).unwrap()[..] == [(7 - i) as u8]);
            fs::remove_file(name).unwrap();
        }
        fs::remove_file(live).unwrap();
        fs::remove_dir(dir).unwrap();
    }
}
