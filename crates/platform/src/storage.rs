//! Vault storage. Only ciphertext is ever written. A held lease protects against
//! other instances of this application. No caller-supplied vault file names.
use crate::fs_guard::{self as guard, Mode, at, ensure, identity as file_id, publish, sync_dir};
use std::cell::Cell;
#[cfg(test)]
use std::{fs, path::PathBuf};
use std::{
    fs::File,
    io::{self, Read, Seek, Write},
    path::Path,
};
use usbvault_core::crypto::{self, Cost, Factors, Header, MAX_LIBRARY, Secret};
use zeroize::Zeroizing;

const KEEP: usize = 5;
const LIMIT: u64 = MAX_LIBRARY + 96;
#[derive(Debug)]
pub enum Error {
    Io(io::Error),
    Crypto(crypto::Error),
    Conflict,
    InvalidSnapshot,
    UnsafePath,
    Unconfirmed,
}
impl From<io::Error> for Error {
    fn from(v: io::Error) -> Self {
        Self::Io(v)
    }
}
impl From<crypto::Error> for Error {
    fn from(v: crypto::Error) -> Self {
        Self::Crypto(v)
    }
}
pub type Result<T> = std::result::Result<T, Error>;

#[derive(PartialEq, Eq, Clone)]
pub struct Revision {
    header: Header,
    tag: [u8; 16],
    id: [u8; 16],
    generation: u64,
}
impl Revision {
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn cost(&self) -> Cost {
        self.header.cost()
    }
}
pub struct Saved {
    pub revision: Revision,
    pub rotation_warning: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    PartialWrite,
    BeforeSync,
    BackupSync,
    Prepared,
    BackedUp,
    BeforePublish,
    Replaced,
    PublishedSync,
    DirectorySync,
    Verified,
    Rotating,
}

pub struct Store {
    _parents: Vec<File>,
    data: File,
    pinned: guard::Identity,
    uncertain: Cell<bool>,
    #[cfg(test)]
    root: PathBuf,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Origin {
    Main,
    Backup,
    Pending,
    PendingBackup,
    Recovered,
}
pub struct Candidate {
    pub origin: Origin,
    name: String,
    revision: Option<Revision>,
}
impl Candidate {
    pub fn name(&self) -> &str {
        &self.name
    }
    pub fn revision(&self) -> Option<&Revision> {
        self.revision.as_ref()
    }
}
impl Revision {
    pub fn vault_id(&self) -> [u8; 16] {
        self.id
    }
}
fn load_from(mut file: &File) -> Result<Vec<u8>> {
    file_id(file, false)?;
    file.rewind()?;
    let len = file.metadata()?.len();
    if !(128..=LIMIT).contains(&len) {
        return Err(Error::InvalidSnapshot);
    }
    let mut bytes = vec![0; len as usize];
    file.read_exact(&mut bytes)?;
    if file.read(&mut [0; 1])? != 0 {
        return Err(Error::Conflict);
    }
    crypto::vault_header(&bytes)?;
    Ok(bytes)
}
fn load(base: &File, name: &str) -> Result<Vec<u8>> {
    load_from(&at(base, name, Mode::Read)?)
}
fn token() -> Result<String> {
    let mut r = [0; 16];
    getrandom::fill(&mut r).map_err(|_| crypto::Error::Random)?;
    Ok(format!("{:032x}", u128::from_be_bytes(r)))
}

fn prepare(
    dir: &File,
    blob: &[u8],
    backup: bool,
    step: &mut impl FnMut(Phase) -> Result<()>,
) -> Result<(String, File)> {
    let name = format!(".{}.tmp", token()?);
    let mut file = at(dir, &name, Mode::Create(false))?;
    let (first, rest) = blob.split_at(blob.len() / 2);
    file.write_all(first)?;
    if !backup {
        step(Phase::PartialWrite)?;
    }
    file.write_all(rest)?;
    file.flush()?;
    step(if backup {
        Phase::BackupSync
    } else {
        Phase::BeforeSync
    })?;
    file.sync_all()?;
    if load_from(&file)? != blob {
        return Err(Error::Conflict);
    }
    Ok((name, file))
}
fn publish_new(dir: &File, tmp: (String, File), name: &str) -> Result<()> {
    let (from, f) = tmp;
    publish(dir, &f, &from, name, false)?;
    f.sync_all()?;
    drop(f);
    sync_dir(dir)?;
    Ok(())
}
fn random_name(name: &str, ext: &str) -> bool {
    name.strip_suffix(ext)
        .is_some_and(|stem| stem.len() == 32 && stem.bytes().all(|b| b.is_ascii_hexdigit()))
}
fn enumerate(dir: &File, backups: bool) -> Result<Vec<(Origin, String)>> {
    let mut found = Vec::new();
    guard::list(dir, |name| {
        let origin = if !backups && name == "main.vault" {
            Origin::Main
        } else if backups && random_name(name, ".vault") {
            Origin::Backup
        } else if name
            .strip_prefix('.')
            .is_some_and(|n| random_name(n, ".tmp"))
        {
            if backups {
                Origin::PendingBackup
            } else {
                Origin::Pending
            }
        } else if !backups
            && name
                .strip_prefix("recovered-")
                .is_some_and(|n| random_name(n, ".vault"))
        {
            Origin::Recovered
        } else {
            return Ok(());
        };
        if found.len() >= 128 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        found.push((origin, name.to_owned()));
        Ok(())
    })?;
    Ok(found)
}
fn identity(plain: &[u8]) -> Result<([u8; 16], u64)> {
    let v = usbvault_core::vault::Vault::parse(plain).map_err(|_| Error::InvalidSnapshot)?;
    Ok((v.id, v.generation))
}

fn decode(blob: &[u8], f: &Factors) -> Result<(Revision, Secret)> {
    let (header, plain) = crypto::open_vault(blob, f)?;
    let (id, generation) = identity(&plain)?;
    let tag = blob[blob.len() - 16..].try_into().unwrap();
    Ok((
        Revision {
            header,
            tag,
            id,
            generation,
        },
        plain,
    ))
}

impl Store {
    pub fn portable() -> Result<Self> {
        Self::at(&guard::home()?)
    }
    pub fn read_only() -> Result<Self> {
        Self::open(&guard::home()?, false)
    }
    fn at(base: &Path) -> Result<Self> {
        Self::open(base, true)
    }
    fn open(base: &Path, create: bool) -> Result<Self> {
        let parents = guard::chain(base)?;
        let home = parents.last().ok_or(Error::UnsafePath)?;
        let data = if create {
            ensure(home, "data")?
        } else {
            at(home, "data", Mode::Dir)?
        };
        if create {
            ensure(&data, "backups")?;
        }
        let pinned = file_id(&data, true)?;
        Ok(Self {
            _parents: parents,
            data,
            pinned,
            uncertain: Cell::new(false),
            #[cfg(test)]
            root: base.join("data"),
        })
    }
    pub fn check_live(&self) -> Result<()> {
        if file_id(&self.data, true)? != self.pinned {
            return Err(Error::UnsafePath);
        }
        let home = self._parents.last().ok_or(Error::UnsafePath)?;
        if file_id(&at(home, "data", Mode::Dir)?, true)? != self.pinned {
            return Err(Error::UnsafePath);
        }
        Ok(())
    }
    fn lock(&self) -> Result<File> {
        if self.uncertain.get() {
            return Err(Error::Unconfirmed);
        }
        self.check_live()?;
        let f = at(&self.data, "main.lock", Mode::Lock)?;
        if f.metadata()?.len() != 0 {
            return Err(Error::UnsafePath);
        }
        f.try_lock().map_err(|_| Error::Conflict)?;
        Ok(f)
    }
    pub fn header(&self) -> Result<Header> {
        self.check_live()?;
        let mut file = at(&self.data, "main.vault", Mode::Read)?;
        let mut raw = [0; crypto::HEADER];
        file.read_exact(&mut raw)?;
        let h = Header::parse(raw, file.metadata()?.len())?;
        if h.kind() != crypto::Kind::Vault {
            return Err(Error::InvalidSnapshot);
        }
        Ok(h)
    }
    pub fn read_checked(&self, expected: &Header, f: &Factors) -> Result<(Revision, Secret)> {
        self.check_live()?;
        let blob = load(&self.data, "main.vault")?;
        if crypto::vault_header(&blob)? != *expected {
            return Err(Error::Conflict);
        }
        decode(&blob, f)
    }
    pub fn read(&self, f: &Factors) -> Result<(Revision, Secret)> {
        self.check_live()?;
        decode(&load(&self.data, "main.vault")?, f)
    }
    /// No creation, locking or repair. Unreadable candidates are visible but never selected.
    pub fn candidates(&self, f: &Factors) -> Result<Vec<Candidate>> {
        self.check_live()?;
        let mut out = Vec::new();
        let mut collect = |dir: &File, backup| -> Result<()> {
            for (origin, name) in enumerate(dir, backup)? {
                let revision = load(dir, &name)
                    .and_then(|blob| decode(&blob, f))
                    .ok()
                    .map(|r| r.0);
                out.push(Candidate {
                    origin,
                    name,
                    revision,
                });
            }
            Ok(())
        };
        collect(&self.data, false)?;
        match at(&self.data, "backups", Mode::Dir) {
            Ok(dir) => collect(&dir, true)?,
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
        out.sort_by_key(|c| {
            (
                c.revision.is_none(),
                c.origin,
                std::cmp::Reverse(c.revision.as_ref().map(Revision::generation)),
            )
        });
        Ok(out)
    }
    pub fn recover_copy(&self, c: &Candidate, f: &Factors) -> Result<String> {
        let expected = c.revision.as_ref().ok_or(Error::InvalidSnapshot)?;
        let _lease = self.lock()?;
        let bytes = match c.origin {
            Origin::Backup | Origin::PendingBackup => {
                load(&at(&self.data, "backups", Mode::Dir)?, &c.name)?
            }
            _ => load(&self.data, &c.name)?,
        };
        if &decode(&bytes, f)?.0 != expected {
            return Err(Error::Conflict);
        }
        guard::space(&self.data)?.check([bytes.len() as u64])?;
        let tmp = prepare(&self.data, &bytes, false, &mut |_| Ok(()))?;
        let name = format!("recovered-{}.vault", token()?);
        publish_new(&self.data, tmp, &name)?;
        let copy = load(&self.data, &name)?;
        if bytes != copy || &decode(&copy, f)?.0 != expected {
            return Err(Error::Unconfirmed);
        }
        Ok(name)
    }
    pub fn create(&self, f: &Factors, cost: Cost) -> Result<Saved> {
        let mut p = Zeroizing::new(vec![0u8; 32]);
        p[..4].copy_from_slice(b"VDB1");
        getrandom::fill(&mut p[4..20]).map_err(|_| crypto::Error::Random)?;
        p[20] = 1;
        self.transaction(None, p, f, None, cost, |_| Ok(()))
    }
    /// Supply a serialized VDB1 snapshot with its current id and generation.
    /// The store advances the generation only for a new commit.
    pub fn save(&self, prev: &Revision, plain: Secret, f: &Factors) -> Result<Saved> {
        self.save_checked(prev, plain, f, || true)
    }
    pub fn save_checked(
        &self,
        prev: &Revision,
        plain: Secret,
        f: &Factors,
        mut live: impl FnMut() -> bool,
    ) -> Result<Saved> {
        self.transaction(Some(prev), plain, f, None, prev.cost(), |_| {
            if live() { Ok(()) } else { Err(Error::Conflict) }
        })
    }
    /// Re-encrypt the current vault atomically under new unlock factors.
    /// Verifies the on-disk file against `old_f`, seals and reads back under `new_f`.
    pub fn rekey_checked(
        &self,
        prev: &Revision,
        plain: Secret,
        old_f: &Factors,
        new_f: &Factors,
        mut live: impl FnMut() -> bool,
    ) -> Result<Saved> {
        if !live() {
            return Err(Error::Conflict);
        }
        self.transaction(Some(prev), plain, old_f, Some(new_f), prev.cost(), |_| {
            if live() { Ok(()) } else { Err(Error::Conflict) }
        })
    }
    fn transaction(
        &self,
        expected: Option<&Revision>,
        mut plain: Secret,
        verify_old: &Factors,
        rekey: Option<&Factors>,
        cost: Cost,
        mut checkpoint: impl FnMut(Phase) -> Result<()>,
    ) -> Result<Saved> {
        let seal_new = rekey.unwrap_or(verify_old);
        let _lock = self.lock()?;
        let dir = ensure(&self.data, "backups")?;
        let (id, generation) = identity(&plain)?;
        let current = if let Some(rev) = expected {
            let previous = load(&self.data, "main.vault")?;
            if id != rev.id || generation != rev.generation {
                return Err(Error::Conflict);
            }
            let (on_disk, snapshot) = decode(&previous, verify_old)?;
            // A rekey may advance the generation, but cannot also edit records.
            if on_disk != *rev || (rekey.is_some() && snapshot != plain) {
                return Err(Error::Conflict);
            }
            drop(snapshot);
            plain[20..28].copy_from_slice(
                &generation
                    .checked_add(1)
                    .ok_or(Error::Conflict)?
                    .to_le_bytes(),
            );
            Some(previous)
        } else {
            if generation != 1
                || !enumerate(&self.data, false)?.is_empty()
                || !enumerate(&dir, true)?.is_empty()
            {
                return Err(Error::Conflict);
            }
            None
        };
        let bytes = plain.len() as u64 + 96;
        guard::space(&self.data)?
            .check(std::iter::once(bytes).chain(current.as_ref().map(|v| v.len() as u64)))?;
        let sealed =
            crypto::seal_vault(plain.clone(), cost, seal_new, expected.map(|r| &r.header))?;
        let temp = prepare(&self.data, &sealed, false, &mut checkpoint)?;
        let (next, check) = decode(&load_from(&temp.1)?, seal_new)?;
        if check != plain {
            return Err(Error::InvalidSnapshot);
        }
        drop(check);
        checkpoint(Phase::Prepared)?;
        if let Some(old) = &current {
            let bak = prepare(&dir, old, true, &mut checkpoint)?;
            let name = format!("{}.vault", token()?);
            publish_new(&dir, bak, &name)?;
            if load(&dir, &name)? != *old {
                return Err(Error::Conflict);
            }
        }
        checkpoint(Phase::BackedUp)?;
        if load_from(&temp.1)? != sealed {
            return Err(Error::Conflict);
        }
        self.check_live()?;
        if let Some(old) = &current
            && load(&self.data, "main.vault")? != *old
        {
            return Err(Error::Conflict);
        }
        let (from, candidate) = temp;
        checkpoint(Phase::BeforePublish)?;
        publish(
            &self.data,
            &candidate,
            &from,
            "main.vault",
            current.is_some(),
        )?;
        // Publication is the point of no return. Even a flush failure from
        // here on must prevent another write using this session.
        self.uncertain.set(true);
        let verify = || -> Result<()> {
            checkpoint(Phase::Replaced)?;
            checkpoint(Phase::PublishedSync)?;
            candidate.sync_all()?;
            drop(candidate);
            checkpoint(Phase::DirectorySync)?;
            sync_dir(&self.data)?;
            self.check_live()?;
            let committed = load(&self.data, "main.vault")?;
            if committed != sealed {
                return Err(Error::Conflict);
            }
            let (revision, restored) = decode(&committed, seal_new)?;
            if revision != next || restored != plain {
                return Err(Error::Conflict);
            }
            checkpoint(Phase::Verified)
        };
        verify().map_err(|_| Error::Unconfirmed)?;
        self.uncertain.set(false);
        let rotation_warning = self
            .rotate(&dir, verify_old, &next, &mut checkpoint)
            .unwrap_or(true);
        Ok(Saved {
            revision: next,
            rotation_warning,
        })
    }
    fn rotate(
        &self,
        dir: &File,
        f: &Factors,
        current: &Revision,
        checkpoint: &mut impl FnMut(Phase) -> Result<()>,
    ) -> Result<bool> {
        let mut warning = false;
        let mut candidates = vec![];
        for (origin, name) in enumerate(dir, true)? {
            checkpoint(Phase::Rotating)?;
            if origin != Origin::Backup {
                warning = true;
                continue;
            }
            match load(dir, &name).and_then(|v| decode(&v, f)) {
                Ok((rev, _)) if rev.id == current.id && rev.generation < current.generation => {
                    candidates.push((rev, name))
                }
                _ => warning = true,
            }
        }
        candidates.sort_by_key(|(r, _)| std::cmp::Reverse(r.generation));
        for (rank, group) in candidates
            .chunk_by(|a, b| a.0.generation == b.0.generation)
            .enumerate()
        {
            // A restored copy can have a different, authenticated branch at
            // the same generation. There is no safe tie-breaker on disk.
            if group.iter().any(|(rev, _)| *rev != group[0].0) {
                warning = true;
                continue;
            }
            for (rev, name) in group.iter().skip(usize::from(rank < KEEP)) {
                checkpoint(Phase::Rotating)?;
                let file = at(dir, name, Mode::Remove)?;
                if decode(&load_from(&file)?, f)?.0 != *rev {
                    return Err(Error::Conflict);
                }
                guard::unlink(dir, name, &file, false)?;
            }
        }
        sync_dir(dir)?;
        Ok(warning)
    }
}
#[cfg(test)]
mod tests;
