//! Portable file jobs. Inputs are opened once. Keep handles, not reconstructed
//! filesystem paths, for packet I/O, publication and rollback.
use crate::fs_guard::{self as fs, Identity, Mode, at, identity};
use std::{
    fs::File,
    io::{self, Read, Write},
    path::{Path, PathBuf},
    time::SystemTime,
};
use usbvault_core::{
    archive::{
        self, Error, Index, MAX_COUNT, MAX_NAMES, Output, Progress, Record, Result, Stage, Verified,
    },
    crypto::{self, Cost, Factors, Header, Keyfile, Kind},
};
use zeroize::{Zeroize, Zeroizing};
mod output;
#[cfg(test)]
mod tests;
use output::Destination;

fn token() -> Result<String> {
    let mut id = [0; 16];
    getrandom::fill(&mut id).map_err(|_| crypto::Error::Random)?;
    Ok(format!("{:032x}", u128::from_be_bytes(id)))
}
pub struct Files {
    base: PathBuf,
    dirs: Vec<File>,
}
pub struct KeySource {
    file: File,
    id: Identity,
    pub same_volume: bool,
}
impl KeySource {
    pub fn live(&self) -> bool {
        identity(&self.file, false).is_ok_and(|id| id == self.id)
    }

    pub fn read(&self) -> Result<Keyfile> {
        use std::io::Seek;
        let mut file = &self.file;
        file.rewind()?;
        if identity(file, false)? != self.id {
            return Err(Error::Changed);
        }
        Ok(crypto::read_keyfile(file)?)
    }
}
impl Files {
    pub fn portable() -> Result<Self> {
        Self::open(fs::home()?)
    }
    fn open(base: PathBuf) -> Result<Self> {
        let dirs = fs::chain(&base)?;
        Ok(Self { base, dirs })
    }
    fn base(&self) -> &File {
        self.dirs.last().unwrap()
    }
    fn parent(&self, path: &Path) -> Result<(Vec<File>, Zeroizing<String>)> {
        let text = path.to_str().ok_or(Error::Path)?;
        if text.is_empty()
            || text.ends_with(['\\', '/'])
            || text.split(['\\', '/']).any(|s| matches!(s, "." | ".."))
            || !path.is_absolute() && (path.has_root() || text.contains(':'))
        {
            return Err(Error::Path);
        }
        let path = self.base.join(path);
        let name = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or(Error::Path)?;
        let parent = fs::chain(path.parent().ok_or(Error::Path)?)?;
        Ok((parent, Zeroizing::new(name.to_owned())))
    }
    pub fn input(&self, path: &Path) -> Result<File> {
        let (dirs, name) = self.parent(path)?;
        Ok(at(dirs.last().unwrap(), &name, Mode::Read)?)
    }
    pub fn key_source(&self, path: &Path) -> Result<KeySource> {
        let file = self.input(path)?;
        let id = identity(&file, false)?;
        Ok(KeySource {
            file,
            id,
            same_volume: id.volume == identity(self.base(), true)?.volume,
        })
    }
    pub fn create_keyfile(&self) -> Result<String> {
        match at(self.base(), "data", Mode::Dir) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            _ => return Err(Error::Path),
        }
        let name = format!("{}.keyfile", token()?);
        let key = crypto::new_keyfile()?;
        let mut file = at(self.base(), &name, Mode::Create(false))?;
        let mut save = || -> Result<()> {
            use std::io::Seek;
            file.write_all(&key[..])?;
            file.sync_all()?;
            file.rewind()?;
            if crypto::read_keyfile(&file)? != key {
                return Err(Error::Changed);
            }
            fs::sync_dir(self.base())?;
            Ok(())
        };
        if let Err(e) = save() {
            fs::unlink(self.base(), &name, &file, false).map_err(|_| Error::Cleanup)?;
            return Err(e);
        }
        Ok(name)
    }
    fn source(
        &self,
        path: &Path,
        key: Option<&KeySource>,
        progress: &mut Progress<'_>,
    ) -> Result<Source> {
        let (parents, name) = self.parent(path)?;
        let id = identity(self.base(), true)?;
        for p in &parents {
            if identity(p, true)? == id {
                return Err(Error::Path);
            }
        }
        let root = at(parents.last().unwrap(), &name, Mode::Any)?;
        let stamp = Stamp::read(&root)?;
        if stamp.dir {
            for d in &self.dirs {
                if identity(d, true)? == stamp.id {
                    return Err(Error::Path);
                }
            }
        }
        let mut source = Source {
            parents,
            nodes: vec![],
            bytes: 0,
            exclude: key.map(|k| k.id),
        };
        source.add(root, &name, "", 0, progress)?;
        source
            .nodes
            .sort_unstable_by(|a, b| a.path.as_str().cmp(&b.path));
        Ok(source)
    }
    pub fn encrypt(
        &self,
        path: &Path,
        f: &Factors,
        cost: Cost,
        key: Option<&KeySource>,
        progress: &mut Progress<'_>,
    ) -> Result<String> {
        if f.uses_keyfile() != key.is_some() {
            return Err(Error::Path);
        }
        let mut src = self.source(path, key, progress)?;
        let mut index = Index::new(src.nodes.len())?;
        for node in &mut src.nodes {
            let s = &node.stamp;
            index.push(Record::new(std::mem::take(&mut node.path), s.dir, s.len))?;
        }
        let physical = Header::disk_size(Kind::Archive, index.size())?;
        let dir = fs::ensure(self.base(), "encrypted")?;
        fs::space(&dir)?
            .check([physical])
            .map_err(|_| Error::Space)?;
        let name = format!("{}.{}", token()?, crypto::ARCHIVE_SUFFIX);
        let tmp = format!(".{}.tmp", token()?);
        let mut file = at(&dir, &tmp, Mode::Create(false))?;
        let work = (|| -> Result<()> {
            let mut buf = Zeroizing::new(vec![0u8; 64 << 10]);
            let h = archive::encode(
                &index,
                f,
                cost,
                &mut file,
                |i, feed| {
                    let node = &src.nodes[i];
                    node.check()?;
                    let mut input = &node.file;
                    loop {
                        let n = input.read(&mut buf)?;
                        if n == 0 {
                            break;
                        }
                        feed(&buf[..n])?;
                        buf[..n].zeroize();
                    }
                    node.check()
                },
                progress,
            )?;
            file.sync_all()?;
            let check = archive::verify(&mut file, f, progress)?;
            if check.header() != &h || check.records() != index.records() {
                return Err(Error::Changed);
            }
            src.recheck(&index, progress)?;
            file.sync_all()?;
            fs::publish(&dir, &file, &tmp, &name, false)?;
            Ok(())
        })();
        if let Err(e) = work {
            fs::unlink(&dir, &tmp, &file, false).map_err(|_| Error::Cleanup)?;
            return Err(e);
        }
        file.sync_all()?;
        drop(file);
        fs::sync_dir(&dir)?;
        Ok(name)
    }
    pub fn archive(&self, path: &Path) -> Result<Archive> {
        let mut file = self.input(path)?;
        let stamp = Stamp::read(&file)?;
        let header = archive::header(&mut file)?;
        Ok(Archive {
            file,
            stamp,
            header,
        })
    }
    pub fn extract(
        &self,
        source: &mut Archive,
        f: &Factors,
        name: &str,
        progress: &mut Progress<'_>,
    ) -> Result<()> {
        archive::component(name)?;
        let verified = source.verify(f, progress)?;
        let mut dest = Destination::check(self, name, verified.records())?;
        source.check()?;
        let result = (|| {
            verified.replay(&mut source.file, f, &mut dest, progress)?;
            source.check()?;
            dest.commit(progress)
        })();
        if let Err(e) = result {
            dest.rollback()?;
            return Err(e);
        }
        Ok(())
    }
}
pub struct Archive {
    file: File,
    stamp: Stamp,
    header: Header,
}
impl Archive {
    pub fn header(&self) -> &Header {
        &self.header
    }
    fn check(&self) -> Result<()> {
        if self.stamp != Stamp::read(&self.file)? {
            return Err(Error::Changed);
        }
        Ok(())
    }
    pub fn verify(&mut self, f: &Factors, progress: &mut Progress<'_>) -> Result<Verified> {
        self.check()?;
        let v = archive::verify(&mut self.file, f, progress)?;
        if v.header() != &self.header {
            return Err(Error::Changed);
        }
        self.check()?;
        Ok(v)
    }
}
#[derive(PartialEq, Eq)]
struct Stamp {
    id: Identity,
    dir: bool,
    len: u64,
    modified: SystemTime,
}
impl Stamp {
    fn read(f: &File) -> Result<Self> {
        let m = f.metadata()?;
        let dir = m.is_dir();
        Ok(Self {
            id: identity(f, dir)?,
            dir,
            len: if dir { 0 } else { m.len() },
            modified: m.modified()?,
        })
    }
}
struct Node {
    name: Zeroizing<String>,
    path: Zeroizing<String>,
    file: File,
    stamp: Stamp,
}
impl Node {
    fn check(&self) -> Result<()> {
        if self.stamp != Stamp::read(&self.file)? {
            return Err(Error::Changed);
        }
        Ok(())
    }
}
struct Source {
    parents: Vec<File>,
    nodes: Vec<Node>,
    bytes: usize,
    exclude: Option<Identity>,
}
impl Source {
    fn add(
        &mut self,
        file: File,
        name: &str,
        parent: &str,
        depth: usize,
        progress: &mut Progress<'_>,
    ) -> Result<()> {
        if depth >= 64 || self.nodes.len() >= MAX_COUNT {
            return Err(Error::Path);
        }
        let leaf = archive::normalize(name)?;
        let n = parent.len() + usize::from(!parent.is_empty()) + leaf.len();
        self.bytes += n;
        if n > 4096 || self.bytes > MAX_NAMES {
            return Err(Error::Path);
        }
        let mut path = Zeroizing::new(String::with_capacity(n));
        if !parent.is_empty() {
            path.push_str(parent);
            path.push('/')
        }
        path.push_str(&leaf);
        let stamp = Stamp::read(&file)?;
        if self.exclude == Some(stamp.id) {
            return Err(Error::Path);
        }
        self.nodes.try_reserve(1).map_err(|_| Error::Memory)?;
        self.nodes.push(Node {
            name: Zeroizing::new(name.to_owned()),
            path: path.clone(),
            file: file.try_clone()?,
            stamp,
        });
        progress(Stage::Enumerate, self.nodes.len() as u64, 0)?;
        if file.metadata()?.is_dir() {
            let mut failed = None;
            fs::list(&file, |child| {
                let f = at(&file, child, Mode::Any)?;
                if let Err(e) = self.add(f, child, &path, depth + 1, progress) {
                    failed = Some(e);
                    return Err(io::ErrorKind::Interrupted.into());
                }
                Ok(())
            })
            .map_err(|e| failed.unwrap_or(Error::Io(e)))?;
        }
        Ok(())
    }
    fn recheck(&self, index: &Index, progress: &mut Progress<'_>) -> Result<()> {
        let mut counts = vec![0usize; self.nodes.len()];
        for r in index.records() {
            if let Some(p) = r.parent {
                counts[p] += 1
            }
        }
        for (i, n) in self.nodes.iter().enumerate() {
            n.check()?;
            let p = index.records()[i]
                .parent
                .map(|ix| &self.nodes[ix].file)
                .unwrap_or(self.parents.last().unwrap());
            let again = at(p, &n.name, Mode::Any)?;
            if n.stamp != Stamp::read(&again)? {
                return Err(Error::Changed);
            }
            if n.stamp.dir {
                let mut actual = 0;
                fs::list(&again, |_| {
                    actual += 1;
                    Ok(())
                })?;
                if actual != counts[i] {
                    return Err(Error::Changed);
                }
            }
            progress(Stage::Sync, (i + 1) as u64, self.nodes.len() as u64)?;
        }
        Ok(())
    }
}
