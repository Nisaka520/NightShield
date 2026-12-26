use super::*;
use std::collections::HashSet;
use zeroize::Zeroize;

#[derive(PartialEq, Eq, Hash)]
struct Native(Option<usize>, Vec<u16>);
impl Drop for Native {
    fn drop(&mut self) {
        self.1.zeroize()
    }
}
fn check_names(space: &fs::Space, records: &[Record], prefix: usize) -> Result<()> {
    let mut aliases = vec![0u8; records.len() + 1];
    let mut seen = HashSet::new();
    seen.try_reserve(records.len()).map_err(|_| Error::Memory)?;
    for r in records {
        let leaf = r.leaf();
        if leaf.encode_utf16().count() > space.limit || prefix + r.path.len() >= 32767 {
            return Err(Error::Path);
        }
        let mut key = Native(r.parent, Vec::with_capacity(leaf.encode_utf16().count()));
        for c in leaf.encode_utf16() {
            #[cfg(windows)]
            let c = fs::uppercase(c);
            key.1.push(c);
        }
        if !seen.insert(key) {
            return Err(Error::Path);
        }
        if space.short_names {
            let (stem, ext) = leaf.split_once('.').unwrap_or((leaf, ""));
            let p = &mut aliases[r.parent.unwrap_or(records.len())];
            if stem.len() > 8
                || ext.len() > 3
                || ext.contains('.')
                || !leaf.is_ascii()
                || leaf.contains([' ', ',', '+', ';', '=', '[', ']'])
            {
                *p |= 1;
            } else if stem.rsplit_once('~').is_some_and(|(a, b)| {
                !a.is_empty() && !b.is_empty() && b.bytes().all(|c| c.is_ascii_digit())
            }) {
                *p |= 2;
            }
            if *p == 3 {
                return Err(Error::Path);
            }
        }
    }
    Ok(())
}
struct Created<'a> {
    file: File,
    id: Identity,
    parent: Option<usize>,
    leaf: &'a str,
    dir: bool,
    len: u64,
}
pub(super) struct Destination<'a> {
    anchor: File,
    records: &'a [Record],
    name: &'a str,
    create_out: bool,
    first: usize,
    nodes: Vec<Created<'a>>,
    complete: bool,
}
impl<'a> Destination<'a> {
    pub fn check(files: &Files, name: &'a str, records: &'a [Record]) -> Result<Self> {
        let (anchor, create_out) = match at(files.base(), "out", Mode::Dir) {
            Ok(dir) => {
                match at(&dir, name, Mode::Any) {
                    Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                    _ => return Err(Error::Path),
                }
                (dir, false)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (files.base().try_clone()?, true),
            Err(e) => return Err(e.into()),
        };
        let space = fs::space(&anchor)?;
        if name.encode_utf16().count() > space.limit {
            return Err(Error::Path);
        }
        check_names(
            &space,
            records,
            files.base.as_os_str().len() + name.len() + 8,
        )?;
        space
            .check(records.iter().map(|r| r.size))
            .map_err(|_| Error::Space)?;
        let mut nodes = Vec::new();
        nodes
            .try_reserve_exact(records.len() + 2)
            .map_err(|_| Error::Memory)?;
        Ok(Self {
            anchor,
            records,
            name,
            create_out,
            first: 1 + usize::from(create_out),
            nodes,
            complete: false,
        })
    }
    fn parent(&self, idx: Option<usize>) -> &File {
        idx.map(|i| &self.nodes[i].file).unwrap_or(&self.anchor)
    }
    fn create(&mut self, parent: Option<usize>, leaf: &'a str, dir: bool, len: u64) -> Result<()> {
        let file = at(self.parent(parent), leaf, Mode::Create(dir))?;
        let id = identity(&file, dir).map_err(|_| Error::Cleanup)?;
        self.nodes.push(Created {
            file,
            id,
            parent,
            leaf,
            dir,
            len,
        });
        Ok(())
    }
    pub fn commit(&mut self, progress: &mut Progress<'_>) -> Result<()> {
        let total = self.nodes.len();
        if total != self.first + self.records.len() {
            return Err(Error::Changed);
        }
        for (i, node) in self.nodes.iter().rev().enumerate() {
            if identity(&node.file, node.dir)? != node.id
                || !node.dir && node.file.metadata()?.len() != node.len
            {
                return Err(Error::Changed);
            }
            if node.dir {
                fs::sync_dir(&node.file)?
            }
            progress(Stage::Sync, (i + 1) as u64, total as u64)?;
        }
        fs::sync_dir(&self.anchor)?;
        self.complete = true;
        Ok(())
    }
    pub fn rollback(&mut self) -> Result<()> {
        let mut failed = false;
        while let Some(node) = self.nodes.pop() {
            if identity(&node.file, node.dir).ok() != Some(node.id)
                || fs::unlink(self.parent(node.parent), node.leaf, &node.file, node.dir).is_err()
            {
                failed = true
            }
        }
        self.complete = true;
        if failed { Err(Error::Cleanup) } else { Ok(()) }
    }
}
impl Output for Destination<'_> {
    fn begin(&mut self, i: usize, _: &Record) -> Result<()> {
        if i == 0 {
            if self.create_out {
                self.create(None, "out", true, 0)?
            }
            self.create(self.nodes.len().checked_sub(1), self.name, true, 0)?;
        }
        let r = &self.records[i];
        self.create(
            Some(r.parent.map_or(self.first - 1, |ix| self.first + ix)),
            r.leaf(),
            r.dir,
            r.size,
        )
    }
    fn write(&mut self, bytes: &[u8]) -> Result<()> {
        self.nodes
            .last_mut()
            .ok_or(Error::Changed)?
            .file
            .write_all(bytes)?;
        Ok(())
    }
    fn end(&mut self, r: &Record) -> Result<()> {
        if !r.dir {
            let file = &self.nodes.last().ok_or(Error::Changed)?.file;
            file.sync_all()?;
            if file.metadata()?.len() != r.size {
                return Err(Error::Changed);
            }
        }
        Ok(())
    }
}
impl Drop for Destination<'_> {
    fn drop(&mut self) {
        if !self.complete {
            let _ = self.rollback();
        }
    }
}
