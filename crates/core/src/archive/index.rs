use super::{Error, Result};
use std::collections::HashSet;
use unicode_normalization::{UnicodeNormalization, is_nfc};
use zeroize::{Zeroize, Zeroizing};
#[derive(PartialEq, Eq, Hash)]
struct Key(String);
impl Drop for Key {
    fn drop(&mut self) {
        self.0.zeroize()
    }
}

const _: () = {
    let (18, 0, 0) = char::UNICODE_VERSION else {
        panic!("Unicode 18.0.0 required")
    };
    let (18, 0, 0) = unicode_normalization::UNICODE_VERSION else {
        panic!("NFC 18.0.0 required")
    };
};

pub fn component(name: &str) -> Result<()> {
    if name.is_empty()
        || name.len() > 255
        || name.ends_with([' ', '.'])
        || name
            .chars()
            .any(|c| c.is_control() || r#"\/:<>\"|?*"#.contains(c))
        || !is_nfc(name)
    {
        return Err(Error::Path);
    }
    let stem = name.split('.').next().unwrap().trim_end_matches(' ');
    if ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
        .iter()
        .any(|s| stem.eq_ignore_ascii_case(s))
        || (stem
            .get(..3)
            .is_some_and(|s| s.eq_ignore_ascii_case("COM") || s.eq_ignore_ascii_case("LPT"))
            && matches!(
                stem.get(3..),
                Some("0" | "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³")
            ))
    {
        return Err(Error::Path);
    }
    Ok(())
}
pub fn normalize(name: &str) -> Result<Zeroizing<String>> {
    if name.len() > 1024 {
        return Err(Error::Path);
    }
    let mut out = Zeroizing::new(String::with_capacity(255));
    for c in name.nfc() {
        if out.len() + c.len_utf8() > 255 {
            return Err(Error::Path);
        }
        out.push(c);
    }
    component(&out)?;
    Ok(out)
}
#[derive(PartialEq, Eq)]
pub struct Record {
    pub path: Zeroizing<String>,
    pub dir: bool,
    pub size: u64,
    pub parent: Option<usize>,
}
impl Record {
    pub fn leaf(&self) -> &str {
        self.path.rsplit('/').next().unwrap()
    }
    pub fn new(path: Zeroizing<String>, dir: bool, size: u64) -> Self {
        Self {
            path,
            dir,
            size,
            parent: None,
        }
    }
}

pub const MAX_COUNT: usize = 100_000;
pub const MAX_NAMES: usize = 1 << 24;
pub struct Index {
    records: Vec<Record>,
    names: usize,
    keys: HashSet<(Option<usize>, Key)>,
    key_bytes: usize,
    size: u64,
}
impl Index {
    pub fn new(count: usize) -> Result<Self> {
        if !(1..=MAX_COUNT).contains(&count) {
            return Err(Error::Format);
        }
        let mut records = Vec::new();
        let mut keys = HashSet::new();
        records
            .try_reserve_exact(count)
            .map_err(|_| Error::Memory)?;
        keys.try_reserve(count).map_err(|_| Error::Memory)?;
        Ok(Self {
            records,
            names: 0,
            keys,
            key_bytes: 0,
            size: 12,
        })
    }
    pub fn records(&self) -> &[Record] {
        &self.records
    }
    pub fn size(&self) -> u64 {
        self.size
    }
    pub fn push(&mut self, mut r: Record) -> Result<()> {
        let path = r.path.as_str();
        if self.records.len() >= MAX_COUNT
            || !(1..=4096).contains(&path.len())
            || self.names + path.len() > MAX_NAMES
            || path.split('/').count() > 64
            || r.dir && r.size != 0
            || self
                .records
                .last()
                .is_some_and(|last| last.path.as_str() >= path)
        {
            return Err(Error::Path);
        }
        r.parent = match path.rsplit_once('/') {
            None if self.records.is_empty() => None,
            Some((base, _)) => {
                let ix = self
                    .records
                    .binary_search_by(|p| p.path.as_str().cmp(base))
                    .map_err(|_| Error::Path)?;
                if !self.records[ix].dir {
                    return Err(Error::Path);
                }
                Some(ix)
            }
            _ => return Err(Error::Path),
        };
        // Parents are exact, previously validated records, so only check the leaf.
        let leaf = r.leaf();
        component(leaf)?;
        let upper = || leaf.chars().flat_map(char::to_uppercase).nfc();
        let n = upper().map(char::len_utf8).sum::<usize>();
        if self.key_bytes + n > 64 << 20 {
            return Err(Error::Memory);
        }
        let mut key = Key(String::new());
        key.0.try_reserve_exact(n).map_err(|_| Error::Memory)?;
        for ch in upper() {
            key.0.push(ch)
        }
        let size = (self.size + 12 + path.len() as u64)
            .checked_add(r.size)
            .filter(|v| *v <= 1 << 40)
            .ok_or(Error::Format)?;
        if !self.keys.insert((r.parent, key)) {
            return Err(Error::Path);
        }
        self.size = size;
        self.names += path.len();
        self.key_bytes += n;
        self.records.push(r);
        Ok(())
    }
}
