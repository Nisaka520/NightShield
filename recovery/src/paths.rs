use crate::{
    Error::{Path, Resource},
    Result, platform,
};
use std::collections::HashSet;
use unicode_normalization::{UnicodeNormalization, is_nfc};
use zeroize::{Zeroize, Zeroizing};

const _: () = assert!(
    char::UNICODE_VERSION.0 == 18 && char::UNICODE_VERSION.1 == 0 && char::UNICODE_VERSION.2 == 0
);
const _: () = assert!(
    unicode_normalization::UNICODE_VERSION.0 == 18
        && unicode_normalization::UNICODE_VERSION.1 == 0
        && unicode_normalization::UNICODE_VERSION.2 == 0
);

pub(crate) fn component(s: &str) -> Result<()> {
    if s.is_empty()
        || s.len() > 255
        || s.ends_with([' ', '.'])
        || s.chars()
            .any(|c| c.is_control() || "\\/:<>\"|?*".contains(c))
        || !is_nfc(s)
    {
        return Err(Path);
    }
    let stem = s.split('.').next().unwrap().trim_end_matches(' ');
    if ["CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$"]
        .iter()
        .any(|v| stem.eq_ignore_ascii_case(v))
    {
        return Err(Path);
    }
    if let Some(prefix) = stem.get(..3)
        && (prefix.eq_ignore_ascii_case("com") || prefix.eq_ignore_ascii_case("lpt"))
        && let Some(suffix) = stem.get(3..)
        && suffix.chars().count() == 1
        && suffix.starts_with([
            '0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '¹', '²', '³',
        ])
    {
        return Err(Path);
    }
    Ok(())
}
pub(crate) struct Record {
    pub path: Zeroizing<String>,
    pub parent: Option<usize>,
    pub dir: bool,
    pub size: u64,
}
impl Record {
    pub fn leaf(&self) -> &str {
        self.path.rsplit('/').next().unwrap()
    }
}
#[derive(Hash, PartialEq, Eq)]
struct Name<T: Zeroize>(Option<usize>, Vec<T>);
impl<T: Zeroize> Drop for Name<T> {
    fn drop(&mut self) {
        self.1.zeroize()
    }
}
pub(crate) struct Index {
    pub records: Vec<Record>,
    folded: HashSet<Name<u8>>,
    native: HashSet<Name<u16>>,
    total: usize,
    keys: usize,
}
impl Index {
    pub fn new(count: usize) -> Result<Self> {
        let mut v = Self {
            records: Vec::new(),
            folded: HashSet::new(),
            native: HashSet::new(),
            total: 0,
            keys: 0,
        };
        v.records.try_reserve_exact(count).map_err(|_| Resource)?;
        v.folded.try_reserve(count).map_err(|_| Resource)?;
        v.native.try_reserve(count).map_err(|_| Resource)?;
        Ok(v)
    }
    pub fn add(&mut self, path: &str, dir: bool, size: u64) -> Result<()> {
        self.total += path.len();
        if self.total > 1 << 24
            || path.split('/').count() > 64
            || self.records.last().is_some_and(|r| r.path.as_str() >= path)
        {
            return Err(Path);
        }
        // Every ancestor has already been checked. Bind this node to its exact parent,
        // never to a normalized or case-folded approximation.
        let (parent, leaf) = match (self.records.is_empty(), path.rsplit_once('/')) {
            (true, None) => (None, path),
            (false, Some((base, s))) => {
                let i = self
                    .records
                    .binary_search_by(|r| r.path.as_str().cmp(base))
                    .map_err(|_| Path)?;
                if !self.records[i].dir {
                    return Err(Path);
                }
                (Some(i), s)
            }
            _ => return Err(Path),
        };
        component(leaf)?;
        let upper = || leaf.chars().flat_map(char::to_uppercase).nfc();
        let n = upper().map(char::len_utf8).sum::<usize>();
        let m = leaf.encode_utf16().count();
        self.keys += n + 2 * m;
        if self.keys > 96 << 20 {
            return Err(Resource);
        }
        let mut folded = Name(parent, Vec::new());
        let mut native = Name(parent, Vec::new());
        folded.1.try_reserve_exact(n).map_err(|_| Resource)?;
        native.1.try_reserve_exact(m).map_err(|_| Resource)?;
        let mut buf = Zeroizing::new([0; 4]);
        for ch in upper() {
            folded
                .1
                .extend_from_slice(ch.encode_utf8(&mut buf[..]).as_bytes())
        }
        for unit in leaf.encode_utf16() {
            native.1.push(platform::uppercase(unit))
        }
        if !self.folded.insert(folded) || !self.native.insert(native) {
            return Err(Path);
        }
        let mut s = Zeroizing::new(String::new());
        s.try_reserve_exact(path.len()).map_err(|_| Resource)?;
        s.push_str(path);
        self.records.push(Record {
            path: s,
            parent,
            dir,
            size,
        });
        Ok(())
    }
}
