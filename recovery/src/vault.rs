//! Validate once before showing anything. Index only entry offsets into the original
//! plaintext. Re-read one entry at a time, keeping even large notes as borrowed slices.
use crate::{Error::Format, Result};
use zeroize::Zeroizing;

pub struct Vault<'a> {
    pub id: &'a [u8; 16],
    pub generation: u64,
    data: &'a [u8],
    offsets: Zeroizing<Vec<usize>>,
}
pub struct Entry<'a> {
    pub id: &'a [u8; 16],
    pub created: u64,
    pub current: Snapshot<'a>,
    pub history: Vec<Snapshot<'a>>,
}
pub struct Snapshot<'a> {
    pub modified: u64,
    pub title: &'a str,
    pub username: &'a str,
    pub password: &'a str,
    pub url: &'a str,
    pub notes: &'a str,
    pub group: &'a str,
    pub tags: Vec<&'a str>,
    pub totp: Option<Totp<'a>>,
}
pub struct Totp<'a> {
    pub algorithm: u8,
    pub digits: u8,
    pub period: u16,
    pub seed: &'a [u8],
}
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (v, tail) = self.0.split_at_checked(n).ok_or(Format)?;
        self.0 = tail;
        Ok(v)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn word(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn long(&mut self) -> Result<u64> {
        Ok(u64::from_le_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn id(&mut self) -> Result<&'a [u8; 16]> {
        let v = self.take(16)?;
        if v == [0; 16] {
            return Err(Format);
        }
        Ok(v.try_into().unwrap())
    }
    fn timestamp(&mut self) -> Result<u64> {
        let v = self.long()?;
        if v > 253402300799 {
            return Err(Format);
        }
        Ok(v)
    }
    fn text(&mut self, max: usize, required: bool) -> Result<&'a str> {
        let n = self.word()? as usize;
        if n > max || (required && n == 0) {
            return Err(Format);
        }
        let s = self.take(n)?;
        if s.contains(&0) {
            return Err(Format);
        }
        std::str::from_utf8(s).map_err(|_| Format)
    }
    fn snapshot(&mut self) -> Result<Snapshot<'a>> {
        let modified = self.timestamp()?;
        let title = self.text(1024, true)?;
        let username = self.text(4096, false)?;
        let password = self.text(65536, false)?;
        let url = self.text(8192, false)?;
        let notes = self.text(1048576, false)?;
        let group = self.text(1024, false)?;
        let count = self.byte()? as usize;
        if count > 64 || self.0.len() < count * 5 + 1 {
            return Err(Format);
        }
        let mut tags = Vec::with_capacity(count);
        for _ in 0..count {
            let tag = self.text(256, true)?;
            if tags.last().is_some_and(|last| *last >= tag) {
                return Err(Format);
            }
            tags.push(tag);
        }
        let totp = match self.byte()? {
            0 => None,
            1 => {
                let algorithm = self.byte()?;
                let digits = self.byte()?;
                let period = u16::from_le_bytes(self.take(2)?.try_into().unwrap());
                let n = self.byte()? as usize;
                if !matches!(algorithm, 1..=3)
                    || !matches!(digits, 6 | 8)
                    || !matches!(period, 30 | 60)
                    || !(16..=64).contains(&n)
                {
                    return Err(Format);
                }
                Some(Totp {
                    algorithm,
                    digits,
                    period,
                    seed: self.take(n)?,
                })
            }
            _ => return Err(Format),
        };
        Ok(Snapshot {
            modified,
            title,
            username,
            password,
            url,
            notes,
            group,
            tags,
            totp,
        })
    }
    fn entry(&mut self) -> Result<Entry<'a>> {
        let id = self.id()?;
        let created = self.timestamp()?;
        let current = self.snapshot()?;
        let count = self.byte()? as usize;
        if count > 10 || self.0.len() < count * 35 {
            return Err(Format);
        }
        let mut history = Vec::with_capacity(count);
        for _ in 0..count {
            history.push(self.snapshot()?)
        }
        Ok(Entry {
            id,
            created,
            current,
            history,
        })
    }
}
impl<'a> Vault<'a> {
    pub(crate) fn parse(data: &'a [u8]) -> Result<Self> {
        let mut r = Reader(data);
        if r.take(4)? != b"VDB1" {
            return Err(Format);
        }
        let id = r.id()?;
        let generation = r.long()?;
        let count = r.word()? as usize;
        if generation == 0 || count > 10000 || count * 60 > r.0.len() {
            return Err(Format);
        }
        let mut offsets = Zeroizing::new(Vec::with_capacity(count));
        let mut last = None;
        for _ in 0..count {
            offsets.push(data.len() - r.0.len());
            let entry = r.entry()?;
            if last.is_some_and(|v| v >= entry.id) {
                return Err(Format);
            }
            last = Some(entry.id);
        }
        if !r.0.is_empty() {
            return Err(Format);
        }
        Ok(Self {
            id,
            generation,
            data,
            offsets,
        })
    }
    pub fn len(&self) -> usize {
        self.offsets.len()
    }
    pub fn is_empty(&self) -> bool {
        self.offsets.is_empty()
    }
    pub fn entry(&self, i: usize) -> Result<Entry<'a>> {
        Reader(&self.data[*self.offsets.get(i).ok_or(Format)?..]).entry()
    }
}
