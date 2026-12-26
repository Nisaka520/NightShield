//! VDB1. Text and seeds borrow the caller's zeroizing plaintext buffer.
use crate::crypto::{Error, MAX_LIBRARY, Result, Secret};
use Error::Format;

pub type Id = [u8; 16];
const MAX_TIME: u64 = 253402300799;
pub struct Vault<'a> {
    pub id: Id,
    pub generation: u64,
    pub entries: Vec<Entry<'a>>,
}
pub struct Entry<'a> {
    pub id: Id,
    pub created: u64,
    pub current: Snapshot<'a>,
    pub history: Vec<Snapshot<'a>>,
}
#[derive(Clone, Default)]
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
#[derive(Clone, Copy)]
pub struct Totp<'a> {
    pub algorithm: u8,
    pub digits: u8,
    pub period: u16,
    pub seed: &'a [u8],
}

struct Input<'a>(&'a [u8]);
impl<'a> Input<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (v, rest) = self.0.split_at_checked(n).ok_or(Format)?;
        self.0 = rest;
        Ok(v)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        Ok(self.take(N)?.try_into().unwrap())
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    fn count(&mut self) -> Result<usize> {
        Ok(u32::from_le_bytes(self.array()?) as usize)
    }
    fn time(&mut self) -> Result<u64> {
        let t = u64::from_le_bytes(self.array()?);
        if t > MAX_TIME { Err(Format) } else { Ok(t) }
    }
    fn text(&mut self, max: usize, required: bool) -> Result<&'a str> {
        let n = self.count()?;
        if n > max || required && n == 0 {
            return Err(Format);
        }
        let b = self.take(n)?;
        if b.contains(&0) {
            return Err(Format);
        }
        std::str::from_utf8(b).map_err(|_| Format)
    }
    fn snapshot(&mut self) -> Result<Snapshot<'a>> {
        let modified = self.time()?;
        let title = self.text(1024, true)?;
        let username = self.text(4096, false)?;
        let password = self.text(65536, false)?;
        let url = self.text(8192, false)?;
        let notes = self.text(1048576, false)?;
        let group = self.text(1024, false)?;
        let n = self.byte()? as usize;
        if n > 64 || self.0.len() < 5 * n + 1 {
            return Err(Format);
        }
        let mut tags = Vec::new();
        tags.try_reserve_exact(n).map_err(|_| Error::Memory)?;
        for _ in 0..n {
            let tag = self.text(256, true)?;
            if tags.last().is_some_and(|prev| *prev >= tag) {
                return Err(Format);
            }
            tags.push(tag);
        }
        let totp = match self.byte()? {
            0 => None,
            1 => {
                let algorithm = self.byte()?;
                let digits = self.byte()?;
                let period = u16::from_le_bytes(self.array()?);
                let len = self.byte()? as usize;
                if !matches!(algorithm, 1..=3)
                    || !matches!(digits, 6 | 8)
                    || !matches!(period, 30 | 60)
                    || !(16..=64).contains(&len)
                {
                    return Err(Format);
                }
                Some(Totp {
                    algorithm,
                    digits,
                    period,
                    seed: self.take(len)?,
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
}
impl<'a> Vault<'a> {
    pub fn parse(plain: &'a [u8]) -> Result<Self> {
        let mut p = Input(plain);
        if plain.len() as u64 > MAX_LIBRARY || p.take(4)? != b"VDB1" {
            return Err(Format);
        }
        let id = p.array()?;
        let generation = u64::from_le_bytes(p.array()?);
        let count = p.count()?;
        if id == [0; 16] || generation == 0 || count > 10000 || p.0.len() < 60 * count {
            return Err(Format);
        }
        let mut entries = Vec::new();
        entries
            .try_reserve_exact(count)
            .map_err(|_| Error::Memory)?;
        let mut last = [0; 16];
        for _ in 0..count {
            let id = p.array()?;
            if id <= last {
                return Err(Format);
            }
            last = id;
            let created = p.time()?;
            let current = p.snapshot()?;
            let n = p.byte()? as usize;
            if n > 10 || p.0.len() < 35 * n {
                return Err(Format);
            }
            let mut history = Vec::new();
            history.try_reserve_exact(n).map_err(|_| Error::Memory)?;
            for _ in 0..n {
                history.push(p.snapshot()?);
            }
            entries.push(Entry {
                id,
                created,
                current,
                history,
            });
        }
        if !p.0.is_empty() {
            return Err(Format);
        }
        Ok(Self {
            id,
            generation,
            entries,
        })
    }
    /// Measure before allocation so no plaintext is left behind by growth.
    pub fn encode(&self) -> Result<Secret> {
        let mut n = 0usize;
        self.visit(|bytes| {
            n = n
                .checked_add(bytes.len())
                .filter(|&v| v as u64 <= MAX_LIBRARY)
                .ok_or(Format)?;
            Ok(())
        })?;
        let mut out = Secret::default();
        out.try_reserve_exact(n).map_err(|_| Error::Memory)?;
        self.visit(|bytes| {
            out.extend_from_slice(bytes);
            Ok(())
        })?;
        Vault::parse(&out)?;
        Ok(out)
    }
    fn visit(&self, mut put: impl FnMut(&[u8]) -> Result<()>) -> Result<()> {
        if self.entries.len() > 10000 {
            return Err(Format);
        }
        put(b"VDB1")?;
        put(&self.id)?;
        put(&self.generation.to_le_bytes())?;
        put(&(self.entries.len() as u32).to_le_bytes())?;
        for e in &self.entries {
            if e.history.len() > 10 {
                return Err(Format);
            }
            put(&e.id)?;
            put(&e.created.to_le_bytes())?;
            for (i, s) in std::iter::once(&e.current).chain(&e.history).enumerate() {
                if s.tags.len() > 64 {
                    return Err(Format);
                }
                put(&s.modified.to_le_bytes())?;
                for t in [s.title, s.username, s.password, s.url, s.notes, s.group] {
                    put(&u32::try_from(t.len()).map_err(|_| Format)?.to_le_bytes())?;
                    put(t.as_bytes())?;
                }
                put(&[s.tags.len() as u8])?;
                for t in &s.tags {
                    put(&u32::try_from(t.len()).map_err(|_| Format)?.to_le_bytes())?;
                    put(t.as_bytes())?;
                }
                if let Some(t) = s.totp {
                    if t.seed.len() > 64 {
                        return Err(Format);
                    }
                    put(&[1, t.algorithm, t.digits])?;
                    put(&t.period.to_le_bytes())?;
                    put(&[t.seed.len() as u8])?;
                    put(t.seed)?;
                } else {
                    put(&[0])?
                }
                if i == 0 {
                    put(&[e.history.len() as u8])?
                }
            }
        }
        Ok(())
    }
    pub fn add(&mut self, s: Snapshot<'a>) -> Result<Id> {
        if self.entries.len() >= 10000 {
            return Err(Format);
        }
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|_| Error::Random)?;
        let Err(i) = self.entries.binary_search_by_key(&id, |e| e.id) else {
            return Err(Error::Random);
        };
        if id == [0; 16] {
            return Err(Error::Random);
        }
        self.entries.try_reserve(1).map_err(|_| Error::Memory)?;
        self.entries.insert(
            i,
            Entry {
                id,
                created: s.modified,
                current: s,
                history: Vec::new(),
            },
        );
        Ok(id)
    }
}
impl<'a> Entry<'a> {
    pub fn replace(&mut self, s: Snapshot<'a>) {
        self.history
            .insert(0, std::mem::replace(&mut self.current, s));
        self.history.truncate(5);
    }
    pub fn restore(&mut self, i: usize, now: u64) -> Result<()> {
        let mut s = self.history.get(i).ok_or(Error::Input)?.clone();
        s.modified = now;
        self.replace(s);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn full_snapshot_history_and_invalid_encodings() {
        let seed = crate::crypto::new_keyfile().unwrap();
        let mut v = Vault {
            id: [1; 16],
            generation: 1,
            entries: vec![],
        };
        let mut s = Snapshot {
            title: "示例",
            password: concat!("test-only", "-password"),
            tags: vec!["a", "组"],
            totp: Some(Totp {
                algorithm: 3,
                digits: 8,
                period: 60,
                seed: &seed[..],
            }),
            ..Default::default()
        };
        v.add(s.clone()).unwrap();
        let e = &mut v.entries[0];
        for t in 1..8 {
            s.modified = t;
            e.replace(s.clone());
        }
        assert_eq!(e.history.len(), 5);
        e.restore(2, 1).unwrap();
        assert_eq!(e.history[0].modified, 7);
        let bytes = v.encode().unwrap();
        let copy = Vault::parse(&bytes).unwrap();
        assert!(copy.entries[0].history[3].totp.unwrap().seed == &seed[..]);
        assert!(copy.encode().unwrap() == bytes);
        for i in 0..bytes.len() {
            assert!(Vault::parse(&bytes[..i]).is_err())
        }
        let mut extra = bytes.clone();
        extra.push(1);
        assert!(Vault::parse(&extra).is_err());
        for ix in [4..20, 20..28, 32..48, 64..68, 68..69] {
            let mut b = bytes.clone();
            b[ix].fill(0);
            assert!(Vault::parse(&b).is_err())
        }
        let e = &mut v.entries[0];
        e.current.tags = vec!["a", "a"];
        assert!(v.encode().is_err());
        v.entries[0].current.tags.clear();
        v.entries[0].current.totp.as_mut().unwrap().digits = 7;
        assert!(v.encode().is_err());
        v.entries[0].current.totp = None;
        v.entries[0].current.modified = MAX_TIME + 1;
        assert!(v.encode().is_err());
        v.entries[0].current.modified = 0;
        v.add(s).unwrap();
        v.entries.swap(0, 1);
        assert!(v.encode().is_err());
    }
}
