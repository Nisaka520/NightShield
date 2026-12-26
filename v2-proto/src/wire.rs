use crate::{Error, Result};
use std::io::{Read, Seek, SeekFrom};

pub const BLOCK: usize = 1 << 20;
pub(crate) const BASE: usize = 80;
pub(crate) const RECORD: usize = 92;
pub(crate) const PARAMS: [u8; 14] = [1, 19, 0, 0, 1, 0, 3, 0, 0, 0, 1, 0, 0, 0];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Vault,
    File,
}
impl Kind {
    fn magic(self) -> &'static [u8; 8] {
        match self {
            Self::Vault => b"USBVLT02",
            Self::File => b"USBENC02",
        }
    }
    fn block(self) -> u32 {
        match self {
            Self::Vault => 0,
            Self::File => BLOCK as u32,
        }
    }
    fn cap(self) -> u64 {
        match self {
            Self::Vault => 1 << 24,
            Self::File => 1 << 40,
        }
    }
}

/// Round the input up to the next Padmé bucket, including exact hits.
pub fn padme(n: u64) -> Result<u64> {
    if n < 2 {
        return Ok(n);
    }
    let e = n.ilog2();
    let bits = e.ilog2() + 1;
    let mask = (1u64 << (e - bits)) - 1;
    Ok(n.checked_add(mask).ok_or(Error::Invalid)? & !mask)
}

/// Encoded length includes an encrypted u64 and at least one padding byte.
pub fn padded_len(real_len: u64) -> Result<u64> {
    padme(real_len.checked_add(9).ok_or(Error::Invalid)?)
}

pub(crate) struct Header {
    pub raw: Vec<u8>,
    pub kind: Kind,
    pub padded: u64,
}
impl Header {
    pub fn new(kind: Kind, padded: u64, count: usize) -> Result<Self> {
        if !(1..=8).contains(&count)
            || !(10..=kind.cap()).contains(&padded)
            || padme(padded)? != padded
        {
            return Err(Error::Invalid);
        }
        let size = BASE + RECORD * count;
        let mut raw = vec![0; size];
        raw[..8].copy_from_slice(kind.magic());
        raw[8..10].copy_from_slice(&2u16.to_le_bytes());
        raw[10..12].copy_from_slice(&(size as u16).to_le_bytes());
        raw[12] = 1;
        raw[13] = count as u8;
        raw[14..28].copy_from_slice(&PARAMS);
        raw[28..32].copy_from_slice(&kind.block().to_le_bytes());
        raw[72..80].copy_from_slice(&padded.to_le_bytes());
        Ok(Self { raw, kind, padded })
    }
    pub fn read(src: &mut (impl Read + Seek)) -> Result<Self> {
        src.rewind()?;
        let mut prefix = [0; BASE];
        src.read_exact(&mut prefix)?;
        let kind = match &prefix[..8] {
            b"USBVLT02" => Kind::Vault,
            b"USBENC02" => Kind::File,
            _ => return Err(Error::Invalid),
        };
        let mut h = Self::new(
            kind,
            u64::from_le_bytes(prefix[72..].try_into().unwrap()),
            prefix[13] as usize,
        )?;
        if h.raw[..32] != prefix[..32] || src.seek(SeekFrom::End(0))? != h.disk_len() {
            return Err(Error::Invalid);
        }
        src.seek(SeekFrom::Start(BASE as u64))?;
        h.raw[..BASE].copy_from_slice(&prefix);
        src.read_exact(&mut h.raw[BASE..])?;
        let mut prev = 0;
        for d in h.records() {
            if d[0] <= prev || d[0] > 8 || d[1] > 3 || d[2..4] != [0, 0] {
                return Err(Error::Invalid);
            }
            prev = d[0];
        }
        Ok(h)
    }
    pub fn records(&self) -> impl Iterator<Item = &[u8]> {
        self.raw[BASE..]
            .as_chunks::<RECORD>()
            .0
            .iter()
            .map(|d| d.as_slice())
    }
    pub fn find(&self, id: u8) -> Result<&[u8]> {
        self.records().find(|d| d[0] == id).ok_or(Error::Invalid)
    }
    pub fn width(&self) -> u64 {
        match self.kind {
            Kind::Vault => self.padded,
            Kind::File => BLOCK as u64,
        }
    }
    pub fn count(&self) -> u64 {
        self.padded.div_ceil(self.width())
    }
    pub fn disk_len(&self) -> u64 {
        self.raw.len() as u64 + self.padded + self.count() * 32
    }
    pub fn size(&self, i: u64) -> usize {
        self.width().min(self.padded - i * self.width()) as usize
    }
    pub fn aad(&self, i: u64) -> Vec<u8> {
        let mut data = self.raw.clone();
        data.extend_from_slice(&i.to_le_bytes());
        data.extend_from_slice(&(self.size(i) as u32).to_le_bytes());
        data.push(u8::from(i + 1 == self.count()));
        data
    }
}
