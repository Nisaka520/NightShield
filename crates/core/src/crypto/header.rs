use super::{Cost, Error, Result, random};
use std::sync::Mutex;

// Public header data only. Reserve before deriving or writing, including failed
// attempts. Keep all reservations until process exit, across unlocks and jobs.
#[derive(Default)]
pub(super) struct Reservations(Vec<([u8; 16], [u8; 24], [u8; 24])>);
static USED: Mutex<Reservations> = Mutex::new(Reservations(Vec::new()));
impl Reservations {
    pub(super) fn reserve(&mut self, header: &Header, prior: Option<&Header>) -> Result<()> {
        fn interval(h: &Header) -> Result<([u8; 24], [u8; 24])> {
            let mut first = h.nonce(0)?;
            let mut last = h.nonce(h.chunks() - 1)?;
            first.reverse();
            last.reverse();
            Ok((first, last))
        }
        let salt: [u8; 16] = header.salt().try_into().unwrap();
        let (start, end) = interval(header)?;
        if let Some(prev) = prior {
            let (a, b) = interval(prev)?;
            if prev.salt() == salt || a <= end && start <= b {
                return Err(Error::Random);
            }
        }
        if self
            .0
            .iter()
            .any(|(s, a, b)| *s == salt || *a <= end && start <= *b)
        {
            return Err(Error::Random);
        }
        self.0.try_reserve(1).map_err(|_| Error::Memory)?;
        self.0.push((salt, start, end));
        Ok(())
    }
}

pub const HEADER: usize = 80;
pub const BLOCK: u64 = 1 << 20;
pub const MAX_LIBRARY: u64 = 16 << 20;
pub const ARCHIVE_SUFFIX: &str = "uvenc";

#[derive(PartialEq, Eq, Debug, Clone, Copy)]
pub enum Kind {
    Vault,
    Archive,
}

impl Kind {
    fn magic(self) -> &'static [u8; 8] {
        match self {
            Self::Vault => b"USBVLT01",
            Self::Archive => b"USBENC01",
        }
    }
    fn chunk(self) -> u32 {
        match self {
            Self::Vault => 0,
            Self::Archive => BLOCK as u32,
        }
    }
}

#[derive(Clone, Eq, PartialEq, Debug)]
pub struct Header {
    pub(super) bytes: [u8; HEADER],
    kind: Kind,
    size: u64,
    cost: Cost,
}

impl Header {
    pub fn as_bytes(&self) -> &[u8; HEADER] {
        &self.bytes
    }
    pub fn kind(&self) -> Kind {
        self.kind
    }
    pub fn size(&self) -> u64 {
        self.size
    }
    pub fn cost(&self) -> Cost {
        self.cost
    }
    pub fn requires_keyfile(&self) -> bool {
        self.bytes[15] == 1
    }
    pub fn salt(&self) -> &[u8] {
        &self.bytes[32..48]
    }
    pub fn chunks(&self) -> u64 {
        match self.kind {
            Kind::Vault => 1,
            Kind::Archive => self.size.div_ceil(BLOCK),
        }
    }

    pub fn disk_size(kind: Kind, size: u64) -> Result<u64> {
        match (kind, size) {
            (Kind::Vault, 32..=MAX_LIBRARY) => Ok(96 + size),
            (Kind::Archive, 25..=1_099_511_627_776) => Ok(80 + size + 32 * size.div_ceil(BLOCK)),
            _ => Err(Error::Format),
        }
    }

    pub fn parse(bytes: [u8; HEADER], physical: u64) -> Result<Self> {
        let kind = match &bytes[..8] {
            b"USBVLT01" => Kind::Vault,
            b"USBENC01" => Kind::Archive,
            _ => return Err(Error::Format),
        };
        let word = |off: usize| u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap());
        if bytes[8..15] != [1, 0, 80, 0, 1, 19, 1]
            || bytes[15] > 1
            || word(20) != 3
            || word(24) != 4
            || word(28) != kind.chunk()
        {
            return Err(Error::Format);
        }
        let cost = match word(16) {
            65536 => Cost::Standard,
            262144 => Cost::High,
            _ => return Err(Error::Format),
        };
        let size = u64::from_le_bytes(bytes[72..80].try_into().unwrap());
        if Self::disk_size(kind, size)? != physical {
            return Err(Error::Format);
        }
        let header = Self {
            bytes,
            kind,
            size,
            cost,
        };
        header.nonce(header.chunks() - 1)?;
        Ok(header)
    }

    pub(super) fn fresh(
        kind: Kind,
        size: u64,
        cost: Cost,
        keyfile: bool,
        prev: Option<&Self>,
    ) -> Result<Self> {
        let header = Self::generate(kind, size, cost, keyfile, prev, random)?;
        USED.lock()
            .map_err(|_| Error::Random)?
            .reserve(&header, prev)?;
        Ok(header)
    }

    pub(super) fn generate(
        kind: Kind,
        size: u64,
        cost: Cost,
        keyfile: bool,
        prev: Option<&Self>,
        mut fill: impl FnMut(&mut [u8]) -> Result<()>,
    ) -> Result<Self> {
        let physical = Self::disk_size(kind, size)?;
        let mut bytes = [0; HEADER];
        bytes[..8].copy_from_slice(kind.magic());
        bytes[8..16].copy_from_slice(&[1, 0, 80, 0, 1, 19, 1, keyfile as u8]);
        bytes[16..20].copy_from_slice(&(cost as u32).to_le_bytes());
        bytes[20] = 3;
        bytes[24] = 4;
        bytes[28..32].copy_from_slice(&kind.chunk().to_le_bytes());
        bytes[72..].copy_from_slice(&size.to_le_bytes());
        for _ in 0..3 {
            fill(&mut bytes[32..48])?;
            fill(&mut bytes[48..72])?;
            if prev.is_some_and(|h| {
                h.bytes[32..48] == bytes[32..48] || h.bytes[48..72] == bytes[48..72]
            }) {
                return Err(Error::Random);
            }
            // The layout and all lengths were generated locally. Only a
            // nonce counter overflow requires both fresh draws again.
            if let Ok(header) = Self::parse(bytes, physical) {
                return Ok(header);
            }
        }
        Err(Error::Random)
    }

    pub(super) fn nonce(&self, i: u64) -> Result<[u8; 24]> {
        if i >= self.chunks() {
            return Err(Error::Format);
        }
        let mut out: [u8; 24] = self.bytes[48..72].try_into().unwrap();
        let mut carry = i;
        for b in &mut out {
            carry += *b as u64;
            *b = carry as u8;
            carry >>= 8;
        }
        if carry != 0 {
            return Err(Error::Format);
        }
        Ok(out)
    }

    pub fn frame(&self, i: u64) -> Result<[u8; 16]> {
        if self.kind != Kind::Archive || i >= self.chunks() {
            return Err(Error::Format);
        }
        let mut r = [0; 16];
        r[..8].copy_from_slice(&i.to_le_bytes());
        r[8..12].copy_from_slice(&((self.size - i * BLOCK).min(BLOCK) as u32).to_le_bytes());
        r[12] = (i + 1 == self.chunks()) as u8;
        Ok(r)
    }
}
