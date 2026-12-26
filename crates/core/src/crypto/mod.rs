//! USBVLT01 and USBENC01 authenticated container primitives.
mod header;
mod transform;
use argon2::{Algorithm, Argon2, AssociatedData, Block, ParamsBuilder, Version};
use chacha20poly1305::{AeadInOut, KeyInit, Tag, XChaCha20Poly1305, XNonce};
pub use header::{ARCHIVE_SUFFIX, BLOCK, HEADER, Header, Kind, MAX_LIBRARY};
use std::io::Read;
use transform::{Payload, V1};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
pub enum Error {
    Format,
    Authentication,
    Random,
    Memory,
    Input,
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Authentication => "解锁失败或数据损坏",
            Self::Format => "格式或长度无效",
            Self::Random => "系统随机源异常",
            Self::Memory => "无法分配所需内存",
            Self::Input => "输入无效",
        })
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;
pub type Secret = Zeroizing<Vec<u8>>;
// Allocate before reading. Moving the handle between frames never moves the bytes.
pub type Keyfile = Box<Zeroizing<[u8; 32]>>;

fn empty_keyfile() -> Keyfile {
    Box::new(Zeroizing::new([0; 32]))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
#[repr(u32)]
pub enum Cost {
    #[default]
    Standard = 65536,
    High = 262144,
}

fn random(bytes: &mut [u8]) -> Result<()> {
    getrandom::fill(bytes).map_err(|_| Error::Random)
}

pub fn new_keyfile() -> Result<Keyfile> {
    let mut key = empty_keyfile();
    random(&mut key[..])?;
    Ok(key)
}
pub fn read_keyfile(mut source: impl Read) -> Result<Keyfile> {
    let mut key = empty_keyfile();
    source.read_exact(&mut key[..]).map_err(|_| Error::Input)?;
    let mut extra = Zeroizing::new([0u8; 1]);
    if !matches!(source.read(&mut extra[..]), Ok(0)) {
        return Err(Error::Input);
    }
    Ok(key)
}

/// One unlocked session owns the inputs. Dropping it locks the session.
/// No Clone or Debug implementations for password or key material.
pub struct Factors {
    password: Secret,
    key: Option<Keyfile>,
}

// Wipe while blocks are still live, before Vec releases the allocation.
struct Workspace(Vec<Block>);
impl Workspace {
    fn wipe(&mut self) {
        for block in &mut self.0 {
            block.zeroize()
        }
    }
}
impl Drop for Workspace {
    fn drop(&mut self) {
        self.wipe()
    }
}

impl Zeroize for Factors {
    fn zeroize(&mut self) {
        self.password.zeroize();
        if let Some(key) = self.key.as_mut() {
            key[..].zeroize();
        }
    }
}
impl Factors {
    pub fn new(password: Secret, key: Option<Keyfile>) -> Result<Self> {
        if !(1..=1024).contains(&password.len())
            || std::str::from_utf8(&password).is_err()
            || password.iter().any(|c| matches!(*c, 0 | 10 | 13))
        {
            return Err(Error::Input);
        }
        Ok(Self { password, key })
    }
    pub fn uses_keyfile(&self) -> bool {
        self.key.is_some()
    }

    /// Check a password-only update without exporting either input.
    pub fn is_password_change_from(&self, previous: &Self) -> bool {
        self.key == previous.key && self.password != previous.password
    }

    fn derive(&self, h: &Header) -> Result<XChaCha20Poly1305> {
        if self.uses_keyfile() != h.requires_keyfile() {
            return Err(Error::Authentication);
        }
        let data = AssociatedData::new(&h.bytes[..8]).map_err(|_| Error::Format)?;
        let params = ParamsBuilder::new()
            .m_cost(h.cost() as u32)
            .t_cost(3)
            .p_cost(4)
            .output_len(32)
            .data(data)
            .build()
            .map_err(|_| Error::Format)?;
        let blocks = params.block_count();
        let mut workspace = Workspace(Vec::new());
        workspace
            .0
            .try_reserve_exact(blocks)
            .map_err(|_| Error::Memory)?;
        workspace.0.resize_with(blocks, Block::new);
        let secret = self.key.as_ref().map_or(&[][..], |k| &k[..]);
        let alg = Argon2::new_with_secret(secret, Algorithm::Argon2id, Version::V0x13, params)
            .map_err(|_| Error::Format)?;
        let mut key = Zeroizing::new([0u8; 32]);
        alg.hash_password_into_with_memory(
            &self.password,
            h.salt(),
            &mut key[..],
            &mut workspace.0,
        )
        .map_err(|_| Error::Authentication)?;
        XChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| Error::Format)
    }
}

/// Writer owns its key and monotonically advances. It cannot seek, clone or retry a failed frame.
pub struct Writer {
    header: Header,
    cipher: XChaCha20Poly1305,
    next: u64,
}

impl Writer {
    pub fn new(
        kind: Kind,
        len: u64,
        cost: Cost,
        factors: &Factors,
        prior: Option<&Header>,
    ) -> Result<Self> {
        let header = Header::fresh(kind, len, cost, factors.uses_keyfile(), prior)?;
        let cipher = factors.derive(&header)?;
        Ok(Self {
            header,
            cipher,
            next: 0,
        })
    }
    pub fn header(&self) -> &Header {
        &self.header
    }
    pub fn seal_next(&mut self, body: &mut [u8]) -> Result<[u8; 16]> {
        let i = self.next;
        self.next = u64::MAX;
        let (nonce, aad, len) = context(&self.header, i, body.len())?;
        let tag = self
            .cipher
            .encrypt_inout_detached(&nonce, &aad[..len], V1::before_seal(body).into())
            .map_err(|_| Error::Authentication)?;
        self.next = i + 1;
        Ok(tag.into())
    }
    pub fn finish(self) -> Result<()> {
        if self.next == self.header.chunks() {
            Ok(())
        } else {
            Err(Error::Format)
        }
    }
}

fn context(h: &Header, i: u64, bytes: usize) -> Result<(XNonce, [u8; 96], usize)> {
    let nonce = h.nonce(i)?.into();
    let mut aad = [0; 96];
    aad[..80].copy_from_slice(&h.bytes);
    match h.kind() {
        Kind::Archive => {
            if bytes as u64 != (h.size() - i * BLOCK).min(BLOCK) {
                return Err(Error::Format);
            }
            aad[80..].copy_from_slice(&h.frame(i)?);
            Ok((nonce, aad, 96))
        }
        Kind::Vault => {
            if bytes as u64 != h.size() {
                return Err(Error::Format);
            }
            Ok((nonce, aad, 80))
        }
    }
}

pub struct Reader {
    header: Header,
    cipher: XChaCha20Poly1305,
    next: u64,
}

impl Reader {
    pub fn new(header: Header, factors: &Factors) -> Result<Self> {
        let cipher = factors.derive(&header)?;
        Ok(Self {
            header,
            cipher,
            next: 0,
        })
    }
    pub fn header(&self) -> &Header {
        &self.header
    }
    pub fn open_next(&mut self, frame: &[u8], body: &mut [u8], tag: [u8; 16]) -> Result<()> {
        let i = self.next;
        self.next = u64::MAX;
        let (nonce, aad, len) = context(&self.header, i, body.len())?;
        if frame != &aad[80..len] {
            return Err(Error::Format);
        }
        if self
            .cipher
            .decrypt_inout_detached(&nonce, &aad[..len], (&mut *body).into(), &Tag::from(tag))
            .is_err()
        {
            body.zeroize();
            return Err(Error::Authentication);
        }
        let _ = V1::after_open(body);
        self.next = i + 1;
        Ok(())
    }
    pub fn finish(self) -> Result<()> {
        if self.next == self.header.chunks() {
            Ok(())
        } else {
            Err(Error::Format)
        }
    }
}

pub fn seal_vault(
    mut plain: Secret,
    cost: Cost,
    factors: &Factors,
    prior: Option<&Header>,
) -> Result<Vec<u8>> {
    let mut writer = Writer::new(Kind::Vault, plain.len() as u64, cost, factors, prior)?;
    let tag = writer.seal_next(&mut plain)?;
    let mut encrypted = Vec::with_capacity(96 + plain.len());
    encrypted.extend_from_slice(writer.header().as_bytes());
    encrypted.extend_from_slice(&plain);
    encrypted.extend_from_slice(&tag);
    writer.finish()?;
    Ok(encrypted)
}

pub fn vault_header(blob: &[u8]) -> Result<Header> {
    let raw = blob.get(..HEADER).ok_or(Error::Format)?.try_into().unwrap();
    let h = Header::parse(raw, blob.len() as u64)?;
    if h.kind() != Kind::Vault {
        return Err(Error::Format);
    }
    Ok(h)
}

pub fn open_vault(blob: &[u8], factors: &Factors) -> Result<(Header, Secret)> {
    let h = vault_header(blob)?;
    let mut r = Reader::new(h.clone(), factors)?;
    let end = blob.len() - 16;
    let mut plain = Secret::new(blob[80..end].to_vec());
    r.open_next(&[], &mut plain, blob[end..].try_into().unwrap())?;
    r.finish()?;
    Ok((h, plain))
}

#[cfg(test)]
mod tests;

#[cfg(feature = "interop")]
impl Writer {
    pub fn carry_vector(len: u64, f: &Factors) -> Result<Self> {
        loop {
            let h = Header::fresh(Kind::Archive, len, Cost::High, f.uses_keyfile(), None)?;
            if h.as_bytes()[48] == 255 {
                return Ok(Self {
                    cipher: f.derive(&h)?,
                    header: h,
                    next: 0,
                });
            }
        }
    }
}
