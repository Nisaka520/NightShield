//! 只读写内存中的 USBLAB02 样本，长度、算法和开销在派生前严格验证。
//! 格式详见 docs/FORMAT.md。这里没有 v1 分支或自动回退。

use argon2::{Algorithm, Argon2, Block, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::ciphers;
use crate::error::fill;
use crate::private_params::{AEAD_KEY_INFO, CUSTOM_KEY_INFO, CUSTOM_NONCE_INFO, PROFILE};
use crate::traits::{Key, Nonce, StreamTransform, open_aead, seal_aead};
use crate::{LabError, LabResult};

pub const HEADER_LEN: usize = 80;
pub const MAX_PLAIN: usize = 65_536;
const TAG_LEN: usize = 16;
const MAGIC: &[u8; 8] = b"USBLAB02";
const M_KIB: u32 = 64 * 1024;
const PASSES: u32 = 3;
const LANES: u32 = 1;
const KEYFILE_LEN: usize = 32;
type Header = [u8; HEADER_LEN];
type Layer = Option<&'static dyn StreamTransform>;

pub struct Factors<'a> {
    pub password: &'a [u8],
    pub keyfile: Option<&'a [u8; KEYFILE_LEN]>,
}

impl Factors<'_> {
    fn valid(&self) -> bool {
        (1..=1024).contains(&self.password.len())
    }
}

struct Material {
    inner: Zeroizing<Key>,
    outer: Zeroizing<Key>,
    nonce: Zeroizing<Nonce>,
}

fn derive(factors: &Factors<'_>, header: &Header) -> LabResult<Material> {
    // 避免本地编辑引入相同或空的用途标签。
    let domains = [CUSTOM_KEY_INFO, AEAD_KEY_INFO, CUSTOM_NONCE_INFO];
    if domains
        .iter()
        .enumerate()
        .any(|(i, domain)| domain.is_empty() || domains[..i].contains(domain))
    {
        return Err(LabError::Crypto);
    }
    let salt = &header[32..48];
    let params = Params::new(M_KIB, PASSES, LANES, Some(32)).map_err(|_| LabError::Crypto)?;
    let count = params.block_count();
    let secret = factors.keyfile.map_or(&[][..], |key| key.as_slice());
    let kdf = Argon2::new_with_secret(secret, Algorithm::Argon2id, Version::V0x13, params)
        .map_err(|_| LabError::Crypto)?;
    let mut root = Zeroizing::new([0u8; 32]);
    {
        // 由调用方持有工作区，成功与错误路径都在离开作用域时清零。
        let mut memory = Zeroizing::new(Vec::new());
        memory
            .try_reserve_exact(count)
            .map_err(|_| LabError::Crypto)?;
        memory.resize(count, Block::default());
        kdf.hash_password_into_with_memory(
            factors.password,
            salt,
            &mut *root,
            memory.as_mut_slice(),
        )
        .map_err(|_| LabError::Crypto)?;
    }
    let (mut prk, hk) = Hkdf::<Sha256>::extract(Some(salt), &*root);
    prk.as_mut_slice().zeroize();
    root.zeroize();

    let mut material = Material {
        inner: Zeroizing::new([0; 32]),
        outer: Zeroizing::new([0; 32]),
        nonce: Zeroizing::new([0; 24]),
    };
    // 每个用途使用独立的固定标签，并绑定相同的原始头，包含层编号与格式标识。
    for (label, out) in [
        (CUSTOM_KEY_INFO, material.inner.as_mut_slice()),
        (AEAD_KEY_INFO, material.outer.as_mut_slice()),
        (CUSTOM_NONCE_INFO, material.nonce.as_mut_slice()),
    ] {
        hk.expand_multi_info(&[label, header], out)
            .map_err(|_| LabError::Crypto)?;
    }
    Ok(material)
}

fn header_template(has_keyfile: bool, id: u8, len: u32) -> Header {
    let mut h = [0; HEADER_LEN];
    h[..8].copy_from_slice(MAGIC);
    h[8..16].copy_from_slice(&[
        2,
        HEADER_LEN as u8,
        1,
        0x13,
        1,
        u8::from(has_keyfile),
        id,
        0,
    ]);
    h[16..20].copy_from_slice(&M_KIB.to_le_bytes());
    h[20..24].copy_from_slice(&PASSES.to_le_bytes());
    h[24..28].copy_from_slice(&LANES.to_le_bytes());
    h[28..32].copy_from_slice(&len.to_le_bytes());
    h[72..].copy_from_slice(PROFILE);
    h
}

fn outer_nonce(h: &Header) -> &Nonce {
    h[48..72].try_into().expect("fixed header nonce")
}

fn body_len(len: usize, layer: Layer) -> usize {
    len + if layer.is_some() { TAG_LEN } else { 0 }
}

fn parse(packet: &[u8], has_keyfile: bool) -> LabResult<(&Header, Layer)> {
    let (h, _) = packet
        .split_first_chunk::<HEADER_LEN>()
        .ok_or(LabError::Rejected)?;
    let layer = match h[14] {
        0 => None,
        id => Some(ciphers::by_id(id).ok_or(LabError::Rejected)?),
    };
    let len = u32::from_le_bytes(h[28..32].try_into().expect("fixed length field"));
    let template = header_template(has_keyfile, h[14], len);
    if h[..32] != template[..32]
        || h[72..] != template[72..]
        || len as usize > MAX_PLAIN
        || packet.len() != HEADER_LEN + body_len(len as usize, layer) + TAG_LEN
    {
        return Err(LabError::Rejected);
    }
    Ok((h, layer))
}

pub fn seal(factors: &Factors<'_>, layer: Layer, plain: &[u8]) -> LabResult<Vec<u8>> {
    if !factors.valid() || plain.len() > MAX_PLAIN {
        return Err(LabError::InvalidInput);
    }
    let id = layer.map_or(0, |l| l.id());
    let mut h = header_template(factors.keyfile.is_some(), id, plain.len() as u32);
    fill(&mut h[32..72])?; // 每次独立生成 16 字节盐和 24 字节外层 nonce。
    let material = derive(factors, &h)?;

    let len = body_len(plain.len(), layer);
    let mut body = Zeroizing::new(Vec::with_capacity(len));
    body.extend_from_slice(plain);
    if let Some(l) = layer {
        let tag = l.seal(&material.inner, &material.nonce, &h, &mut body)?;
        body.extend_from_slice(&tag);
    }
    let outer = seal_aead(&material.outer, outer_nonce(&h), &h, &mut body)?;
    let mut packet = Vec::with_capacity(HEADER_LEN + len + TAG_LEN);
    packet.extend_from_slice(&h);
    packet.extend_from_slice(&body);
    packet.extend_from_slice(&outer);
    Ok(packet)
}

pub fn open(factors: &Factors<'_>, packet: &[u8]) -> LabResult<Zeroizing<Vec<u8>>> {
    let (h, layer) = parse(packet, factors.keyfile.is_some())?;
    if !factors.valid() {
        return Err(LabError::Rejected);
    }
    let material = derive(factors, h)?;
    let (ciphertext, outer) = packet[HEADER_LEN..]
        .split_last_chunk::<TAG_LEN>()
        .ok_or(LabError::Rejected)?;
    let mut plain = Zeroizing::new(ciphertext.to_vec());
    open_aead(&material.outer, outer_nonce(h), h, &mut plain, outer.into())?;
    if let Some(l) = layer {
        let (data, tag) = plain
            .split_last_chunk_mut::<TAG_LEN>()
            .ok_or(LabError::Rejected)?;
        l.open(&material.inner, &material.nonce, h, data, (&*tag).into())?;
        tag.zeroize();
        plain.truncate(ciphertext.len() - TAG_LEN);
    }
    Ok(plain)
}
