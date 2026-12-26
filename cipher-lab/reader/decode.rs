//! 独立只读路径。仅共享公开格式常量，不调用写入器的解析、派生或变换代码。
use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::{AeadInOut, KeyInit, XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::private_params::*;

pub const LIMIT: usize = 80 + 65536 + 16 + 16;

pub(crate) fn inverse(id: u8, b: &mut [u8; 16]) -> Option<()> {
    match id {
        1 => {
            for word in b.as_chunks_mut::<4>().0 {
                let mut n = u32::from_le_bytes(*word) ^ ARX_XOR;
                n = n.rotate_right(ARX_ROT).wrapping_sub(ARX_ADD);
                word.copy_from_slice(&n.to_le_bytes());
                n.zeroize();
            }
        }
        2 => {
            let mut right = u64::from_le_bytes(b[..8].try_into().ok()?);
            let mut left = u64::from_le_bytes(b[8..].try_into().ok()?)
                ^ (right & right.rotate_left(FEISTEL_ROT));
            b[..8].copy_from_slice(&left.to_le_bytes());
            b[8..].copy_from_slice(&right.to_le_bytes());
            left.zeroize();
            right.zeroize();
        }
        3 => {
            let mut words = Zeroizing::new([0u32; 4]);
            for (i, chunk) in b.as_chunks::<4>().0.iter().enumerate() {
                words[i] = u32::from_le_bytes(*chunk).rotate_right(SPN_ROT[i]);
            }
            words[3] ^= words[1] | words[2];
            words[0] ^= words[1] & words[2];
            for (i, chunk) in b.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                chunk.copy_from_slice(&words[i].to_le_bytes());
            }
        }
        4 => {
            let old = Zeroizing::new(*b);
            for (i, byte) in old.iter().enumerate() {
                b[((i ^ 3) + CUSTOM_SHIFT % 16) % 16] = *byte;
            }
        }
        _ => return None,
    }
    Some(())
}

pub fn recover(
    packet: &[u8],
    password: &[u8],
    keyfile: Option<&[u8; 32]>,
) -> Option<Zeroizing<Vec<u8>>> {
    if packet.len() > LIMIT || !(1..=1024).contains(&password.len()) {
        return None;
    }
    let (h, encrypted) = packet.split_first_chunk::<80>()?;
    let id = h[14];
    let len = u32::from_le_bytes(h[28..32].try_into().ok()?) as usize;
    if &h[0..8] != b"USBLAB02"
        || h[8..13] != [2, 80, 1, 19, 1]
        || h[13] != u8::from(keyfile.is_some())
        || id > 4
        || h[15] != 0
        || h[16..20] != 65536u32.to_le_bytes()
        || h[20..24] != 3u32.to_le_bytes()
        || h[24..28] != 1u32.to_le_bytes()
        || &h[72..80] != PROFILE
        || len > 65536
        || encrypted.len() != len + if id == 0 { 16 } else { 32 }
    {
        return None;
    }

    let salt = &h[32..48];
    let params = Params::new(65536, 3, 1, Some(32)).ok()?;
    let kdf = match keyfile {
        Some(key) => {
            Argon2::new_with_secret(key, Algorithm::Argon2id, Version::V0x13, params).ok()?
        }
        None => Argon2::new(Algorithm::Argon2id, Version::V0x13, params),
    };
    let mut root = Zeroizing::new([0; 32]);
    {
        let mut scratch = Zeroizing::new(vec![Block::default(); 65536]);
        kdf.hash_password_into_with_memory(password, salt, &mut *root, scratch.as_mut_slice())
            .ok()?;
    }
    let (mut prk, hk) = Hkdf::<Sha256>::extract(Some(salt), &*root);
    root.zeroize();
    prk.as_mut_slice().zeroize();

    let expand = |label: &[u8], out: &mut [u8]| hk.expand(&[label, h].concat(), out).ok();
    let mut key = Zeroizing::new([0u8; 32]);
    let mut data = Zeroizing::new(encrypted.to_vec());
    expand(AEAD_KEY_INFO, &mut *key)?;
    let outer_nonce: &XNonce = h[48..72].try_into().ok()?;
    XChaCha20Poly1305::new((&*key).into())
        .decrypt_in_place(outer_nonce, h, &mut *data)
        .ok()?;
    key.zeroize();
    if id != 0 {
        expand(CUSTOM_KEY_INFO, &mut *key)?;
        let mut nonce = Zeroizing::new([0u8; 24]);
        expand(CUSTOM_NONCE_INFO, &mut *nonce)?;
        let aad = [INNER_AAD, &[id], h].concat();
        XChaCha20Poly1305::new((&*key).into())
            .decrypt_in_place((&*nonce).into(), &aad, &mut *data)
            .ok()?;
        for block in data.as_chunks_mut::<16>().0 {
            inverse(id, block)?;
        }
    }
    (data.len() == len).then_some(data)
}
