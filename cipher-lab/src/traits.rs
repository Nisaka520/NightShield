//! BlockCipher 保留实验接口名，仅表达公开的 128 位可逆映射。
//! 公共流接口统一使用库提供的 AEAD，分离标签固定为 16 字节。

use chacha20poly1305::{AeadInOut, KeyInit, Tag, XChaCha20Poly1305};
use zeroize::Zeroize;

use crate::private_params::INNER_AAD;
use crate::{LabError, LabResult};

pub type Block = [u8; 16];
pub type Key = [u8; 32];
pub type Nonce = [u8; 24];

pub trait BlockCipher {
    fn name(&self) -> &'static str;
    fn id(&self) -> u8;
    fn encode(&self, block: &mut Block);
    fn decode(&self, block: &mut Block);
}

pub trait StreamTransform: BlockCipher {
    fn seal(
        &self,
        k_custom: &Key,
        nonce: &Nonce,
        context: &[u8],
        data: &mut [u8],
    ) -> LabResult<Tag>;
    fn open(
        &self,
        k_custom: &Key,
        nonce: &Nonce,
        context: &[u8],
        data: &mut [u8],
        tag: &Tag,
    ) -> LabResult<()>;
}

// 数据长度保持不变。尾部不填充，和完整分组一起被 AEAD 加密、认证。
impl<T: BlockCipher> StreamTransform for T {
    fn seal(
        &self,
        k_custom: &Key,
        nonce: &Nonce,
        context: &[u8],
        data: &mut [u8],
    ) -> LabResult<Tag> {
        let aad = [INNER_AAD, &[self.id()], context].concat();
        for block in data.as_chunks_mut::<16>().0 {
            self.encode(block);
        }
        seal_aead(k_custom, nonce, &aad, data)
    }

    fn open(
        &self,
        k_custom: &Key,
        nonce: &Nonce,
        context: &[u8],
        data: &mut [u8],
        tag: &Tag,
    ) -> LabResult<()> {
        let aad = [INNER_AAD, &[self.id()], context].concat();
        open_aead(k_custom, nonce, &aad, data, tag)?;
        for block in data.as_chunks_mut::<16>().0 {
            self.decode(block);
        }
        Ok(())
    }
}

pub(crate) fn seal_aead(key: &Key, nonce: &Nonce, aad: &[u8], data: &mut [u8]) -> LabResult<Tag> {
    XChaCha20Poly1305::new(key.into())
        .encrypt_inout_detached(nonce.into(), aad, (&mut *data).into())
        .map_err(|_| {
            data.zeroize();
            LabError::Crypto
        })
}

pub(crate) fn open_aead(
    key: &Key,
    nonce: &Nonce,
    aad: &[u8],
    data: &mut [u8],
    tag: &Tag,
) -> LabResult<()> {
    XChaCha20Poly1305::new(key.into())
        .decrypt_inout_detached(nonce.into(), aad, (&mut *data).into(), tag)
        .map_err(|_| {
            data.zeroize();
            LabError::Rejected
        })
}
