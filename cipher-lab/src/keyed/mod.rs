//! 带子密钥调度、支持减轮配置的教学分组密码接口（仅限合成数据研究）。
//! 警告：本模块所有实现均为教学与统计实验用途，严禁替代生产标准 AEAD。

mod arx;
mod feistel;
mod my_custom;
mod spn;

use crate::traits::{Block, Key};

pub trait KeyedBlockCipher: Sync {
    fn name(&self) -> &'static str;
    fn default_rounds(&self) -> usize;
    fn max_rounds(&self) -> usize;
    fn round_curve(&self) -> &'static [usize];
    fn encrypt_block(&self, key: &Key, rounds: usize, block: &mut Block);
    fn decrypt_block(&self, key: &Key, rounds: usize, block: &mut Block);
}

pub const KEYED_CIPHERS: [&dyn KeyedBlockCipher; 4] = [
    &arx::KeyedArx,
    &feistel::KeyedFeistel,
    &spn::KeyedSpn,
    &my_custom::KeyedMyCustom,
];

pub fn named(name: &str) -> Option<&'static dyn KeyedBlockCipher> {
    KEYED_CIPHERS.into_iter().find(|c| c.name() == name)
}

/// 仅用于合成数据统计评测的 CTR 流变换（将分组密码扩展为任意长度字节流）。
pub fn ctr_transform(
    cipher: &dyn KeyedBlockCipher,
    key: &Key,
    nonce: &[u8; 16],
    rounds: usize,
    buf: &mut [u8],
) {
    let base = u128::from_le_bytes(*nonce);
    for (idx, chunk) in buf.chunks_mut(16).enumerate() {
        let mut ks = base.wrapping_add(idx as u128).to_le_bytes();
        cipher.encrypt_block(key, rounds, &mut ks);
        for (dst, src) in chunk.iter_mut().zip(ks.iter()) {
            *dst ^= *src;
        }
    }
}
