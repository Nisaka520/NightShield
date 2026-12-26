//! 128-bit 平衡 Feistel 教学分组密码（带黄金比例轮常数密钥调度与 ARX 轮函数）。
//! 仅用于学习 Feistel 可逆性与扩散演化，严禁用于生产加密。

use crate::keyed::KeyedBlockCipher;
use crate::traits::{Block, Key};

const DEFAULT_ROUNDS: usize = 16;
const MAX_ROUNDS: usize = 32;
const CURVE: &[usize] = &[1, 2, 3, 4, 6, 8, 12, 16];
const GOLDEN: u64 = 0x9e37_79b9_7f4a_7c15;

pub struct KeyedFeistel;

fn expand_keys(key: &Key, rounds: usize) -> [u64; MAX_ROUNDS] {
    let mut s = [
        u64::from_le_bytes(key[0..8].try_into().expect("8-byte word")),
        u64::from_le_bytes(key[8..16].try_into().expect("8-byte word")),
        u64::from_le_bytes(key[16..24].try_into().expect("8-byte word")),
        u64::from_le_bytes(key[24..32].try_into().expect("8-byte word")),
    ];
    let mut rk = [0u64; MAX_ROUNDS];
    for (i, slot) in rk.iter_mut().take(rounds).enumerate() {
        let rc = (i as u64).wrapping_add(1).wrapping_mul(GOLDEN);
        let idx = i & 3;
        let next = (i + 1) & 3;
        let opp = (i + 2) & 3;
        s[idx] = s[idx].wrapping_add(s[next].rotate_left(13)) ^ rc;
        s[opp] = s[opp].rotate_left(7).wrapping_add(s[idx]);
        *slot = s[idx] ^ s[opp].rotate_left(29);
    }
    rk
}

#[inline]
fn round_f(x: u64, subkey: u64) -> u64 {
    let v = x ^ subkey;
    let mut a = v as u32;
    let mut b = (v >> 32) as u32;
    a = a.wrapping_add(b.rotate_left(7));
    b ^= a.rotate_left(13);
    a = a.wrapping_add(0x85eb_ca6b);
    b = b.wrapping_add(a.rotate_left(11));
    a ^= b.rotate_left(17);
    b = b.wrapping_add(0xc2b2_ae35);
    a = a.wrapping_add(b.rotate_left(5));
    b ^= a.rotate_right(9);
    u64::from(a) | (u64::from(b) << 32)
}

impl KeyedBlockCipher for KeyedFeistel {
    fn name(&self) -> &'static str {
        "feistel"
    }

    fn default_rounds(&self) -> usize {
        DEFAULT_ROUNDS
    }

    fn max_rounds(&self) -> usize {
        MAX_ROUNDS
    }

    fn round_curve(&self) -> &'static [usize] {
        CURVE
    }

    fn encrypt_block(&self, key: &Key, rounds: usize, block: &mut Block) {
        let r_cnt = rounds.clamp(1, MAX_ROUNDS);
        let rk = expand_keys(key, r_cnt);
        let mut left = u64::from_le_bytes(block[0..8].try_into().expect("8-byte word"));
        let mut right = u64::from_le_bytes(block[8..16].try_into().expect("8-byte word"));
        for &subkey in &rk[..r_cnt] {
            let next_r = left ^ round_f(right, subkey);
            left = right;
            right = next_r;
        }
        block[0..8].copy_from_slice(&left.to_le_bytes());
        block[8..16].copy_from_slice(&right.to_le_bytes());
    }

    fn decrypt_block(&self, key: &Key, rounds: usize, block: &mut Block) {
        let r_cnt = rounds.clamp(1, MAX_ROUNDS);
        let rk = expand_keys(key, r_cnt);
        let mut left = u64::from_le_bytes(block[0..8].try_into().expect("8-byte word"));
        let mut right = u64::from_le_bytes(block[8..16].try_into().expect("8-byte word"));
        for &subkey in rk[..r_cnt].iter().rev() {
            let prev_l = right ^ round_f(left, subkey);
            right = left;
            left = prev_l;
        }
        block[0..8].copy_from_slice(&left.to_le_bytes());
        block[8..16].copy_from_slice(&right.to_le_bytes());
    }
}
