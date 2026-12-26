//! 128-bit ARX 教学分组密码（类 Speck-128/256 结构，纯算术无查表）。
//! 仅用于观察 ARX 轮数与扩散性变化，严禁用于生产加密。

use crate::keyed::KeyedBlockCipher;
use crate::traits::{Block, Key};

const DEFAULT_ROUNDS: usize = 32;
const MAX_ROUNDS: usize = 34;
const CURVE: &[usize] = &[1, 2, 3, 4, 6, 8, 12, 16, 24, 32];

pub struct KeyedArx;

fn expand_keys(key: &Key, rounds: usize) -> [u64; MAX_ROUNDS] {
    let mut k = u64::from_le_bytes(key[0..8].try_into().expect("8-byte word"));
    let mut l = [
        u64::from_le_bytes(key[8..16].try_into().expect("8-byte word")),
        u64::from_le_bytes(key[16..24].try_into().expect("8-byte word")),
        u64::from_le_bytes(key[24..32].try_into().expect("8-byte word")),
    ];
    let mut rk = [0u64; MAX_ROUNDS];
    for (i, slot) in rk.iter_mut().take(rounds).enumerate() {
        *slot = k;
        let li = l[i % 3];
        let next_l = (k.wrapping_add(li.rotate_right(8))) ^ (i as u64);
        k = k.rotate_left(3) ^ next_l;
        l[i % 3] = next_l;
    }
    rk
}

impl KeyedBlockCipher for KeyedArx {
    fn name(&self) -> &'static str {
        "arx"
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
        let r = rounds.clamp(1, MAX_ROUNDS);
        let rk = expand_keys(key, r);
        let mut y = u64::from_le_bytes(block[0..8].try_into().expect("8-byte word"));
        let mut x = u64::from_le_bytes(block[8..16].try_into().expect("8-byte word"));
        for &subkey in &rk[..r] {
            x = x.rotate_right(8).wrapping_add(y) ^ subkey;
            y = y.rotate_left(3) ^ x;
        }
        block[0..8].copy_from_slice(&y.to_le_bytes());
        block[8..16].copy_from_slice(&x.to_le_bytes());
    }

    fn decrypt_block(&self, key: &Key, rounds: usize, block: &mut Block) {
        let r = rounds.clamp(1, MAX_ROUNDS);
        let rk = expand_keys(key, r);
        let mut y = u64::from_le_bytes(block[0..8].try_into().expect("8-byte word"));
        let mut x = u64::from_le_bytes(block[8..16].try_into().expect("8-byte word"));
        for &subkey in rk[..r].iter().rev() {
            y = (y ^ x).rotate_right(3);
            x = (x ^ subkey).wrapping_sub(y).rotate_left(8);
        }
        block[0..8].copy_from_slice(&y.to_le_bytes());
        block[8..16].copy_from_slice(&x.to_le_bytes());
    }
}
