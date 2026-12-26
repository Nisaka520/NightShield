//! 离线自研骨架模板（4×u32 广义 ARX-Feistel 结构，带 256-bit 密钥调度）。
//!
//! 改造提示：
//! 1. 替换下方的 `mix_fn` 即可自由实验任意单向轮函数，广义 Feistel 骨架自动保证整块严格可逆；
//! 2. 调整 `DEFAULT_ROUNDS`、`CUSTOM_ROT` 与 `expand_keys` 后，运行：
//!    `cipher-lab.exe study --cipher my_custom`
//!    `cipher-lab.exe degrade --cipher my_custom`
//! 3. 警告：本骨架仅用于离线密码学学习与合成数据评测，严禁替代生产标准 AEAD。

use crate::keyed::KeyedBlockCipher;
use crate::traits::{Block, Key};

const DEFAULT_ROUNDS: usize = 16;
const MAX_ROUNDS: usize = 32;
const CURVE: &[usize] = &[1, 2, 3, 4, 6, 8, 12, 16];
const CUSTOM_RC: u32 = 0x243f_6a88;
const CUSTOM_ROT: (u32, u32, u32) = (7, 11, 17);

pub struct KeyedMyCustom;

/// 用户可自由替换的 3 输入 -> 1 输出非线性轮函数（无需自身可逆）。
#[inline]
fn mix_fn(x: u32, y: u32, z: u32) -> u32 {
    let mut u = x.wrapping_add(y.rotate_left(CUSTOM_ROT.0));
    let mut v = y ^ z.rotate_left(CUSTOM_ROT.1);
    let mut w = z.wrapping_add(u.rotate_left(CUSTOM_ROT.2));
    u = u.wrapping_add(w);
    v ^= u.rotate_left(9);
    w = w.wrapping_add(v.rotate_right(5));
    (u ^ v.rotate_left(13)).wrapping_add(w)
}

fn expand_keys(key: &Key, rounds: usize) -> [[u32; 4]; MAX_ROUNDS] {
    let mut k = [0u32; 8];
    for (i, slot) in k.iter_mut().enumerate() {
        let start = i * 4;
        *slot = u32::from_le_bytes(key[start..start + 4].try_into().expect("4-byte word"));
    }
    let mut rk = [[0u32; 4]; MAX_ROUNDS];
    for (r, slot) in rk.iter_mut().take(rounds).enumerate() {
        let rc = CUSTOM_RC.wrapping_add((r as u32).wrapping_mul(0x9e37_79b9));
        k[r & 7] = k[r & 7].wrapping_add(mix_fn(k[(r + 1) & 7], k[(r + 3) & 7], rc));
        k[(r + 4) & 7] ^= k[r & 7].rotate_left(11);
        *slot = [
            k[r & 7],
            k[(r + 2) & 7],
            k[(r + 4) & 7],
            k[(r + 6) & 7] ^ rc,
        ];
    }
    rk
}

fn load(block: &Block) -> [u32; 4] {
    [
        u32::from_le_bytes(block[0..4].try_into().expect("4-byte word")),
        u32::from_le_bytes(block[4..8].try_into().expect("4-byte word")),
        u32::from_le_bytes(block[8..12].try_into().expect("4-byte word")),
        u32::from_le_bytes(block[12..16].try_into().expect("4-byte word")),
    ]
}

fn store(s: &[u32; 4], block: &mut Block) {
    block[0..4].copy_from_slice(&s[0].to_le_bytes());
    block[4..8].copy_from_slice(&s[1].to_le_bytes());
    block[8..12].copy_from_slice(&s[2].to_le_bytes());
    block[12..16].copy_from_slice(&s[3].to_le_bytes());
}

impl KeyedBlockCipher for KeyedMyCustom {
    fn name(&self) -> &'static str {
        "my_custom"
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
        let mut s = load(block);
        for sk in &rk[..r_cnt] {
            let t = mix_fn(s[1] ^ sk[0], s[2] ^ sk[1], s[3] ^ sk[2]);
            s[0] = s[0].wrapping_add(t) ^ sk[3];
            s.rotate_left(1);
        }
        store(&s, block);
    }

    fn decrypt_block(&self, key: &Key, rounds: usize, block: &mut Block) {
        let r_cnt = rounds.clamp(1, MAX_ROUNDS);
        let rk = expand_keys(key, r_cnt);
        let mut s = load(block);
        for sk in rk[..r_cnt].iter().rev() {
            s.rotate_right(1);
            let t = mix_fn(s[1] ^ sk[0], s[2] ^ sk[1], s[3] ^ sk[2]);
            s[0] = (s[0] ^ sk[3]).wrapping_sub(t);
        }
        store(&s, block);
    }
}
