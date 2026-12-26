//! 128-bit 四泳道位切片 SPN 教学分组密码（零数组查表，纯位运算 S-Box）。
//! 非线性层采用 Noekeon Gamma 风格 4-bit 位切片双射代换，扩散层为精确可逆的跨泳道旋移混合。
//! 仅用于教学与统计实验，严禁用于生产加密。

use crate::keyed::KeyedBlockCipher;
use crate::traits::{Block, Key};

const DEFAULT_ROUNDS: usize = 12;
const MAX_ROUNDS: usize = 16;
const CURVE: &[usize] = &[1, 2, 3, 4, 6, 8, 10, 12];
const RC_MULT: u32 = 0x9e37_79b9;

pub struct KeyedSpn;

#[inline]
fn sbox(a: &mut [u32; 4]) {
    a[1] ^= !a[3] & !a[2];
    a[0] ^= a[2] & a[1];
    a.swap(0, 3);
    a[2] ^= a[0] ^ a[1] ^ a[3];
    a[1] ^= !a[3] & !a[2];
    a[0] ^= a[2] & a[1];
}

#[inline]
fn sbox_inv(a: &mut [u32; 4]) {
    a[0] ^= a[2] & a[1];
    a[1] ^= !a[3] & !a[2];
    a[2] ^= a[0] ^ a[1] ^ a[3];
    a.swap(0, 3);
    a[0] ^= a[2] & a[1];
    a[1] ^= !a[3] & !a[2];
}

#[inline]
fn diffuse(s: &mut [u32; 4]) {
    let t = s[0] ^ s[2];
    let t = t ^ t.rotate_right(8) ^ t.rotate_left(8);
    s[1] ^= t;
    s[3] ^= t;
    s[0] = s[0].rotate_left(1);
    s[1] = s[1].rotate_left(5);
    s[2] = s[2].rotate_left(11);
    s[3] = s[3].rotate_left(19);
    let u = s[1] ^ s[3];
    let u = u ^ u.rotate_right(7) ^ u.rotate_left(13);
    s[0] ^= u;
    s[2] ^= u;
    s[1] = s[1].rotate_left(13);
    s[3] = s[3].rotate_left(23);
}

#[inline]
fn diffuse_inv(s: &mut [u32; 4]) {
    s[3] = s[3].rotate_right(23);
    s[1] = s[1].rotate_right(13);
    let u = s[1] ^ s[3];
    let u = u ^ u.rotate_right(7) ^ u.rotate_left(13);
    s[2] ^= u;
    s[0] ^= u;
    s[3] = s[3].rotate_right(19);
    s[2] = s[2].rotate_right(11);
    s[1] = s[1].rotate_right(5);
    s[0] = s[0].rotate_right(1);
    let t = s[0] ^ s[2];
    let t = t ^ t.rotate_right(8) ^ t.rotate_left(8);
    s[3] ^= t;
    s[1] ^= t;
}

#[inline]
fn add_key(s: &mut [u32; 4], k: &[u32; 4]) {
    for (dst, &src) in s.iter_mut().zip(k.iter()) {
        *dst ^= src;
    }
}

fn expand_keys(key: &Key, rounds: usize) -> [[u32; 4]; MAX_ROUNDS + 1] {
    let mut lo = [
        u32::from_le_bytes(key[0..4].try_into().expect("4-byte word")),
        u32::from_le_bytes(key[4..8].try_into().expect("4-byte word")),
        u32::from_le_bytes(key[8..12].try_into().expect("4-byte word")),
        u32::from_le_bytes(key[12..16].try_into().expect("4-byte word")),
    ];
    let mut hi = [
        u32::from_le_bytes(key[16..20].try_into().expect("4-byte word")),
        u32::from_le_bytes(key[20..24].try_into().expect("4-byte word")),
        u32::from_le_bytes(key[24..28].try_into().expect("4-byte word")),
        u32::from_le_bytes(key[28..32].try_into().expect("4-byte word")),
    ];
    let mut rk = [[0u32; 4]; MAX_ROUNDS + 1];
    for (r, slot) in rk.iter_mut().take(rounds + 1).enumerate() {
        let rc = (r as u32).wrapping_add(1).wrapping_mul(RC_MULT);
        *slot = [lo[0] ^ hi[2], lo[1] ^ hi[3], lo[2] ^ hi[0], lo[3] ^ hi[1]];
        lo[0] ^= rc;
        hi[3] = hi[3].wrapping_add(rc.rotate_left(7));
        sbox(&mut lo);
        diffuse(&mut lo);
        sbox(&mut hi);
        diffuse(&mut hi);
        for i in 0..4 {
            let old = lo[i];
            lo[i] = old ^ hi[(i + 1) & 3].rotate_left((i as u32 * 5) + 3);
            hi[i] = hi[i].wrapping_add(old.rotate_right((i as u32 * 7) + 1));
        }
    }
    rk
}

fn load_state(block: &Block) -> [u32; 4] {
    [
        u32::from_le_bytes(block[0..4].try_into().expect("4-byte word")),
        u32::from_le_bytes(block[4..8].try_into().expect("4-byte word")),
        u32::from_le_bytes(block[8..12].try_into().expect("4-byte word")),
        u32::from_le_bytes(block[12..16].try_into().expect("4-byte word")),
    ]
}

fn store_state(s: &[u32; 4], block: &mut Block) {
    block[0..4].copy_from_slice(&s[0].to_le_bytes());
    block[4..8].copy_from_slice(&s[1].to_le_bytes());
    block[8..12].copy_from_slice(&s[2].to_le_bytes());
    block[12..16].copy_from_slice(&s[3].to_le_bytes());
}

impl KeyedBlockCipher for KeyedSpn {
    fn name(&self) -> &'static str {
        "spn"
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
        let mut s = load_state(block);
        for subkey in &rk[..r_cnt] {
            add_key(&mut s, subkey);
            sbox(&mut s);
            diffuse(&mut s);
        }
        add_key(&mut s, &rk[r_cnt]);
        store_state(&s, block);
    }

    fn decrypt_block(&self, key: &Key, rounds: usize, block: &mut Block) {
        let r_cnt = rounds.clamp(1, MAX_ROUNDS);
        let rk = expand_keys(key, r_cnt);
        let mut s = load_state(block);
        add_key(&mut s, &rk[r_cnt]);
        for subkey in rk[..r_cnt].iter().rev() {
            diffuse_inv(&mut s);
            sbox_inv(&mut s);
            add_key(&mut s, subkey);
        }
        store_state(&s, block);
    }
}
