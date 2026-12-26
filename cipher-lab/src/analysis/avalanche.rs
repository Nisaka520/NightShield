//! 严格雪崩准则（SAC）与比特独立准则（BIC）定量评测。

use crate::analysis::math::SampleRng;
use crate::keyed::KeyedBlockCipher;
use crate::traits::{Block, Key};

#[derive(Debug, Clone)]
pub struct AvalancheReport {
    pub pt_sac_mean: f64,
    pub pt_sac_max_dev: f64,
    pub pt_sac_rms_dev: f64,
    pub key_sac_mean: f64,
    pub key_sac_max_dev: f64,
    pub key_sac_rms_dev: f64,
    pub bic_mean_abs_r: f64,
    pub bic_max_abs_r: f64,
}

#[inline]
fn xor_block(a: &Block, b: &Block) -> u128 {
    u128::from_le_bytes(*a) ^ u128::from_le_bytes(*b)
}

fn summarize(counts: &[u32], samples: usize) -> (f64, f64, f64) {
    let inv = 1.0 / (samples as f64);
    let mut sum = 0.0;
    let mut max_dev = 0.0_f64;
    let mut sq_sum = 0.0;
    for &c in counts {
        let p = (c as f64) * inv;
        let dev = (p - 0.5).abs();
        sum += p;
        if dev > max_dev {
            max_dev = dev;
        }
        sq_sum += dev * dev;
    }
    let n = counts.len() as f64;
    (sum / n, max_dev, (sq_sum / n).sqrt())
}

fn accumulate_diff(row: &mut [u32], diff: u128) {
    for (j, slot) in row.iter_mut().enumerate() {
        *slot += ((diff >> j) & 1) as u32;
    }
}

pub fn measure(
    cipher: &dyn KeyedBlockCipher,
    rounds: usize,
    samples: usize,
    seed: u64,
) -> AvalancheReport {
    let mut rng = SampleRng::new(seed);
    let mut pt_counts = vec![0u32; 128 * 128];
    let mut key_counts = vec![0u32; 256 * 128];
    // BIC：对输入比特 0 翻转后，统计 128 个输出差分比特两两共现次数
    let mut bic_ones = [0u32; 128];
    let mut bic_both = vec![0u32; 128 * 128];

    let mut key: Key = [0; 32];
    let mut plain: Block = [0; 16];

    for _ in 0..samples {
        rng.fill_bytes(&mut key);
        rng.fill_bytes(&mut plain);

        let mut base = plain;
        cipher.encrypt_block(&key, rounds, &mut base);

        // 明文 128 位单比特翻转 SAC
        for i in 0..128 {
            let mut flipped = plain;
            flipped[i >> 3] ^= 1u8 << (i & 7);
            cipher.encrypt_block(&key, rounds, &mut flipped);
            let diff = xor_block(&base, &flipped);
            accumulate_diff(&mut pt_counts[i * 128..(i + 1) * 128], diff);

            if i == 0 {
                let mut set_bits = [0usize; 128];
                let mut set_len = 0usize;
                for (j, one) in bic_ones.iter_mut().enumerate() {
                    if ((diff >> j) & 1) != 0 {
                        *one += 1;
                        set_bits[set_len] = j;
                        set_len += 1;
                    }
                }
                for a in 0..set_len {
                    let ja = set_bits[a];
                    let row = &mut bic_both[ja * 128..(ja + 1) * 128];
                    for &jb in &set_bits[a + 1..set_len] {
                        row[jb] += 1;
                    }
                }
            }
        }

        // 密钥 256 位单比特翻转 SAC
        for i in 0..256 {
            let mut k_flip = key;
            k_flip[i >> 3] ^= 1u8 << (i & 7);
            let mut out = plain;
            cipher.encrypt_block(&k_flip, rounds, &mut out);
            let diff = xor_block(&base, &out);
            accumulate_diff(&mut key_counts[i * 128..(i + 1) * 128], diff);
        }
    }

    let (pt_sac_mean, pt_sac_max_dev, pt_sac_rms_dev) = summarize(&pt_counts, samples);
    let (key_sac_mean, key_sac_max_dev, key_sac_rms_dev) = summarize(&key_counts, samples);

    // 计算 BIC 输出位对 Pearson 相关系数 |r_{j,k}|
    let nf = samples as f64;
    let mut sum_abs_r = 0.0;
    let mut max_abs_r = 0.0_f64;
    let mut pairs = 0usize;
    for j in 0..128 {
        let p_j = (bic_ones[j] as f64) / nf;
        let var_j = p_j * (1.0 - p_j);
        let row = &bic_both[j * 128..(j + 1) * 128];
        for k in (j + 1)..128 {
            let p_k = (bic_ones[k] as f64) / nf;
            let var_k = p_k * (1.0 - p_k);
            let denom = (var_j * var_k).sqrt();
            let abs_r = if denom < 1e-12 {
                if (p_j - p_k).abs() < 1e-12 && (p_j == 0.0 || p_j == 1.0) {
                    1.0
                } else {
                    0.0
                }
            } else {
                let p_jk = (row[k] as f64) / nf;
                ((p_jk - p_j * p_k) / denom).abs().clamp(0.0, 1.0)
            };
            sum_abs_r += abs_r;
            if abs_r > max_abs_r {
                max_abs_r = abs_r;
            }
            pairs += 1;
        }
    }

    AvalancheReport {
        pt_sac_mean,
        pt_sac_max_dev,
        pt_sac_rms_dev,
        key_sac_mean,
        key_sac_max_dev,
        key_sac_rms_dev,
        bic_mean_abs_r: sum_abs_r / (pairs as f64),
        bic_max_abs_r: max_abs_r,
    }
}
