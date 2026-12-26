//! NIST SP 800-22 核心统计检验子集 + 字节香农熵与卡方均匀性检验。
//! 仅用于识别低阶统计偏差，不构成密码学安全性证明。

use crate::analysis::math::{SampleRng, erfc, igamc, normal_cdf};
use crate::keyed::{KeyedBlockCipher, ctr_transform};
use crate::traits::{Block, Key};

pub const STREAM_BYTES: usize = 16_384; // 131,072 bits
const ALPHA: f64 = 0.01;

#[derive(Debug, Clone)]
pub struct NistReport {
    pub label: &'static str,
    pub monobit_p: f64,
    pub block_freq_p: f64,
    pub runs_p: f64,
    pub longest_run_p: f64,
    pub serial_p: f64,
    pub cusum_p: f64,
    pub byte_entropy: f64,
    pub chi2_p: f64,
}

impl NistReport {
    pub fn passed_count(&self) -> usize {
        [
            self.monobit_p,
            self.block_freq_p,
            self.runs_p,
            self.longest_run_p,
            self.serial_p,
            self.cusum_p,
            self.chi2_p,
        ]
        .into_iter()
        .filter(|&p| p >= ALPHA)
        .count()
    }
}

#[inline]
fn bit_at(data: &[u8], i: usize) -> u8 {
    (data[i >> 3] >> (7 - (i & 7))) & 1
}

/// 1. Frequency (Monobit)
fn monobit(data: &[u8]) -> f64 {
    let n = data.len() * 8;
    let ones: usize = data.iter().map(|b| b.count_ones() as usize).sum();
    let s = (2.0 * (ones as f64) - (n as f64)).abs();
    let s_obs = s / (n as f64).sqrt();
    erfc(s_obs / std::f64::consts::SQRT_2)
}

/// 2. Block Frequency (M = 128 bits = 16 bytes)
fn block_frequency(data: &[u8]) -> f64 {
    let m_bits = 128usize;
    let m_bytes = 16usize;
    let blocks = data.len() / m_bytes;
    let mut chi2 = 0.0;
    for chunk in data.chunks_exact(m_bytes) {
        let ones: usize = chunk.iter().map(|b| b.count_ones() as usize).sum();
        let pi = (ones as f64) / (m_bits as f64);
        let d = pi - 0.5;
        chi2 += d * d;
    }
    chi2 *= 4.0 * (m_bits as f64);
    igamc((blocks as f64) * 0.5, chi2 * 0.5)
}

/// 3. Runs
fn runs(data: &[u8]) -> f64 {
    let n = data.len() * 8;
    let ones: usize = data.iter().map(|b| b.count_ones() as usize).sum();
    let pi = (ones as f64) / (n as f64);
    let tau = 2.0 / (n as f64).sqrt();
    if (pi - 0.5).abs() >= tau {
        return 0.0;
    }
    let mut v = 1usize;
    let mut prev = bit_at(data, 0);
    for i in 1..n {
        let cur = bit_at(data, i);
        if cur != prev {
            v += 1;
            prev = cur;
        }
    }
    let expected = 2.0 * (n as f64) * pi * (1.0 - pi);
    let denom = 2.0 * (2.0 * (n as f64)).sqrt() * pi * (1.0 - pi);
    erfc((v as f64 - expected).abs() / denom)
}

/// 4. Longest Run of Ones in a Block (M = 128, K = 5)
fn longest_run_of_ones(data: &[u8]) -> f64 {
    const PI: [f64; 6] = [0.1174, 0.2430, 0.2493, 0.1752, 0.1027, 0.1124];
    let blocks = data.len() / 16;
    let mut freq = [0usize; 6];
    for chunk in data.as_chunks::<16>().0 {
        let mut cur = 0usize;
        let mut best = 0usize;
        for &byte in chunk {
            for shift in (0..8).rev() {
                if ((byte >> shift) & 1) == 1 {
                    cur += 1;
                    if cur > best {
                        best = cur;
                    }
                } else {
                    cur = 0;
                }
            }
        }
        let bin = match best {
            0..=4 => 0,
            5 => 1,
            6 => 2,
            7 => 3,
            8 => 4,
            _ => 5,
        };
        freq[bin] += 1;
    }
    let nf = blocks as f64;
    let chi2: f64 = freq
        .iter()
        .zip(PI.iter())
        .map(|(&v, &pi)| {
            let expected = nf * pi;
            let d = (v as f64) - expected;
            (d * d) / expected
        })
        .sum();
    igamc(5.0 * 0.5, chi2 * 0.5)
}

/// 5. Serial (m = 3, 返回 min(p1, p2))
fn psi2(data: &[u8], m: usize) -> f64 {
    if m == 0 {
        return 0.0;
    }
    let n = data.len() * 8;
    let mask = (1usize << m) - 1;
    let mut counts = vec![0usize; 1usize << m];
    let mut window = 0usize;
    for i in 0..(m - 1) {
        window = ((window << 1) | usize::from(bit_at(data, i))) & mask;
    }
    for i in 0..n {
        let next_bit = bit_at(data, (i + m - 1) % n);
        window = ((window << 1) | usize::from(next_bit)) & mask;
        counts[window] += 1;
    }
    let sum_sq: f64 = counts.iter().map(|&c| (c as f64) * (c as f64)).sum();
    ((1usize << m) as f64) * sum_sq / (n as f64) - (n as f64)
}

fn serial(data: &[u8]) -> f64 {
    let p_m = psi2(data, 3);
    let p_m1 = psi2(data, 2);
    let p_m2 = psi2(data, 1);
    let del1 = (p_m - p_m1).max(0.0);
    let del2 = (p_m - 2.0 * p_m1 + p_m2).max(0.0);
    let p1 = igamc(1.0, del1 * 0.5);
    let p2 = igamc(0.5, del2 * 0.5);
    p1.min(p2)
}

/// 6. Cumulative Sums (Forward & Backward, 取较小 p-value)
fn cusum_one_way(data: &[u8], backward: bool) -> f64 {
    let n = data.len() * 8;
    let mut sum = 0i64;
    let mut max_abs = 0i64;
    for idx in 0..n {
        let pos = if backward { n - 1 - idx } else { idx };
        sum += if bit_at(data, pos) == 1 { 1 } else { -1 };
        let a = sum.abs();
        if a > max_abs {
            max_abs = a;
        }
    }
    if max_abs == 0 {
        return 0.0;
    }
    let nf = n as f64;
    let sqrt_n = nf.sqrt();
    let z = max_abs as f64;

    let mut term1 = 0.0;
    let start1 = ((-nf / z + 1.0) / 4.0).floor() as i64;
    let end1 = ((nf / z - 1.0) / 4.0).floor() as i64;
    for k in start1..=end1 {
        let kf = k as f64;
        term1 +=
            normal_cdf((4.0 * kf + 1.0) * z / sqrt_n) - normal_cdf((4.0 * kf - 1.0) * z / sqrt_n);
    }

    let mut term2 = 0.0;
    let start2 = ((-nf / z - 3.0) / 4.0).floor() as i64;
    let end2 = ((nf / z - 1.0) / 4.0).floor() as i64;
    for k in start2..=end2 {
        let kf = k as f64;
        term2 +=
            normal_cdf((4.0 * kf + 3.0) * z / sqrt_n) - normal_cdf((4.0 * kf + 1.0) * z / sqrt_n);
    }

    (1.0 - term1 + term2).clamp(0.0, 1.0)
}

/// 7. 字节香农熵与 256 桶 χ² 均匀性检验
fn entropy_and_chi2(data: &[u8]) -> (f64, f64) {
    let mut counts = [0usize; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let nf = data.len() as f64;
    let expected = nf / 256.0;
    let mut entropy = 0.0;
    let mut chi2 = 0.0;
    for &c in &counts {
        let cf = c as f64;
        if c > 0 {
            let p = cf / nf;
            entropy -= p * p.log2();
        }
        let d = cf - expected;
        chi2 += (d * d) / expected;
    }
    (entropy, igamc(255.0 * 0.5, chi2 * 0.5))
}

pub fn run_suite(label: &'static str, data: &[u8]) -> NistReport {
    let (byte_entropy, chi2_p) = entropy_and_chi2(data);
    NistReport {
        label,
        monobit_p: monobit(data),
        block_freq_p: block_frequency(data),
        runs_p: runs(data),
        longest_run_p: longest_run_of_ones(data),
        serial_p: serial(data),
        cusum_p: cusum_one_way(data, false).min(cusum_one_way(data, true)),
        byte_entropy,
        chi2_p,
    }
}

/// 生成递增计数器直加密流（直观暴露减轮扩散不足）。
pub fn sample_counter_ecb(cipher: &dyn KeyedBlockCipher, rounds: usize, seed: u64) -> Vec<u8> {
    let mut rng = SampleRng::new(seed);
    let mut key: Key = [0; 32];
    rng.fill_bytes(&mut key);
    let mut out = vec![0u8; STREAM_BYTES];
    for (idx, chunk) in out.as_chunks_mut::<16>().0.iter_mut().enumerate() {
        let mut block: Block = (idx as u128).to_le_bytes();
        cipher.encrypt_block(&key, rounds, &mut block);
        *chunk = block;
    }
    out
}

/// 生成高重复前缀结构化明文经 CTR 变换后的密文流。
pub fn sample_prefix_ctr(cipher: &dyn KeyedBlockCipher, rounds: usize, seed: u64) -> Vec<u8> {
    let mut rng = SampleRng::new(seed);
    let mut key: Key = [0; 32];
    let mut nonce = [0u8; 16];
    rng.fill_bytes(&mut key);
    rng.fill_bytes(&mut nonce);
    let mut buf = vec![0u8; STREAM_BYTES];
    let prefix = b"DEMO_PREFIX_0000";
    for (idx, chunk) in buf.as_chunks_mut::<16>().0.iter_mut().enumerate() {
        *chunk = *prefix;
        chunk[12..16].copy_from_slice(&(idx as u32).to_le_bytes());
    }
    ctr_transform(cipher, &key, &nonce, rounds, &mut buf);
    buf
}
