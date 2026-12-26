//! `dudect` 风格 Welch's t-test 恒定时间微基准。
//! 说明：用户态计时易受 CPU 频率缩放与 OS 调度噪声影响，本工具仅用于低阶回归排查。

use std::hint::black_box;
use std::time::Instant;

use crate::analysis::math::SampleRng;
use crate::keyed::KeyedBlockCipher;
use crate::traits::{Block, Key};

const BATCH: usize = 64;
const SAMPLES_PER_CLASS: usize = 1000;
const TRIM_FRACTION: f64 = 0.05;

#[derive(Debug, Clone)]
pub struct TimingReport {
    pub trimmed_n: usize,
    pub fixed_ns_per_block: f64,
    pub random_ns_per_block: f64,
    pub abs_t: f64,
}

fn trimmed_mean_var(samples: &mut [f64]) -> (usize, f64, f64) {
    samples.sort_by(|a, b| a.total_cmp(b));
    let trim = ((samples.len() as f64) * TRIM_FRACTION) as usize;
    let slice = &samples[trim..samples.len() - trim];
    let n = slice.len();
    let mean = slice.iter().sum::<f64>() / (n as f64);
    let var = if n > 1 {
        slice.iter().map(|&x| (x - mean) * (x - mean)).sum::<f64>() / ((n - 1) as f64)
    } else {
        0.0
    };
    (n, mean, var)
}

pub fn measure(cipher: &dyn KeyedBlockCipher, rounds: usize, seed: u64) -> TimingReport {
    let mut rng = SampleRng::new(seed);
    let fixed_key: Key = [0; 32];
    let fixed_block: Block = [0; 16];
    let mut rand_key: Key = [0; 32];
    let mut rand_block: Block = [0; 16];

    // 预热
    let mut warm = fixed_block;
    for _ in 0..256 {
        cipher.encrypt_block(black_box(&fixed_key), rounds, black_box(&mut warm));
    }

    let mut fixed_ns = Vec::with_capacity(SAMPLES_PER_CLASS);
    let mut random_ns = Vec::with_capacity(SAMPLES_PER_CLASS);

    while fixed_ns.len() < SAMPLES_PER_CLASS || random_ns.len() < SAMPLES_PER_CLASS {
        let pick_fixed = if fixed_ns.len() >= SAMPLES_PER_CLASS {
            false
        } else if random_ns.len() >= SAMPLES_PER_CLASS {
            true
        } else {
            (rng.next_u64() & 1) == 0
        };

        let (k, b) = if pick_fixed {
            (&fixed_key, fixed_block)
        } else {
            rng.fill_bytes(&mut rand_key);
            rng.fill_bytes(&mut rand_block);
            (&rand_key, rand_block)
        };

        let start = Instant::now();
        let mut work = b;
        for _ in 0..BATCH {
            cipher.encrypt_block(black_box(k), rounds, black_box(&mut work));
        }
        black_box(work);
        let ns_per = (start.elapsed().as_nanos() as f64) / (BATCH as f64);

        if pick_fixed {
            fixed_ns.push(ns_per);
        } else {
            random_ns.push(ns_per);
        }
    }

    let (n0, m0, v0) = trimmed_mean_var(&mut fixed_ns);
    let (n1, m1, v1) = trimmed_mean_var(&mut random_ns);
    let se = ((v0 / (n0 as f64)) + (v1 / (n1 as f64))).sqrt();
    let abs_t = if se < 1e-12 {
        0.0
    } else {
        ((m0 - m1) / se).abs()
    };

    TimingReport {
        trimmed_n: n0.min(n1),
        fixed_ns_per_block: m0,
        random_ns_per_block: m1,
        abs_t,
    }
}
