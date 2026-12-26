//! 定量密码分析体检台入口（SAC / BIC / NIST SP 800-22 子集 / 减轮退化曲线 / dudect 计时）。

pub mod avalanche;
pub mod math;
pub mod nist;
pub mod timing;

use crate::error::{LabError, LabResult};
use crate::keyed::{KEYED_CIPHERS, KeyedBlockCipher};

const NOTICE: &str = "统计检验仅用于发现低阶缺陷，不构成密码学安全评级，严禁替代生产标准 AEAD";
const STUDY_SAMPLES: usize = 512;
const CURVE_SAMPLES: usize = 256;

fn bar(mean_p: f64, max_dev: f64) -> String {
    let quality = (1.0 - (max_dev / 0.5).clamp(0.0, 1.0)) * (1.0 - ((mean_p - 0.5).abs() * 2.0));
    let filled = (quality.clamp(0.0, 1.0) * 16.0).round() as usize;
    let mut s = String::with_capacity(18);
    s.push('[');
    for i in 0..16 {
        s.push(if i < filled { '#' } else { '.' });
    }
    s.push(']');
    s
}

fn print_nist(r: &nist::NistReport) {
    println!(
        "  NIST [{:<11}] pass={}/7 | mono={:.3} blk={:.3} runs={:.3} lrun={:.3} ser={:.3} cusum={:.3} | H={:.4} chi2={:.3}",
        r.label,
        r.passed_count(),
        r.monobit_p,
        r.block_freq_p,
        r.runs_p,
        r.longest_run_p,
        r.serial_p,
        r.cusum_p,
        r.byte_entropy,
        r.chi2_p
    );
}

pub fn study(cipher: &dyn KeyedBlockCipher, rounds_opt: Option<usize>) -> LabResult<()> {
    if let Some(r) = rounds_opt
        && !(1..=cipher.max_rounds()).contains(&r)
    {
        return Err(LabError::Usage);
    }
    let rounds = rounds_opt.unwrap_or_else(|| cipher.default_rounds());

    // 运行期快速往返自检（同时确保加密/解密路径均可达）
    let mut check_block = *b"DEMO_PREFIX_0000";
    let check_orig = check_block;
    let check_key = [0x5au8; 32];
    cipher.encrypt_block(&check_key, rounds, &mut check_block);
    cipher.decrypt_block(&check_key, rounds, &mut check_block);
    crate::error::require(check_block == check_orig, "带密钥教学分组往返失败")?;

    println!("{NOTICE}");
    println!(
        "cipher-lab | study | {} | rounds={rounds}/{} | samples={STUDY_SAMPLES}",
        cipher.name(),
        cipher.max_rounds()
    );
    let av = avalanche::measure(cipher, rounds, STUDY_SAMPLES, 0x51a7_c0de_2026_0001);
    println!(
        "  SAC (plaintext)  mean={:.4} max_dev={:.4} rms_dev={:.4}",
        av.pt_sac_mean, av.pt_sac_max_dev, av.pt_sac_rms_dev
    );
    println!(
        "  SAC (key)        mean={:.4} max_dev={:.4} rms_dev={:.4}",
        av.key_sac_mean, av.key_sac_max_dev, av.key_sac_rms_dev
    );
    println!(
        "  BIC (output)     mean|r|={:.4} max|r|={:.4}",
        av.bic_mean_abs_r, av.bic_max_abs_r
    );

    let ctr_ecb = nist::sample_counter_ecb(cipher, rounds, 0x51a7_c0de_2026_0002);
    print_nist(&nist::run_suite("counter-ecb", &ctr_ecb));

    let prefix_ctr = nist::sample_prefix_ctr(cipher, rounds, 0x51a7_c0de_2026_0003);
    print_nist(&nist::run_suite("prefix-ctr", &prefix_ctr));
    Ok(())
}

pub fn study_all() -> LabResult<()> {
    println!("{NOTICE}");
    println!(
        "cipher-lab | study-all | keyed teaching ciphers | samples={STUDY_SAMPLES} | synthetic only"
    );
    println!(
        "{:<11}{:>4}  {:>7} {:>7}  {:>7} {:>7}  {:>7}  {:>6}  {:>7}  {:>6}",
        "cipher", "rnd", "pt_sac", "pt_dev", "k_sac", "k_dev", "bic_max", "H(B)", "chi2_p", "nist"
    );
    for (idx, cipher) in KEYED_CIPHERS.iter().enumerate() {
        let rounds = cipher.default_rounds();
        let seed_base = 0x7100_0000_0000_0000_u64 + (idx as u64) * 16;
        let av = avalanche::measure(*cipher, rounds, STUDY_SAMPLES, seed_base + 1);
        let stream = nist::sample_counter_ecb(*cipher, rounds, seed_base + 2);
        let nr = nist::run_suite("counter-ecb", &stream);
        println!(
            "{:<11}{:>4}  {:>7.4} {:>7.4}  {:>7.4} {:>7.4}  {:>7.4}  {:>6.4}  {:>7.3}  {:>4}/7",
            cipher.name(),
            rounds,
            av.pt_sac_mean,
            av.pt_sac_max_dev,
            av.key_sac_mean,
            av.key_sac_max_dev,
            av.bic_max_abs_r,
            nr.byte_entropy,
            nr.chi2_p,
            nr.passed_count()
        );
    }
    Ok(())
}

pub fn degrade(cipher: &dyn KeyedBlockCipher) -> LabResult<()> {
    println!("{NOTICE}");
    println!(
        "cipher-lab | degrade | {} | reduced-round curve | samples={CURVE_SAMPLES}",
        cipher.name()
    );
    println!(
        "{:>4}  {:>7} {:>7} {:>7} {:>7}  {:>6} {:>7} {:>6}  diffusion",
        "rnd", "pt_sac", "pt_dev", "k_sac", "bic_max", "mono_p", "chi2_p", "H(B)"
    );
    for (idx, &rounds) in cipher.round_curve().iter().enumerate() {
        let seed_base = 0x8200_0000_0000_0000_u64 + (idx as u64) * 16;
        let av = avalanche::measure(cipher, rounds, CURVE_SAMPLES, seed_base + 1);
        let stream = nist::sample_counter_ecb(cipher, rounds, seed_base + 2);
        let nr = nist::run_suite("counter-ecb", &stream);
        println!(
            "{:>4}  {:>7.4} {:>7.4} {:>7.4} {:>7.4}  {:>6.3} {:>7.3} {:>6.4}  {}",
            rounds,
            av.pt_sac_mean,
            av.pt_sac_max_dev,
            av.key_sac_mean,
            av.bic_max_abs_r,
            nr.monobit_p,
            nr.chi2_p,
            nr.byte_entropy,
            bar(av.pt_sac_mean, av.pt_sac_max_dev)
        );
    }
    Ok(())
}

pub fn timing_check(cipher: &dyn KeyedBlockCipher) -> LabResult<()> {
    let rounds = cipher.default_rounds();
    println!("{NOTICE}");
    println!(
        "cipher-lab | timing | {} | rounds={rounds} | Welch t-test (fixed vs random, 5% trimmed)",
        cipher.name()
    );
    let tr = timing::measure(cipher, rounds, 0x9300_0000_0000_0001);
    let flag = if tr.abs_t < 4.5 {
        "WITHIN_THRESHOLD"
    } else {
        "NOISE_OR_SIGNAL_REVIEW"
    };
    println!(
        "  n_trimmed={}  fixed={:.1} ns/blk  random={:.1} ns/blk  |t|={:.3} (threshold 4.5)  [{flag}]",
        tr.trimmed_n, tr.fixed_ns_per_block, tr.random_ns_per_block, tr.abs_t
    );
    println!("  note: user-mode timing is affected by OS scheduling and CPU frequency scaling.");
    Ok(())
}
