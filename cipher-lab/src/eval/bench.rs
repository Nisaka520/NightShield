use std::hint::black_box;
use std::time::{Duration, Instant};

use zeroize::Zeroizing;

use super::samples::{Pattern, sample};
use crate::ciphers::LAYERS;
use crate::error::{LabResult, fill, require};
use crate::private_params::BENCH_CONTEXT;
use crate::traits::StreamTransform;

fn measure(layer: &dyn StreamTransform, size: usize) -> LabResult<()> {
    let mut key = Zeroizing::new([0u8; 32]);
    fill(&mut *key)?;
    let mut nonce = [0u8; 24];
    let expected = sample(Pattern::Prefix, size)?;
    let mut work = expected.clone();
    let mut times = [Duration::ZERO; 2];
    let samples = (2_097_152usize / size).clamp(32, 2048);
    for i in 0..=samples {
        fill(&mut nonce)?;
        let start = Instant::now();
        let tag = layer.seal(&key, &nonce, BENCH_CONTEXT, black_box(&mut work))?;
        let enc = start.elapsed();
        let start = Instant::now();
        layer.open(&key, &nonce, BENCH_CONTEXT, black_box(&mut work), &tag)?;
        let dec = start.elapsed();
        require(work == expected, "计时期间发现往返不一致")?;
        if i != 0 {
            times[0] += enc;
            times[1] += dec;
        }
    }
    let metric = |elapsed: Duration| {
        let seconds = elapsed.as_secs_f64() / samples as f64;
        format!(
            "{:>10.3} {:>10.2}",
            seconds * 1e6,
            size as f64 / 1048576.0 / seconds
        )
    };
    println!(
        "{:<10} {size:>6} {samples:>6} {} {}",
        layer.name(),
        metric(times[0]),
        metric(times[1])
    );
    Ok(())
}

pub fn bench() -> LabResult<()> {
    println!("{}", super::NOTICE);
    let profile = if cfg!(debug_assertions) {
        "debug"
    } else {
        "release"
    };
    println!(
        "stream | {profile} | public codec + XChaCha20-Poly1305 | excludes RNG, KDF, outer container"
    );
    println!("layer       bytes      n    seal_us      MiB/s    open_us      MiB/s");
    for layer in LAYERS {
        for size in [64, 1024, 65_536] {
            measure(layer, size)?;
        }
    }
    Ok(())
}
