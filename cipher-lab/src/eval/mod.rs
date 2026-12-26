mod bench;
mod kat;
mod samples;

use zeroize::Zeroizing;

use crate::cascade::{self, Factors, HEADER_LEN};
use crate::error::{LabError, LabResult, fill, require};
use crate::private_params::EVAL_CONTEXT;
use crate::traits::{Key, Nonce, StreamTransform};
use samples::{LENGTHS, PATTERNS, Pattern, sample};

pub use bench::bench;

const NOTICE: &str = "统计检验仅用于发现低阶缺陷，不构成密码学安全评级，严禁替代生产标准 AEAD";

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub restored: usize,
    pub rejected: usize,
}

fn rejected(result: LabResult<()>, work: &[u8]) -> LabResult<()> {
    require(result == Err(LabError::Rejected), "未拒绝错误的认证输入")?;
    require(work.iter().all(|&b| b == 0), "认证失败的缓冲区未清空")
}

// 对合法密文只做认证契约测试，不收集密文分布或输出位差异。
fn check_case(layer: &dyn StreamTransform, key: &Key, plain: &[u8]) -> LabResult<()> {
    let mut nonce: Nonce = [0; 24];
    fill(&mut nonce)?;
    let mut work = Zeroizing::new(plain.to_vec());
    let tag = layer.seal(key, &nonce, EVAL_CONTEXT, &mut work)?;
    let mut copy = work.clone();
    let mut wrong_key = Zeroizing::new(*key);
    wrong_key[0] ^= 1;
    rejected(
        layer.open(&wrong_key, &nonce, EVAL_CONTEXT, &mut copy, &tag),
        &copy,
    )?;

    copy.copy_from_slice(&work);
    let mut wrong_nonce = nonce;
    wrong_nonce[0] ^= 1;
    rejected(
        layer.open(key, &wrong_nonce, EVAL_CONTEXT, &mut copy, &tag),
        &copy,
    )?;

    copy.copy_from_slice(&work);
    rejected(layer.open(key, &nonce, &[], &mut copy, &tag), &copy)?;
    copy.copy_from_slice(&work);
    let mut wrong_tag = tag;
    wrong_tag[0] ^= 1;
    rejected(
        layer.open(key, &nonce, EVAL_CONTEXT, &mut copy, &wrong_tag),
        &copy,
    )?;

    layer.open(key, &nonce, EVAL_CONTEXT, &mut work, &tag)?;
    require(work.as_slice() == plain, "流往返不一致")
}

pub fn evaluate(layer: &dyn StreamTransform) -> LabResult<Counts> {
    let mut counts = Counts::default();
    for len in LENGTHS {
        for pattern in PATTERNS {
            let plain = sample(pattern, len)?;
            let mut random = Zeroizing::new([0u8; 32]);
            fill(&mut *random)?;
            for key in [&[0u8; 32], &[0xffu8; 32], &*random] {
                check_case(layer, key, &plain)?;
                counts.restored += 1;
                counts.rejected += 4;
            }
        }
    }
    Ok(counts)
}

pub fn report(layer: &dyn StreamTransform) -> LabResult<()> {
    let counts = evaluate(layer)?;
    println!("cipher-lab | eval | {} | synthetic only", layer.name());
    println!("lengths (B)   0 1 15 16 17 1024 65536");
    println!("samples       zero ones random prefix config increment");
    println!("keys          zero ones random | fresh OS nonce per seal");
    println!("round trips   {} PASS | byte-for-byte", counts.restored);
    println!(
        "rejections    {} PASS | key bit, nonce bit, context, tag + clear buffer",
        counts.rejected
    );
    println!("scope         functional checks only | no security rating");
    println!("{NOTICE}");
    Ok(())
}

pub fn analyze(selected: Option<&dyn StreamTransform>) -> LabResult<()> {
    println!("cipher-lab | analyze | synthetic functional checks only");
    println!("{NOTICE}");
    crate::private_params::print_profile();
    println!("codec       block KAT   round trips   rejections");
    let mut totals = Counts::default();
    let mut cases = 0;
    for layer in crate::ciphers::LAYERS {
        if selected.is_some_and(|s| s.id() != layer.id()) {
            continue;
        }
        let n = kat::check(layer)?;
        let counts = evaluate(layer)?;
        println!(
            "{:<12}{n:>9}{:>14}{:>13}   PASS",
            layer.name(),
            counts.restored,
            counts.rejected
        );
        cases += n;
        totals.restored += counts.restored;
        totals.rejected += counts.rejected;
    }
    require(cases > 0, "未选中任何公开编码")?;
    println!(
        "total       {cases:>9}{:>14}{:>13}   PASS",
        totals.restored, totals.rejected
    );
    Ok(())
}

pub fn rounds(layer: &dyn StreamTransform) -> LabResult<()> {
    println!("{NOTICE}");
    println!(
        "{} | complete public codec passes | reversibility only",
        layer.name()
    );
    for passes in [1, 2, 4, 8] {
        let mut count = 0;
        for pattern in PATTERNS {
            let original = sample(pattern, 1024)?;
            let mut data = original.clone();
            for _ in 0..passes {
                for block in data.as_chunks_mut::<16>().0 {
                    layer.encode(block);
                }
            }
            for _ in 0..passes {
                for block in data.as_chunks_mut::<16>().0 {
                    layer.decode(block);
                    count += 1;
                }
            }
            require(data == original, "多次编码往返不一致")?;
        }
        println!(
            "passes={passes} | blocks={} | decoded blocks={count} | PASS",
            64 * PATTERNS.len()
        );
    }
    Ok(())
}

pub fn cascade_test() -> LabResult<()> {
    println!("{NOTICE}");
    let mut keyfile = Zeroizing::new([0u8; 32]);
    fill(&mut *keyfile)?;
    let single = Factors {
        password: concat!("test-only", "-password").as_bytes(),
        keyfile: None,
    };
    let dual = Factors {
        password: single.password,
        keyfile: Some(&keyfile),
    };
    let plain = sample(Pattern::Config, 1024)?;
    let packet = cascade::seal(&single, None, &plain)?;
    require(cascade::open(&single, &packet)? == plain, "单层往返不一致")?;
    let layer = crate::ciphers::named("feistel").ok_or(LabError::Check("缺少教学编码"))?;
    let nested = cascade::seal(&dual, Some(layer), &plain)?;
    require(cascade::open(&dual, &nested)? == plain, "双层往返不一致")?;
    require(
        cascade::open(&single, &nested) == Err(LabError::Rejected),
        "缺少第二因子未被拒绝",
    )?;
    for pos in [32, 48, HEADER_LEN, nested.len() - 1] {
        let mut changed = nested.clone();
        changed[pos] ^= 1;
        require(
            cascade::open(&dual, &changed) == Err(LabError::Rejected),
            "容器改动未被拒绝",
        )?;
    }
    println!("USBLAB02 | single + nested (feistel) | round trips=2 PASS");
    println!("missing keyfile, salt, nonce, body, tag | rejections=5 PASS");
    Ok(())
}

pub fn emit_demo() -> LabResult<()> {
    use std::io::{self, IsTerminal, Write};
    if io::stdout().is_terminal() {
        return Err(LabError::Check("请把二进制样本直接通过管道传给 lab-read"));
    }
    let factors = Factors {
        password: concat!("test-only", "-password").as_bytes(),
        keyfile: None,
    };
    let layer = crate::ciphers::named("my_custom").ok_or(LabError::Check("缺少教学编码"))?;
    let packet = cascade::seal(&factors, Some(layer), b"DEMO_TOKEN_0001\n")?;
    let mut out = io::stdout().lock();
    out.write_all(&[0])
        .and_then(|()| out.write_all(&packet))
        .and_then(|()| out.flush())
        .map_err(|_| LabError::Check("管道写入失败"))
}
