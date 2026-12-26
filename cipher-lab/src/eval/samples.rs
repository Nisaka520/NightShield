use zeroize::Zeroizing;

use crate::error::{LabResult, fill};

pub const LENGTHS: [usize; 7] = [0, 1, 15, 16, 17, 1024, 65536];

#[derive(Clone, Copy)]
pub enum Pattern {
    Zero,
    Ones,
    Random,
    Prefix,
    Config,
    Increment,
}

pub const PATTERNS: [Pattern; 6] = [
    Pattern::Zero,
    Pattern::Ones,
    Pattern::Random,
    Pattern::Prefix,
    Pattern::Config,
    Pattern::Increment,
];

pub fn sample(pattern: Pattern, len: usize) -> LabResult<Zeroizing<Vec<u8>>> {
    let mut data = Zeroizing::new(vec![0; len]);
    match pattern {
        Pattern::Zero => (),
        Pattern::Ones => data.fill(0xff),
        Pattern::Random => fill(&mut data)?,
        Pattern::Increment => {
            for (i, byte) in data.iter_mut().enumerate() {
                *byte = i as u8;
            }
        }
        Pattern::Prefix | Pattern::Config => {
            let text: &[u8] = match pattern {
                Pattern::Prefix => b"DEMO_PREFIX_0000\nDEMO_PREFIX_0001\n",
                _ => b"[demo]\nname=DEMO_TOKEN_0001\nmode=local\ncount=12\n",
            };
            for chunk in data.chunks_mut(text.len()) {
                chunk.copy_from_slice(&text[..chunk.len()]);
            }
        }
    }
    Ok(data)
}
