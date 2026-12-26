// Bytewise Shamir over GF(2^8), modulus x^8 + x^4 + x^3 + x + 1.
// Every nonconstant coefficient is independently uniform, INCLUDING zero.
use crate::{Fail, Raw};
use zeroize::{Zeroize, Zeroizing};

pub struct Share {
    pub m: u8,
    pub n: u8,
    pub x: u8,
    pub group: [u8; 16],
    pub y: Raw,
}

impl Share {
    pub fn valid(&self) -> bool {
        self.m >= 2 && self.m <= self.n && (1..=self.n).contains(&self.x)
    }
}

fn mul(mut a: u8, mut b: u8) -> u8 {
    let mut out = 0;
    for _ in 0..8 {
        out ^= a & 0u8.wrapping_sub(b & 1);
        a = (a << 1) ^ (0x1b & 0u8.wrapping_sub(a >> 7));
        b >>= 1;
    }
    out
}

// Called only for nonzero differences of public indices.
fn inverse(x: u8) -> u8 {
    let mut y = x;
    for _ in 0..6 {
        y = mul(mul(y, y), x);
    }
    mul(y, y)
}

fn evaluate(input: &Raw, coeff: &[u8], x: u8) -> Raw {
    let mut y = Zeroizing::new([0u8; 32]);
    for term in coeff.rchunks_exact(32) {
        for (byte, c) in y.iter_mut().zip(term) {
            *byte = mul(*byte, x) ^ c;
        }
    }
    for (byte, c) in y.iter_mut().zip(input.iter()) {
        *byte = mul(*byte, x) ^ c;
    }
    y
}

pub fn split(input: &Raw, m: u8, n: u8) -> Result<Vec<Share>, Fail> {
    if m < 2 || m > n {
        return Err("Require 2 <= M <= N <= 255");
    }
    let mut group = [0; 16];
    let mut coeff = Zeroizing::new(vec![0u8; 32 * usize::from(m - 1)]);
    getrandom::fill(&mut group).map_err(|_| "Randomness unavailable")?;
    getrandom::fill(&mut coeff).map_err(|_| "Randomness unavailable")?;
    let all = (1..=n)
        .map(|x| Share {
            m,
            n,
            x,
            group,
            y: evaluate(input, &coeff, x),
        })
        .collect();
    coeff.zeroize();
    Ok(all)
}

pub fn join(parts: &[Share]) -> Result<Raw, Fail> {
    let a = parts.first().ok_or("Missing shares")?;
    if parts.len() != usize::from(a.m)
        || parts
            .iter()
            .any(|s| !s.valid() || (s.m, s.n, s.group) != (a.m, a.n, a.group))
    {
        return Err("Wrong threshold or mixed sets");
    }
    let mut out = Zeroizing::new([0u8; 32]);
    for (i, s) in parts.iter().enumerate() {
        let mut weight = 1;
        for (j, t) in parts.iter().enumerate() {
            if i != j {
                let diff = s.x ^ t.x;
                if diff == 0 {
                    return Err("Repeated share");
                }
                weight = mul(weight, mul(t.x, inverse(diff)));
            }
        }
        for (b, y) in out.iter_mut().zip(s.y.iter()) {
            *b ^= mul(weight, *y);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn field_and_perfect_one_share_distribution() {
        // Enumerate every secret byte and every possible slope at each 2/3 index.
        // Every observed byte occurs once, irrespective of the secret.
        for x in 1..=255 {
            assert_eq!(mul(x, inverse(x)), 1);
        }
        for x in 1..=3 {
            for b in 0..=255 {
                let mut seen = [false; 256];
                for slope in 0..=255 {
                    let y = usize::from(mul(slope, x) ^ b);
                    assert!(!seen[y]);
                    seen[y] = true;
                }
                assert!(seen.iter().all(|&v| v));
            }
        }
    }

    #[test]
    fn any_pair_and_threshold_boundaries() {
        let raw = crate::sample();
        let mut shares = split(&raw, 2, 3).unwrap();
        assert!(join(&shares[..1]).is_err());
        for _ in 0..3 {
            assert!(*join(&shares[..2]).unwrap() == *raw);
            shares.rotate_left(1);
        }
        shares[1].x = shares[0].x;
        assert!(join(&shares[..2]).is_err());
        shares[1] = split(&raw, 2, 3).unwrap().remove(1);
        assert!(join(&shares[..2]).is_err());
        assert!(split(&raw, 1, 3).is_err() && split(&raw, 4, 3).is_err());
        let mut many = split(&raw, 4, 7).unwrap();
        for _ in 0..7 {
            assert!(*join(&many[..4]).unwrap() == *raw);
            many.rotate_left(1);
        }
    }
}
