//! Interactive credential helpers. No filesystem or terminal access.
use crate::{
    crypto::{Error, Result, Secret},
    vault::{Snapshot, Totp},
};
use std::sync::LazyLock;
use zeroize::Zeroizing;

const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
static WORDS: LazyLock<Vec<&str>> = LazyLock::new(|| {
    include_str!("../../../assets/eff_large_wordlist.txt")
        .lines()
        .map(|s| s.split_whitespace().nth(1).unwrap())
        .collect()
});
pub type Text = Zeroizing<String>;

fn pick(n: u32, mut draw: impl FnMut() -> Result<u32>) -> Result<usize> {
    let threshold = n.wrapping_neg() % n;
    loop {
        let v = draw()?;
        if v >= threshold {
            return Ok((v % n) as usize);
        }
    }
}
pub fn generate(phrase: bool, count: usize) -> Result<Text> {
    let n = if phrase { 7776 } else { 64 };
    if count == 0 || count > if phrase { 128 } else { 1024 } {
        return Err(Error::Input);
    }
    let mut text = Text::new(String::with_capacity(count * if phrase { 10 } else { 1 }));
    for i in 0..count {
        let k = pick(n, || getrandom::u32().map_err(|_| Error::Random))?;
        if phrase {
            if i != 0 {
                text.push(' ')
            }
            text.push_str(WORDS[k]);
        } else {
            text.push(ALPHABET[k] as char)
        }
    }
    Ok(text)
}
pub fn seed(text: &str) -> Result<Secret> {
    let decoded = totp_rs::Secret::try_from_base32(text).map_err(|_| Error::Input)?;
    if !(16..=64).contains(&decoded.as_bytes().len()) {
        return Err(Error::Input);
    }
    Ok(Secret::new(decoded.as_bytes().to_vec()))
}
pub fn code(t: Totp<'_>, unix: u64) -> Result<Text> {
    use totp_rs::{Algorithm, Builder};
    let alg = match t.algorithm {
        1 => Algorithm::SHA1,
        2 => Algorithm::SHA256,
        3 => Algorithm::SHA512,
        _ => return Err(Error::Input),
    };
    if !matches!(t.period, 30 | 60)
        || !matches!(t.digits, 6 | 8)
        || !(16..=64).contains(&t.seed.len())
    {
        return Err(Error::Input);
    }
    let totp = Builder::new()
        .with_algorithm(alg)
        .with_secret(totp_rs::Secret::new(t.seed.into()))
        .with_digits(t.digits)
        .with_step_duration(t.period as u64)
        .build()
        .map_err(|_| Error::Input)?;
    use std::fmt::Write;
    let mut out = Text::new(String::with_capacity(t.digits as usize));
    write!(out, "{}", totp.generate(unix)).map_err(|_| Error::Input)?;
    Ok(out)
}
fn fuzzy(text: &str, query: &str) -> bool {
    let mut haystack = text.chars().flat_map(char::to_lowercase);
    query
        .chars()
        .flat_map(char::to_lowercase)
        .all(|c| haystack.any(|k| k == c))
}
pub fn matches(s: &Snapshot<'_>, query: &str, group: Option<&str>, tag: Option<&str>) -> bool {
    group.is_none_or(|g| s.group == g)
        && tag.is_none_or(|v| s.tags.contains(&v))
        && [s.title, s.username, s.url, s.group]
            .into_iter()
            .chain(s.tags.iter().copied())
            .any(|v| fuzzy(v, query))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn generators_and_filters() {
        assert_eq!(WORDS.len(), 7776);
        assert_eq!(
            WORDS.iter().collect::<std::collections::HashSet<_>>().len(),
            7776
        );
        assert!(WORDS.iter().all(|s| s.len() <= 9));
        assert!(generate(false, 0).is_err());
        assert!(generate(true, 129).is_err());
        let pass = generate(false, 24).unwrap();
        assert_eq!(pass.len(), 24);
        assert!(pass.bytes().all(|b| ALPHABET.contains(&b)));
        assert_eq!(generate(true, 8).unwrap().split(' ').count(), 8);
        let mut draws = [0, 1, 7777].into_iter();
        assert_eq!(pick(7776, || Ok(draws.next().unwrap())).unwrap(), 1);
        assert!(pick(64, || Err(Error::Random)).is_err());
        let s = Snapshot {
            title: "Cloud Library",
            username: "test",
            password: concat!("sec", "ret"),
            group: "个人",
            tags: vec!["dev"],
            ..Default::default()
        };
        assert!(matches(&s, "CLib", Some("个人"), Some("dev")));
        assert!(!matches(&s, "secret", None, None));
        assert!(!matches(&s, "", Some("other"), None));
    }
    #[test]
    fn rfc6238_appendix_b() {
        for (time, expected) in [
            (59, ["94287082", "46119246", "90693936"]),
            (1111111109, ["07081804", "68084774", "25091201"]),
            (1111111111, ["14050471", "67062674", "99943326"]),
            (1234567890, ["89005924", "91819424", "93441116"]),
            (2000000000, ["69279037", "90698825", "38618901"]),
            (20000000000, ["65353130", "77737706", "47863826"]),
        ] {
            for (i, n) in [20, 32, 64].into_iter().enumerate() {
                let seed = Secret::new((1..=n).map(|v| b'0' + v % 10).collect());
                let t = Totp {
                    algorithm: 1 + i as u8,
                    digits: 8,
                    period: 30,
                    seed: &seed,
                };
                assert!(code(t, time).unwrap().as_str() == expected[i]);
                let short = code(Totp { digits: 6, ..t }, time).unwrap();
                assert!(short.as_str() == &expected[i][2..]);
            }
        }
        assert!(seed("not a seed").is_err());
    }
}
