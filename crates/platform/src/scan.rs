//! Metadata-only scanning and in-memory redaction share one detector.
use std::io::{self, Read};
use zeroize::{Zeroize, Zeroizing};
mod baseline;
mod inputs;
pub use inputs::{scan, scan_with, staged};
fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Category {
    Api,
    PrivateKey,
    Assignment,
    Environment,
    Jwt,
    CredentialUri,
    Entropy,
    HighEntropy,
}
#[derive(Default)]
pub struct Summary {
    pub files: u64,
    pub findings: u64,
    pub unreadable: u64,
}
type Report<'a> = dyn FnMut(&str, u64, Category) + 'a;

const CHUNK: usize = 16 << 10;
const LINE_LIMIT: usize = 2 << 20;
pub const REDACT_LIMIT: usize = 8 << 20;
fn display_path(path: &str) -> &str {
    let mut hide = false;
    classify(path.as_bytes(), &mut false, &mut |_| hide = true);
    if hide || path.chars().any(char::is_control) {
        "[redacted]"
    } else {
        path
    }
}
fn inspect(
    mut file: impl Read,
    mut visit: impl FnMut(u64, Category, &[u8]) -> io::Result<()>,
) -> io::Result<()> {
    let mut buf = Zeroizing::new([0u8; CHUNK]);
    let mut line = Zeroizing::new(Vec::with_capacity(CHUNK));
    let mut inside = false;
    let mut number = 1;
    loop {
        let n = match file.read(&mut buf[..]) {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            other => other?,
        };
        if number == 1 && line.is_empty() && buf[..n].contains(&0) {
            while file.read(&mut buf[..])? != 0 {}
            return Ok(());
        }
        for piece in buf[..n]
            .split_inclusive(|c| *c == b'\n')
            .chain((n == 0).then_some(&[][..]))
        {
            if line.len() + piece.len() > LINE_LIMIT {
                return Err(invalid());
            }
            let needed = line.len() + piece.len();
            if needed > line.capacity() {
                let mut larger = Zeroizing::new(Vec::with_capacity(needed.next_power_of_two()));
                larger.extend_from_slice(&line);
                line = larger;
            }
            line.extend_from_slice(piece);
            if n == 0 || piece.ends_with(b"\n") {
                let mut result = Ok(());
                classify(line.trim_ascii_end(), &mut inside, &mut |kind| {
                    if result.is_ok() {
                        result = visit(number, kind, line.trim_ascii_end());
                    }
                });
                result?;
                number += 1;
                line.as_mut_slice().zeroize();
                line.clear();
            }
        }
        if n == 0 {
            return Ok(());
        }
    }
}
#[cfg(test)]
fn lines(file: impl Read, hit: &mut impl FnMut(u64, Category)) -> io::Result<()> {
    inspect(file, |n, k, _| {
        hit(n, k);
        Ok(())
    })
}
fn classify(b: &[u8], inside: &mut bool, flag: &mut impl FnMut(Category)) {
    let key = has_parts(b, &[b"PRI", b"VATE ", b"KEY", b"-----"]);
    let begin = key && has_parts(b, &[b"-----", b"BEG", b"IN "]);
    let end = key && has_parts(b, &[b"-----", b"EN", b"D "]);
    if *inside || begin || end {
        if begin || (end && !*inside) {
            flag(Category::PrivateKey);
        }
        *inside = !end;
        return;
    }
    let prefixes: &[(&[u8], &[u8])] = &[
        (b"gh", b"o_"),
        (b"gh", b"u_"),
        (b"gh", b"s_"),
        (b"gh", b"r_"),
        (b"AS", b"IA"),
        (b"xo", b"xa-"),
        (b"hf", b"_"),
        (b"rk", b"_live_"),
        (b"sk", b"_live_"),
        (b"ya", b"29."),
        (b"an", b"t-"),
        (b"gs", b"k_"),
        (b"nv", b"api-"),
        (b"da", b"pi"),
        (b"do", b"p_v1_"),
        (b"npm", b"_"),
        (b"sk", b"-"),
        (b"gh", b"p_"),
        (b"github_", b"pat_"),
        (b"glp", b"at-"),
        (b"AK", b"IA"),
        (b"AI", b"za"),
        (b"xo", b"xb-"),
        (b"xo", b"xp-"),
    ];
    for &(a, b_part) in prefixes {
        let plen = a.len() + b_part.len();
        if b.windows(plen + 12).enumerate().any(|(idx, w)| {
            let left_ok = idx == 0 || !(b[idx - 1].is_ascii_alphanumeric() || b[idx - 1] == b'_');
            left_ok
                && w.starts_with(a)
                && w[a.len()..].starts_with(b_part)
                && w[plen..]
                    .iter()
                    .all(|c| c.is_ascii_alphanumeric() || b"-_".contains(c))
        }) {
            flag(Category::Api);
            break;
        }
    }

    let token = |c: &u8| c.is_ascii_alphanumeric() || b"-_".contains(c);
    if b.split(|c| !token(c) && *c != b'.').any(|w| {
        let mut chunks = w.split(|c| *c == b'.');
        let head = chunks.next().unwrap_or_default();
        head.starts_with(b"ey")
            && head.get(2) == Some(&b'J')
            && head.len() >= 8
            && chunks.next().is_some_and(|s| s.len() >= 4)
            && chunks.next().is_some_and(|s| s.len() >= 8)
    }) {
        flag(Category::Jwt);
    }
    if b.split(|c| c.is_ascii_whitespace() || b"\"'<>".contains(c))
        .any(|word| {
            word.windows(3).position(|s| s == b"://").is_some_and(|i| {
                let host = word[i + 3..]
                    .split(|c| b"/?#".contains(c))
                    .next()
                    .unwrap_or_default();
                host.iter()
                    .rposition(|c| *c == b'@')
                    .is_some_and(|at| host[..at].contains(&b':'))
            })
        })
    {
        flag(Category::CredentialUri);
    }
    if assignment(b) {
        flag(Category::Assignment);
    }
    let mut strength = 0;
    for word in b.split(|c| c.is_ascii_whitespace() || b"\"',;()[]{}=".contains(c)) {
        if word.starts_with(b"uvref://") {
            continue;
        }
        for candidate in word.split(|c| !token(c) && !b"+/".contains(c)) {
            if candidate.len() < 32 || is_likely_path(word, candidate) {
                continue;
            }
            let mut counts = [0usize; 256];
            let mut classes = 0u8;
            for &c in candidate {
                counts[c as usize] += 1;
                classes |= match c {
                    b'a'..=b'z' => 1,
                    b'A'..=b'Z' => 2,
                    b'0'..=b'9' => 4,
                    _ => 8,
                };
            }
            if classes.count_ones() < 3 {
                continue;
            }
            let entropy = counts
                .into_iter()
                .filter(|n| *n > 0)
                .map(|n| {
                    let p = n as f64 / candidate.len() as f64;
                    -p * p.log2()
                })
                .sum::<f64>();
            if entropy >= 4.25 {
                strength = strength.max(if entropy >= 4.8 && candidate.len() >= 44 {
                    2
                } else {
                    1
                });
            }
        }
    }
    match strength {
        1 => flag(Category::Entropy),
        2 => flag(Category::HighEntropy),
        _ => {}
    }
}
fn assignment(b: &[u8]) -> bool {
    for (i, &op) in b.iter().enumerate() {
        if !matches!(op, b'=' | b':') || !key_suffix(b[..i].trim_ascii_end()) {
            continue;
        }
        let mut value = b[i + 1..].trim_ascii_start();
        if op == b':' {
            let end = value
                .iter()
                .position(|c| b"=,;".contains(c))
                .unwrap_or(value.len());
            let ty = value[..end].trim_ascii_end();
            if matches!(
                ty,
                b"str"
                    | b"string"
                    | b"String"
                    | b"SecretStr"
                    | b"Optional[str]"
                    | b"&str"
                    | b"bytes"
                    | b"str | None"
                    | b"string | undefined"
            ) {
                if value.get(end) != Some(&b'=') {
                    continue;
                }
                value = value[end + 1..].trim_ascii_start();
            }
        }
        if value.is_empty() || matches!(value.first(), Some(b'=' | b'#' | b'>')) {
            continue;
        }
        if matches!(value.first(), Some(b'\'' | b'"' | 96)) {
            let q = value[0];
            value = &value[1..];
            if value.first() == Some(&q)
                && value[1..]
                    .trim_ascii_start()
                    .first()
                    .is_none_or(|c| b",;#})]".contains(c))
            {
                continue;
            }
        } else if matches!(value, b"None" | b"null" | b"undefined" | b"nil")
            || env_read(value)
            || is_unquoted_code_expr(value)
        {
            continue;
        }
        if value.starts_with(b"uvref://") || value.starts_with(b"${uvref://") {
            continue;
        }
        return true;
    }
    false
}
fn env_read(v: &[u8]) -> bool {
    let starts: &[&[u8]] = &[
        b"os.getenv(",
        b"getenv(",
        b"env(",
        b"os.Getenv(",
        b"env::var_os(",
        b"std::env::var_os(",
        b"os.environ[",
        b"os.environ.get(",
        b"process.env.",
        b"process.env[",
        b"import.meta.env.",
        b"process.env?.",
        b"std::env::var(",
        b"env::var(",
        b"System.getenv(",
        b"Environment.GetEnvironmentVariable(",
        b"$env:",
        b"${",
    ];
    starts.iter().any(|p| v.starts_with(p))
        && !v.contains(&b',')
        && ![b" or ".as_slice(), b"||", b"??", b":-", b"+"]
            .iter()
            .any(|p| v.windows(p.len()).any(|w| w == *p))
}
fn is_likely_path(word: &[u8], candidate: &[u8]) -> bool {
    if !candidate.contains(&b'/') {
        return false;
    }
    if word.contains(&b':') {
        return true;
    }
    const EXTS: &[&[u8]] = &[
        b".rs", b".md", b".toml", b".ps1", b".py", b".json", b".txt", b".exe", b".html", b".lock",
        b".yml", b".yaml", b".cfg", b".ini", b".log", b".c", b".h", b".sh", b".bat", b".js",
        b".ts",
    ];
    EXTS.iter().any(|ext| {
        word.len() > ext.len() && word[word.len() - ext.len()..].eq_ignore_ascii_case(ext)
    })
}
fn is_unquoted_code_expr(v: &[u8]) -> bool {
    if v.contains(&b'\'') || v.contains(&b'"') {
        return false;
    }
    if v.starts_with(b"|") && v[1..].contains(&b'|') {
        return true;
    }
    const ROOTS: &[&[u8]] = &[b"self.", b"&self.", b"crate::", b"std::", b"super::"];
    let expr = v.strip_suffix(b";").unwrap_or(v);
    ROOTS.iter().any(|p| expr.starts_with(p))
        && expr
            .iter()
            .all(|c| c.is_ascii_alphanumeric() || b"_.:&()".contains(c))
}
fn key_suffix(mut key: &[u8]) -> bool {
    if matches!(key.last(), Some(b'\'' | b'"')) {
        key = &key[..key.len() - 1];
    }
    let keys: &[(&[u8], &[u8])] = &[
        (b"pass", b"word"),
        (b"pass", b"wd"),
        (b"p", b"wd"),
        (b"api", b"_key"),
        (b"api", b"key"),
        (b"api", b"-key"),
        (b"to", b"ken"),
        (b"sec", b"ret"),
        (b"access", b"_key"),
        (b"private", b"_key"),
        (b"secret", b"_key"),
        (b"auth", b"orization"),
    ];
    keys.iter().any(|&(l, r)| {
        key.len() >= l.len() + r.len()
            && key[key.len() - r.len()..].eq_ignore_ascii_case(r)
            && key[key.len() - r.len() - l.len()..key.len() - r.len()].eq_ignore_ascii_case(l)
    })
}
pub fn redact(s: &str) -> io::Result<Zeroizing<String>> {
    if s.len() > REDACT_LIMIT || s.contains('\0') {
        return Err(invalid());
    }
    // Pre-size before appending any input. A Vec growth would leave the
    // previous allocation outside the zeroizing owner's control.
    let capacity = s.split_inclusive('\n').map(|line| line.len().max(12)).sum();
    let mut result = Zeroizing::new(String::with_capacity(capacity));
    let mut inside = false;
    for line in s.split_inclusive('\n') {
        let was = inside;
        let mut hide = was;
        classify(line.trim_end().as_bytes(), &mut inside, &mut |_| {
            hide = true
        });
        if hide {
            if !was {
                result.push_str("[REDACTED]");
            }
            if line.ends_with("\r\n") {
                result.push('\r');
            }
            if line.ends_with('\n') {
                result.push('\n');
            }
        } else {
            result.push_str(line);
        }
    }
    Ok(result)
}
fn has_parts(b: &[u8], parts: &[&[u8]]) -> bool {
    let total: usize = parts.iter().map(|p| p.len()).sum();
    if total == 0 {
        return true;
    }
    b.windows(total).any(|mut w| {
        for part in parts {
            let Some(rest) = w.strip_prefix(*part) else {
                return false;
            };
            w = rest;
        }
        true
    })
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn cross_chunk_and_redaction() {
        let mut content = Zeroizing::new(Vec::with_capacity(CHUNK + 256));
        content.resize(CHUNK - 4, b' ');
        for part in [
            b"gh".as_slice(),
            b"p_".as_slice(),
            b"sampleonlyvalue\n".as_slice(),
            b"pass".as_slice(),
            b"word".as_slice(),
            b"=demo-val".as_slice(),
            b"\n".as_slice(),
            b"-----".as_slice(),
            b"BEG".as_slice(),
            b"IN ".as_slice(),
            b"PRI".as_slice(),
            b"VATE ".as_slice(),
            b"KEY".as_slice(),
            b"-----\n".as_slice(),
        ] {
            content.extend_from_slice(part);
        }
        let mut hits = vec![];
        lines(&content[..], &mut |n, k| hits.push((n, k))).unwrap();
        assert_eq!(
            hits,
            vec![
                (1, Category::Api),
                (2, Category::Assignment),
                (3, Category::PrivateKey)
            ]
        );
        assert!(!format!("{hits:?}").contains("demo-val"));
    }
    #[test]
    fn arbitrary_gaps_empty_quotes_and_binary_input() {
        let mut data = Zeroizing::new(Vec::with_capacity(6 * CHUNK));
        for part in [b"pass".as_slice(), b"word", b" ", b" "] {
            data.extend_from_slice(part);
        }
        data.resize(2 * CHUNK - 1, b' ');
        data.push(b':');
        data.resize(4 * CHUNK, b'\t');
        data.extend_from_slice(b"demo\n");
        data.resize(5 * CHUNK - 7, 0);
        for part in [b"to".as_slice(), b"ken", b"=", b"\"", b"\"\n"] {
            data.extend_from_slice(part);
        }
        let mut hits = vec![];
        lines(&data[..], &mut |n, k| hits.push((n, k))).unwrap();
        assert_eq!(hits, [(1, Category::Assignment)]);
        let mut binary = io::repeat(0).take(64 * CHUNK as u64);
        lines(&mut binary, &mut |_, _| panic!("unexpected finding")).unwrap();
    }
    #[test]
    fn one_byte_reads_and_sensitive_names() {
        struct Short<'a>(&'a [u8]);
        impl Read for Short<'_> {
            fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
                self.0.read(&mut out[..1])
            }
        }
        let mut raw = Zeroizing::new(Vec::with_capacity(64));
        for part in [b"dir/".as_slice(), b"gh", b"p_", b"fixtureonlyvalue"] {
            raw.extend_from_slice(part);
        }
        let name = std::str::from_utf8(&raw).unwrap();
        assert!(display_path(name) == "[redacted]");
        assert!(display_path("dir/.env") == "dir/.env");
        let mut hits = vec![];
        lines(Short(&raw), &mut |n, k| hits.push((n, k))).unwrap();
        assert_eq!(hits, [(1, Category::Api)]);
    }
}

#[test]
fn semantic_noise_and_multiline_redaction() {
    for rhs in [
        ": str",
        " = os.getenv('DEMO')",
        " = os.environ['DEMO']",
        " = process.env.DEMO",
        " = ''",
        " = uvref://blue/item",
        " = None",
        " = ",
    ] {
        let sample = ["pass", "word", rhs].concat();
        assert!(redact(&sample).is_ok_and(|out| *out == sample));
    }
    for rhs in [
        ": str = 'synthetic'",
        " = os.getenv('DEMO','synthetic')",
        " = 'synthetic'",
    ] {
        let sample = ["pass", "word", rhs].concat();
        assert!(redact(&sample).is_ok_and(|out| out.as_str() == "[REDACTED]"));
    }
    let sample = [
        "first\n",
        "-----",
        "BEG",
        "IN RSA ",
        "PRI",
        "VATE ",
        "KEY",
        "-----\n",
        "synthetic\n",
        "-----",
        "EN",
        "D RSA ",
        "PRI",
        "VATE ",
        "KEY",
        "-----\n",
        "last",
    ]
    .concat();
    let out = redact(&sample).unwrap();
    assert!(
        out.starts_with("first\n[REDACTED]") && out.ends_with("last") && !out.contains("synthetic")
    );
    for parts in [
        ["ht", "tps://", "demo:", "sample", "@example.invalid"],
        ["ey", "J", "synthetic.", "sample.", "onlyvalue"],
        ["ABCDEFGH", "ijklmnop", "01234567", "QRSTUVWX", "yz89"],
    ] {
        assert!(redact(&parts.concat()).unwrap().as_str() == "[REDACTED]");
    }
}

#[test]
fn false_positive_fixes_preserve_real_detection() {
    let mut hits = vec![];
    let hyphen_word = ["dis", "k-partition-manager-check\n"].concat();
    for benign in [
        hyphen_word.as_bytes(),
        b"let token = |c: &u8| c.is_ascii_alphanumeric();\n".as_slice(),
        b"let secret = self.cfg.sample_flag;\n".as_slice(),
        b"crates/platform/src/veryLongMixedCaseFileName12345.rs\n".as_slice(),
    ] {
        lines(benign, &mut |n, k| hits.push((n, k))).unwrap();
    }
    assert!(hits.is_empty(), "unexpected false positives: {hits:?}");

    for risky in [
        ["# pass", "word = \"synthetic\""].concat(),
        ["pass", "word = os.getenv('K', 'synthetic')"].concat(),
        ["(", "gh", "p_", "sampleonlyvalue)"].concat(),
        ["ABCDEFGH", "ijklmnop", "01234567", "QRSTUVWX", "yz89"].concat(),
    ] {
        assert_eq!(redact(&risky).unwrap().as_str(), "[REDACTED]");
    }
}
