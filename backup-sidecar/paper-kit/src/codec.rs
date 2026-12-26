use crate::{Fail, Raw, shamir::Share};
use sha2::{Digest, Sha256};
use std::fmt::Write;
use std::sync::OnceLock;
use zeroize::{Zeroize, Zeroizing};

pub enum Packet {
    Whole(Raw),
    Part(Share),
}

type Bytes = Zeroizing<Vec<u8>>;
type Text = Zeroizing<String>;
const BASE: u16 = 7776;
const WHOLE: u8 = 0x11;
const PART: u8 = 0x12;
const BAD: Fail = "Invalid card or checksum";

fn dictionary() -> &'static [&'static str] {
    static WORDS: OnceLock<Vec<&str>> = OnceLock::new();
    WORDS.get_or_init(|| {
        include_str!("../eff_large_wordlist.txt")
            .lines()
            .map(|line| line.split_once('\t').expect("EFF format").1)
            .collect()
    })
}

fn hex(bytes: &[u8]) -> Text {
    let mut out = Zeroizing::new(String::with_capacity(bytes.len() * 2));
    for b in bytes {
        write!(out, "{b:02X}").unwrap();
    }
    out
}

pub fn fingerprint(input: &Raw) -> Text {
    let mut digest = Sha256::digest(input.as_slice());
    let result = hex(&digest[..6]);
    digest.as_mut_slice().zeroize();
    result
}

pub fn confirm(input: &Raw, expected: &str) -> Result<(), Fail> {
    if fingerprint(input).eq_ignore_ascii_case(expected) {
        Ok(())
    } else {
        Err("Independent fingerprint mismatch")
    }
}

fn checksum(data: &[u8]) -> Zeroizing<[u8; 4]> {
    let mut digest = Sha256::digest(data);
    let mut result = Zeroizing::new([0u8; 4]);
    result.copy_from_slice(&digest[..4]);
    digest.as_mut_slice().zeroize();
    result
}

pub fn pack(packet: &Packet) -> Bytes {
    let mut bytes = Zeroizing::new(Vec::with_capacity(56));
    match packet {
        Packet::Whole(raw) => {
            bytes.push(WHOLE);
            bytes.extend_from_slice(&raw[..]);
        }
        Packet::Part(s) => {
            bytes.extend_from_slice(&[PART, s.m, s.n, s.x]);
            bytes.extend_from_slice(&s.group);
            bytes.extend_from_slice(&s.y[..]);
        }
    }
    let check = checksum(&bytes);
    bytes.extend_from_slice(&*check);
    bytes
}

fn unpack(bytes: &[u8]) -> Result<Packet, Fail> {
    let (body, check) = bytes.split_at(bytes.len().checked_sub(4).ok_or(BAD)?);
    if checksum(body).as_slice() != check {
        return Err(BAD);
    }
    let mut raw = Zeroizing::new([0; 32]);
    match (body.len(), body.first()) {
        (33, Some(&WHOLE)) => {
            raw.copy_from_slice(&body[1..]);
            Ok(Packet::Whole(raw))
        }
        (52, Some(&PART)) => {
            raw.copy_from_slice(&body[20..]);
            let s = Share {
                m: body[1],
                n: body[2],
                x: body[3],
                group: body[4..20].try_into().map_err(|_| BAD)?,
                y: raw,
            };
            if !s.valid() {
                return Err(BAD);
            }
            Ok(Packet::Part(s))
        }
        _ => Err(BAD),
    }
}

// Treat the entire frame as a big-endian integer. Fixed widths preserve leading zeros.
pub fn words(bytes: &[u8]) -> Text {
    let n = if bytes.len() == 37 { 23 } else { 35 };
    let mut indices = Zeroizing::new([0u16; 35]);
    let mut number = Zeroizing::new(bytes.to_vec());
    for idx in indices[..n].iter_mut().rev() {
        let mut carry = 0u32;
        for b in number.iter_mut() {
            carry = carry * 256 + u32::from(*b);
            *b = (carry / u32::from(BASE)) as u8;
            carry %= u32::from(BASE);
        }
        *idx = carry as u16;
    }
    let mut out = Zeroizing::new(String::with_capacity(n * 32));
    for &idx in &indices[..n] {
        if !out.is_empty() {
            out.push(' ');
        }
        out.push_str(dictionary()[idx as usize]);
    }
    out
}

pub fn qr_text(bytes: &[u8]) -> Text {
    let mut out = Zeroizing::new(String::with_capacity(4 + 2 * bytes.len()));
    out.push_str("UV1:");
    out.push_str(&hex(bytes));
    out
}

pub fn decode(input: &str) -> Result<Packet, Fail> {
    if input.len() > 1024 || !input.is_ascii() {
        return Err(BAD);
    }
    let input = input.trim();
    if let Some(code) = input.strip_prefix("UV1:") {
        if !matches!(code.len(), 74 | 112) || !code.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(BAD);
        }
        let mut bytes = Zeroizing::new(Vec::with_capacity(code.len() / 2));
        for pair in code.as_bytes().as_chunks::<2>().0 {
            bytes.push(
                u8::from_str_radix(std::str::from_utf8(pair).map_err(|_| BAD)?, 16)
                    .map_err(|_| BAD)?,
            );
        }
        return unpack(&bytes);
    }
    let len = match input.split_ascii_whitespace().count() {
        23 => 37,
        35 => 56,
        _ => return Err(BAD),
    };
    let mut bytes = Zeroizing::new(vec![0u8; len]);
    for word in input.split_ascii_whitespace() {
        let mut carry = dictionary().iter().position(|w| *w == word).ok_or(BAD)? as u32;
        for b in bytes.iter_mut().rev() {
            carry += u32::from(*b) * u32::from(BASE);
            *b = carry as u8;
            carry >>= 8;
        }
        if carry != 0 {
            return Err(BAD);
        }
    }
    unpack(&bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dictionary_and_word_roundtrip() {
        let words_set: std::collections::HashSet<_> = dictionary().iter().collect();
        assert_eq!(words_set.len(), 7776);
        assert!(
            dictionary()
                .iter()
                .all(|s| s.len() < 30 && s.bytes().all(|b| b.is_ascii_lowercase() || b == b'-'))
        );
        let hash = Sha256::digest(include_bytes!("../eff_large_wordlist.txt"));
        assert_eq!(
            &*hex(&hash),
            "ADDD35536511597A02FA0A9FF1E5284677B8883B83E986E43F15A3DB996B903E"
        );
        let input = crate::sample();
        for b in [[0; 32], [255; 32], *input] {
            let packet = pack(&Packet::Whole(Zeroizing::new(b)));
            let list = words(&packet);
            assert_eq!(list.split_whitespace().count(), 23);
            assert!(pack(&decode(&list).unwrap()) == packet);
            assert!(pack(&decode(&qr_text(&packet)).unwrap()) == packet);
            let mut changed = list.split_ascii_whitespace().collect::<Vec<_>>();
            changed[4] = if changed[4] == "abacus" {
                "abdomen"
            } else {
                "abacus"
            };
            assert!(decode(&changed.join(" ")).is_err());
        }
        let shares = crate::shamir::split(&input, 2, 3).unwrap();
        let mut recovered = vec![];
        for share in shares {
            let packet = pack(&Packet::Part(share));
            let list = words(&packet);
            assert_eq!(list.split_whitespace().count(), 35);
            let decoded = if recovered.is_empty() {
                decode(&list)
            } else {
                decode(&qr_text(&packet))
            };
            if let Packet::Part(s) = decoded.unwrap() {
                recovered.push(s);
            }
        }
        assert!(*crate::shamir::join(&recovered[1..]).unwrap() == *input);
        assert!(*crate::shamir::join(&recovered[..2]).unwrap() == *input);
    }

    #[test]
    fn fail_closed() {
        assert!(confirm(&Zeroizing::new([0; 32]), "66687aadf862").is_ok());
        let raw = crate::sample();
        assert!(confirm(&raw, &fingerprint(&raw)).is_ok());
        assert!(confirm(&raw, "invalid").is_err());
        let mut bytes = pack(&Packet::Whole(raw));
        for i in 0..bytes.len() {
            bytes[i] ^= 1;
            assert!(decode(&qr_text(&bytes)).is_err());
            bytes[i] ^= 1;
        }
        for text in ["", "UV1:0", "UV1:GG", "unknown", "UV1:🥭"] {
            assert!(decode(text).is_err());
        }
    }
}
