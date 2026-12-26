#![forbid(unsafe_code)]
//! Standalone, read-only decoder. Intentionally imports no main-crate code.
use aes_gcm::{
    Aes256Gcm,
    aead::{AeadInPlace, KeyInit},
};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::XChaCha20Poly1305;
use hkdf::Hkdf;
use sha2::Sha512;
use std::io::{self, Read, Seek, SeekFrom, Write};
use zeroize::Zeroizing;

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}
fn require(valid: bool) -> io::Result<()> {
    if valid { Ok(()) } else { Err(invalid()) }
}
type Sensitive = Zeroizing<[u8; 32]>;

fn unwrap_emergency(h: &[u8], id: u8, phrase: &str) -> io::Result<Sensitive> {
    let mut prev = 0;
    let mut found = None;
    for d in h[80..].as_chunks::<92>().0 {
        require(d[0] > prev && d[0] <= 8 && d[1] <= 3 && d[2..4] == [0, 0])?;
        prev = d[0];
        if id == prev && d[1] == 3 {
            found = Some(d)
        }
    }
    let d = found.ok_or_else(invalid)?;
    require((1..=1024).contains(&phrase.len()) && !phrase.contains(['\0', '\n', '\r']))?;
    let params = Params::new(1 << 16, 3, 1, Some(32)).map_err(|_| invalid())?;
    let engine = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kek = Sensitive::default();
    {
        let mut ram = Zeroizing::new(Vec::<Block>::new());
        ram.try_reserve_exact(65536)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        ram.resize(65536, Block::default());
        engine
            .hash_password_into_with_memory(
                phrase.as_bytes(),
                &d[4..20],
                &mut kek[..],
                &mut ram[..],
            )
            .map_err(|_| invalid())?;
    }
    let mut aad = b"USB2/slot".to_vec();
    aad.extend(&h[..10]);
    aad.push(h[12]);
    aad.extend(&h[14..28]);
    aad.extend(&d[..44]);
    let mut root = Sensitive::default();
    root.copy_from_slice(&d[44..76]);
    XChaCha20Poly1305::new((&*kek).into())
        .decrypt_in_place_detached(d[20..44].into(), &aad, &mut root[..], d[76..92].into())
        .map_err(|_| invalid())?;
    Ok(root)
}

fn rounded(size: u64) -> u64 {
    // Called only for 9..=2^40.
    let log = 63 - size.leading_zeros();
    let quantum = 1u64 << (log - (32 - log.leading_zeros()));
    size.div_ceil(quantum) * quantum
}
fn decipher(h: &[u8], root: &Sensitive, idx: u64, last: bool, frame: &mut [u8]) -> io::Result<()> {
    let n = frame.len() - 32;
    let mut auth = h.to_vec();
    auth.extend(idx.to_le_bytes());
    auth.extend((n as u32).to_le_bytes());
    auth.push(last as u8);
    let hk = Hkdf::<Sha512>::new(Some(&h[32..48]), &root[..]);
    let expand = |name: &[u8], key_part: bool, out: &mut [u8]| {
        let mut info = name.to_vec();
        info.extend(&h[48..72]);
        if key_part {
            info.extend(idx.to_le_bytes())
        }
        hk.expand(&info, out).map_err(|_| invalid())
    };
    let mut output = Sensitive::default();
    let mut nonce = [0; 24];
    expand(b"USB2/xnonce", false, &mut nonce[..16])?;
    nonce[16..].copy_from_slice(&idx.to_le_bytes());
    expand(b"USB2/outer", true, &mut output[..])?;
    let (body, tag) = frame.split_at_mut(n + 16);
    XChaCha20Poly1305::new((&*output).into())
        .decrypt_in_place_detached((&nonce).into(), &auth, body, (&*tag).into())
        .map_err(|_| invalid())?;
    expand(b"USB2/gnonce", false, &mut nonce[..4])?;
    nonce[4..12].copy_from_slice(&idx.to_le_bytes());
    expand(b"USB2/inner", true, &mut output[..])?;
    let (body, tag) = body.split_at_mut(n);
    Aes256Gcm::new((&*output).into())
        .decrypt_in_place_detached(nonce[..12].into(), &auth, body, (&*tag).into())
        .map_err(|_| invalid())
}

/// Verify the entire input before a second authenticated pass to a transactional sink.
/// The expected magic must select exactly one of the two v2 formats.
pub fn recover(
    mut src: impl Read + Seek,
    magic: &[u8; 8],
    id: u8,
    phrase: &str,
    mut dst: impl Write,
) -> io::Result<()> {
    let (block, max) = match magic {
        b"USBVLT02" => (0u32, 1u64 << 24),
        b"USBENC02" => (1u32 << 20, 1u64 << 40),
        _ => return Err(invalid()),
    };
    src.rewind()?;
    let mut h = vec![0; 80];
    src.read_exact(&mut h)?;
    require(&h[..8] == magic && h[8..10] == [2, 0] && h[12] == 1 && (1..=8).contains(&h[13]))?;
    let size = 80 + 92 * usize::from(h[13]);
    require(h[10..12] == (size as u16).to_le_bytes() && h[14..16] == [1, 19])?;
    for (bytes, expected) in h[16..32]
        .as_chunks::<4>()
        .0
        .iter()
        .zip([65536, 3, 1, block])
    {
        require(*bytes == expected.to_le_bytes())?;
    }
    let padded = u64::from_le_bytes(h[72..80].try_into().unwrap());
    require((10..=max).contains(&padded) && rounded(padded) == padded)?;
    let width = if block == 0 { padded } else { u64::from(block) };
    let frames = padded.div_ceil(width);
    let physical = size as u64 + padded + 32 * frames;
    require(src.seek(SeekFrom::End(0))? == physical)?;
    src.seek(SeekFrom::Start(80))?;
    h.resize(size, 0);
    src.read_exact(&mut h[80..])?;
    let vmk = unwrap_emergency(&h, id, phrase)?;
    let mut total = 0;
    for emit in [false, true] {
        if emit {
            require(src.seek(SeekFrom::End(0))? == physical)?;
            src.rewind()?;
            let mut second = vec![0; size];
            src.read_exact(&mut second)?;
            require(h == second)?;
        }
        let mut left = 0;
        for i in 0..frames {
            let n = (padded - i * width).min(width) as usize;
            let mut buf = Zeroizing::new(vec![0; n + 32]);
            src.read_exact(&mut buf)?;
            decipher(&h, &vmk, i, i + 1 == frames, &mut buf)?;
            let mut data = &buf[..n];
            if i == 0 {
                left = u64::from_le_bytes(data[..8].try_into().unwrap());
                require(
                    left <= padded - 9 && rounded(left + 9) == padded && (!emit || total == left),
                )?;
                total = left;
                data = &data[8..];
            }
            let take = left.min(data.len() as u64) as usize;
            require(data[take..].iter().fold(0u8, |a, b| a | b) == 0)?;
            left -= take as u64;
            if i + 1 == frames {
                require(left == 0 && src.read(&mut [0; 1])? == 0)?;
            }
            if emit {
                dst.write_all(&data[..take])?;
            }
        }
    }
    dst.flush()
}
