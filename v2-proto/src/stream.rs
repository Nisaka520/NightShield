use crate::{
    Change, Error, Kind, Result, Slot,
    crypto::{self, Secret},
    padded_len,
    wire::Header,
};
use std::io::{Cursor, Read, Seek, Write};
use zeroize::{Zeroize, Zeroizing};

#[cfg(test)]
mod tests;

fn end(src: &mut impl Read) -> Result<()> {
    let mut one = Zeroizing::new([0u8]);
    loop {
        match src.read(&mut one[..]) {
            Ok(0) => return Ok(()),
            Ok(_) => return Err(Error::Invalid),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e.into()),
        }
    }
}
fn range(h: &Header, i: u64, len: u64) -> std::ops::Range<usize> {
    let start = if i == 0 { 8 } else { 0 };
    let stop = (8 + len)
        .saturating_sub(i * h.width())
        .min(h.size(i) as u64) as usize;
    start..stop
}

/// Reads exactly len bytes and rejects additional input. Discard output on any error.
pub fn seal_stream(
    kind: Kind,
    len: u64,
    mut input: impl Read,
    slots: &[Slot<'_>],
    mut dst: impl Write,
) -> Result<()> {
    let (h, vmk) = crypto::create(kind, padded_len(len)?, slots)?;
    dst.write_all(&h.raw)?;
    for i in 0..h.count() {
        let mut frame = Zeroizing::new(vec![0u8; h.size(i) + 32]);
        if i == 0 {
            frame[..8].copy_from_slice(&len.to_le_bytes())
        }
        input.read_exact(&mut frame[range(&h, i, len)])?;
        if i + 1 == h.count() {
            end(&mut input)?;
        }
        crypto::encrypt(&h, &vmk, i, &mut frame)?;
        dst.write_all(&frame)?;
    }
    dst.flush()?;
    Ok(())
}
pub fn seal(kind: Kind, input: &[u8], slots: &[Slot<'_>]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    seal_stream(kind, input.len() as u64, input, slots, &mut out)?;
    Ok(out)
}

fn check(h: &Header, i: u64, frame: &mut [u8], len: &mut u64) -> Result<()> {
    if i == 0 {
        *len = u64::from_le_bytes(frame[..8].try_into().unwrap());
        if padded_len(*len) != Ok(h.padded) {
            frame.zeroize();
            return Err(Error::Invalid);
        }
    }
    let padding = &frame[range(h, i, *len).end..h.size(i)];
    if padding.iter().fold(0u8, |a, b| a | b) != 0 {
        frame.zeroize();
        return Err(Error::Invalid);
    }
    Ok(())
}

// Each frame is wiped on every path, including callback, short-read and I/O errors.
fn pass(
    src: &mut impl Read,
    h: &Header,
    vmk: &Secret,
    expected: Option<u64>,
    mut visit: impl FnMut(u64, u64, &mut [u8]) -> Result<()>,
) -> Result<u64> {
    let mut len = 0;
    for i in 0..h.count() {
        let mut frame = Zeroizing::new(vec![0u8; h.size(i) + 32]);
        src.read_exact(&mut frame)?;
        crypto::decrypt(h, vmk, i, &mut frame)?;
        check(h, i, &mut frame, &mut len)?;
        if expected.is_some_and(|n| n != len) {
            return Err(Error::Invalid);
        }
        if i + 1 == h.count() {
            end(src)?;
        }
        visit(i, len, &mut frame)?;
    }
    Ok(len)
}

fn preflight(src: &mut (impl Read + Seek), h: &Header, vmk: &Secret) -> Result<u64> {
    let len = pass(src, h, vmk, None, |_, _, _| Ok(()))?;
    if Header::read(src)?.raw != h.raw {
        return Err(Error::Invalid);
    }
    Ok(len)
}

/// Vaults authenticate atomically. Files undergo a complete preflight followed by
/// reauthentication. Keep the source stable and commit the sink only on success.
pub fn open_stream(
    mut src: impl Read + Seek,
    expected: Kind,
    slot: Slot<'_>,
    mut dst: impl Write,
) -> Result<()> {
    let h = Header::read(&mut src)?;
    if h.kind != expected {
        return Err(Error::Invalid);
    }
    let vmk = crypto::unlock(&h, slot)?;
    let checked = if h.kind == Kind::File {
        Some(preflight(&mut src, &h, &vmk)?)
    } else {
        None
    };
    pass(&mut src, &h, &vmk, checked, |i, len, frame| {
        dst.write_all(&frame[range(&h, i, len)])?;
        Ok(())
    })?;
    dst.flush()?;
    Ok(())
}

/// For small, already resident containers. The returned allocation wipes on drop.
pub fn open(src: &[u8], expected: Kind, slot: Slot<'_>) -> Result<Zeroizing<Vec<u8>>> {
    let h = Header::read(&mut Cursor::new(src))?;
    if h.kind != expected {
        return Err(Error::Invalid);
    }
    let mut out = Zeroizing::new(Vec::new());
    out.try_reserve_exact(usize::try_from(h.padded).map_err(|_| Error::Resource)?)
        .map_err(|_| Error::Resource)?;
    open_stream(Cursor::new(src), expected, slot, &mut *out)?;
    Ok(out)
}

/// Always writes a fresh container. Never use the source as the destination.
pub fn rewrite_stream(
    mut src: impl Read + Seek,
    slot: Slot<'_>,
    op: Change<'_>,
    mut dst: impl Write,
) -> Result<()> {
    let h = Header::read(&mut src)?;
    let vmk = crypto::unlock(&h, slot)?;
    let len = preflight(&mut src, &h, &vmk)?;
    let (next, fresh) = crypto::change(&h, &vmk, op)?;
    dst.write_all(&next.raw)?;
    pass(&mut src, &h, &vmk, Some(len), |i, _, frame| {
        crypto::encrypt(&next, &fresh, i, frame)?;
        dst.write_all(frame)?;
        Ok(())
    })?;
    dst.flush()?;
    Ok(())
}
pub fn rewrite(src: &[u8], slot: Slot<'_>, op: Change<'_>) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    rewrite_stream(Cursor::new(src), slot, op, &mut out)?;
    Ok(out)
}
