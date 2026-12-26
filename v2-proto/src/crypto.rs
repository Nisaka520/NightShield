use crate::{
    Change, Error, Kind, Result, Slot,
    wire::{BASE, Header, RECORD},
};
use aes::Aes256;
use aes_gcm::{
    AesGcm,
    aead::{AeadInPlace, KeyInit, consts::U12},
};
use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::XChaCha20Poly1305;
use hkdf::Hkdf;
use sha2::Sha512;
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

#[cfg(test)]
mod tests;

type Inner = AesGcm<Aes256, U12>;
pub(crate) type Secret = Zeroizing<[u8; 32]>;

fn fresh(buf: &mut [u8]) -> Result<()> {
    getrandom::fill(buf).map_err(|_| Error::Random)
}
fn derive(slot: Slot<'_>, salt: &[u8]) -> Result<Secret> {
    slot.validate()?;
    let (_, text, extra) = slot.factor.parts();
    let params = Params::new(65536, 3, 1, Some(32)).map_err(|_| Error::Invalid)?;
    let ctx = Argon2::new_with_secret(extra, Algorithm::Argon2id, Version::V0x13, params)
        .map_err(|_| Error::Invalid)?;
    let mut memory = Zeroizing::new(Vec::<Block>::new());
    memory
        .try_reserve_exact(65536)
        .map_err(|_| Error::Resource)?;
    memory.resize(65536, Block::default());
    let mut out = Secret::default();
    ctx.hash_password_into_with_memory(text.as_bytes(), salt, &mut out[..], &mut memory[..])
        .map_err(|_| Error::Invalid)?;
    Ok(out)
}

// The slot authenticates immutable fields. Both payload layers bind all slots,
// including their tags, without a circular dependency on those tags.
fn slot_aad(h: &Header, d: &[u8]) -> Vec<u8> {
    [
        b"USB2/slot".as_slice(),
        &h.raw[..10],
        &h.raw[12..13],
        &h.raw[14..28],
        &d[..44],
    ]
    .concat()
}
fn wrap(h: &Header, s: Slot<'_>, vmk: &Secret) -> Result<[u8; RECORD]> {
    let mut d = [0; RECORD];
    d[0] = s.id;
    d[1] = s.factor.parts().0;
    fresh(&mut d[4..44])?;
    let kek = derive(s, &d[4..20])?;
    let mut tmp = vmk.clone();
    let tag = XChaCha20Poly1305::new((&*kek).into())
        .encrypt_in_place_detached((&d[20..44]).into(), &slot_aad(h, &d), &mut tmp[..])
        .map_err(|_| Error::Invalid)?;
    d[44..76].copy_from_slice(&tmp[..]);
    d[76..].copy_from_slice(&tag);
    Ok(d)
}
pub(crate) fn unlock(h: &Header, s: Slot<'_>) -> Result<Secret> {
    let d = h.find(s.id)?;
    if d[1] != s.factor.parts().0 {
        return Err(Error::Invalid);
    }
    let kek = derive(s, &d[4..20])?;
    let mut out = Secret::default();
    out.copy_from_slice(&d[44..76]);
    XChaCha20Poly1305::new((&*kek).into())
        .decrypt_in_place_detached(
            (&d[20..44]).into(),
            &slot_aad(h, d),
            &mut out[..],
            (&d[76..]).into(),
        )
        .map_err(|_| Error::Invalid)?;
    Ok(out)
}
fn sorted<'a>(slots: &[Slot<'a>]) -> Result<Vec<Slot<'a>>> {
    if !(1..=8).contains(&slots.len()) {
        return Err(Error::Invalid);
    }
    let mut list = slots.to_vec();
    list.sort_unstable_by_key(|s| s.id);
    for s in &list {
        s.validate()?;
    }
    if list.windows(2).any(|p| p[0].id == p[1].id) {
        return Err(Error::Invalid);
    }
    Ok(list)
}
pub(crate) fn create(kind: Kind, padded: u64, slots: &[Slot<'_>]) -> Result<(Header, Secret)> {
    let mut h = Header::new(kind, padded, slots.len())?;
    let mut vmk = Secret::default();
    fresh(&mut vmk[..])?;
    fresh(&mut h.raw[32..72])?;
    for (i, s) in sorted(slots)?.into_iter().enumerate() {
        let off = BASE + i * RECORD;
        let d = wrap(&h, s, &vmk)?;
        h.raw[off..off + RECORD].copy_from_slice(&d);
    }
    Ok((h, vmk))
}

pub(crate) fn change(old: &Header, vmk: &Secret, op: Change<'_>) -> Result<(Header, Secret)> {
    let (removed, keep) = match op {
        Change::Add(s) => {
            s.validate()?;
            if old.find(s.id).is_ok() {
                return Err(Error::Invalid);
            }
            let mut h = Header::new(old.kind, old.padded, old.records().count() + 1)?;
            fresh(&mut h.raw[32..72])?;
            let added = wrap(&h, s, vmk)?;
            let mut all: Vec<_> = old.records().chain([added.as_slice()]).collect();
            all.sort_unstable_by_key(|d| d[0]);
            for (to, from) in h.raw[BASE..]
                .as_chunks_mut::<RECORD>()
                .0
                .iter_mut()
                .zip(all)
            {
                to.copy_from_slice(from);
            }
            return Ok((h, vmk.clone()));
        }
        Change::Revoke { id, keep } => {
            old.find(id)?;
            (Some(id), keep)
        }
        Change::Rekey(all) => (None, all),
    };
    let ordered = sorted(keep)?;
    if !old
        .records()
        .filter(|d| Some(d[0]) != removed)
        .map(|d| (d[0], d[1]))
        .eq(ordered.iter().map(|s| (s.id, s.factor.parts().0)))
    {
        return Err(Error::Invalid);
    }
    for &s in &ordered {
        if !bool::from(unlock(old, s)?[..].ct_eq(&vmk[..])) {
            return Err(Error::Invalid);
        }
    }
    create(old.kind, old.padded, &ordered)
}

struct Material {
    outer: Secret,
    inner: Secret,
    x: [u8; 24],
    g: [u8; 12],
}
fn material(h: &Header, vmk: &Secret, i: u64) -> Result<Material> {
    let hk = Hkdf::<Sha512>::new(Some(&h.raw[32..48]), &vmk[..]);
    let mut m = Material {
        outer: Secret::default(),
        inner: Secret::default(),
        x: [0; 24],
        g: [0; 12],
    };
    let index = i.to_le_bytes();
    let expand = |domain: &[u8], suffix: &[u8], buf: &mut [u8]| {
        hk.expand_multi_info(&[domain, &h.raw[48..72], suffix], buf)
            .map_err(|_| Error::Invalid)
    };
    expand(b"USB2/outer", &index, &mut m.outer[..])?;
    expand(b"USB2/inner", &index, &mut m.inner[..])?;
    expand(b"USB2/xnonce", &[], &mut m.x[..16])?;
    expand(b"USB2/gnonce", &[], &mut m.g[..4])?;
    m.x[16..].copy_from_slice(&index);
    m.g[4..].copy_from_slice(&index);
    Ok(m)
}
pub(crate) fn encrypt(h: &Header, vmk: &Secret, i: u64, frame: &mut [u8]) -> Result<()> {
    let m = material(h, vmk, i)?;
    let aad = h.aad(i);
    let (nested, ot) = frame.split_at_mut(h.size(i) + 16);
    let (msg, it) = nested.split_at_mut(h.size(i));
    it.copy_from_slice(
        &Inner::new((&*m.inner).into())
            .encrypt_in_place_detached((&m.g).into(), &aad, msg)
            .map_err(|_| Error::Invalid)?,
    );
    ot.copy_from_slice(
        &XChaCha20Poly1305::new((&*m.outer).into())
            .encrypt_in_place_detached((&m.x).into(), &aad, nested)
            .map_err(|_| Error::Invalid)?,
    );
    Ok(())
}
pub(crate) fn decrypt(h: &Header, vmk: &Secret, i: u64, frame: &mut [u8]) -> Result<()> {
    let result = (|| {
        let m = material(h, vmk, i)?;
        let aad = h.aad(i);
        let (nested, ot) = frame.split_at_mut(h.size(i) + 16);
        XChaCha20Poly1305::new((&*m.outer).into())
            .decrypt_in_place_detached((&m.x).into(), &aad, nested, (&*ot).into())
            .map_err(|_| Error::Invalid)?;
        let (msg, it) = nested.split_at_mut(h.size(i));
        Inner::new((&*m.inner).into())
            .decrypt_in_place_detached((&m.g).into(), &aad, msg, (&*it).into())
            .map_err(|_| Error::Invalid)
    })();
    if result.is_err() {
        frame.zeroize();
    }
    result
}
