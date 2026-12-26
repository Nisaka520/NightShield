use crate::{ERR, Result, ensure};
use std::{
    ptr::{null, null_mut},
    slice,
};
use usbvault_core::crypto::Secret;
use usbvault_platform::security::LockedSecret;
use windows_sys::Win32::{
    Foundation::{HANDLE, LocalFree},
    Security::Cryptography::*,
    System::Console::*,
};
use zeroize::{Zeroize, Zeroizing};

// Moving a result or a permit must not move the entropy bytes on the stack.
pub type Digest = Box<Zeroizing<[u8; 32]>>;

// BCryptHash is a one-shot operation. Pre-size the only copy of the input.
pub fn digest(domain: &[u8], parts: &[&[u8]]) -> Result<Digest> {
    let mut buf = Zeroizing::new(Vec::with_capacity(
        domain.len() + parts.iter().map(|p| p.len()).sum::<usize>(),
    ));
    buf.extend_from_slice(domain);
    for part in parts {
        buf.extend_from_slice(part);
    }
    let mut out = Digest::default();
    let mut provider = null_mut();
    // SAFETY: stable input/output slices and a provider owned until close.
    unsafe {
        ensure(
            BCryptOpenAlgorithmProvider(&mut provider, BCRYPT_SHA256_ALGORITHM, null(), 0) >= 0,
        )?;
        let status = BCryptHash(
            provider,
            null(),
            0,
            buf.as_ptr(),
            buf.len() as u32,
            out.as_mut_ptr(),
            32,
        );
        BCryptCloseAlgorithmProvider(provider, 0);
        ensure(status >= 0)?;
    }
    Ok(out)
}

pub fn fingerprint(raw: &[u8]) -> Result<[u8; 32]> {
    ensure(raw.len() == 32)?;
    Ok(**digest(b"usbvault-dongle/file/v1\0", &[raw])?)
}

pub fn entropy(raw: &[u8], metadata: &[u8]) -> Result<Digest> {
    ensure(raw.len() == 32)?;
    digest(b"usbvault-dongle/dpapi/v1\0", &[raw, metadata])
}

struct Output(CRYPT_INTEGER_BLOB);
impl Drop for Output {
    fn drop(&mut self) {
        if !self.0.pbData.is_null() {
            // SAFETY: DPAPI transfers this LocalAlloc allocation to us exactly once.
            unsafe {
                slice::from_raw_parts_mut(self.0.pbData, self.0.cbData as usize).zeroize();
                LocalFree(self.0.pbData.cast());
            }
        }
    }
}

fn blob(bytes: &[u8]) -> CRYPT_INTEGER_BLOB {
    CRYPT_INTEGER_BLOB {
        cbData: bytes.len() as u32,
        pbData: bytes.as_ptr().cast_mut(),
    }
}

fn dpapi(seal: bool, input: &[u8], extra: Option<&Digest>) -> Result<Secret> {
    ensure(!input.is_empty() && input.len() <= 16384)?;
    let src = blob(input);
    let opt = extra.map(|v| blob(&v[..]));
    let mut out = Output(Default::default());
    // SAFETY: DPAPI treats the two input blobs as read-only for this synchronous call.
    let ok = unsafe {
        if seal {
            CryptProtectData(
                &src,
                null(),
                opt.as_ref().map_or(null(), std::ptr::from_ref),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out.0,
            )
        } else {
            CryptUnprotectData(
                &src,
                null_mut(),
                opt.as_ref().map_or(null(), std::ptr::from_ref),
                null(),
                null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out.0,
            )
        }
    };
    ensure(ok != 0 && !out.0.pbData.is_null() && (1..=16384).contains(&out.0.cbData))?;
    // SAFETY: valid until Output drops and scrubs the native buffer.
    Ok(Secret::new(
        unsafe { slice::from_raw_parts(out.0.pbData, out.0.cbData as usize) }.to_vec(),
    ))
}

pub fn protect(input: &[u8], extra: &Digest) -> Result<Secret> {
    dpapi(true, input, Some(extra))
}
pub fn unprotect(input: &[u8], extra: &Digest) -> Result<Secret> {
    dpapi(false, input, Some(extra))
}

// Keep the second copy of the binding phrase encrypted during the KDF.
pub struct Pending {
    data: LockedSecret<Secret>,
    len: usize,
}
impl Pending {
    pub fn new(input: &[u8]) -> Result<Self> {
        ensure((1..=1024).contains(&input.len()))?;
        let size = input
            .len()
            .next_multiple_of(CRYPTPROTECTMEMORY_BLOCK_SIZE as usize);
        let mut data = LockedSecret::bytes(Secret::new(vec![0; size]));
        data.buffer()[..input.len()].copy_from_slice(input);
        // SAFETY: initialized, block-aligned length and exclusive writable slice.
        ensure(
            unsafe {
                CryptProtectMemory(
                    data.buffer().as_mut_ptr().cast(),
                    size as u32,
                    CRYPTPROTECTMEMORY_SAME_PROCESS,
                )
            } != 0,
        )?;
        Ok(Self {
            data,
            len: input.len(),
        })
    }
    pub fn reveal(&self) -> Result<LockedSecret<Secret>> {
        Self {
            data: LockedSecret::bytes(Secret::new(self.data.to_vec())),
            len: self.len,
        }
        .open()
    }
    pub fn open(mut self) -> Result<LockedSecret<Secret>> {
        let size = self.data.len() as u32;
        // SAFETY: same allocation and process as in new.
        ensure(
            unsafe {
                CryptUnprotectMemory(
                    self.data.buffer().as_mut_ptr().cast(),
                    size,
                    CRYPTPROTECTMEMORY_SAME_PROCESS,
                )
            } != 0,
        )?;
        let mut bytes = self.data.release();
        bytes.truncate(self.len);
        Ok(LockedSecret::bytes(bytes))
    }
}
#[test]
fn transient_memory_roundtrip() {
    for n in [1, 15, 16, 17, 1024] {
        let data = Zeroizing::new(vec![42; n]);
        let sealed = Pending::new(&data).unwrap();
        assert!(sealed.data[..n] != data[..] || n == 1);
        assert!(sealed.open().unwrap()[..] == data[..]);
    }
}

struct Mode(HANDLE, u32);
impl Drop for Mode {
    fn drop(&mut self) {
        // SAFETY: restore the borrowed console on every return path.
        unsafe {
            SetConsoleMode(self.0, self.1);
        }
    }
}

pub fn prompt() -> Result<Secret> {
    let mut mode = 0;
    let mut storage = LockedSecret::wide(1024);
    let units = storage.units();
    let mut used = 0;
    let mut unit = Zeroizing::new([0u16; 1]);
    // SAFETY: only console input is accepted. The UTF-16 buffer stays live throughout.
    unsafe {
        let h = GetStdHandle(STD_INPUT_HANDLE);
        ensure(GetConsoleMode(h, &mut mode) != 0)?;
        let _restore = Mode(h, mode);
        ensure(
            SetConsoleMode(
                h,
                mode & !(ENABLE_LINE_INPUT
                    | ENABLE_ECHO_INPUT
                    | ENABLE_PROCESSED_INPUT
                    | ENABLE_VIRTUAL_TERMINAL_INPUT),
            ) != 0,
        )?;
        eprint!("主密码（无回显）> ");
        // Avoid the cooked console history and handle control characters here.
        loop {
            let mut n = 0;
            let ok = ReadConsoleW(h, unit.as_mut_ptr().cast(), 1, &mut n, null());
            if ok == 0 || n != 1 || matches!(unit[0], 0 | 3 | 27) {
                FlushConsoleInputBuffer(h);
                eprintln!();
                return Err(ERR);
            }
            match unit[0] {
                13 | 10 => break,
                8 => {
                    if used > 0 {
                        used -= 1;
                        if used > 0
                            && (0xdc00..=0xdfff).contains(&units[used])
                            && (0xd800..=0xdbff).contains(&units[used - 1])
                        {
                            used -= 1;
                        }
                    }
                }
                _ if used == units.len() => {
                    FlushConsoleInputBuffer(h);
                    eprintln!();
                    return Err(ERR);
                }
                _ => {
                    units[used] = unit[0];
                    used += 1;
                }
            }
        }
        eprintln!();
    }
    let line = &units[..used];
    let mut out = Secret::new(Vec::with_capacity(line.len() * 3));
    let mut utf8 = Zeroizing::new([0u8; 4]);
    for c in char::decode_utf16(line.iter().copied()) {
        out.extend_from_slice(c.map_err(|_| ERR)?.encode_utf8(&mut utf8[..]).as_bytes());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn dpapi_requires_matching_factor_and_policy() {
        let a = usbvault_core::crypto::new_keyfile().unwrap();
        let b = usbvault_core::crypto::new_keyfile().unwrap();
        let text = b"synthetic-only";
        let e = entropy(&a[..], b"one").unwrap();
        let sealed = protect(text, &e).unwrap();
        assert!(unprotect(&sealed, &e).is_ok_and(|v| v.as_slice() == text));
        assert!(dpapi(false, &sealed, None).is_err());
        assert!(unprotect(&sealed, &entropy(&b[..], b"one").unwrap()).is_err());
        assert!(unprotect(&sealed, &entropy(&a[..], b"two").unwrap()).is_err());
        assert!(**e != fingerprint(&a[..]).unwrap());
        assert!(entropy(&[], b"one").is_err());
    }
}
