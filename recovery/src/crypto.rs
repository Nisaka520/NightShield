//! PHC 20190702, include/argon2.h. No PHC string or implicit password encoding.
use crate::{Error, Header, Result, bytes};
use std::ptr::null_mut;
use windows_sys::Win32::System::Memory::{VirtualLock, VirtualUnlock};
use zeroize::{Zeroize, Zeroizing};

#[repr(C)]
struct Context {
    out: *mut u8,
    out_len: u32,
    pwd: *mut u8,
    pwd_len: u32,
    salt: *mut u8,
    salt_len: u32,
    secret: *mut u8,
    secret_len: u32,
    ad: *mut u8,
    ad_len: u32,
    time: u32,
    mem: u32,
    lanes: u32,
    threads: u32,
    version: u32,
    alloc: Option<unsafe extern "C" fn(*mut *mut u8, usize) -> i32>,
    free: Option<unsafe extern "C" fn(*mut u8, usize)>,
    flags: u32,
}
unsafe extern "C" {
    fn argon2id_ctx(ctx: *mut Context) -> i32;
    fn sodium_init() -> i32;
    fn crypto_aead_xchacha20poly1305_ietf_decrypt_detached(
        m: *mut u8,
        nsec: *mut u8,
        c: *const u8,
        clen: u64,
        mac: *const u8,
        ad: *const u8,
        ad_len: u64,
        nonce: *const u8,
        key: *const u8,
    ) -> i32;
}
pub(crate) struct Key(Zeroizing<Vec<u8>>, bool);
impl Drop for Key {
    fn drop(&mut self) {
        self.0.as_mut_slice().zeroize();
        if self.1 {
            // SAFETY: same allocation and size as VirtualLock. Wipe before unlocking.
            unsafe {
                VirtualUnlock(self.0.as_mut_ptr().cast(), self.0.len());
            }
        }
    }
}

impl Key {
    pub fn derive(
        h: &Header,
        mut pwd: Zeroizing<Vec<u8>>,
        mut secret: Zeroizing<Vec<u8>>,
    ) -> Result<Self> {
        if !(1..=1024).contains(&pwd.len())
            || std::str::from_utf8(&pwd).is_err()
            || pwd.iter().any(|b| matches!(b, 0 | 10 | 13))
            || secret.len() != 32 * usize::from(h.raw[15])
        {
            return Err(Error::Auth);
        }
        // SAFETY: init takes no pointers, is thread-safe and also permits repeated initialization.
        if unsafe { sodium_init() } < 0 {
            return Err(Error::Crypto);
        }
        let mut out = bytes(32)?;
        // SAFETY: this fixed-size heap allocation is not resized and stays live until Drop.
        let locked = unsafe { VirtualLock(out.as_mut_ptr().cast(), out.len()) } != 0;
        let mut key = Self(out, locked);
        let mut salt = h.raw[32..48].to_owned();
        let mut ad = h.raw[..8].to_owned();
        let mut ctx = Context {
            out: key.0.as_mut_ptr(),
            out_len: 32,
            pwd: pwd.as_mut_ptr(),
            pwd_len: pwd.len() as u32,
            salt: salt.as_mut_ptr(),
            salt_len: 16,
            secret: if secret.is_empty() {
                null_mut()
            } else {
                secret.as_mut_ptr()
            },
            secret_len: secret.len() as u32,
            ad: ad.as_mut_ptr(),
            ad_len: 8,
            time: 3,
            mem: h.memory,
            lanes: 4,
            threads: 1,
            version: 0x13,
            alloc: None,
            free: None,
            flags: 1 | 2,
        };
        // SAFETY: disjoint live mutable slices with the exact lengths above. PHC borrows
        // until return and wipes pwd and secret. The default allocator wipes working blocks.
        let status = unsafe { argon2id_ctx(&mut ctx) };
        pwd.zeroize();
        secret.zeroize();
        if status != 0 {
            return Err(Error::Crypto);
        }
        Ok(key)
    }
    pub fn open(&self, buf: &mut [u8], tag: &[u8; 16], aad: &[u8], nonce: &[u8; 24]) -> Result<()> {
        let ptr = buf.as_mut_ptr();
        // SAFETY: libsodium permits identical input and output pointers. No overlap with
        // other live inputs, detached 16-byte tag, 24-byte nonce, 32-byte key, no nsec.
        let status = unsafe {
            crypto_aead_xchacha20poly1305_ietf_decrypt_detached(
                ptr,
                null_mut(),
                ptr,
                buf.len() as u64,
                tag.as_ptr(),
                aad.as_ptr(),
                aad.len() as u64,
                nonce.as_ptr(),
                self.0.as_ptr(),
            )
        };
        if status != 0 {
            buf.zeroize();
            return Err(Error::Auth);
        }
        Ok(())
    }
}
