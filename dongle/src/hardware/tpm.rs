//! One non-exportable, user-interactive PCP key per TPM enrollment.
//! Only a fresh 32-byte random factor is wrapped by RSA-OAEP.
use crate::{ERR, Result, ensure, protection::Digest, wide};
use std::ptr::{from_ref, null, null_mut};
use windows_sys::Win32::{Security::Cryptography::*, System::TpmBaseServices::*};

const FAIL: &str = "需要 TPM 2.0、PCP 机器密钥权限及强保护交互。未自动降级。";
struct Handle(usize);
impl Drop for Handle {
    fn drop(&mut self) {
        if self.0 != 0 {
            // SAFETY: exactly one owned KSP handle.
            unsafe {
                NCryptFreeObject(self.0);
            }
        }
    }
}
fn check(code: i32) -> Result<()> {
    if code == 0 { Ok(()) } else { Err(FAIL) }
}
fn provider() -> Result<Handle> {
    let mut info = TPM_DEVICE_INFO {
        structVersion: 1,
        ..Default::default()
    };
    let mut p = Handle(0);
    // SAFETY: sized output structure and a live out-handle.
    unsafe {
        if Tbsi_GetDeviceInfo(
            size_of_val(&info) as u32,
            std::ptr::from_mut(&mut info).cast(),
        ) != 0
            || info.tpmVersion != TPM_VERSION_20
        {
            return Err(FAIL);
        }
        check(NCryptOpenStorageProvider(
            &mut p.0,
            MS_PLATFORM_CRYPTO_PROVIDER,
            0,
        ))?;
    }
    Ok(p)
}
fn name(id: u128) -> Vec<u16> {
    wide(&format!("USBVault-02-{id:032x}"))
}
fn open(p: &Handle, id: u128) -> Result<Handle> {
    let mut k = Handle(0);
    // SAFETY: the provider outlives the key, the name is NUL terminated.
    check(unsafe { NCryptOpenKey(p.0, &mut k.0, name(id).as_ptr(), 0, NCRYPT_MACHINE_KEY_FLAG) })?;
    Ok(k)
}
fn oaep() -> BCRYPT_OAEP_PADDING_INFO {
    BCRYPT_OAEP_PADDING_INFO {
        pszAlgId: BCRYPT_SHA256_ALGORITHM,
        pbLabel: null_mut(),
        cbLabel: 0,
    }
}
fn property<T>(k: &Handle, prop: *const u16, value: &T) -> Result<()> {
    // SAFETY: callers supply the property-specific C layout.
    check(unsafe {
        NCryptSetProperty(
            k.0,
            prop,
            from_ref(value).cast(),
            size_of_val(value) as u32,
            0,
        )
    })
}
pub fn wrap(id: u128, bytes: &Digest, created: impl FnOnce()) -> Result<Vec<u8>> {
    let p = provider()?;
    let mut k = Handle(0);
    let mut out = vec![0; 256];
    let mut n = 0;
    // SAFETY: no overwrite flag, no private export, fixed OAEP input and output.
    unsafe {
        check(NCryptCreatePersistedKey(
            p.0,
            &mut k.0,
            NCRYPT_RSA_ALGORITHM,
            name(id).as_ptr(),
            0,
            NCRYPT_MACHINE_KEY_FLAG,
        ))?;
        property(&k, NCRYPT_LENGTH_PROPERTY, &2048u32)?;
        property(
            &k,
            NCRYPT_UI_POLICY_PROPERTY,
            &NCRYPT_UI_POLICY {
                dwVersion: 1,
                dwFlags: NCRYPT_UI_PROTECT_KEY_FLAG | NCRYPT_UI_FORCE_HIGH_PROTECTION_FLAG,
                pszCreationTitle: null(),
                pszFriendlyName: windows_sys::core::w!("USBVault"),
                pszDescription: null(),
            },
        )?;
        check(NCryptFinalizeKey(k.0, 0))?;
        created();
        check(NCryptEncrypt(
            k.0,
            bytes.as_ptr(),
            32,
            from_ref(&oaep()).cast(),
            out.as_mut_ptr(),
            256,
            &mut n,
            NCRYPT_PAD_OAEP_FLAG,
        ))?;
    }
    ensure(n == 256)?;
    Ok(out)
}
pub fn unseal(id: u128, input: &[u8]) -> Result<Digest> {
    ensure(input.len() == 256)?;
    let p = provider()?;
    let k = open(&p, id)?;
    let mut n = 0;
    let mut plain = zeroize::Zeroizing::new([0u8; 256]);
    // SAFETY: bounded buffers held through this synchronous call.
    check(unsafe {
        NCryptDecrypt(
            k.0,
            input.as_ptr(),
            256,
            from_ref(&oaep()).cast(),
            plain.as_mut_ptr(),
            256,
            &mut n,
            NCRYPT_PAD_OAEP_FLAG,
        )
    })?;
    ensure(n == 32)?;
    let mut out = Digest::default();
    out.copy_from_slice(plain.get(..32).ok_or(ERR)?);
    Ok(out)
}
pub fn delete(id: u128) -> Result<()> {
    let p = provider()?;
    let mut k = open(&p, id)?;
    // SAFETY: on success the provider consumes this handle.
    check(unsafe { NCryptDeleteKey(k.0, 0) })?;
    k.0 = 0;
    Ok(())
}
