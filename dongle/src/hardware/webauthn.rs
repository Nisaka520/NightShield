use crate::{
    ERR, Result, ensure,
    protection::{self, Digest},
};
use std::ptr::{from_mut, null_mut};
use windows_sys::{
    Win32::{Networking::WindowsWebServices::*, System::Console::GetConsoleWindow},
    core::w,
};
use zeroize::Zeroize;

const RP: *const u16 = w!("usbvault.invalid");
const FAIL: &str =
    "FIDO2 注册或认证失败，需要 Windows WebAuthn API 4、外置 hmac-secret 钥匙和触摸。";
fn preference(uv: bool) -> u32 {
    if uv {
        WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED
    } else {
        WEBAUTHN_USER_VERIFICATION_REQUIREMENT_DISCOURAGED
    }
}
fn client(kind: &str) -> Result<(String, WEBAUTHN_CLIENT_DATA)> {
    // SAFETY: no arguments or caller-allocated buffers.
    if unsafe { WebAuthNGetApiVersionNumber() } < 4 {
        return Err(FAIL);
    }
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| ERR)?;
    let challenge = u128::from_be_bytes(bytes);
    let json = format!(
        r#"{{"type":"webauthn.{kind}","challenge":"{challenge:032x}","origin":"https://usbvault.invalid","crossOrigin":false}}"#
    );
    let client = WEBAUTHN_CLIENT_DATA {
        dwVersion: 1,
        cbClientDataJSON: json.len() as u32,
        pbClientDataJSON: json.as_ptr().cast_mut(),
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    };
    Ok((json, client))
}
fn flags(data: &[u8], uv: bool) -> Result<()> {
    let expected = protection::digest(b"", &[b"usbvault.invalid"])?;
    ensure(
        data.len() >= 37
            && data[..32] == expected[..]
            && data[32] & 1 != 0
            && (!uv || data[32] & 4 != 0)
            && data[32] & 0x18 == 0,
    )
}
pub fn register(uv: bool) -> Result<Vec<u8>> {
    let (_json, client) = client("create")?;
    let rp = WEBAUTHN_RP_ENTITY_INFORMATION {
        dwVersion: 1,
        pwszId: RP,
        pwszName: w!("USBVault"),
        ..Default::default()
    };
    let mut uid = [0; 32];
    getrandom::fill(&mut uid).map_err(|_| ERR)?;
    let user = WEBAUTHN_USER_ENTITY_INFORMATION {
        dwVersion: 1,
        cbId: 32,
        pbId: uid.as_mut_ptr(),
        pwszName: w!("USBVault"),
        pwszDisplayName: w!("USBVault"),
        ..Default::default()
    };
    let mut alg = WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
        dwVersion: 1,
        pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
        lAlg: WEBAUTHN_COSE_ALGORITHM_ECDSA_P256_WITH_SHA256,
    };
    let params = WEBAUTHN_COSE_CREDENTIAL_PARAMETERS {
        cCredentialParameters: 1,
        pCredentialParameters: &mut alg,
    };
    let mut yes = 1i32;
    let mut ext = WEBAUTHN_EXTENSION {
        pwszExtensionIdentifier: WEBAUTHN_EXTENSIONS_IDENTIFIER_HMAC_SECRET,
        cbExtension: 4,
        pvExtension: from_mut(&mut yes).cast(),
    };
    let options = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS {
        dwVersion: 5,
        dwTimeoutMilliseconds: 60000,
        Extensions: WEBAUTHN_EXTENSIONS {
            cExtensions: 1,
            pExtensions: &mut ext,
        },
        dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
        dwUserVerificationRequirement: preference(uv),
        dwAttestationConveyancePreference: WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
        ..Default::default()
    };
    let mut att = null_mut();
    // SAFETY: all input objects remain live through the call. Copy bounded
    // fields from the OS allocation before freeing it on every success path.
    unsafe {
        if WebAuthNAuthenticatorMakeCredential(
            GetConsoleWindow(),
            &rp,
            &user,
            &params,
            &client,
            &options,
            &mut att,
        ) != 0
            || att.is_null()
        {
            return Err(FAIL);
        }
        let result = (|| {
            ensure(
                (*att).dwVersion >= 1
                    && (1..=1024).contains(&(*att).cbCredentialId)
                    && !(*att).pbCredentialId.is_null(),
            )?;
            ensure((*att).cbAuthenticatorData >= 37 && !(*att).pbAuthenticatorData.is_null())?;
            flags(
                std::slice::from_raw_parts((*att).pbAuthenticatorData, 37),
                uv,
            )?;
            Ok(
                std::slice::from_raw_parts((*att).pbCredentialId, (*att).cbCredentialId as usize)
                    .to_vec(),
            )
        })();
        WebAuthNFreeCredentialAttestation(att);
        result
    }
}
pub fn assertion(uv: bool, id: &[u8], salt: &[u8]) -> Result<Digest> {
    ensure((1..=1024).contains(&id.len()) && salt.len() == 32)?;
    let (_json, client) = client("get")?;
    let mut cred = WEBAUTHN_CREDENTIAL_EX {
        dwVersion: 1,
        cbId: id.len() as u32,
        pbId: id.as_ptr().cast_mut(),
        pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
        dwTransports: WEBAUTHN_CTAP_TRANSPORT_USB,
    };
    let mut ptr = from_mut(&mut cred);
    let mut allow = WEBAUTHN_CREDENTIAL_LIST {
        cCredentials: 1,
        ppCredentials: &mut ptr,
    };
    let mut first = WEBAUTHN_HMAC_SECRET_SALT {
        cbFirst: 32,
        pbFirst: salt.as_ptr().cast_mut(),
        ..Default::default()
    };
    let mut salts = WEBAUTHN_HMAC_SECRET_SALT_VALUES {
        pGlobalHmacSalt: &mut first,
        ..Default::default()
    };
    let options = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
        dwVersion: 6,
        dwTimeoutMilliseconds: 60000,
        dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_CROSS_PLATFORM,
        dwUserVerificationRequirement: preference(uv),
        dwFlags: WEBAUTHN_AUTHENTICATOR_HMAC_SECRET_VALUES_FLAG,
        pAllowCredentialList: &mut allow,
        pHmacSecretSaltValues: &mut salts,
        ..Default::default()
    };
    let mut a = null_mut();
    // SAFETY: synchronous OS call with one credential and one 32-byte salt.
    // Read only the documented v3 prefix. Scrub the output before OS free.
    unsafe {
        if WebAuthNAuthenticatorGetAssertion(GetConsoleWindow(), RP, &client, &options, &mut a) != 0
            || a.is_null()
        {
            return Err(FAIL);
        }
        let result = (|| {
            ensure((*a).dwVersion >= 3 && !(*a).pHmacSecret.is_null())?;
            let h = (*a).pHmacSecret;
            ensure((*h).cbFirst == 32 && !(*h).pbFirst.is_null())?;
            let bytes = std::slice::from_raw_parts_mut((*h).pbFirst, 32);
            let mut out = Digest::default();
            out.copy_from_slice(bytes);
            bytes.zeroize();
            let c = &(*a).Credential;
            ensure(
                c.cbId as usize == id.len()
                    && !c.pbId.is_null()
                    && std::slice::from_raw_parts(c.pbId, id.len()) == id,
            )?;
            ensure((*a).cbAuthenticatorData >= 37 && !(*a).pbAuthenticatorData.is_null())?;
            flags(std::slice::from_raw_parts((*a).pbAuthenticatorData, 37), uv)?;
            ensure(out.iter().any(|b| *b != 0))?;
            Ok(out)
        })();
        WebAuthNFreeAssertion(a);
        result
    }
}
#[test]
fn require_presence_and_requested_verification() {
    let mut d = [0u8; 37];
    d[..32].copy_from_slice(&protection::digest(b"", &[b"usbvault.invalid"]).unwrap()[..]);
    assert!(flags(&d, false).is_err());
    d[32] = 1;
    assert!(flags(&d, false).is_ok() && flags(&d, true).is_err());
    d[32] = 5;
    assert!(flags(&d, true).is_ok());
    d[0] ^= 1;
    assert!(flags(&d, true).is_err());
}
