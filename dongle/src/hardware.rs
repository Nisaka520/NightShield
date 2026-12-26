use crate::{ERR, Result, ensure, protection::Digest};
use usbvault_core::crypto;
mod tpm;
mod webauthn;

#[repr(u8)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    Dpapi = 1,
    Tpm,
    Fido,
    FidoUv,
}
impl Mode {
    pub fn parse(name: &str) -> Result<Self> {
        match name {
            "dpapi" => Ok(Self::Dpapi),
            "tpm" => Ok(Self::Tpm),
            "fido2" => Ok(Self::Fido),
            "fido2-uv" => Ok(Self::FidoUv),
            _ => Err(crate::command::USAGE),
        }
    }
    pub fn name(self) -> &'static str {
        match self {
            Self::Dpapi => "DPAPI 降级（无硬件密封）",
            Self::Tpm => "TPM 2.0",
            Self::Fido => "FIDO2 UP",
            Self::FidoUv => "FIDO2 UP+UV",
        }
    }
}
pub trait Hardware {
    fn wrap(&self, id: u128, input: &Digest) -> Result<Vec<u8>>;
    fn unwrap(&self, id: u128, blob: &[u8]) -> Result<Digest>;
    fn register(&self, uv: bool) -> Result<Vec<u8>>;
    fn assertion(&self, uv: bool, credential: &[u8], salt: &[u8]) -> Result<Digest>;
}
// Only the provider that successfully created a new KSP object may
// roll it back. An existing key must survive a name collision.
pub struct Native;
#[derive(Default)]
pub struct Enrollment(std::cell::Cell<Option<u128>>);
impl Enrollment {
    pub fn commit(self) {
        self.0.set(None)
    }
}
impl Drop for Enrollment {
    fn drop(&mut self) {
        if let Some(id) = self.0.get()
            && tpm::delete(id).is_err()
        {
            eprintln!("未能清理新建的 PCP 密钥 USBVault-02-{id:032x}")
        }
    }
}
impl Hardware for Enrollment {
    fn wrap(&self, id: u128, input: &Digest) -> Result<Vec<u8>> {
        tpm::wrap(id, input, || self.0.set(Some(id)))
    }
    fn unwrap(&self, id: u128, blob: &[u8]) -> Result<Digest> {
        Native.unwrap(id, blob)
    }
    fn register(&self, uv: bool) -> Result<Vec<u8>> {
        Native.register(uv)
    }
    fn assertion(&self, uv: bool, c: &[u8], salt: &[u8]) -> Result<Digest> {
        Native.assertion(uv, c, salt)
    }
}
impl Hardware for Native {
    fn wrap(&self, _: u128, _: &Digest) -> Result<Vec<u8>> {
        Err(ERR)
    }
    fn unwrap(&self, id: u128, blob: &[u8]) -> Result<Digest> {
        tpm::unseal(id, blob)
    }
    fn register(&self, uv: bool) -> Result<Vec<u8>> {
        webauthn::register(uv)
    }
    fn assertion(&self, uv: bool, credential: &[u8], salt: &[u8]) -> Result<Digest> {
        webauthn::assertion(uv, credential, salt)
    }
}
pub struct Slot {
    pub id: u128,
    pub mode: Mode,
    pub payload: Vec<u8>,
}
impl Slot {
    pub fn decode(id: u128, code: u8, payload: &[u8]) -> Result<Self> {
        ensure(id != 0)?;
        let mode = match code {
            1 if payload.is_empty() => Mode::Dpapi,
            2 if payload.len() == 256 => Mode::Tpm,
            3 | 4 if (33..=1056).contains(&payload.len()) => {
                if code == 3 {
                    Mode::Fido
                } else {
                    Mode::FidoUv
                }
            }
            _ => return Err(ERR),
        };
        Ok(Self {
            id,
            mode,
            payload: payload.to_vec(),
        })
    }
    pub fn create(mode: Mode, hw: &dyn Hardware) -> Result<(Self, Option<Digest>)> {
        let mut bytes = [0; 16];
        getrandom::fill(&mut bytes).map_err(|_| ERR)?;
        let id = u128::from_le_bytes(bytes);
        ensure(id != 0)?;
        let payload = match mode {
            Mode::Dpapi => vec![],
            Mode::Tpm => {
                let random = crypto::new_keyfile().map_err(|_| ERR)?;
                let wrapped = hw.wrap(id, &random)?;
                let slot = Self::decode(id, mode as u8, &wrapped)?;
                let check = slot.open(hw)?.ok_or(ERR)?;
                ensure(check[..] == random[..])?;
                return Ok((slot, Some(random)));
            }
            Mode::Fido | Mode::FidoUv => {
                let mut payload = vec![0; 32];
                getrandom::fill(&mut payload).map_err(|_| ERR)?;
                payload.extend_from_slice(&hw.register(mode == Mode::FidoUv)?);
                payload
            }
        };
        let slot = Self::decode(id, mode as u8, &payload)?;
        let extra = slot.open(hw)?;
        Ok((slot, extra))
    }
    pub fn open(&self, hw: &dyn Hardware) -> Result<Option<Digest>> {
        match self.mode {
            Mode::Dpapi => Ok(None),
            Mode::Tpm => hw.unwrap(self.id, &self.payload).map(Some),
            Mode::Fido | Mode::FidoUv => hw
                .assertion(
                    self.mode == Mode::FidoUv,
                    &self.payload[32..],
                    &self.payload[..32],
                )
                .map(Some),
        }
    }
    pub fn retire(&self) -> Result<()> {
        if self.mode == Mode::Tpm {
            tpm::delete(self.id)?
        }
        Ok(())
    }
}
