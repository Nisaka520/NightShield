use super::*;
use std::sync::Mutex;
const V2: &[u8; 8] = b"UVBIND02";
pub const ROLLBACK: &str = "警告：主库 generation 低于本机已见最高值，拒绝授权。请核实库及备份。";

// The daemon and all mutations hold the same exclusive local lease.
// No agent can retain a stale device list across a successful revocation.
pub struct Catalog {
    pub entries: Vec<Binding>,
    base: Option<PathBuf>,
    high: Mutex<u64>,
}
#[cfg(test)]
impl From<Binding> for Catalog {
    fn from(b: Binding) -> Self {
        Self {
            entries: vec![b],
            base: None,
            high: Mutex::new(0),
        }
    }
}
impl Catalog {
    pub(super) fn empty(base: PathBuf) -> Self {
        Self {
            entries: Vec::new(),
            base: Some(base),
            high: Mutex::new(0),
        }
    }
    fn validate(&self) -> Result<()> {
        ensure((1..=16).contains(&self.entries.len()))?;
        let first = &self.entries[0];
        for (i, b) in self.entries.iter().enumerate() {
            ensure(
                b.vault == first.vault
                    && b.vault_id == first.vault_id
                    && b.policy.groups == first.policy.groups
                    && b.policy.images == first.policy.images
                    && !self.entries[..i]
                        .iter()
                        .any(|old| old.number() == b.number()),
            )?;
        }
        Ok(())
    }
    fn encode(&self, generation: u64) -> Result<Vec<u8>> {
        self.validate()?;
        ensure(generation > 0)?;
        let mut out = V2.to_vec();
        out.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        for b in &self.entries {
            bytes(&mut out, &b.encode()?)
        }
        let context = protection::digest(b"usbvault-dongle/catalog/v2\0", &[&out])?;
        bytes(
            &mut out,
            &protection::protect(&generation.to_le_bytes(), &context)?,
        );
        ensure(out.len() <= LIMIT)?;
        Ok(out)
    }
    pub(crate) fn decode(data: &[u8], base: Option<PathBuf>) -> Result<Self> {
        ensure(data.len() <= LIMIT)?;
        if data.starts_with(MAGIC) {
            return Ok(Self {
                entries: vec![Binding::decode(data)?],
                base,
                high: Mutex::new(0),
            });
        }
        let mut c = Cursor(data);
        ensure(c.take(8)? == V2)?;
        let n = c.uint()?;
        ensure((1..=16).contains(&n))?;
        let mut entries = Vec::new();
        for _ in 0..n {
            entries.push(Binding::decode(c.field()?)?)
        }
        let context = protection::digest(
            b"usbvault-dongle/catalog/v2\0",
            &[&data[..data.len() - c.0.len()]],
        )?;
        let value = protection::unprotect(c.field()?, &context)?;
        let high = u64::from_le_bytes(value.as_slice().try_into().map_err(|_| ERR)?);
        ensure(c.0.is_empty() && high > 0)?;
        let records = Self {
            entries,
            base,
            high: Mutex::new(high),
        };
        records.validate()?;
        Ok(records)
    }
    pub fn list(&self) {
        for b in &self.entries {
            println!("{:032x}  {}", b.number(), b.mode().name())
        }
        println!("本机最高 generation  {}", *self.high.lock().unwrap())
    }
    pub fn warn(&self) {
        if self.entries.iter().any(|b| b.mode() == Mode::Dpapi) {
            eprintln!("警告：存在 DPAPI 降级授权，不要求 TPM 或 FIDO2。")
        }
    }
    pub(super) fn append(&mut self, b: Binding, generation: u64, add: bool) -> Result<()> {
        if generation < *self.high.lock().unwrap() {
            return Err(ROLLBACK);
        }
        self.entries.push(b);
        let bytes = self.encode(generation)?;
        let path = self.base.as_deref().ok_or(ERR)?;
        if add {
            store(path, &bytes, true)?
        } else {
            publish(path, &bytes)?
        }
        *self.high.lock().unwrap() = generation;
        Ok(())
    }
    pub fn revoke(&mut self, number: u128) -> Result<()> {
        let i = self
            .entries
            .iter()
            .position(|b| b.number() == number)
            .ok_or("没有此设备")?;
        let base = self.base.as_deref().ok_or(ERR)?;
        let old = self.entries.remove(i);
        if self.entries.is_empty() {
            fs::remove_file(base.join(NAME)).map_err(|_| ERR)?
        } else {
            store(base, &self.encode(*self.high.lock().unwrap())?, true)?
        }
        old.retire();
        Ok(())
    }
    pub fn observe(&self, generation: u64) -> Result<()> {
        let mut high = self.high.lock().unwrap();
        if generation < *high {
            return Err(ROLLBACK);
        }
        if generation > *high {
            if let Some(path) = &self.base {
                store(path, &self.encode(generation)?, true)?
            }
            *high = generation
        }
        Ok(())
    }
}
