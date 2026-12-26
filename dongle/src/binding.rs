mod catalog;
#[cfg(test)]
mod tests;
use crate::{
    ERR, Result,
    command::{self, Pair, Policy},
    device::{self, Id},
    ensure,
    hardware::{Hardware, Mode, Native, Slot},
    protection::{self, Digest},
    wide,
};
pub use catalog::{Catalog, ROLLBACK};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};
use usbvault_core::{
    crypto::{self, Factors, Header, Keyfile, Kind, Secret},
    vault::Vault,
};
use usbvault_platform::files::Files;
use usbvault_platform::security::LockedSecret;
use windows_sys::Win32::Storage::FileSystem::{MOVEFILE_WRITE_THROUGH, MoveFileExW};

const RECORD: &[u8; 8] = b"UVSLOT02";
const MAGIC: &[u8; 8] = b"UVBIND01";
const LIMIT: usize = 131072;
pub const AMBIGUOUS: &str = "匹配多个设备，请使用 unlock <id> 指定。";
const NAME: &str = "binding.dat";

pub fn image() -> Result<String> {
    let exe = std::env::current_exe().map_err(|_| ERR)?;
    let s = exe.to_str().ok_or(ERR)?;
    Ok(s.strip_prefix(r"\\?\").unwrap_or(s).to_owned())
}

pub fn home() -> Result<PathBuf> {
    let exe = image()?;
    device::fixed(&exe)?;
    Files::portable().map_err(|_| "程序需要位于安全的本地目录")?;
    Ok(Path::new(&exe).parent().ok_or(ERR)?.to_owned())
}

fn bytes(out: &mut Vec<u8>, v: &[u8]) {
    out.extend_from_slice(&(v.len() as u32).to_le_bytes());
    out.extend_from_slice(v);
}
struct Cursor<'a>(&'a [u8]);
impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let (head, tail) = self.0.split_at_checked(n).ok_or(ERR)?;
        self.0 = tail;
        Ok(head)
    }
    fn uint(&mut self) -> Result<u32> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn field(&mut self) -> Result<&'a [u8]> {
        let n = self.uint()?;
        self.take(n as usize)
    }
    fn text(&mut self) -> Result<String> {
        let s = std::str::from_utf8(self.field()?).map_err(|_| ERR)?;
        ensure(!s.contains('\0'))?;
        Ok(s.to_owned())
    }
    fn list(&mut self) -> Result<Vec<String>> {
        let n = self.uint()?;
        ensure(n <= 64)?;
        (0..n).map(|_| self.text()).collect()
    }
}

pub struct Binding {
    pub id: Id,
    pub policy: Policy,
    pub vault: String,
    vault_id: [u8; 32],
    sealed: Secret,
    slot: Option<Slot>,
}
pub struct Authenticated {
    pub plain: LockedSecret<Secret>,
    pub factors: LockedSecret<Factors>,
    pub revision: Digest,
    pub generation: u64,
    pub _pinned: File,
}

// Used only for early invalidation of the tray. Every actual delivery still
// checks the full authenticated ciphertext revision under a pinned file.
#[derive(PartialEq, Eq, Copy, Clone)]
pub struct Stamp(u64, u64, u64);
impl Stamp {
    pub fn read(file: &File) -> Result<Self> {
        use std::os::windows::fs::MetadataExt;
        let m = file.metadata().map_err(|_| ERR)?;
        Ok(Self(m.creation_time(), m.last_write_time(), m.file_size()))
    }
}

fn database(path: &str) -> Result<(File, Vec<u8>)> {
    device::fixed(path)?;
    let mut file = Files::portable()
        .map_err(|_| ERR)?
        .input(Path::new(path))
        .map_err(|_| ERR)?;
    let len = file.metadata().map_err(|_| ERR)?.len();
    let mut raw = [0u8; crypto::HEADER];
    file.read_exact(&mut raw).map_err(|_| ERR)?;
    let h = Header::parse(raw, len).map_err(|_| ERR)?;
    ensure(h.kind() == Kind::Vault && h.requires_keyfile() && len <= crypto::MAX_LIBRARY + 96)?;
    let mut data = vec![0u8; len as usize];
    data[..raw.len()].copy_from_slice(&raw);
    file.read_exact(&mut data[raw.len()..]).map_err(|_| ERR)?;
    Ok((file, data))
}
fn verify(data: &[u8], f: &Factors) -> Result<(LockedSecret<Secret>, [u8; 32], u64)> {
    let (_, plain) = crypto::open_vault(data, f).map_err(|_| ERR)?;
    let plain = LockedSecret::bytes(plain);
    let parsed = Vault::parse(&plain).map_err(|_| ERR)?;
    let identity = **protection::digest(b"usbvault-dongle/vault/v1\0", &[&parsed.id])?;
    let generation = parsed.generation;
    Ok((plain, identity, generation))
}

impl Binding {
    pub fn pin_revision(&self) -> Result<(File, Digest)> {
        let (file, data) = database(&self.vault)?;
        let hash = protection::digest(b"usbvault-dongle/revision/v1\0", &[&data])?;
        Ok((file, hash))
    }
    pub fn stamp(&self) -> Result<Stamp> {
        let file = Files::portable()
            .map_err(|_| ERR)?
            .input(Path::new(&self.vault))
            .map_err(|_| ERR)?;
        Stamp::read(&file)
    }
    fn metadata(&self) -> Vec<u8> {
        let mut out = if let Some(slot) = &self.slot {
            let mut record = RECORD.to_vec();
            record.extend_from_slice(&slot.id.to_le_bytes());
            record.push(slot.mode as u8);
            bytes(&mut record, &slot.payload);
            record
        } else {
            MAGIC.to_vec()
        };
        out.extend_from_slice(&self.id.device);
        out.extend_from_slice(&self.id.volume.to_le_bytes());
        out.extend_from_slice(&self.id.fingerprint);
        out.extend_from_slice(&self.vault_id);
        bytes(&mut out, self.id.path.as_bytes());
        bytes(&mut out, self.vault.as_bytes());
        for list in [&self.policy.groups, &self.policy.images] {
            out.extend_from_slice(&(list.len() as u32).to_le_bytes());
            for item in list {
                bytes(&mut out, item.as_bytes());
            }
        }
        out
    }

    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = self.metadata();
        bytes(&mut out, &self.sealed);
        ensure(out.len() <= LIMIT)?;
        Ok(out)
    }

    pub fn decode(input: &[u8]) -> Result<Self> {
        let mut c = Cursor(input);
        ensure(input.len() <= LIMIT)?;
        let slot = match c.take(8)? {
            b"UVBIND01" => None,
            b"UVSLOT02" => Some(Slot::decode(
                u128::from_le_bytes(c.take(16)?.try_into().unwrap()),
                c.take(1)?[0],
                c.field()?,
            )?),
            _ => return Err(ERR),
        };
        let device = c.take(32)?.try_into().unwrap();
        let volume = c.uint()?;
        let fingerprint = c.take(32)?.try_into().unwrap();
        let vault_id = c.take(32)?.try_into().unwrap();
        let path = c.text()?;
        command::relative(&path)?;
        let vault = c.text()?;
        command::absolute(&vault)?;
        let policy = Policy {
            groups: c.list()?,
            images: c.list()?,
        };
        policy.validate()?;
        let sealed = c.field()?;
        ensure((1..=16384).contains(&sealed.len()) && c.0.is_empty())?;
        Ok(Self {
            id: Id {
                device,
                volume,
                fingerprint,
                path,
            },
            policy,
            vault,
            vault_id,
            slot,
            sealed: Secret::new(sealed.to_vec()),
        })
    }

    pub fn number(&self) -> u128 {
        self.slot.as_ref().map_or(0, |s| s.id)
    }
    pub fn mode(&self) -> Mode {
        self.slot.as_ref().map_or(Mode::Dpapi, |s| s.mode)
    }
    fn retire(&self) {
        if let Some(s) = &self.slot
            && s.retire().is_err()
        {
            eprintln!(
                "已移除本机绑定，但未能删除 PCP 密钥 USBVault-02-{:032x}",
                s.id
            );
        }
    }
    fn extra(&self, raw: &[u8], hardware: Option<Digest>) -> Result<Digest> {
        match hardware {
            None => protection::entropy(raw, &self.metadata()),
            Some(v) => protection::digest(
                b"usbvault-dongle/hardware/v2\0",
                &[raw, &v[..], &self.metadata()],
            ),
        }
    }

    #[cfg(test)]
    pub fn create(
        pair: Pair,
        id: Id,
        raw: Keyfile,
        input: impl FnOnce() -> Result<Secret>,
    ) -> Result<Self> {
        Self::enroll(pair, id, raw, input, None, &Native).map(|v| v.0)
    }
    fn enroll(
        pair: Pair,
        id: Id,
        raw: Keyfile,
        input: impl FnOnce() -> Result<Secret>,
        mode: Option<Mode>,
        hw: &dyn Hardware,
    ) -> Result<(Self, u64)> {
        let (_file, data) = database(&pair.vault).map_err(|_| "需要可读的本地 v1 双因子库")?;
        let raw = LockedSecret::key(raw);
        let phrase = LockedSecret::bytes(input()?);
        let pending = protection::Pending::new(&phrase)?;
        let copy = crypto::read_keyfile(&raw[..]).map_err(|_| ERR)?;
        let f = LockedSecret::factors(phrase.release(), Some(copy)).map_err(|_| ERR)?;
        let (plain, vault_id, generation) = verify(&data, &f)?;
        drop((plain, f));
        let (slot, hardware) = if let Some(mode) = mode {
            let (slot, secret) = Slot::create(mode, hw)?;
            (Some(slot), secret)
        } else {
            (None, None)
        };
        let mut binding = Self {
            id,
            policy: pair.policy,
            vault: pair.vault,
            vault_id,
            slot,
            sealed: Secret::default(),
        };
        let extra = binding.extra(&raw[..], hardware)?;
        drop(raw);
        binding.sealed = protection::protect(&pending.open()?, &extra)?;
        Ok((binding, generation))
    }

    pub fn authenticate(&self, raw: Keyfile) -> Result<Authenticated> {
        self.authenticate_with(raw, &Native)
    }
    fn authenticate_with(&self, raw: Keyfile, hw: &dyn Hardware) -> Result<Authenticated> {
        let raw = LockedSecret::key(raw);
        ensure(protection::fingerprint(&raw[..])? == self.id.fingerprint)?;
        let hardware = match &self.slot {
            Some(s) => s.open(hw)?,
            None => None,
        };
        let extra = self.extra(&raw[..], hardware)?;
        let phrase = protection::unprotect(&self.sealed, &extra)?;
        drop(extra);
        let factors = LockedSecret::factors(phrase, Some(raw.release().0)).map_err(|_| ERR)?;
        let (file, data) = database(&self.vault)?;
        let (plain, id, generation) = verify(&data, &factors)?;
        ensure(self.vault_id == id)?;
        let revision = protection::digest(b"usbvault-dongle/revision/v1\0", &[&data])?;
        Ok(Authenticated {
            plain,
            factors,
            revision,
            generation,
            _pinned: file,
        })
    }

    pub fn unseal_gui(&self, raw: Keyfile) -> Result<(LockedSecret<Secret>, Digest, u64)> {
        let raw = LockedSecret::key(raw);
        ensure(protection::fingerprint(&raw[..])? == self.id.fingerprint)?;
        let hardware = match &self.slot {
            Some(s) => s.open(&Native)?,
            None => None,
        };
        let extra = self.extra(&raw[..], hardware)?;
        let phrase = protection::unprotect(&self.sealed, &extra)?;
        drop(extra);
        let phrase_copy = LockedSecret::bytes(Secret::new(phrase.to_vec()));
        let factors = LockedSecret::factors(phrase, Some(raw.release().0)).map_err(|_| ERR)?;
        let (_file, data) = database(&self.vault)?;
        let (plain, id, generation) = verify(&data, &factors)?;
        ensure(self.vault_id == id)?;
        let revision = protection::digest(b"usbvault-dongle/revision/v1\0", &[&data])?;
        drop(plain);
        drop(factors);
        Ok((phrase_copy, revision, generation))
    }
}

impl Catalog {
    pub fn load() -> Result<Self> {
        let mut file = Files::portable()
            .map_err(|_| ERR)?
            .input(Path::new(NAME))
            .map_err(|_| "无法读取绑定记录")?;
        let mut data = Vec::new();
        (&mut file)
            .take((LIMIT + 1) as u64)
            .read_to_end(&mut data)
            .map_err(|_| ERR)?;
        Self::decode(&data, Some(home()?))
    }
}

pub fn exists() -> Result<bool> {
    match fs::symlink_metadata(home()?.join(NAME)) {
        Ok(m) => {
            ensure(m.is_file() && !m.is_symlink())?;
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        _ => Err(ERR),
    }
}

pub(crate) fn publish(base: &Path, data: &[u8]) -> Result<()> {
    store(base, data, false)
}
fn store(base: &Path, data: &[u8], replace: bool) -> Result<()> {
    use windows_sys::Win32::Storage::FileSystem::MOVEFILE_REPLACE_EXISTING;
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).map_err(|_| ERR)?;
    let tmp = base.join(format!(".{:032x}.tmp", u128::from_le_bytes(nonce)));
    let dest = base.join(NAME);
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp)
        .map_err(|_| ERR)?;
    let result = f.write_all(data).and_then(|_| f.sync_all());
    drop(f);
    // SAFETY: same-directory NUL-terminated paths. Only a leased update may replace.
    if result.is_err()
        || unsafe {
            MoveFileExW(
                wide(tmp.to_str().ok_or(ERR)?).as_ptr(),
                wide(dest.to_str().ok_or(ERR)?).as_ptr(),
                MOVEFILE_WRITE_THROUGH
                    | if replace {
                        MOVEFILE_REPLACE_EXISTING
                    } else {
                        0
                    },
            )
        } == 0
    {
        let _ = fs::remove_file(tmp);
        return Err("发布绑定失败，请检查目录权限及已有绑定");
    }
    Ok(())
}

pub fn lease() -> Result<File> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_DELETE_ON_CLOSE;
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_DELETE_ON_CLOSE)
        .open(home()?.join("binding.lock"))
        .map_err(|_| "绑定正在使用，请先停止守护进程")
}
pub fn bind(pair: Pair, mode: Mode, add: bool) -> Result<()> {
    let _lease = lease()?;
    let base = home()?;
    if exists()? != add {
        return Err("请使用 bind 首次配对，或使用 add-device 追加设备");
    }
    let mut records = if add {
        Catalog::load()?
    } else {
        Catalog::empty(base.clone())
    };
    if mode == Mode::Dpapi {
        eprintln!("警告：显式降级为用户 DPAPI + USB 熵，无 TPM 或 FIDO2 硬件密封！")
    }
    let drive = command::absolute(&pair.file)?;
    ensure(drive != command::absolute(&image()?)?)?;
    for p in &pair.policy.images {
        if p.starts_with('@') {
            continue;
        }
        ensure(drive != command::absolute(p)?)?;
        device::fixed(p)?;
        Files::portable()
            .map_err(|_| ERR)?
            .input(Path::new(p))
            .map_err(|_| "白名单程序不可读")?;
    }
    if let Some(first) = records.entries.first()
        && (records.entries.len() >= 16
            || pair.vault != first.vault
            || pair.policy.groups != first.policy.groups
            || pair.policy.images != first.policy.images)
    {
        return Err("最多 16 项，追加设备必须使用相同库路径和相同顺序的白名单");
    }
    let (id, raw) = device::identify(&pair.file)?;
    let guard = crate::hardware::Enrollment::default();
    let (binding, generation) =
        Binding::enroll(pair, id, raw, protection::prompt, Some(mode), &guard)?;
    let number = binding.number();
    records.append(binding, generation, add)?;
    guard.commit();
    println!("设备 {number:032x} 已登记，{}", mode.name());
    Ok(())
}

pub fn remove() -> Result<()> {
    let _lease = lease()?;
    if exists()? {
        let old = Catalog::load().ok();
        fs::remove_file(home()?.join(NAME))
            .map_err(|_| "无法删除绑定，请确认其他会话已停止守护进程")?;
        if let Some(c) = old {
            for b in c.entries {
                b.retire()
            }
        }
    }
    Ok(())
}
