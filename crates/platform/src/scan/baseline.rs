use super::*;
use crate::fs_guard::{self as guard, Mode};
use std::{collections::BTreeMap, fs::File, io::Write};
pub const NAME: &str = ".vault-scan-baseline.json";
const LIMIT: usize = 4 << 20;

#[cfg(windows)]
fn fingerprint(parts: &[&[u8]]) -> io::Result<String> {
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Security::Cryptography::*;
    let mut data = Zeroizing::new(Vec::with_capacity(parts.iter().map(|v| v.len()).sum()));
    for part in parts {
        data.extend_from_slice(part);
    }
    let mut bytes = [0u8; 32];
    let mut provider = null_mut();
    // SAFETY: owned provider and bounded input/output live across the one-shot call.
    unsafe {
        if BCryptOpenAlgorithmProvider(&mut provider, BCRYPT_SHA256_ALGORITHM, null(), 0) < 0 {
            return Err(invalid());
        }
        let status = BCryptHash(
            provider,
            null(),
            0,
            data.as_ptr(),
            data.len() as u32,
            bytes.as_mut_ptr(),
            32,
        );
        BCryptCloseAlgorithmProvider(provider, 0);
        if status < 0 {
            return Err(invalid());
        }
    }
    Ok(hex(&bytes))
}
#[cfg(not(windows))]
fn fingerprint(_: &[&[u8]]) -> io::Result<String> {
    Err(io::ErrorKind::Unsupported.into())
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for b in bytes {
        write!(out, "{b:02x}").unwrap();
    }
    out
}
#[derive(Default)]
pub struct Baseline {
    salt: String,
    known: BTreeMap<String, usize>,
    output: Option<String>,
}
impl Baseline {
    pub fn new(write: bool, existing: Option<&[u8]>) -> io::Result<Self> {
        let mut state = Self::default();
        if write {
            if existing.is_some() {
                return Err(io::ErrorKind::AlreadyExists.into());
            }
            let mut salt = [0; 16];
            getrandom::fill(&mut salt).map_err(|_| invalid())?;
            state.salt = hex(&salt);
            state.output = Some(format!("{{\"salt\":\"{}\",\"findings\":[\n", state.salt));
        } else if let Some(bytes) = existing {
            if bytes.len() > LIMIT {
                return Err(invalid());
            }
            let src = std::str::from_utf8(bytes).map_err(|_| invalid())?;
            let (head, rows) = src.split_once('\n').ok_or_else(invalid)?;
            let salt = head
                .strip_prefix("{\"salt\":\"")
                .and_then(|v| v.strip_suffix("\",\"findings\":["))
                .ok_or_else(invalid)?;
            if salt.len() != 32 || !salt.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(invalid());
            }
            state.salt = salt.into();
            let rows = rows.strip_suffix("\n]}\n").ok_or_else(invalid)?;
            if !rows.is_empty() {
                for row in rows.split(",\n") {
                    if !row.starts_with("{\"path\":\"") || !row.ends_with("\"}") {
                        return Err(invalid());
                    }
                    *state.known.entry(row.to_owned()).or_default() += 1;
                }
            }
        }
        Ok(state)
    }
    pub fn suppress(&mut self, path: &str, kind: Category, content: &[u8]) -> io::Result<bool> {
        // A header alone must never authorize a different private key body.
        if self.salt.is_empty() || kind == Category::PrivateKey {
            return Ok(false);
        }
        let rule = format!("{kind:?}");
        let digest = fingerprint(&[
            self.salt.as_bytes(),
            b"\0",
            path.as_bytes(),
            b"\0",
            rule.as_bytes(),
            b"\0",
            content,
        ])?;
        let name = display_path(path)
            .replace('\\', "\\\\")
            .replace('"', "\\\"");
        let row = format!("{{\"path\":\"{name}\",\"rule\":\"{rule}\",\"hash\":\"{digest}\"}}");
        if let Some(out) = &mut self.output {
            if !out.ends_with('\n') {
                out.push_str(",\n");
            }
            if out.len() + row.len() + 4 > LIMIT {
                return Err(invalid());
            }
            out.push_str(&row);
        }
        if let Some(n) = self.known.get_mut(&row)
            && *n > 0
        {
            *n -= 1;
            return Ok(true);
        }
        Ok(false)
    }
    pub fn save(self, root: &File) -> io::Result<()> {
        if let Some(mut out) = self.output {
            out.push_str("\n]}\n");
            let mut file = guard::at(root, NAME, Mode::Create(false))?;
            if let Err(e) = file.write_all(out.as_bytes()).and_then(|_| file.sync_all()) {
                let _ = guard::unlink(root, NAME, &file, false);
                return Err(e);
            }
            guard::sync_dir(root)?;
        }
        Ok(())
    }
}
