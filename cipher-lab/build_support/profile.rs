use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::fmt::Write;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Profile {
    profile: String,
    arx_add: u32,
    arx_rot: u32,
    arx_xor: u32,
    feistel_rot: u32,
    spn_rot: [u32; 4],
    custom_shift: usize,
    labels: Labels,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Labels {
    inner_domain: String,
    outer_domain: String,
    nonce_domain: String,
    inner_aad: String,
    eval_context: String,
    bench_context: String,
}

fn valid_id(id: &str) -> bool {
    id.len() == 8 && id.starts_with("LAB") && id.as_bytes()[3..].iter().all(u8::is_ascii_digit)
}

impl Profile {
    fn validate(&self) -> Result<(), &'static str> {
        if !valid_id(&self.profile) {
            return Err("profile.toml: expected LAB and five ASCII digits");
        }
        if !(1..32).contains(&self.arx_rot)
            || !(1..64).contains(&self.feistel_rot)
            || self.spn_rot.iter().any(|&n| n >= 32)
            || self.custom_shift >= 16
        {
            return Err("profile.toml: invalid rotation or byte shift");
        }
        let l = &self.labels;
        let labels = [
            &l.inner_domain,
            &l.outer_domain,
            &l.nonce_domain,
            &l.inner_aad,
            &l.eval_context,
            &l.bench_context,
        ];
        for (i, label) in labels.iter().enumerate() {
            if !(1..=128).contains(&label.len())
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_/.".contains(&b))
                || labels[..i].contains(label)
            {
                return Err("profile.toml: labels must be distinct nonempty ASCII paths");
            }
        }
        Ok(())
    }
}

// One reviewed entry per format ID. Never learn a replacement digest from the build.
fn verify_pin(lock: &str, id: &str, digest: &str) -> Result<(), &'static str> {
    let mut ids = std::collections::BTreeSet::new();
    let mut matched = false;
    for line in lock.lines() {
        let (version, hash) = line.split_once(' ').ok_or("invalid profile.lock")?;
        if !valid_id(version)
            || !ids.insert(version)
            || hash.len() != 64
            || !hash
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        {
            return Err("invalid or duplicate entry in profile.lock");
        }
        matched |= id == version && digest == hash;
    }
    matched
        .then_some(())
        .ok_or("PROFILE_FINGERPRINT mismatch or unregistered profile ID")
}

pub fn compile(source: &str, lock: &str) -> Result<String, &'static str> {
    // Do not echo TOML values in diagnostics, even for an invalid document.
    let source = source.replace("\r\n", "\n");
    let p: Profile = toml::from_str(&source).map_err(|_| "profile.toml: invalid TOML or schema")?;
    p.validate()?;
    let mut digest = String::with_capacity(64);
    for byte in Sha256::digest(source.as_bytes()) {
        write!(digest, "{byte:02x}").expect("write into String");
    }
    verify_pin(lock, &p.profile, &digest)?;
    let l = p.labels;
    Ok(format!(
        "pub const PROFILE: &[u8; 8] = b{:?};\n\
         pub const PROFILE_FINGERPRINT: &str = {digest:?};\n\
         pub const ARX_ADD: u32 = {};\n\
         pub const ARX_ROT: u32 = {};\n\
         pub const ARX_XOR: u32 = {};\n\
         pub const FEISTEL_ROT: u32 = {};\n\
         pub const SPN_ROT: [u32; 4] = {:?};\n\
         pub const CUSTOM_SHIFT: usize = {};\n\
         pub const CUSTOM_KEY_INFO: &[u8] = b{:?};\n\
         pub const AEAD_KEY_INFO: &[u8] = b{:?};\n\
         pub const CUSTOM_NONCE_INFO: &[u8] = b{:?};\n\
         pub const INNER_AAD: &[u8] = b{:?};\n\
         pub const EVAL_CONTEXT: &[u8] = b{:?};\n\
         pub const BENCH_CONTEXT: &[u8] = b{:?};\n",
        p.profile,
        p.arx_add,
        p.arx_rot,
        p.arx_xor,
        p.feistel_rot,
        p.spn_rot,
        p.custom_shift,
        l.inner_domain,
        l.outer_domain,
        l.nonce_domain,
        l.inner_aad,
        l.eval_context,
        l.bench_context
    ))
}
