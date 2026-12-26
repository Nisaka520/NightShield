//! One optimistic vault transaction. Sidecars contain only names and references.
use crate::{
    fs_guard::{self as guard, Mode},
    launch,
    security::LockedSecret,
    storage::{Error, Result, Saved, Store},
};
use std::{
    fs::File,
    io::{Read, Write},
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use usbvault_core::{
    crypto::{Factors, Header, Secret},
    vault::{Snapshot, Vault},
};

fn parse(input: &str) -> Result<Vec<(&str, &str)>> {
    let mut vars: Vec<(&str, &str)> = Vec::new();
    for row in input.trim_start_matches('\u{feff}').lines().map(str::trim) {
        if row.is_empty() || row.starts_with('#') {
            continue;
        }
        let (name, val) = row
            .strip_prefix("export ")
            .unwrap_or(row)
            .split_once('=')
            .ok_or(Error::InvalidSnapshot)?;
        let name = name.trim();
        if !launch::valid_name(name)
            || vars.len() >= 64
            || vars.iter().any(|(k, _)| k.eq_ignore_ascii_case(name))
        {
            return Err(Error::Conflict);
        }
        let raw = if val.starts_with(char::is_whitespace) && val.trim_start().starts_with('#') {
            ""
        } else {
            val.trim()
        };
        let value = if let Some(q @ ('\'' | '"')) = raw.chars().next() {
            let (v, tail) = raw[1..].split_once(q).ok_or(Error::InvalidSnapshot)?;
            if (!tail.trim().is_empty() && !tail.trim_start().starts_with('#'))
                || (q == '"' && (v.contains('\\') || v.contains('$')))
            {
                return Err(Error::InvalidSnapshot);
            }
            v
        } else {
            let end = raw
                .as_bytes()
                .windows(2)
                .position(|s| s[0].is_ascii_whitespace() && s[1] == b'#')
                .unwrap_or(raw.len());
            let v = raw[..end].trim_end();
            if v.contains(['$', '\'', '"', '\u{60}']) || v.ends_with('\\') {
                return Err(Error::InvalidSnapshot);
            }
            v
        };
        if value.len() > 65536 || value.contains(['\0', '\r']) {
            return Err(Error::InvalidSnapshot);
        }
        vars.push((name, value));
    }
    if vars.is_empty() {
        return Err(Error::InvalidSnapshot);
    }
    Ok(vars)
}

struct Sidecars<'a> {
    base: &'a File,
    pending: Vec<(&'static str, File)>,
}
impl Sidecars<'_> {
    fn create(&mut self, name: &'static str, text: &str) -> Result<()> {
        let file = guard::at(self.base, name, Mode::Create(false))?;
        self.pending.push((name, file));
        let f = &mut self.pending.last_mut().unwrap().1;
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        Ok(())
    }
}
impl Drop for Sidecars<'_> {
    fn drop(&mut self) {
        for (name, file) in &self.pending {
            if guard::unlink(self.base, name, file, false).is_err() {
                eprintln!("未完成的占位文件需要手动检查。");
            }
        }
    }
}

pub fn import(
    store: &Store,
    header: &Header,
    f: &Factors,
    path: &Path,
    group: &str,
    mut consent: impl FnMut(Option<&[&str]>) -> bool,
) -> Result<Saved> {
    if group.is_empty()
        || group.len() > 128
        || !group
            .chars()
            .all(|c| c.is_alphanumeric() || matches!(c, '_' | '-'))
    {
        return Err(Error::InvalidSnapshot);
    }
    let path = guard::home()?.join(path);
    let parents = guard::chain(path.parent().ok_or(Error::UnsafePath)?)?;
    let base = parents.last().ok_or(Error::UnsafePath)?;
    let leaf = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or(Error::UnsafePath)?;
    let mut source = guard::at(base, leaf, Mode::Read)?;
    let n = source.metadata()?.len();
    if !(1..=4 << 20).contains(&n) {
        return Err(Error::InvalidSnapshot);
    }
    let mut input = LockedSecret::bytes(Secret::new(vec![0; n as usize]));
    source.read_exact(input.buffer())?;
    let vars = parse(std::str::from_utf8(&input).map_err(|_| Error::InvalidSnapshot)?)?;
    let (rev, plain) = store.read_checked(header, f)?;
    let data = LockedSecret::bytes(plain);
    let mut vault = Vault::parse(&data)?;
    let mut names = Vec::new();
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::InvalidSnapshot)?
        .as_secs();
    let mut map = format!("default_group = \"{group}\"\n\n[env]\n");
    let mut example = String::new();
    for (name, value) in vars {
        if vault
            .entries
            .iter()
            .any(|e| e.current.group == group && e.current.title.eq_ignore_ascii_case(name))
        {
            return Err(Error::Conflict);
        }
        vault.add(Snapshot {
            title: name,
            password: value,
            group,
            modified: now,
            ..Default::default()
        })?;
        names.push(name);
        let reference = format!("uvref://{group}/{name}");
        map.push_str(&format!("{name} = \"{reference}\"\n"));
        example.push_str(&format!("{name}={reference}\n"));
    }
    if !consent(Some(&names)) {
        return Err(Error::Conflict);
    }
    let next = vault.encode()?;
    let mut sidecars = Sidecars {
        base,
        pending: Vec::new(),
    };
    sidecars.create(".vault-map.toml", &map)?;
    sidecars.create(".env.example", &example)?;
    guard::sync_dir(base)?;
    let saved = store.save_checked(&rev, next, f, || consent(None))?;
    sidecars.pending.clear();
    Ok(saved)
}

#[test]
fn no_expansion_duplicates_or_controls() {
    assert!(parse("A=one\na=two").is_err());
    assert!(parse("A=$HOME").is_err());
    assert!(parse("PATH=test").is_err());
    let vars = parse("export DEMO='a=b' # demo\nB=  # synthetic\n").unwrap();
    assert!(vars[0].1 == "a=b" && vars[1].1.is_empty());
}
