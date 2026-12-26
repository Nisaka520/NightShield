//! RFC 4180 CSV migration from mainstream password managers.
//! All plaintext stays inside locked/zeroizing memory; no temp files are written.
use crate::{
    files::Files,
    security::LockedSecret,
    storage::{Error, Result, Saved, Store},
};
use std::{
    io::Read,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use usbvault_core::{
    archive::Error as ArchiveError,
    credentials,
    crypto::{Factors, Header, Secret},
    vault::{Snapshot, Totp, Vault},
};
use zeroize::Zeroizing;

const MAX_CSV_BYTES: u64 = 4 << 20;
const MAX_IMPORT_ENTRIES: usize = 2000;
const MAX_COLS: usize = 128;

const MAX_TITLE: usize = 1024;
const MAX_USERNAME: usize = 4096;
const MAX_PASSWORD: usize = 65536;
const MAX_URL: usize = 8192;
const MAX_NOTES: usize = 1_048_576;
const MAX_GROUP: usize = 1024;
const MAX_TAG_LEN: usize = 256;
const MAX_TAGS: usize = 64;

#[derive(Debug, Clone)]
pub struct CsvPreview {
    pub format: &'static str,
    pub total: usize,
    pub skipped: usize,
    pub dropped_totp: usize,
    pub titles: Vec<String>,
}

/// A parsed CSV cell that borrows directly from the locked input buffer when
/// unescaped, or stores unescaped text in a zeroizing buffer when needed.
enum Cell<'a> {
    Borrowed(&'a str),
    Owned(Zeroizing<String>),
}

impl<'a> Cell<'a> {
    fn as_str(&self) -> &str {
        match self {
            Cell::Borrowed(s) => s,
            Cell::Owned(s) => s.as_str(),
        }
    }
}

struct OwnedTotp {
    algorithm: u8,
    digits: u8,
    period: u16,
    seed: Secret,
}

impl OwnedTotp {
    fn as_core(&self) -> Totp<'_> {
        Totp {
            algorithm: self.algorithm,
            digits: self.digits,
            period: self.period,
            seed: &self.seed,
        }
    }
}

struct ParsedRecord<'a> {
    title: Cell<'a>,
    username: Cell<'a>,
    password: Cell<'a>,
    url: Cell<'a>,
    notes: Cell<'a>,
    group: Cell<'a>,
    tags: Vec<String>,
    totp: Option<OwnedTotp>,
}

struct ParsedExport<'a> {
    format: &'static str,
    skipped: usize,
    dropped_totp: usize,
    records: Vec<ParsedRecord<'a>>,
}

impl ParsedExport<'_> {
    fn preview(&self) -> CsvPreview {
        CsvPreview {
            format: self.format,
            total: self.records.len(),
            skipped: self.skipped,
            dropped_totp: self.dropped_totp,
            titles: self
                .records
                .iter()
                .map(|r| r.title.as_str().to_owned())
                .collect(),
        }
    }
}

#[derive(Clone, Copy)]
struct Columns {
    format: &'static str,
    entry_type: Option<usize>,
    title: usize,
    username: usize,
    password: usize,
    url: Option<usize>,
    notes: Option<usize>,
    group: Option<usize>,
    totp: Option<usize>,
    totp_raw_base32: bool,
    tags: Option<usize>,
}

pub fn preview_csv(path: &Path) -> Result<CsvPreview> {
    let raw = read_csv(path)?;
    let text = std::str::from_utf8(&raw).map_err(|_| Error::InvalidSnapshot)?;
    let parsed = parse_export(text, "")?;
    Ok(parsed.preview())
}

pub fn import_csv(
    store: &Store,
    header: &Header,
    f: &Factors,
    path: &Path,
    default_group: &str,
    confirm: impl FnOnce(&CsvPreview) -> bool,
) -> Result<Saved> {
    let raw = read_csv(path)?;
    let text = std::str::from_utf8(&raw).map_err(|_| Error::InvalidSnapshot)?;
    let parsed = parse_export(text, default_group)?;
    let preview = parsed.preview();
    if !confirm(&preview) {
        return Err(Error::Conflict);
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::InvalidSnapshot)?
        .as_secs();
    let (rev, plain) = store.read_checked(header, f)?;
    let data = LockedSecret::bytes(plain);
    let mut vault = Vault::parse(&data)?;
    apply_records(&mut vault, &parsed.records, now)?;
    let next = vault.encode()?;
    store.save_checked(&rev, next, f, || true)
}

fn read_csv(path: &Path) -> Result<LockedSecret<Secret>> {
    let files = Files::portable().map_err(map_archive_err)?;
    let mut source = files.input(path).map_err(map_archive_err)?;
    let len = source.metadata()?.len();
    if !(1..=MAX_CSV_BYTES).contains(&len) {
        return Err(Error::InvalidSnapshot);
    }
    let mut input = LockedSecret::bytes(Secret::new(vec![0u8; len as usize]));
    source.read_exact(input.buffer())?;
    if source.read(&mut [0u8; 1])? != 0 {
        return Err(Error::Conflict);
    }
    if input.contains(&0) {
        return Err(Error::InvalidSnapshot);
    }
    Ok(input)
}

fn map_archive_err(err: ArchiveError) -> Error {
    match err {
        ArchiveError::Io(e) => Error::Io(e),
        ArchiveError::Path => Error::UnsafePath,
        _ => Error::InvalidSnapshot,
    }
}

fn parse_rfc4180(input: &str) -> Result<Vec<Vec<Cell<'_>>>> {
    let text = input.strip_prefix('\u{feff}').unwrap_or(input);
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    let mut rows: Vec<Vec<Cell<'_>>> = Vec::new();

    while pos < bytes.len() {
        let mut row: Vec<Cell<'_>> = Vec::new();
        loop {
            if row.len() >= MAX_COLS {
                return Err(Error::InvalidSnapshot);
            }
            if pos < bytes.len() && bytes[pos] == b'"' {
                pos += 1;
                let start = pos;
                let mut owned: Option<Zeroizing<String>> = None;
                let mut closed = false;
                while pos < bytes.len() {
                    if bytes[pos] == b'"' {
                        if pos + 1 < bytes.len() && bytes[pos + 1] == b'"' {
                            let buf = owned.get_or_insert_with(|| {
                                let mut s = Zeroizing::new(String::new());
                                s.push_str(&text[start..pos]);
                                s
                            });
                            buf.push('"');
                            pos += 2;
                        } else {
                            let cell = match owned {
                                Some(buf) => Cell::Owned(buf),
                                None => Cell::Borrowed(&text[start..pos]),
                            };
                            row.push(cell);
                            pos += 1;
                            closed = true;
                            break;
                        }
                    } else {
                        if let Some(buf) = owned.as_mut() {
                            let ch = text[pos..].chars().next().ok_or(Error::InvalidSnapshot)?;
                            buf.push(ch);
                            pos += ch.len_utf8();
                        } else {
                            pos += 1;
                        }
                    }
                }
                if !closed {
                    return Err(Error::InvalidSnapshot);
                }
                if pos == bytes.len() {
                    break;
                }
                match bytes[pos] {
                    b',' => pos += 1,
                    b'\r' => {
                        pos += 1;
                        if pos < bytes.len() && bytes[pos] == b'\n' {
                            pos += 1;
                        }
                        break;
                    }
                    b'\n' => {
                        pos += 1;
                        break;
                    }
                    _ => return Err(Error::InvalidSnapshot),
                }
            } else {
                let start = pos;
                while pos < bytes.len() {
                    match bytes[pos] {
                        b',' | b'\r' | b'\n' => break,
                        b'"' => return Err(Error::InvalidSnapshot),
                        _ => pos += 1,
                    }
                }
                row.push(Cell::Borrowed(&text[start..pos]));
                if pos == bytes.len() {
                    break;
                }
                match bytes[pos] {
                    b',' => pos += 1,
                    b'\r' => {
                        pos += 1;
                        if pos < bytes.len() && bytes[pos] == b'\n' {
                            pos += 1;
                        }
                        break;
                    }
                    b'\n' => {
                        pos += 1;
                        break;
                    }
                    _ => return Err(Error::InvalidSnapshot),
                }
            }
        }
        rows.push(row);
    }

    Ok(rows)
}

fn detect_format(headers: &[Cell<'_>]) -> Result<Columns> {
    let norm: Vec<String> = headers
        .iter()
        .map(|h| h.as_str().trim().to_ascii_lowercase())
        .collect();
    if norm.is_empty() || norm.iter().all(|h| h.is_empty()) {
        return Err(Error::InvalidSnapshot);
    }
    let find = |names: &[&str]| norm.iter().position(|h| names.contains(&h.as_str()));

    // 1. Bitwarden
    if let (Some(username), Some(password), Some(url)) = (
        find(&["login_username"]),
        find(&["login_password"]),
        find(&["login_uri"]),
    ) {
        let title = find(&["name"]).ok_or(Error::InvalidSnapshot)?;
        return Ok(Columns {
            format: "Bitwarden",
            entry_type: find(&["type"]),
            title,
            username,
            password,
            url: Some(url),
            notes: find(&["notes"]),
            group: find(&["folder"]),
            totp: find(&["login_totp"]),
            totp_raw_base32: true,
            tags: None,
        });
    }

    // 2. KeePass (1.x / 2.x / KeePassXC)
    // Prefer KeePass before 1Password and Chrome/Edge when KeePass markers
    // (`group`, `account`, `login name`, `user name`, `web site`, `comments`,
    // or `totp` without 1Password-specific columns) are present so KeePass 2.x
    // exports with `Title,Username,Password,URL,Notes,TOTP` keep their group
    // and TOTP fields and Chrome/Edge cannot hijack mixed headers.
    let has_keepass_marker = find(&[
        "account",
        "login name",
        "user name",
        "web site",
        "comments",
        "group",
    ])
    .is_some()
        || (find(&["totp"]).is_some() && find(&["website", "otpauth", "tags"]).is_none());
    if has_keepass_marker
        && let (Some(title), Some(username), Some(password)) = (
            find(&["account", "title"]),
            find(&["login name", "user name", "username"]),
            find(&["password"]),
        )
    {
        return Ok(Columns {
            format: "KeePass",
            entry_type: None,
            title,
            username,
            password,
            url: find(&["web site", "url"]),
            notes: find(&["comments", "notes"]),
            group: find(&["group"]),
            totp: find(&["totp", "otpauth"]),
            totp_raw_base32: false,
            tags: None,
        });
    }

    // 3. 1Password
    if let (Some(title), Some(url), Some(username), Some(password)) = (
        find(&["title"]),
        find(&["website", "url"]),
        find(&["username"]),
        find(&["password"]),
    ) {
        return Ok(Columns {
            format: "1Password",
            entry_type: None,
            title,
            username,
            password,
            url: Some(url),
            notes: find(&["notes", "note"]),
            group: None,
            totp: find(&["otpauth", "totp"]),
            totp_raw_base32: false,
            tags: find(&["tags"]),
        });
    }

    // 4. Chrome / Edge
    if let (Some(title), Some(url), Some(username), Some(password)) = (
        find(&["name"]),
        find(&["url"]),
        find(&["username"]),
        find(&["password"]),
    ) {
        return Ok(Columns {
            format: "Chrome/Edge",
            entry_type: None,
            title,
            username,
            password,
            url: Some(url),
            notes: find(&["note", "notes"]),
            group: None,
            totp: None,
            totp_raw_base32: false,
            tags: None,
        });
    }

    Err(Error::InvalidSnapshot)
}

fn take_cell<'a>(row: &mut [Cell<'a>], idx: Option<usize>) -> Cell<'a> {
    match idx.and_then(|i| row.get_mut(i)) {
        Some(slot) => std::mem::replace(slot, Cell::Borrowed("")),
        None => Cell::Borrowed(""),
    }
}

fn trim_cell<'a>(cell: Cell<'a>) -> Cell<'a> {
    match cell {
        Cell::Borrowed(s) => Cell::Borrowed(s.trim()),
        Cell::Owned(mut s) => {
            let trimmed = s.trim();
            if trimmed.len() == s.len() {
                Cell::Owned(s)
            } else {
                let next = Zeroizing::new(trimmed.to_owned());
                s.clear();
                Cell::Owned(next)
            }
        }
    }
}

fn truncate_utf8(s: &str, max: usize) -> &str {
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn bound_cell<'a>(cell: Cell<'a>, max: usize) -> Cell<'a> {
    if cell.as_str().len() <= max {
        return cell;
    }
    match cell {
        Cell::Borrowed(s) => Cell::Borrowed(truncate_utf8(s, max)),
        Cell::Owned(mut s) => {
            let end = truncate_utf8(s.as_str(), max).len();
            s.truncate(end);
            Cell::Owned(s)
        }
    }
}

fn parse_export<'a>(input: &'a str, default_group: &'a str) -> Result<ParsedExport<'a>> {
    let mut rows = parse_rfc4180(input)?;
    if rows.is_empty() {
        return Err(Error::InvalidSnapshot);
    }
    let header = rows.remove(0);
    let cols = detect_format(&header)?;
    let fallback_group = truncate_utf8(default_group.trim(), MAX_GROUP);

    let mut records = Vec::new();
    let mut skipped = 0usize;
    let mut dropped_totp = 0usize;

    for mut row in rows {
        if row.iter().all(|c| c.as_str().trim().is_empty()) {
            skipped += 1;
            continue;
        }
        if let Some(ti) = cols.entry_type {
            let kind = row
                .get(ti)
                .map(|c| c.as_str().trim())
                .unwrap_or("")
                .to_ascii_lowercase();
            if !kind.is_empty() && kind != "login" {
                skipped += 1;
                continue;
            }
        }

        let mut title = trim_cell(take_cell(&mut row, Some(cols.title)));
        let username = bound_cell(take_cell(&mut row, Some(cols.username)), MAX_USERNAME);
        let password = take_cell(&mut row, Some(cols.password));
        let url = bound_cell(trim_cell(take_cell(&mut row, cols.url)), MAX_URL);
        let notes = bound_cell(take_cell(&mut row, cols.notes), MAX_NOTES);
        let raw_group = trim_cell(take_cell(&mut row, cols.group));
        let totp_cell = trim_cell(take_cell(&mut row, cols.totp));
        let tags_cell = take_cell(&mut row, cols.tags);

        if title.as_str().is_empty() && password.as_str().is_empty() {
            skipped += 1;
            continue;
        }
        if password.as_str().len() > MAX_PASSWORD {
            return Err(Error::InvalidSnapshot);
        }
        if title.as_str().is_empty() {
            if !url.as_str().is_empty() {
                title = Cell::Owned(Zeroizing::new(
                    truncate_utf8(url.as_str(), MAX_TITLE).to_owned(),
                ));
            } else {
                title = Cell::Borrowed("(未命名)");
            }
        } else {
            title = bound_cell(title, MAX_TITLE);
        }

        let group = if raw_group.as_str().is_empty() {
            Cell::Borrowed(fallback_group)
        } else {
            bound_cell(raw_group, MAX_GROUP)
        };

        let totp = if totp_cell.as_str().is_empty() {
            None
        } else {
            let parsed_totp = parse_totp(totp_cell.as_str(), cols.totp_raw_base32);
            if parsed_totp.is_none() {
                dropped_totp += 1;
            }
            parsed_totp
        };

        let mut tags = if tags_cell.as_str().trim().is_empty() {
            Vec::new()
        } else {
            tags_cell
                .as_str()
                .split(',')
                .map(str::trim)
                .filter(|t| !t.is_empty())
                .map(|t| truncate_utf8(t, MAX_TAG_LEN).to_owned())
                .collect::<Vec<_>>()
        };
        tags.sort();
        tags.dedup();
        tags.truncate(MAX_TAGS);

        if records.len() >= MAX_IMPORT_ENTRIES {
            return Err(Error::InvalidSnapshot);
        }

        records.push(ParsedRecord {
            title,
            username,
            password,
            url,
            notes,
            group,
            tags,
            totp,
        });
    }

    Ok(ParsedExport {
        format: cols.format,
        skipped,
        dropped_totp,
        records,
    })
}

fn percent_decode(input: &str) -> Option<Zeroizing<String>> {
    let bytes = input.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hi = (bytes[i + 1] as char).to_digit(16)?;
            let lo = (bytes[i + 2] as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(std::mem::take(&mut *out))
        .ok()
        .map(Zeroizing::new)
}

fn decode_base32_seed(raw: &str) -> Option<Secret> {
    let mut clean = Zeroizing::new(String::with_capacity(raw.len()));
    for ch in raw.chars() {
        if !ch.is_ascii_whitespace() {
            clean.push(ch.to_ascii_uppercase());
        }
    }
    if clean.is_empty() {
        return None;
    }
    if let Ok(secret) = credentials::seed(clean.as_str()) {
        return Some(secret);
    }
    let unpadded = clean.trim_end_matches('=');
    if unpadded.len() != clean.len() && !unpadded.is_empty() {
        return credentials::seed(unpadded).ok();
    }
    None
}

fn parse_totp(raw: &str, allow_raw_base32: bool) -> Option<OwnedTotp> {
    let trimmed = raw.trim();
    if trimmed.len() >= 10 && trimmed[..10].eq_ignore_ascii_case("otpauth://") {
        let rest = &trimmed[10..];
        if rest.len() < 5 || !rest[..5].eq_ignore_ascii_case("totp/") {
            return None;
        }
        let after_kind = &rest[5..];
        let after_kind = after_kind.split('#').next().unwrap_or(after_kind);
        let (_, query) = after_kind.split_once('?')?;
        let mut seed: Option<Secret> = None;
        let mut algorithm = 1u8;
        let mut digits = 6u8;
        let mut period = 30u16;

        for pair in query.split('&') {
            if pair.is_empty() {
                continue;
            }
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            if k.eq_ignore_ascii_case("secret") {
                let decoded = percent_decode(v)?;
                seed = Some(decode_base32_seed(decoded.as_str())?);
            } else if k.eq_ignore_ascii_case("algorithm") {
                let decoded = percent_decode(v)?;
                algorithm = if decoded.eq_ignore_ascii_case("SHA1") {
                    1
                } else if decoded.eq_ignore_ascii_case("SHA256") {
                    2
                } else if decoded.eq_ignore_ascii_case("SHA512") {
                    3
                } else {
                    return None;
                };
            } else if k.eq_ignore_ascii_case("digits") {
                let d: u8 = v.parse().ok()?;
                if !matches!(d, 6 | 8) {
                    return None;
                }
                digits = d;
            } else if k.eq_ignore_ascii_case("period") {
                let p: u16 = v.parse().ok()?;
                if !matches!(p, 30 | 60) {
                    return None;
                }
                period = p;
            }
        }

        return Some(OwnedTotp {
            algorithm,
            digits,
            period,
            seed: seed?,
        });
    }

    if allow_raw_base32 {
        let seed = decode_base32_seed(trimmed)?;
        return Some(OwnedTotp {
            algorithm: 1,
            digits: 6,
            period: 30,
            seed,
        });
    }

    None
}

fn apply_records<'a>(
    vault: &mut Vault<'a>,
    records: &'a [ParsedRecord<'a>],
    now: u64,
) -> Result<()> {
    for rec in records {
        vault.add(Snapshot {
            modified: now,
            title: rec.title.as_str(),
            username: rec.username.as_str(),
            password: rec.password.as_str(),
            url: rec.url.as_str(),
            notes: rec.notes.as_str(),
            group: rec.group.as_str(),
            tags: rec.tags.iter().map(String::as_str).collect(),
            totp: rec.totp.as_ref().map(OwnedTotp::as_core),
        })?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;

    struct TestDir(PathBuf);

    impl TestDir {
        fn new() -> Self {
            let mut r = [0u8; 8];
            getrandom::fill(&mut r).unwrap();
            let id = u64::from_be_bytes(r);
            let dir = std::env::current_exe()
                .unwrap()
                .parent()
                .unwrap()
                .join(format!("uv-csv-test-{id:016x}"));
            fs::create_dir(&dir).unwrap();
            Self(dir)
        }
        fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
            let path = self.0.join(name);
            fs::write(&path, bytes).unwrap();
            path
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            if self
                .0
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.starts_with("uv-csv-test-"))
            {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
    }

    fn base32_encode(data: &[u8]) -> String {
        const ALPHA: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let mut out = String::new();
        let mut buf = 0u32;
        let mut bits = 0u8;
        for &b in data {
            buf = (buf << 8) | b as u32;
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(ALPHA[((buf >> bits) & 0x1f) as usize] as char);
            }
        }
        if bits > 0 {
            out.push(ALPHA[((buf << (5 - bits)) & 0x1f) as usize] as char);
        }
        out
    }

    fn sample_seed_b32() -> (Vec<u8>, String) {
        let raw: Vec<u8> = (0..20u8).map(|i| b'a' + (i % 26)).collect();
        let b32 = base32_encode(&raw);
        (raw, b32)
    }

    #[test]
    fn chrome_edge_format_and_quoted_fields() {
        let csv = concat!(
            "\u{feff}name,url,username,password,note\r\n",
            "\"Acme, \"\"Cloud\"\"\",https://example.test,alice,\"demo-val-1\",\"line1\r\nline2\"\r\n",
            ",,,,\r\n",
            ",https://empty.test,bob,,\r\n",
            "NoTrailing,https://final.test,carol,demo-val-2,plain"
        );
        let parsed = parse_export(csv, "Imported").unwrap();
        assert_eq!(parsed.format, "Chrome/Edge");
        assert_eq!(parsed.records.len(), 2);
        assert_eq!(parsed.skipped, 2);

        let r0 = &parsed.records[0];
        assert_eq!(r0.title.as_str(), "Acme, \"Cloud\"");
        assert_eq!(r0.url.as_str(), "https://example.test");
        assert_eq!(r0.username.as_str(), "alice");
        assert_eq!(r0.password.as_str(), "demo-val-1");
        assert_eq!(r0.notes.as_str(), "line1\r\nline2");
        assert_eq!(r0.group.as_str(), "Imported");

        let r1 = &parsed.records[1];
        assert_eq!(r1.title.as_str(), "NoTrailing");
        assert_eq!(r1.password.as_str(), "demo-val-2");
    }

    #[test]
    fn bitwarden_filters_type_and_parses_totp() {
        let (seed_bytes, seed_b32) = sample_seed_b32();
        let uri = format!(
            "otpauth://totp/Example:alice?secret={seed_b32}&algorithm=SHA256&digits=8&period=60"
        );
        let csv = format!(
            "folder,favorite,type,name,notes,fields,reprompt,login_uri,login_username,login_password,login_totp\n\
             Work,0,login,Portal,hello,,0,https://portal.test,alice,demo-a,{uri}\n\
             Personal,0,note,SecureNote,ignored,,0,,,,\n\
             ,0,,RawSeed,,,0,https://raw.test,bob,demo-b,{seed_b32}\n\
             ,0,login,BadTotp,,,0,https://bad.test,carol,demo-c,not-valid-base32!\n"
        );
        let parsed = parse_export(&csv, "Fallback").unwrap();
        assert_eq!(parsed.format, "Bitwarden");
        assert_eq!(parsed.records.len(), 3);
        assert_eq!(parsed.skipped, 1);

        assert_eq!(parsed.records[0].group.as_str(), "Work");
        let t0 = parsed.records[0].totp.as_ref().unwrap();
        assert_eq!(t0.algorithm, 2);
        assert_eq!(t0.digits, 8);
        assert_eq!(t0.period, 60);
        assert_eq!(&*t0.seed, seed_bytes.as_slice());

        assert_eq!(parsed.records[1].group.as_str(), "Fallback");
        let t1 = parsed.records[1].totp.as_ref().unwrap();
        assert_eq!(t1.algorithm, 1);
        assert_eq!(t1.digits, 6);
        assert_eq!(t1.period, 30);
        assert_eq!(&*t1.seed, seed_bytes.as_slice());

        // Bad TOTP does not drop the login entry, but is counted in dropped_totp.
        assert_eq!(parsed.dropped_totp, 1);
        assert_eq!(parsed.preview().dropped_totp, 1);
        assert_eq!(parsed.records[2].title.as_str(), "BadTotp");
        assert!(parsed.records[2].totp.is_none());
    }

    #[test]
    fn keepass2_with_username_and_totp_preserves_group_and_counts_dropped_totp() {
        let (seed_bytes, seed_b32) = sample_seed_b32();
        let uri =
            format!("otpauth://totp/KP:alice?secret={seed_b32}&algorithm=SHA1&digits=6&period=30");
        let csv = format!(
            "Group,Title,Username,Password,URL,Notes,TOTP\n\
             Root/Ops,Bastion,alice,demo-kp-a,https://ops.test,note-a,{uri}\n\
             Root/Ops,NoTotp,bob,demo-kp-b,https://b.test,note-b,\n\
             Root/Ops,BadTotp,carol,demo-kp-c,https://c.test,note-c,not-an-otpauth-uri\n"
        );
        let parsed = parse_export(&csv, "Fallback").unwrap();
        assert_eq!(parsed.format, "KeePass");
        assert_eq!(parsed.records.len(), 3);
        assert_eq!(parsed.dropped_totp, 1);
        assert_eq!(parsed.preview().dropped_totp, 1);
        assert_eq!(parsed.records[0].group.as_str(), "Root/Ops");
        assert_eq!(parsed.records[0].username.as_str(), "alice");
        assert_eq!(
            &*parsed.records[0].totp.as_ref().unwrap().seed,
            seed_bytes.as_slice()
        );
        assert!(parsed.records[1].totp.is_none());
        assert!(parsed.records[2].totp.is_none());
    }

    #[test]
    fn format_priority_prevents_hijack() {
        // Mixed header with both `name` and KeePass columns must not be hijacked by Chrome/Edge.
        let mixed = "Group,Name,Title,Username,Password,URL,Notes,TOTP\n\
                     Root/Sec,alias,RealTitle,u1,p1,https://m.test,n1,\n";
        let parsed = parse_export(mixed, "Fallback").unwrap();
        assert_eq!(parsed.format, "KeePass");
        assert_eq!(parsed.records[0].group.as_str(), "Root/Sec");
        assert_eq!(parsed.records[0].title.as_str(), "RealTitle");

        // KeePass 2.x without Group but with TOTP must still resolve to KeePass.
        let kp_no_group = "Title,Username,Password,URL,Notes,TOTP\n\
                           Item,u2,p2,https://kp.test,n2,\n";
        assert_eq!(
            parse_export(kp_no_group, "Fallback").unwrap().format,
            "KeePass"
        );

        // 1Password export must stay 1Password.
        let op = "Title,Website,Username,Password,OTPAuth,Notes,Tags\n\
                  App,https://op.test,u3,p3,,n3,work\n";
        assert_eq!(parse_export(op, "Fallback").unwrap().format, "1Password");
    }

    #[test]
    fn keepass_variants_map_correctly() {
        let csv1 = "Account,Login Name,Password,Web Site,Comments\n\
                    Forum,user1,demo-kp1,https://forum.test,memo1\n";
        let p1 = parse_export(csv1, "DefaultKP").unwrap();
        assert_eq!(p1.format, "KeePass");
        assert_eq!(p1.records.len(), 1);
        assert_eq!(p1.records[0].title.as_str(), "Forum");
        assert_eq!(p1.records[0].username.as_str(), "user1");
        assert_eq!(p1.records[0].password.as_str(), "demo-kp1");
        assert_eq!(p1.records[0].url.as_str(), "https://forum.test");
        assert_eq!(p1.records[0].notes.as_str(), "memo1");
        assert_eq!(p1.records[0].group.as_str(), "DefaultKP");

        let csv2 = "Group,Title,User Name,Password,URL,Notes\n\
                    Root/Mail,Mailbox,user2,demo-kp2,https://mail.test,memo2\n";
        let p2 = parse_export(csv2, "DefaultKP").unwrap();
        assert_eq!(p2.format, "KeePass");
        assert_eq!(p2.records[0].group.as_str(), "Root/Mail");
        assert_eq!(p2.records[0].title.as_str(), "Mailbox");
    }

    #[test]
    fn onepassword_maps_otpauth_and_tags_roundtrip_vault() {
        let (seed_bytes, seed_b32) = sample_seed_b32();
        let uri =
            format!("otpauth://totp/App:dev?secret={seed_b32}&algorithm=SHA512&digits=6&period=30");
        let csv = format!(
            "Title,Website,Username,Password,OTPAuth,Notes,Tags\n\
             DevApp,https://dev.test,devuser,demo-1p,{uri},\"note,1\",\"zeta, alpha, alpha, \"\n"
        );
        let parsed = parse_export(&csv, "Imported1P").unwrap();
        assert_eq!(parsed.format, "1Password");
        assert_eq!(parsed.records.len(), 1);

        let mut vault = Vault {
            id: [7u8; 16],
            generation: 1,
            entries: Vec::new(),
        };
        apply_records(&mut vault, &parsed.records, 1_700_000_000).unwrap();
        let encoded = vault.encode().unwrap();
        let decoded = Vault::parse(&encoded).unwrap();
        assert_eq!(decoded.entries.len(), 1);
        let cur = &decoded.entries[0].current;
        assert_eq!(cur.title, "DevApp");
        assert_eq!(cur.username, "devuser");
        assert_eq!(cur.password, "demo-1p");
        assert_eq!(cur.url, "https://dev.test");
        assert_eq!(cur.notes, "note,1");
        assert_eq!(cur.group, "Imported1P");
        assert_eq!(cur.tags, vec!["alpha", "zeta"]);
        let totp = cur.totp.unwrap();
        assert_eq!(totp.algorithm, 3);
        assert_eq!(totp.digits, 6);
        assert_eq!(totp.period, 30);
        assert_eq!(totp.seed, seed_bytes.as_slice());
    }

    #[test]
    fn preview_and_rejections() {
        let dir = TestDir::new();
        let valid = dir.write(
            "valid.csv",
            b"name,url,username,password,note\nSiteA,https://a.test,u1,p1,n1\n",
        );
        let preview = preview_csv(&valid).unwrap();
        assert_eq!(preview.format, "Chrome/Edge");
        assert_eq!(preview.total, 1);
        assert_eq!(preview.skipped, 0);
        assert_eq!(preview.dropped_totp, 0);
        assert_eq!(preview.titles, vec!["SiteA"]);

        // NUL byte rejected (avoid Windows reserved filename `nul.*`)
        let nul = dir.write(
            "has_zero_byte.csv",
            b"name,url,username,password,note\nA\0B,u,n,p,x\n",
        );
        assert!(matches!(preview_csv(&nul), Err(Error::InvalidSnapshot)));

        // Empty header / whitespace file rejected
        let empty_hdr = dir.write("empty.csv", "\u{feff}\r\n\r\n".as_bytes());
        assert!(matches!(
            preview_csv(&empty_hdr),
            Err(Error::InvalidSnapshot)
        ));

        // Unknown header rejected
        let unknown = dir.write("unknown.csv", b"col1,col2,col3\n1,2,3\n");
        assert!(matches!(preview_csv(&unknown), Err(Error::InvalidSnapshot)));

        // Oversized file (> 4 MiB) rejected
        let big = dir.write("big.csv", &vec![b'a'; (MAX_CSV_BYTES as usize) + 1]);
        assert!(matches!(preview_csv(&big), Err(Error::InvalidSnapshot)));

        // Unclosed quote rejected
        assert!(matches!(
            parse_export("name,url,username,password,note\n\"unclosed,u,n,p,x", "g"),
            Err(Error::InvalidSnapshot)
        ));

        // Entry count > MAX_IMPORT_ENTRIES rejected
        let mut many = String::from("name,url,username,password,note\n");
        for i in 0..=MAX_IMPORT_ENTRIES {
            many.push_str(&format!("S{i},https://x.test,u,p,\n"));
        }
        assert!(matches!(
            parse_export(&many, "g"),
            Err(Error::InvalidSnapshot)
        ));
    }
}
