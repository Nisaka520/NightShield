mod card;
mod codec;
mod shamir;

use codec::Packet;
use std::{
    fs::{self, OpenOptions},
    io::{self, IsTerminal, Read, Write},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

type Fail = &'static str;
type Raw = Zeroizing<[u8; 32]>;
const USAGE: &str = "uv-paper issue FILE | split FILE M N | fingerprint FILE | restore NEWFILE | print-card NEW.svg";
const IO_ERROR: Fail = "Offline file error (check destination for partial output)";

fn path(name: &str) -> Result<PathBuf, Fail> {
    let stem = name.split('.').next().unwrap().to_ascii_uppercase();
    if name.is_empty()
        || name.len() > 80
        || name.starts_with('.')
        || name.ends_with('.')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        || matches!(stem.as_str(), "CON" | "AUX" | "PRN" | "NUL")
        || (stem.len() == 4
            && (stem.starts_with("COM") || stem.starts_with("LPT"))
            && stem.as_bytes()[3].is_ascii_digit())
    {
        return Err("Use a plain local filename");
    }
    let exe = std::env::current_exe().map_err(|_| IO_ERROR)?;
    let dir = exe
        .parent()
        .ok_or(IO_ERROR)?
        .canonicalize()
        .map_err(|_| IO_ERROR)?;
    #[cfg(windows)]
    if !matches!(
        dir.components().next(),
        Some(std::path::Component::Prefix(s)) if matches!(
            s.kind(), std::path::Prefix::Disk(_) | std::path::Prefix::VerbatimDisk(_)
        )
    ) {
        return Err("Use a local offline drive");
    }
    if dir.components().any(|c| {
        let part = c.as_os_str().to_string_lossy();
        [
            "data",
            "backups",
            "objects",
            "parity",
            "sets",
            "archives",
            "encrypted",
        ]
        .iter()
        .any(|s| s.eq_ignore_ascii_case(&part))
    }) {
        return Err("Use a separate offline volume");
    }
    Ok(dir.join(name))
}

fn read_raw(p: &Path) -> Result<Raw, Fail> {
    let m = fs::symlink_metadata(p).map_err(|_| IO_ERROR)?;
    if !m.is_file() || m.len() != 32 {
        return Err("Need exactly 32 raw bytes");
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if m.file_attributes() & 0x400 != 0 {
            return Err(IO_ERROR);
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if m.nlink() != 1 {
            return Err(IO_ERROR);
        }
    }
    let mut input = OpenOptions::new();
    input.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        input.share_mode(0).custom_flags(0x00200000);
    }
    let mut f = input.open(p).map_err(|_| IO_ERROR)?;
    let mut bytes = Zeroizing::new([0u8; 32]);
    let mut extra = Zeroizing::new([0; 1]);
    f.read_exact(&mut *bytes).map_err(|_| IO_ERROR)?;
    if f.read(&mut *extra).map_err(|_| IO_ERROR)? != 0 {
        return Err(IO_ERROR);
    }
    Ok(bytes)
}

fn write_new(p: &Path, bytes: &[u8]) -> Result<(), Fail> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.share_mode(0);
    }
    let mut f = opts.open(p).map_err(|_| IO_ERROR)?;
    f.write_all(bytes)
        .and_then(|_| f.sync_all())
        .map_err(|_| IO_ERROR)
}

fn hidden(prompt: &str) -> Result<Zeroizing<String>, Fail> {
    rpassword::prompt_password(prompt)
        .map(Zeroizing::new)
        .map_err(|_| "Terminal unavailable")
}

fn scan() -> Result<Packet, Fail> {
    let line = hidden("Words or offline scanner text, one line: ")?;
    codec::decode(&line)
}

fn restore() -> Result<Raw, Fail> {
    let trusted = hidden("Independent 12 hex digits: ")?;
    if trusted.len() != 12 || !trusted.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("Invalid fingerprint");
    }
    let raw = match scan()? {
        Packet::Whole(raw) => raw,
        Packet::Part(first) => {
            let m = usize::from(first.m);
            let mut parts = Vec::with_capacity(m);
            parts.push(first);
            while parts.len() < m {
                let Packet::Part(next) = scan()? else {
                    return Err("Expected a share");
                };
                parts.push(next);
            }
            shamir::join(&parts)?
        }
    };
    codec::confirm(&raw, &trusted)?;
    Ok(raw)
}

fn run() -> Result<(), Fail> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() < 2 {
        return Err(USAGE);
    }
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() || !io::stderr().is_terminal() {
        return Err("Use an offline interactive console only");
    }
    let p = path(&args[1])?;
    match (args[0].as_str(), args.len()) {
        ("issue", 2) | ("fingerprint", 2) | ("split", 4) => {
            let raw = read_raw(&p)?;
            println!("Record separately: {}", *codec::fingerprint(&raw));
            match args[0].as_str() {
                "issue" => card::screen(&Packet::Whole(raw))?,
                "split" => {
                    let m = args[2].parse().map_err(|_| USAGE)?;
                    let n = args[3].parse().map_err(|_| USAGE)?;
                    let shares = shamir::split(&raw, m, n)?;
                    drop(raw);
                    hidden(
                        "Record fingerprint separately. Press Enter to display one share at a time.",
                    )?;
                    for s in shares {
                        print!("\x1b[2J\x1b[3J\x1b[H");
                        card::screen(&Packet::Part(s))?;
                        hidden("Seal separately. Press Enter to clear.")?;
                        print!("\x1b[2J\x1b[3J\x1b[H");
                    }
                }
                _ => (),
            }
        }
        ("restore", 2) => {
            let raw = restore()?;
            write_new(&p, raw.as_slice())?;
            if *read_raw(&p)? != *raw {
                return Err(IO_ERROR);
            }
            println!("Fingerprint and file verified.");
        }
        ("print-card", 2) if args[1].ends_with(".svg") => {
            let packet = scan()?;
            let svg = card::svg(&packet)?;
            write_new(&p, svg.as_bytes())?;
            println!("Final sensitive card created. Keep offline.");
        }
        _ => return Err(USAGE),
    }
    Ok(())
}

fn main() -> std::process::ExitCode {
    if let Err(e) = run() {
        eprintln!("{e}");
        return std::process::ExitCode::FAILURE;
    }
    std::process::ExitCode::SUCCESS
}

#[cfg(test)]
fn sample() -> Raw {
    let mut raw = Zeroizing::new([0; 32]);
    getrandom::fill(&mut *raw).unwrap();
    raw
}
