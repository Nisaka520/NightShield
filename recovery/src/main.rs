mod terminal;
use std::{env, path::PathBuf, process::ExitCode};
use terminal::Console;
use usbvault_recover::{Error, Source};

fn run() -> Result<(), Error> {
    let mut args = env::args_os().skip(1);
    let cmd = args
        .next()
        .and_then(|s| s.into_string().ok())
        .ok_or(Error::Usage)?;
    if cmd == "--help" {
        println!("{}", Error::Usage);
        return Ok(());
    }
    if !matches!(cmd.as_str(), "view" | "verify" | "extract") {
        return Err(Error::Usage);
    }
    let path = PathBuf::from(args.next().ok_or(Error::Usage)?);
    let name = if cmd == "extract" {
        Some(
            args.next()
                .and_then(|s| s.into_string().ok())
                .filter(|s| !s.starts_with("--"))
                .ok_or(Error::Usage)?,
        )
    } else {
        None
    };
    let key = match args.next() {
        None => None,
        Some(s) if s == "--keyfile" => Some(PathBuf::from(args.next().ok_or(Error::Usage)?)),
        _ => return Err(Error::Usage),
    };
    if args.next().is_some() {
        return Err(Error::Usage);
    }
    let source = Source::open(&path)?;
    if (cmd == "view" && !source.is_vault()) || (cmd == "extract" && source.is_vault()) {
        return Err(Error::Usage);
    }
    if source.needs_keyfile() != key.is_some() {
        return Err(Error::Auth);
    }
    let mut term = Console::new(source.monitor()?)?;
    let pwd = term.password()?;
    let opened = source.unlock(pwd, key.as_deref())?;
    term.check()?;
    match name {
        Some(dir) => {
            let result = opened.extract(&dir, &mut |p| term.progress(p));
            if matches!(result, Err(Error::Cleanup)) {
                eprintln!("未完成的目标 out/{}", dir.escape_debug());
            }
            result
        }
        None if cmd == "view" => opened.vault(|v| term.view(v)),
        None => opened.verify(&mut |p| term.progress(p)),
    }?;
    drop(term);
    println!("已完成，容器通过完整验证。");
    Ok(())
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{e}");
            ExitCode::FAILURE
        }
    }
}
