mod agent;
mod binding;
mod command;
mod daemon;
mod device;
mod hardware;
mod harness;
mod ipc;
mod manifest;
mod protection;
mod quick;
mod session;
#[cfg(test)]
mod tests;
mod tray;

const ERR: &str = "操作被拒绝，授权失效或数据无效";
type Result<T> = std::result::Result<T, &'static str>;
fn ensure(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(ERR) }
}
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}

use command::Request;
use device::Media;
use std::{
    process::ExitCode,
    thread,
    time::{Duration, Instant},
};

fn status() -> Result<()> {
    if !binding::exists()? {
        println!("未绑定 | 在位未知 | 未授权");
        return Ok(());
    }
    if let Ok([2, flags, why]) = ipc::client(true, b"status") {
        println!(
            "已绑定 | {} | {} | {}",
            if flags & 1 != 0 {
                "在位"
            } else {
                "不在位"
            },
            if flags & 2 != 0 {
                "已授权"
            } else {
                "已锁定"
            },
            session::label(why)
        );
    } else {
        let c = binding::Catalog::load()?;
        c.warn();
        let here = c
            .entries
            .iter()
            .any(|b| device::Usb.find(&b.id, None, None).is_ok());
        println!(
            "已绑定 | {} | 授权未知 | 守护进程未运行或不可达",
            if here { "在位" } else { "不在位" }
        );
    }
    Ok(())
}

fn unbind() -> Result<()> {
    if binding::exists()? {
        let _ = ipc::client(true, b"stop");
        let until = Instant::now() + Duration::from_secs(8);
        loop {
            match binding::remove() {
                Ok(()) => break,
                Err(_) if Instant::now() < until => thread::sleep(Duration::from_millis(50)),
                Err(e) => return Err(e),
            }
        }
    }
    println!("绑定记录已清除");
    Ok(())
}

fn execute() -> Result<()> {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|s| s.into_string().map_err(|_| ERR))
        .collect::<Result<_>>()?;
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    match words.as_slice() {
        [] | ["--help"] | ["help"] | ["-h"] => println!("{}", command::USAGE),
        ["devices"] => binding::Catalog::load()?.list(),
        ["revoke-device", id] => {
            let id = command::number(id)?;
            ensure(
                binding::Catalog::load()?
                    .entries
                    .iter()
                    .any(|b| b.number() == id),
            )?;
            let _ = ipc::client(true, b"stop");
            let until = Instant::now() + Duration::from_secs(8);
            let _lease = loop {
                match binding::lease() {
                    Ok(lock) => break lock,
                    Err(_) if Instant::now() < until => thread::sleep(Duration::from_millis(50)),
                    Err(e) => return Err(e),
                }
            };
            binding::Catalog::load()?.revoke(id)?;
            println!("已吊销该设备的本机授权。请重新启动守护进程。");
        }
        ["bind" | "add-device", ..] => {
            let (pair, mode) = command::pair(&args[1..])?;
            binding::bind(pair, mode, words[0] == "add-device")?;
            println!("已绑定。启动 daemon 后重新插盘，或执行 unlock。");
        }
        ["unbind"] => return unbind(),
        ["daemon", rest @ ..] => {
            let mut chord = "Ctrl+Alt+V";
            let mut hotkey_set = false;
            let mut presence_consent = false;
            let mut i = 0;
            while i < rest.len() {
                match rest[i] {
                    "--hotkey" if !hotkey_set && i + 1 < rest.len() => {
                        chord = rest[i + 1];
                        hotkey_set = true;
                        i += 2;
                    }
                    "--presence-consent" if !presence_consent => {
                        presence_consent = true;
                        i += 1;
                    }
                    _ => return Err(command::USAGE),
                }
            }
            return daemon::start(tray::Hotkey::parse(chord)?, presence_consent);
        }
        ["harness-status"] => return harness::cli_status(),
        ["harness-proxy"] => return harness::cli_proxy(),
        ["ingest", rest @ ..] => return harness::cli_ingest(rest),
        ["status"] => return status(),
        _ => {
            let req = Request::parse(&words)?;
            let response = match ipc::exchange(req.control(), &command::frame(&words)?)? {
                ipc::Response::Status(r) => r,
                ipc::Response::Exit(n) if req.wait() => std::process::exit(n as i32),
                _ => return Err(ERR),
            };
            match response {
                ipc::OK => println!(
                    "{}",
                    match req {
                        Request::Run { .. } | Request::Plan { .. } if !req.wait() => "子进程已启动",
                        Request::Clip(..) => "已复制，将在 15 秒后尝试清除",
                        Request::Extract(..) => "已验证并解包到程序旁的 out 目录",
                        Request::Lock => "已锁定",
                        Request::Unlock(_) => "已授权",
                        Request::Stop => "已撤销并请求停止",
                        _ => return Err(ERR),
                    }
                ),
                [5, 0, 0] => return Err(binding::ROLLBACK),
                [6, 0, 0] => return Err(binding::AMBIGUOUS),
                [3, 0, 0] => return Err("回滚失败，请检查输出目录"),
                _ => return Err(ERR),
            }
        }
    }
    Ok(())
}

fn main() -> ExitCode {
    usbvault_platform::security::harden();
    match execute() {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("{msg}");
            ExitCode::FAILURE
        }
    }
}
