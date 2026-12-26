//! 仅接收合成数据。二进制管道的首字节为 0 或 1，随后是可选的 32 字节测试因子和完整包。
//! 固定使用公开演示口令。拒绝交互输入，拒绝把明文重定向到文件。
#![forbid(unsafe_code)]

use std::io::{self, IsTerminal, Read, Write};
use std::process::ExitCode;
use zeroize::Zeroizing;
use {blake2 as _, hmac as _, poly1305 as _};

mod decode;
#[path = "../src/private_params.rs"]
pub mod private_params;

fn run(show: bool) -> Option<()> {
    if io::stdin().is_terminal() || (show && !io::stdout().is_terminal()) {
        return None;
    }
    let mut input = io::stdin().lock();
    let mut mode = [0];
    input.read_exact(&mut mode).ok()?;
    let mut factor = Zeroizing::new([0u8; 32]);
    let keyfile = match mode[0] {
        0 => None,
        1 => {
            input.read_exact(&mut *factor).ok()?;
            Some(&*factor)
        }
        _ => return None,
    };
    let mut packet = Vec::with_capacity(decode::LIMIT + 1);
    input
        .take(decode::LIMIT as u64 + 1)
        .read_to_end(&mut packet)
        .ok()?;
    let plain = decode::recover(&packet, b"test-only-password", keyfile)?;
    let mut out = io::stdout().lock();
    writeln!(out, "USBLAB02 | recovered {} bytes | PASS", plain.len()).ok()?;
    if show {
        for byte in plain.iter() {
            write!(out, "{byte:02x}").ok()?;
        }
        writeln!(out).ok()?;
    }
    Some(())
}

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    let show = match (args.next(), args.next()) {
        (None, None) => false,
        (Some(s), None) if s == "--profile" => {
            private_params::print_profile();
            return ExitCode::SUCCESS;
        }
        (Some(s), None) if s == "--show-hex" => true,
        _ => return ExitCode::from(2),
    };
    if run(show).is_some() {
        ExitCode::SUCCESS
    } else {
        eprintln!("lab-read | synthetic binary pipe required, or authentication failed");
        ExitCode::FAILURE
    }
}
