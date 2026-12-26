use crate::Result;
use std::{
    io::{self, Read, Write},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{signal::windows, time::sleep};
use usbvault_core::crypto::Secret;
use windows_sys::Win32::{
    Foundation::{HANDLE, INVALID_HANDLE_VALUE},
    System::{Console::*, RemoteDesktop::*},
};
use zeroize::Zeroizing;

// Winsock returns WSAEPROVIDERFAILEDINIT with an empty Windows environment.
pub fn system_root() -> Result<std::ffi::OsString> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    let mut buffer = [0u16; 261];
    // SAFETY: the supplied size is the number of available UTF-16 code units.
    let len =
        unsafe { GetSystemWindowsDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    if len == 0 || len >= buffer.len() {
        return Err("Windows 系统路径不可用");
    }
    Ok(std::ffi::OsString::from_wide(&buffer[..len]))
}

struct ConsoleMode(HANDLE, u32);
impl Drop for ConsoleMode {
    fn drop(&mut self) {
        // SAFETY: this is a borrowed standard handle with its original mode.
        unsafe {
            SetConsoleMode(self.0, self.1);
        }
    }
}

pub fn prompt() -> Result<Secret> {
    let mut original = 0;
    // SAFETY: GetConsoleMode writes one DWORD. Redirected stdin is rejected.
    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    if handle.is_null()
        || handle == INVALID_HANDLE_VALUE
        || unsafe { GetConsoleMode(handle, &mut original) } == 0
    {
        return Err("解锁需要交互式 Windows 控制台");
    }
    let mode = (original | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT) & !ENABLE_ECHO_INPUT;
    // SAFETY: handle was validated by GetConsoleMode.
    if unsafe { SetConsoleMode(handle, mode) } == 0 {
        return Err("无法关闭终端回显");
    }
    let restore = ConsoleMode(handle, original);
    let mut line = Zeroizing::new([0u16; 1026]);
    let mut used = 0;
    eprint!("请输入主密码（无回显）> ");
    io::stderr().flush().map_err(|_| "终端不可用")?;
    // SAFETY: buffer length is in UTF-16 code units. No pointer escapes the call.
    let ok = unsafe {
        ReadConsoleW(
            handle,
            line.as_mut_ptr().cast(),
            line.len() as u32,
            &mut used,
            std::ptr::null(),
        )
    };
    drop(restore);
    eprintln!();
    if ok == 0 || used == 0 {
        return Err("已取消解锁");
    }
    let data = &line[..used as usize];
    let text = data
        .strip_suffix(&[13, 10])
        .or_else(|| data.strip_suffix(&[13]))
        .or_else(|| data.strip_suffix(&[10]))
        .ok_or("输入过长")?;
    let mut out = Zeroizing::new(Vec::with_capacity(1024));
    let mut buf = Zeroizing::new([0u8; 4]);
    for item in char::decode_utf16(text.iter().copied()) {
        let bytes = item
            .map_err(|_| "输入编码无效")?
            .encode_utf8(&mut *buf)
            .as_bytes();
        if out.len() + bytes.len() > 1024 {
            return Err("输入过长");
        }
        out.extend_from_slice(bytes);
    }
    Ok(out)
}

pub(crate) fn read_stdin_line(reader: &mut impl Read) -> Result<Secret> {
    let mut buf = Zeroizing::new(Vec::with_capacity(1026));
    let mut byte = Zeroizing::new([0u8; 1]);
    loop {
        match reader.read(&mut *byte) {
            Ok(0) => break,
            Ok(_) => {
                if buf.len() >= 1026 {
                    return Err("输入过长");
                }
                let b = byte[0];
                buf.push(b);
                if b == b'\n' {
                    break;
                }
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(_) => return Err("读取主密码失败"),
        }
    }
    let len = buf.len();
    if buf.ends_with(b"\r\n") {
        buf.truncate(len - 2);
    } else if buf.ends_with(b"\r") || buf.ends_with(b"\n") {
        buf.truncate(len - 1);
    }
    if buf.is_empty() {
        return Err("已取消解锁");
    }
    if buf.len() > 1024 {
        return Err("输入过长");
    }
    if std::str::from_utf8(&buf).is_err() {
        return Err("输入编码无效");
    }
    Ok(buf)
}

pub fn prompt_stdin() -> Result<Secret> {
    let mut stdin = io::stdin().lock();
    read_stdin_line(&mut stdin)
}

pub fn stdin_eof() -> impl Future<Output = ()> {
    let closed = Arc::new(AtomicBool::new(false));
    let flag = Arc::clone(&closed);
    if std::thread::Builder::new()
        .name("uvpx-stdin".into())
        .spawn(move || {
            let mut stdin = io::stdin().lock();
            let mut buf = Zeroizing::new([0u8; 64]);
            loop {
                match stdin.read(&mut *buf) {
                    Ok(0) => break,
                    Ok(_) => continue,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(_) => break,
                }
            }
            flag.store(true, Ordering::Release);
        })
        .is_err()
    {
        closed.store(true, Ordering::Release);
    }
    async move {
        while !closed.load(Ordering::Acquire) {
            sleep(Duration::from_millis(50)).await;
        }
    }
}

fn unlocked() -> bool {
    let mut info = std::ptr::null_mut();
    let mut len = 0;
    // SAFETY: WTS returns a system-allocated buffer for the current session only.
    let ok = unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            WTS_CURRENT_SESSION,
            WTSSessionInfoEx,
            &mut info,
            &mut len,
        )
    };
    if ok == 0 || info.is_null() {
        return false;
    }
    // SAFETY: check length and the union discriminator before accessing Level1.
    unsafe {
        let active = len as usize >= std::mem::size_of::<WTSINFOEXW>() && {
            let record = &*info.cast::<WTSINFOEXW>();
            record.Level == 1
                && record.Data.WTSInfoExLevel1.SessionState == WTSActive
                && record.Data.WTSInfoExLevel1.SessionFlags == WTS_SESSIONSTATE_UNLOCK as i32
        };
        WTSFreeMemory(info.cast());
        active
    }
}

struct WatcherStop(Arc<AtomicBool>);
impl Drop for WatcherStop {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

pub fn guard(files: Vec<PathBuf>) -> Result<impl Future<Output = ()>> {
    guard_while(files, unlocked)
}

pub(crate) fn guard_while(
    files: Vec<PathBuf>,
    active: impl Fn() -> bool + Send + 'static,
) -> Result<impl Future<Output = ()>> {
    let mut interrupt = windows::ctrl_c().map_err(|_| "无法注册中断处理")?;
    let mut stop = windows::ctrl_break().map_err(|_| "无法注册中断处理")?;
    // Move potentially blocking removable-media I/O off the single-threaded Tokio reactor.
    let revoked = Arc::new(AtomicBool::new(false));
    let shutdown = Arc::new(AtomicBool::new(false));
    let watcher_revoked = Arc::clone(&revoked);
    let watcher_shutdown = Arc::clone(&shutdown);
    std::thread::Builder::new()
        .name("uvpx-watch".into())
        .spawn(move || {
            while !watcher_shutdown.load(Ordering::Acquire) {
                if !active() || files.iter().any(|p| !p.is_file()) {
                    watcher_revoked.store(true, Ordering::Release);
                    return;
                }
                std::thread::sleep(Duration::from_millis(150));
            }
        })
        .map_err(|_| "无法启动设备监控线程")?;
    let _stop_guard = WatcherStop(shutdown);
    Ok(async move {
        let _keep = _stop_guard;
        loop {
            if revoked.load(Ordering::Acquire) {
                return;
            }
            tokio::select! {
                _ = interrupt.recv() => return,
                _ = stop.recv() => return,
                _ = sleep(Duration::from_millis(50)) => (),
            }
        }
    })
}
