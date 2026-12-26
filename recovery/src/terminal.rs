//! Unbuffered console I/O. Never route a secret through stdio, history or a command.
use std::{
    fmt::Write,
    ptr::{null, null_mut},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use usbvault_recover::{
    Error::{self, Cancelled, Terminal},
    Monitor, Progress, Vault,
};
use windows_sys::Win32::{
    Foundation::*,
    System::{Console::*, Power::*, Threading::WaitForSingleObject},
    UI::WindowsAndMessaging::DEVICE_NOTIFY_CALLBACK,
};
use zeroize::{Zeroize, Zeroizing};
type Result<T> = std::result::Result<T, Error>;
static SUSPEND: AtomicBool = AtomicBool::new(false);
unsafe extern "system" fn power(
    _: *const core::ffi::c_void,
    _: u32,
    _: *const core::ffi::c_void,
) -> u32 {
    SUSPEND.store(true, Ordering::Release);
    0
}

pub struct Console {
    input: HANDLE,
    original: HANDLE,
    screen: HANDLE,
    mode: u32,
    notification: HANDLE,
    _callback: Box<DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS>,
    monitor: Monitor,
    progress: Option<(u8, u64)>,
}
impl Drop for Console {
    fn drop(&mut self) {
        let _ = self.clear();
        // SAFETY: inherited handles remain borrowed, the alternate screen and power
        // registration are owned here. No callback uses Console's memory.
        unsafe {
            SetConsoleActiveScreenBuffer(self.original);
            FlushConsoleInputBuffer(self.input);
            SetConsoleMode(self.input, self.mode);
            CloseHandle(self.screen);
            if !self.notification.is_null() {
                PowerUnregisterSuspendResumeNotification(self.notification as isize);
            }
        }
    }
}
impl Console {
    pub fn new(monitor: Monitor) -> Result<Self> {
        // SAFETY: verify both inherited handles are consoles before changing any state.
        // The destructor owns restoration from the first mode change onward.
        unsafe {
            let input = GetStdHandle(STD_INPUT_HANDLE);
            let original = GetStdHandle(STD_OUTPUT_HANDLE);
            let mut mode = 0;
            let mut unused = 0;
            if GetConsoleMode(input, &mut mode) == 0 || GetConsoleMode(original, &mut unused) == 0 {
                return Err(Terminal);
            }
            let screen = CreateConsoleScreenBuffer(
                GENERIC_READ | GENERIC_WRITE,
                0,
                null(),
                CONSOLE_TEXTMODE_BUFFER,
                null(),
            );
            if screen == INVALID_HANDLE_VALUE {
                return Err(Terminal);
            }
            let mut this = Self {
                input,
                original,
                screen,
                mode,
                monitor,
                progress: None,
                notification: null_mut(),
                _callback: Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
                    Callback: Some(power),
                    Context: null_mut(),
                }),
            };
            if PowerRegisterSuspendResumeNotification(
                DEVICE_NOTIFY_CALLBACK,
                (&mut *this._callback as *mut DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS).cast(),
                &mut this.notification,
            ) != 0
                || SetConsoleMode(input, ENABLE_EXTENDED_FLAGS) == 0
                || SetConsoleMode(screen, ENABLE_PROCESSED_OUTPUT | ENABLE_WRAP_AT_EOL_OUTPUT) == 0
                || SetConsoleActiveScreenBuffer(screen) == 0
                || FlushConsoleInputBuffer(input) == 0
            {
                return Err(Terminal);
            }
            this.check()?;
            Ok(this)
        }
    }
    pub fn check(&self) -> Result<()> {
        let mut mode = 0;
        // SAFETY: writable mode, inherited console handle. Check echo on every poll.
        if SUSPEND.load(Ordering::Acquire)
            || unsafe { GetConsoleMode(self.input, &mut mode) } == 0
            || mode & ENABLE_ECHO_INPUT != 0
        {
            return Err(Cancelled);
        }
        self.monitor.check()
    }
    fn clear(&self) -> Result<()> {
        let mut info = CONSOLE_SCREEN_BUFFER_INFO::default();
        // SAFETY: writable outputs, live alternate screen, bounded by its actual size.
        unsafe {
            if GetConsoleScreenBufferInfo(self.screen, &mut info) == 0 {
                return Err(Terminal);
            }
            let n = info.dwSize.X as u32 * info.dwSize.Y as u32;
            let mut written = 0;
            let origin = COORD { X: 0, Y: 0 };
            if FillConsoleOutputCharacterW(self.screen, 32, n, origin, &mut written) == 0
                || written != n
                || SetConsoleCursorPosition(self.screen, origin) == 0
            {
                return Err(Terminal);
            }
        }
        Ok(())
    }
    fn print(&self, text: &str) -> Result<()> {
        let mut wide = Zeroizing::new([0u16; 4096]);
        let mut n = 0;
        for unit in text.encode_utf16() {
            *wide.get_mut(n).ok_or(Terminal)? = unit;
            n += 1
        }
        let mut written = 0;
        // SAFETY: only initialized UTF-16 units passed to synchronous console write.
        if unsafe { WriteConsoleW(self.screen, wide.as_ptr(), n as u32, &mut written, null()) } == 0
            || written != n as u32
        {
            return Err(Terminal);
        }
        Ok(())
    }
    fn poll(&self, ms: u32) -> Result<Option<(u16, u16)>> {
        self.check()?;
        let mut input = INPUT_RECORD::default();
        let mut n = 0;
        // SAFETY: one live INPUT_RECORD. Read the KeyEvent union only for KEY_EVENT.
        unsafe {
            match WaitForSingleObject(self.input, ms) {
                WAIT_TIMEOUT => return Ok(None),
                WAIT_OBJECT_0 => {}
                _ => return Err(Terminal),
            }
            if ReadConsoleInputW(self.input, &mut input, 1, &mut n) == 0 || n != 1 {
                return Err(Terminal);
            }
            if input.EventType as u32 != KEY_EVENT {
                return Ok(None);
            }
            let k = &mut input.Event.KeyEvent;
            let ch = k.uChar.UnicodeChar;
            k.uChar.UnicodeChar.zeroize();
            if k.bKeyDown == 0 || ch == 0 {
                return Ok(None);
            }
            if matches!(ch, 3 | 27) {
                return Err(Cancelled);
            }
            Ok(Some((ch, k.wRepeatCount.max(1))))
        }
    }
    fn wait(&self, seconds: u64) -> Result<Option<(u16, u16)>> {
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(seconds) {
            if let Some(event) = self.poll(100)? {
                return Ok(Some(event));
            }
        }
        Ok(None)
    }
    pub fn password(&self) -> Result<Zeroizing<Vec<u8>>> {
        self.clear()?;
        self.print("主密码（无回显，Esc 取消）\r\n")?;
        let mut input = Zeroizing::new([0u16; 1024]);
        let mut len = 0;
        loop {
            let (mut ch, count) = self.wait(180)?.ok_or(Cancelled)?;
            if ch == 13 {
                break;
            }
            for _ in 0..count {
                match ch {
                    8 if len > 0 => {
                        len -= 1;
                        if (0xdc00..=0xdfff).contains(&input[len]) && len > 0 {
                            len -= 1
                        }
                        input[len..].zeroize()
                    }
                    8 => {}
                    10 | 0 => return Err(Error::Auth),
                    _ => {
                        *input.get_mut(len).ok_or(Error::Auth)? = ch;
                        len += 1;
                    }
                }
            }
            ch.zeroize();
        }
        let mut pwd = Zeroizing::new(Vec::with_capacity(1024));
        let mut scratch = Zeroizing::new([0; 4]);
        for ch in char::decode_utf16(input[..len].iter().copied()) {
            let bytes = ch
                .map_err(|_| Error::Auth)?
                .encode_utf8(&mut scratch[..])
                .as_bytes();
            if pwd.len() + bytes.len() > 1024 {
                return Err(Error::Auth);
            }
            pwd.extend_from_slice(bytes)
        }
        self.clear()?;
        self.print("正在解锁…")?;
        Ok(pwd)
    }
    pub fn progress(&mut self, p: Progress) -> Result<()> {
        self.poll(0)?;
        let pct = p.done * 100 / p.total;
        if self.progress != Some((p.pass, pct)) {
            self.progress = Some((p.pass, pct));
            self.clear()?;
            self.print(&format!(
                "{}  {} / {}  ({}%)   Esc 取消",
                ["", "认证字节", "解密字节", "同步复核项"][p.pass as usize],
                p.done,
                p.total,
                pct
            ))?;
        }
        Ok(())
    }
    pub fn view(&self, v: &Vault<'_>) -> Result<()> {
        let (mut index, mut version, mut page) = (0usize, 0usize, 0usize);
        let mut field = None;
        let mut last_input = Instant::now();
        loop {
            self.clear()?;
            self.print(&format!(
                "代数 {}   共 {} 条    q 退出\r\n",
                v.generation,
                v.len()
            ))?;
            if v.is_empty() {
                self.wait(180)?;
                return Ok(());
            }
            let entry = v.entry(index)?;
            let snapshot = if version == 0 {
                &entry.current
            } else {
                &entry.history[version - 1]
            };
            self.print(&format!(
                "第 {} 条  版本 {}（0 当前，历史 1 到 {}）\r\n",
                index + 1,
                version,
                entry.history.len()
            ))?;
            self.print("n/p 下条/上条   j/k 更早/更新   输入数字短显 10 秒   ]/[ 翻页\r\n1 标题   2 用户名   3 密码   4 网址   5 备注   6 分组   7 标签   8 TOTP   9 标识与 UTC 秒\r\n")?;
            if let Some(id) = field {
                let mut extra = Zeroizing::new(String::with_capacity(17000));
                let value = match id {
                    1 => snapshot.title,
                    2 => snapshot.username,
                    3 => snapshot.password,
                    4 => snapshot.url,
                    5 => snapshot.notes,
                    6 => snapshot.group,
                    7 => {
                        for tag in &snapshot.tags {
                            write!(extra, "[{}] ", tag).unwrap()
                        }
                        &extra
                    }
                    8 => {
                        if let Some(t) = &snapshot.totp {
                            write!(
                                extra,
                                "{}  {} 位  {} 秒  Base32 ",
                                ["", "SHA1", "SHA256", "SHA512"][t.algorithm as usize],
                                t.digits,
                                t.period
                            )
                            .unwrap();
                            base32(&mut extra, t.seed);
                        } else {
                            extra.push_str("未设置")
                        }
                        &extra
                    }
                    _ => {
                        write!(
                            extra,
                            "库 {:02x?}  条目 {:02x?}  创建 {}  修改 {}",
                            v.id, entry.id, entry.created, snapshot.modified
                        )
                        .unwrap();
                        &extra
                    }
                };
                let mut display = Zeroizing::new(String::with_capacity(2048));
                let mut chars = value.chars().skip(page * 128).peekable();
                if chars.peek().is_none() && page > 0 {
                    page -= 1;
                    field = None;
                    continue;
                }
                write!(display, "字段 {}  第 {} 页\r\n", id, page + 1).unwrap();
                for ch in chars.by_ref().take(128) {
                    display.extend(ch.escape_debug())
                }
                if chars.peek().is_some() {
                    display.push_str("\r\n] 继续")
                }
                self.print(&display)?;
            }
            let remaining = 180u64.saturating_sub(last_input.elapsed().as_secs());
            let event = self.wait(if field.is_some() {
                10.min(remaining)
            } else {
                remaining
            })?;
            self.clear()?;
            let Some((ch, _)) = event else {
                if field.take().is_some() {
                    page = 0;
                    continue;
                }
                return Err(Cancelled);
            };
            last_input = Instant::now();
            match ch {
                93 if field.is_some() => {
                    page += 1;
                    continue;
                }
                91 if field.is_some() => {
                    page = page.saturating_sub(1);
                    continue;
                }
                113 => return Ok(()),
                110 => {
                    index = (index + 1) % v.len();
                    version = 0
                }
                112 => {
                    index = (index + v.len() - 1) % v.len();
                    version = 0
                }
                106 => version = (version + 1).min(entry.history.len()),
                107 => version = version.saturating_sub(1),
                _ => {}
            }
            page = 0;
            field = if (49..=57).contains(&ch) {
                Some(ch - 48)
            } else {
                None
            };
        }
    }
}

fn base32(out: &mut String, data: &[u8]) {
    let mut bits = 0;
    let mut acc = Zeroizing::new(0u16);
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    for byte in data {
        *acc = (*acc << 8) | u16::from(*byte);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(ALPHABET[((*acc >> bits) & 31) as usize] as char)
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((*acc << (5 - bits)) & 31) as usize] as char)
    }
}
