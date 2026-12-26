use super::denied;
use crate::security::LockedSecret;
use std::{
    io,
    ptr::null_mut,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::*,
    System::{Console::*, DataExchange::*, Memory::*, Power::*},
    UI::WindowsAndMessaging::DEVICE_NOTIFY_CALLBACK,
};
use zeroize::Zeroizing;

// Bypass stdout's process-wide line buffer for explicitly revealed values.
// Never pass an unescaped control character to the console.
struct Screen {
    buf: Zeroizing<[u16; 1024]>,
    used: usize,
}
impl Screen {
    fn flush(&mut self) -> std::fmt::Result {
        if self.used == 0 {
            return Ok(());
        }
        let mut n = 0;
        // SAFETY: borrow the console output handle for this synchronous call.
        // The UTF-16 prefix and written count are live until it returns.
        if unsafe {
            WriteConsoleW(
                GetStdHandle(STD_OUTPUT_HANDLE),
                self.buf.as_ptr(),
                self.used as u32,
                &mut n,
                null_mut(),
            )
        } == 0
            || n as usize != self.used
        {
            return Err(std::fmt::Error);
        }
        self.used = 0;
        Ok(())
    }
}
impl std::fmt::Write for Screen {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        for c in s.chars() {
            if self.used + c.len_utf16() > self.buf.len() {
                self.flush()?;
            }
            self.used += c.encode_utf16(&mut self.buf[self.used..]).len();
        }
        Ok(())
    }
}
pub(super) fn show(text: &str) -> io::Result<()> {
    let mut screen = Screen {
        buf: Zeroizing::new([0; 1024]),
        used: 0,
    };
    super::escaped(&mut screen, text)
        .and_then(|_| screen.flush())
        .map_err(|_| denied())
}
static POWER: AtomicU64 = AtomicU64::new(0);
unsafe extern "system" fn event(
    _: *const core::ffi::c_void,
    _: u32,
    _: *const core::ffi::c_void,
) -> u32 {
    POWER.fetch_add(1, Ordering::Release);
    0
}
pub(super) struct Power {
    id: HANDLE,
    epoch: u64,
    _callback: Box<DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS>,
}
impl Power {
    pub fn new() -> io::Result<Self> {
        let mut callback = Box::new(DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS {
            Callback: Some(event),
            Context: null_mut(),
        });
        let mut id = null_mut();
        let epoch = POWER.load(Ordering::Acquire);
        // SAFETY: the stable boxed registration outlives the subscription. The
        // callback uses only process-lifetime atomic state and no caller data.
        if unsafe {
            PowerRegisterSuspendResumeNotification(
                DEVICE_NOTIFY_CALLBACK,
                (&mut *callback as *mut DEVICE_NOTIFY_SUBSCRIBE_PARAMETERS).cast(),
                &mut id,
            )
        } != 0
        {
            return Err(denied());
        }
        Ok(Self {
            id,
            epoch,
            _callback: callback,
        })
    }
    pub fn check(&self) -> io::Result<()> {
        let mut mode = 0;
        let mut output_mode = 0;
        // SAFETY: borrow the inherited input handle and a valid mode output.
        if POWER.load(Ordering::Acquire) != self.epoch
            || unsafe { GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mut mode) } == 0
            || mode & ENABLE_ECHO_INPUT != 0
            || unsafe { GetConsoleMode(GetStdHandle(STD_OUTPUT_HANDLE), &mut output_mode) } == 0
        {
            return Err(denied());
        }
        Ok(())
    }
}
impl Drop for Power {
    fn drop(&mut self) {
        // SAFETY: one successful registration, released before its backing box.
        unsafe {
            PowerUnregisterSuspendResumeNotification(self.id as isize);
        }
    }
}
const TEXT: u32 = 13; // CF_UNICODETEXT
struct Open;
impl Open {
    fn acquire() -> io::Result<Self> {
        for _ in 0..10 {
            // SAFETY: console owns this HWND. Do not empty without a valid owner.
            let window = unsafe { GetConsoleWindow() };
            if !window.is_null() && unsafe { OpenClipboard(window) } != 0 {
                return Ok(Self);
            }
            std::thread::sleep(Duration::from_millis(35));
        }
        Err(denied())
    }
    fn empty(&self) -> io::Result<()> {
        // SAFETY: Open owns the clipboard lock on this thread.
        if unsafe { EmptyClipboard() } == 0 {
            return Err(denied());
        }
        Ok(())
    }
    fn put<T: Copy>(&self, fmt: u32, items: &[T]) -> io::Result<()> {
        let len = size_of_val(items);
        // SAFETY: called only for u8/u16 slices, exactly len bytes copied. A
        // successful SetClipboardData transfers allocation ownership to Windows.
        unsafe {
            let mem = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, len);
            if mem.is_null() {
                return Err(denied());
            }
            let dst = GlobalLock(mem);
            if dst.is_null() {
                GlobalFree(mem);
                return Err(denied());
            }
            std::ptr::copy_nonoverlapping(items.as_ptr().cast::<u8>(), dst.cast(), len);
            GlobalUnlock(mem);
            if SetClipboardData(fmt, mem).is_null() {
                let p = GlobalLock(mem);
                if !p.is_null() {
                    use zeroize::Zeroize;
                    std::slice::from_raw_parts_mut(p.cast::<u8>(), len).zeroize();
                    GlobalUnlock(mem);
                }
                GlobalFree(mem);
                return Err(denied());
            }
        }
        Ok(())
    }
    fn get<T: Copy>(&self, fmt: u32, buf: &mut [T]) -> io::Result<()> {
        // SAFETY: CF_UNICODETEXT and the private tag are HGLOBAL blocks. Read
        // at most the caller's exact u8/u16 slice after checking the allocation.
        unsafe {
            let mem = GetClipboardData(fmt);
            if mem.is_null() || GlobalSize(mem) < size_of_val(buf) {
                return Err(denied());
            }
            let p = GlobalLock(mem);
            if p.is_null() {
                return Err(denied());
            }
            std::ptr::copy_nonoverlapping(
                p.cast::<u8>(),
                buf.as_mut_ptr().cast(),
                size_of_val(buf),
            );
            GlobalUnlock(mem);
        }
        Ok(())
    }
}
impl Drop for Open {
    fn drop(&mut self) {
        // SAFETY: acquired once on this thread.
        unsafe {
            CloseClipboard();
        }
    }
}
fn format(name: &str) -> io::Result<u32> {
    let s = name.encode_utf16().chain([0]).collect::<Vec<_>>();
    // SAFETY: owned terminated UTF-16 name for the duration of registration.
    let n = unsafe { RegisterClipboardFormatW(s.as_ptr()) };
    if n == 0 { Err(denied()) } else { Ok(n) }
}
pub struct Clipboard {
    seq: u32,
    fmt: u32,
    tag: Zeroizing<[u8; 16]>,
    text: LockedSecret<Zeroizing<Vec<u16>>>,
    active: bool,
}
fn publish_text(
    flags: [u32; 3],
    marker: u32,
    tag: &[u8],
    mut put: impl FnMut(u32, &[u8]) -> io::Result<()>,
    text: impl FnOnce() -> io::Result<()>,
) -> io::Result<()> {
    for flag in flags {
        put(flag, &[0; 4])?;
    }
    put(marker, tag)?;
    text()
}
impl Clipboard {
    pub fn copy(s: &str) -> io::Result<Self> {
        Self::copy_if(s, || true)
    }
    /// Check the caller's authorization again after any clipboard contention.
    pub fn copy_if(s: &str, valid: impl Fn() -> bool) -> io::Result<Self> {
        if s.is_empty() || s.contains('\0') {
            return Err(denied());
        }
        let mut text = LockedSecret::wide(s.encode_utf16().count() + 1);
        for (dst, c) in text.units().iter_mut().zip(s.encode_utf16()) {
            *dst = c;
        }
        let mut tag = Zeroizing::new([0u8; 16]);
        getrandom::fill(&mut tag[..]).map_err(|_| denied())?;
        let fmt = format("UsbVault.SessionMarker.v1")?;
        let flags = [
            format("CanIncludeInClipboardHistory")?,
            format("CanUploadToCloudClipboard")?,
            format("ExcludeClipboardContentFromMonitorProcessing")?,
        ];
        let lock = Open::acquire()?;
        if !valid() {
            return Err(denied());
        }
        lock.empty()?;
        publish_text(
            flags,
            fmt,
            &tag[..],
            |id, data| lock.put(id, data),
            || {
                if !valid() {
                    return Err(denied());
                }
                lock.put(TEXT, &text[..])
            },
        )?;
        // SAFETY: clipboard remains open on this thread for recording ownership.
        let seq = unsafe { GetClipboardSequenceNumber() };
        if seq == 0 {
            lock.empty()?;
            return Err(denied());
        }
        Ok(Self {
            seq,
            fmt,
            text,
            tag,
            active: true,
        })
    }
    pub fn clear(&mut self) -> io::Result<bool> {
        if !self.active {
            return Ok(false);
        }
        let lock = Open::acquire()?;
        // SAFETY: this thread holds the clipboard throughout check and clear.
        let seq = unsafe { GetClipboardSequenceNumber() };
        if seq == 0 {
            return Err(denied());
        }
        if seq != self.seq {
            self.active = false;
            return Ok(false);
        }
        let mut tag = Zeroizing::new([0u8; 16]);
        let mut text = LockedSecret::wide(self.text.len());
        lock.get(self.fmt, &mut tag[..])?;
        lock.get(TEXT, text.units())?;
        let same = super::matches(self.seq, seq, &self.tag[..], &tag[..], &self.text, &text);
        if same {
            lock.empty()?
        }
        self.active = false;
        Ok(same)
    }
}
impl Drop for Clipboard {
    fn drop(&mut self) {
        if self.active && self.clear().is_err() {
            eprintln!("剪贴板被占用，请检查并手动清除。")
        }
    }
}
#[test]
fn all_exclusions_and_marker_must_succeed_before_text() {
    for fail in 0..=4 {
        let mut calls = 0;
        let mut released = false;
        let result = publish_text(
            [1, 2, 3],
            4,
            &[9; 16],
            |id, data| {
                calls += 1;
                assert_eq!(id, calls);
                if id < 4 {
                    assert!(data == [0; 4]);
                } else {
                    assert!(data == [9; 16]);
                }
                if id == fail {
                    return Err(denied());
                }
                Ok(())
            },
            || {
                released = true;
                Ok(())
            },
        );
        assert_eq!(result.is_ok(), fail == 0);
        assert_eq!(released, fail == 0);
    }
}

// Read and replace under one clipboard lock. Never emit clipboard contents.
impl Clipboard {
    pub fn redact() -> io::Result<bool> {
        let lock = Open::acquire()?;
        // SAFETY: copied bounded UTF-16 under the same OpenClipboard lock.
        let mut data = unsafe {
            let handle = GetClipboardData(TEXT);
            if handle.is_null() {
                return Err(denied());
            }
            let len = GlobalSize(handle);
            if !(2..=crate::scan::REDACT_LIMIT * 2 + 2).contains(&len) {
                return Err(denied());
            }
            Zeroizing::new(vec![0u16; len / 2])
        };
        lock.get(TEXT, &mut data)?;
        let end = data.iter().position(|n| *n == 0).ok_or_else(denied)?;
        let mut input = Zeroizing::new(String::with_capacity(end * 3));
        for c in char::decode_utf16(data[..end].iter().copied()) {
            input.push(c.map_err(|_| denied())?);
        }
        let output = crate::scan::redact(&input)?;
        if input == output {
            return Ok(false);
        }
        let mut wide = Zeroizing::new(Vec::with_capacity(output.encode_utf16().count() + 1));
        wide.extend(output.encode_utf16().chain([0]));
        let flags = [
            format("CanIncludeInClipboardHistory")?,
            format("CanUploadToCloudClipboard")?,
            format("ExcludeClipboardContentFromMonitorProcessing")?,
        ];
        lock.empty()?;
        for flag in flags {
            lock.put(flag, &[0u8; 4])?;
        }
        lock.put(TEXT, &wide)?;
        Ok(true)
    }
}
