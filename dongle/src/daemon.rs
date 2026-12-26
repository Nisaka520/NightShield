use crate::{
    ERR, Result,
    binding::{AMBIGUOUS, Catalog, ROLLBACK},
    device::Usb,
    ensure,
    ipc::{DENIED, OK, Server},
    quick,
    session::{Reason, Session},
    tray, wide,
};
use std::{
    ptr::{null, null_mut},
    sync::{Arc, OnceLock, Weak},
    thread,
};
use windows_sys::Win32::{
    Foundation::*,
    System::{LibraryLoader::GetModuleHandleW, RemoteDesktop::*},
    UI::WindowsAndMessaging::*,
};

static LIVE: OnceLock<Weak<Session>> = OnceLock::new();

fn interactive() -> bool {
    let mut buffer = null_mut();
    let mut len = 0;
    // SAFETY: the WTS allocation is checked for size and version before
    // inspecting the level-1 union member and released on every success path.
    unsafe {
        if WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            WTS_CURRENT_SESSION,
            WTSSessionInfoEx,
            &mut buffer,
            &mut len,
        ) == 0
        {
            return false;
        }
        let ok = if !buffer.is_null() && len as usize >= size_of::<WTSINFOEXW>() {
            let info = &*buffer.cast::<WTSINFOEXW>();
            info.Level == 1
                && info.Data.WTSInfoExLevel1.SessionState == WTSActive
                && info.Data.WTSInfoExLevel1.SessionFlags == 1
        } else {
            false
        };
        WTSFreeMemory(buffer.cast());
        ok
    }
}

pub fn event(s: &Session, msg: u32, code: u32) {
    match msg {
        WM_DEVICECHANGE => match code {
            DBT_DEVICEARRIVAL | DBT_DEVICEQUERYREMOVEFAILED => s.arrival(),
            DBT_DEVICEQUERYREMOVE | DBT_DEVICEREMOVEPENDING => s.revoke(Reason::Eject),
            DBT_DEVICEREMOVECOMPLETE => s.revoke(Reason::Removed),
            _ => (),
        },
        WM_WTSSESSION_CHANGE => match code {
            WTS_SESSION_LOCK
            | WTS_SESSION_LOGOFF
            | WTS_CONSOLE_DISCONNECT
            | WTS_REMOTE_DISCONNECT => s.revoke(Reason::Screen),
            WTS_SESSION_UNLOCK => s.resume_if_consent(),
            _ => (),
        },
        WM_POWERBROADCAST if code == PBT_APMSUSPEND => s.revoke(Reason::Suspend),
        WM_POWERBROADCAST if code == PBT_APMRESUMESUSPEND => s.resume_if_consent(),
        WM_CLOSE | WM_ENDSESSION | WM_DESTROY => s.revoke(Reason::Stop),
        _ => (),
    }
}

unsafe extern "system" fn procedure(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    let session = LIVE.get().and_then(Weak::upgrade);
    if let Some(s) = &session {
        event(s, msg, w as u32);
    }
    if tray::dispatch(session.as_deref(), msg, w, l) {
        return 0;
    }
    if let Some(s) = session {
        if msg == WM_CLOSE || (msg == WM_TIMER && s.stopped()) {
            // SAFETY: posts WM_QUIT to this window thread.
            unsafe {
                PostQuitMessage(0);
            }
            return 0;
        }
        if msg == WM_DEVICECHANGE || msg == WM_POWERBROADCAST {
            return 1;
        }
    } else if msg == WM_CLOSE {
        unsafe {
            PostQuitMessage(0);
        }
        return 0;
    }
    // SAFETY: unhandled messages are passed on without touching any payload.
    unsafe { DefWindowProcW(hwnd, msg, w, l) }
}

// External CTAP2 keys expose a HID interface, not a mounted volume.
// Conservatively revoke on any HID removal while FIDO is configured.
struct HidWatch(isize);
impl HidWatch {
    fn new(hwnd: HWND) -> Result<Self> {
        let mut filter = DEV_BROADCAST_DEVICEINTERFACE_W {
            dbcc_size: size_of::<DEV_BROADCAST_DEVICEINTERFACE_W>() as u32,
            dbcc_devicetype: DBT_DEVTYP_DEVICEINTERFACE,
            dbcc_classguid: windows_sys::core::GUID::from_u128(
                0x4d1e55b2_f16f_11cf_88cb_001111000030,
            ),
            ..Default::default()
        };
        // SAFETY: Windows copies this class filter during registration.
        let h = unsafe {
            RegisterDeviceNotificationW(
                hwnd,
                std::ptr::from_mut(&mut filter).cast(),
                DEVICE_NOTIFY_WINDOW_HANDLE,
            )
        };
        ensure(!h.is_null())?;
        Ok(Self(h as isize))
    }
}
impl Drop for HidWatch {
    fn drop(&mut self) {
        // SAFETY: single registration released before its window.
        unsafe {
            UnregisterDeviceNotification(self.0 as _);
        }
    }
}

struct Window(HWND);
impl Window {
    fn new() -> Result<Self> {
        let name = wide("USBVaultDongleEventsV1");
        // SAFETY: the registered callback is static. A hidden top-level window
        // receives volume broadcasts, unlike a message-only window.
        unsafe {
            let instance = GetModuleHandleW(null());
            let class = WNDCLASSW {
                lpfnWndProc: Some(procedure),
                hInstance: instance,
                lpszClassName: name.as_ptr(),
                ..Default::default()
            };
            ensure(RegisterClassW(&class) != 0)?;
            let hwnd = CreateWindowExW(
                0,
                name.as_ptr(),
                name.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                null_mut(),
                null_mut(),
                instance,
                null(),
            );
            ensure(!hwnd.is_null())?;
            let window = Window(hwnd);
            ensure(WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) != 0)?;
            ensure(SetTimer(hwnd, 1, 75, None) != 0)?;
            Ok(window)
        }
    }
    fn pump(&self) -> Result<()> {
        let mut msg = MSG::default();
        loop {
            // SAFETY: process messages on the creating thread only.
            unsafe {
                match GetMessageW(&mut msg, null_mut(), 0, 0) {
                    -1 => return Err(ERR),
                    0 => return Ok(()),
                    _ => {
                        TranslateMessage(&msg);
                        DispatchMessageW(&msg);
                        if matches!(msg.message, WM_CHAR | WM_SYSCHAR | WM_KEYDOWN | WM_KEYUP) {
                            zeroize::Zeroize::zeroize(&mut msg.wParam);
                        }
                    }
                }
            }
        }
    }
}
impl Drop for Window {
    fn drop(&mut self) {
        // SAFETY: called on the owner thread after notification handles close.
        unsafe {
            KillTimer(self.0, 1);
            WTSUnRegisterSessionNotification(self.0);
            DestroyWindow(self.0);
        }
    }
}

fn unbound(key: tray::Hotkey) -> Result<()> {
    use std::{
        io::IsTerminal,
        sync::atomic::{AtomicBool, Ordering},
    };
    // An unbound headless invocation must still fail immediately.
    ensure(std::io::stdout().is_terminal() && interactive())?;
    let control = Server::new(true)?;
    let win = Window::new()?;
    let _tray = tray::Guard::install(win.0, None, key)?;
    let stop = AtomicBool::new(false);
    let hwnd = win.0 as isize;
    thread::scope(|scope| {
        scope.spawn(|| {
            control.listen(
                || stop.load(Ordering::Acquire),
                |r| {
                    if matches!(r, crate::command::Request::Stop) {
                        stop.store(true, Ordering::Release);
                        OK
                    } else {
                        DENIED
                    }
                },
            );
            // SAFETY: the window lives until the scoped control thread exits.
            unsafe {
                PostMessageW(hwnd as HWND, WM_CLOSE, 0, 0);
            }
        });
        let result = win.pump();
        stop.store(true, Ordering::Release);
        result
    })
}

pub fn start(key: tray::Hotkey, presence_consent_flag: bool) -> Result<()> {
    if !crate::binding::exists()? {
        return unbound(key);
    }
    let _lease = crate::binding::lease()?;
    let binding = Catalog::load()?;
    binding.warn();
    let control = Server::new(true)?;
    let jobs = Server::new(false)?;
    let gui = crate::ipc::GuiServer::new()?;
    let guictl = crate::ipc::GuiControlServer::new()?;
    let harness_ipc = crate::ipc::HarnessServer::new()?;
    let win = Window::new()?;
    let _hid = binding
        .entries
        .iter()
        .any(|b| {
            matches!(
                b.mode(),
                crate::hardware::Mode::Fido | crate::hardware::Mode::FidoUv
            )
        })
        .then(|| HidWatch::new(win.0))
        .transpose()?;
    let consent_enabled = crate::harness::consent_marker_enabled();
    if presence_consent_flag && !consent_enabled {
        return Err("未启用在位自动授权开关，拒绝以 --presence-consent 启动");
    }
    let presence_consent = consent_enabled;
    let s = Arc::new(Session::new_with_consent(
        binding,
        Box::new(Usb),
        win.0 as isize,
        interactive,
        presence_consent,
    ));
    let harness_state = Arc::new(crate::harness::HarnessState::default());
    LIVE.set(Arc::downgrade(&s)).map_err(|_| ERR)?;
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let _tray = tray::Guard::install(win.0, Some(tx), key)?;
    // A failing worker must never leave an authorized but unwatched session.
    std::panic::set_hook(Box::new(|_| std::process::abort()));
    thread::scope(|scope| {
        let session = &s;
        let hs = &harness_state;
        scope.spawn(move || quick::worker(session, rx));
        scope.spawn(|| s.monitor());
        scope.spawn(|| s.ssh());
        scope.spawn(|| s.cleaner());
        scope.spawn(|| crate::harness::supervisor(session, hs));
        scope.spawn(|| {
            harness_ipc.listen(
                || s.stopped(),
                |cmd| match cmd {
                    b"harness-status-v1" => {
                        zeroize::Zeroizing::new(hs.status_json(session).into_bytes())
                    }
                    b"harness-proxy-v1" => {
                        let json = hs.proxy_json(session);
                        zeroize::Zeroizing::new(json.as_bytes().to_vec())
                    }
                    cmd if cmd.starts_with(crate::harness::INGEST_PREFIX) => {
                        crate::harness::handle_ingest(session, cmd)
                    }
                    _ => zeroize::Zeroizing::new(
                        b"{\"ready\":false,\"reason\":\"unknown\"}".to_vec(),
                    ),
                },
            );
            s.revoke(Reason::Stop);
        });
        scope.spawn(|| {
            control.listen(|| s.stopped(), |r| s.control(r));
            s.revoke(Reason::Stop);
        });
        scope.spawn(|| {
            jobs.listen(
                || s.stopped(),
                |r| match s.job(r) {
                    Ok(None) => OK.into(),
                    Ok(Some(code)) => crate::ipc::Response::Exit(code),
                    Err(ROLLBACK) => [5, 0, 0].into(),
                    Err(AMBIGUOUS) => [6, 0, 0].into(),
                    Err("回滚失败，请检查输出目录") => [3, 0, 0].into(),
                    Err(_) => DENIED.into(),
                },
            );
            s.revoke(Reason::Stop);
        });
        scope.spawn(|| {
            gui.listen(
                || s.stopped(),
                |req| match req {
                    crate::ipc::GuiRequest::Unlock => match s.gui_unlock() {
                        Ok((path, phrase)) => crate::ipc::GuiReply::Unlocked(path, phrase),
                        Err(_) => crate::ipc::GuiReply::Denied,
                    },
                    crate::ipc::GuiRequest::Sync => {
                        if s.gui_sync().is_ok() {
                            crate::ipc::GuiReply::Ok
                        } else {
                            crate::ipc::GuiReply::Denied
                        }
                    }
                    crate::ipc::GuiRequest::Lock => {
                        s.gui_lock(false);
                        crate::ipc::GuiReply::Ok
                    }
                    crate::ipc::GuiRequest::Eject => {
                        s.gui_lock(true);
                        crate::ipc::GuiReply::Ok
                    }
                },
            );
            s.revoke(Reason::Stop);
        });
        scope.spawn(|| {
            guictl.listen(
                || s.stopped(),
                |req| match req {
                    crate::ipc::GuiControlRequest::Lock => {
                        s.gui_lock(false);
                        crate::ipc::GuiControlReply::Ok
                    }
                    crate::ipc::GuiControlRequest::Eject => {
                        s.gui_lock(true);
                        crate::ipc::GuiControlReply::Ok
                    }
                    crate::ipc::GuiControlRequest::Status => crate::ipc::GuiControlReply::Status(
                        s.control(crate::command::Request::Status),
                    ),
                },
            );
            s.revoke(Reason::Stop);
        });
        let result = win.pump();
        s.revoke(Reason::Stop);
        quick::close();
        result
    })
}

#[cfg(test)]
pub fn exercise_window(s: Arc<Session>) -> Result<()> {
    let win = Window::new()?;
    LIVE.set(Arc::downgrade(&s)).map_err(|_| ERR)?;
    s.unlock(None)?;
    // SAFETY: synthetic suspension sent only to this test's hidden window.
    unsafe {
        SendMessageW(win.0, WM_POWERBROADCAST, PBT_APMSUSPEND as usize, 0);
    }
    let response = s.control(crate::command::Request::Status);
    ensure(response[1] & 2 == 0 && response[2] == Reason::Suspend as u8)?;
    // No actual desktop lock or power transition is requested.
    ensure(unsafe { PostMessageW(win.0, WM_CLOSE, 0, 0) } != 0)?;
    win.pump()?;
    ensure(s.stopped())
}
