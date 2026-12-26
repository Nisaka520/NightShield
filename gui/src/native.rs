//! Windows 适配。只请求当前进程的保护，不调用面向控制台的整体加固入口。
use crate::model::{CLIP, Res, usb_candidate, usb_priority};
use std::{
    alloc::{GlobalAlloc, Layout, System},
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Read, Seek, Write},
    mem::offset_of,
    os::windows::{
        ffi::OsStrExt,
        fs::{MetadataExt, OpenOptionsExt},
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    ptr::{null, null_mut},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};
use usbvault_core::crypto;
use usbvault_platform::{files::Files, session::Clipboard};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::ConvertSidToStringSidW, *},
    Storage::FileSystem::*,
    System::{
        Console::*,
        DataExchange::{CloseClipboard, GetClipboardData, OpenClipboard},
        Diagnostics::Debug::*,
        ErrorReporting::*,
        IO::DeviceIoControl,
        Ioctl::*,
        JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        },
        Memory::{GlobalLock, GlobalSize, GlobalUnlock},
        Pipes::{
            GetNamedPipeServerProcessId, PIPE_NOWAIT, PIPE_READMODE_MESSAGE, PeekNamedPipe,
            SetNamedPipeHandleState,
        },
        Registry::{
            HKEY, HKEY_CURRENT_USER, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_OPTION_NON_VOLATILE,
            REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegOpenKeyExW,
            RegQueryValueExW, RegSetValueExW,
        },
        RemoteDesktop::*,
        Threading::{
            CREATE_NEW_CONSOLE, CREATE_NO_WINDOW, GetCurrentProcess, OpenProcess, OpenProcessToken,
            PROCESS_QUERY_LIMITED_INFORMATION, QueryFullProcessImageNameW, WaitForSingleObject,
        },
        TpmBaseServices::{TPM_DEVICE_INFO, TPM_VERSION_20, Tbsi_GetDeviceInfo},
    },
    UI::{Shell::*, WindowsAndMessaging::*},
};
use zeroize::Zeroize;

// egui 的排版和输入事件会短暂拥有 String。释放 Rust 堆内存前一并擦写，
// 保留 GlobalAlloc 默认的“分配、复制、释放”扩容行为，避免系统 realloc 遗留旧副本。
struct Wipe;
#[global_allocator]
static ALLOC: Wipe = Wipe;
unsafe impl GlobalAlloc for Wipe {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, p: *mut u8, layout: Layout) {
        // SAFETY: 分配仍由此调用独占，未初始化的容量也按字节覆盖。
        unsafe {
            std::slice::from_raw_parts_mut(p.cast::<std::mem::MaybeUninit<u8>>(), layout.size())
                .zeroize();

            System.dealloc(p, layout)
        }
    }
}
unsafe extern "system" fn fatal(_: *const EXCEPTION_POINTERS) -> i32 {
    EXCEPTION_EXECUTE_HANDLER
}
pub fn protect() -> bool {
    std::panic::set_hook(Box::new(|_| {}));
    // SAFETY: 仅当前进程，过滤器不分配、不解引用异常数据。
    unsafe {
        SetErrorMode(GetErrorMode() | SEM_NOGPFAULTERRORBOX | SEM_FAILCRITICALERRORS);
        SetUnhandledExceptionFilter(Some(fatal));
        let minimal = WER_FAULT_REPORTING_FLAG_NOHEAP | WER_FAULT_REPORTING_NO_UI;
        WerSetFlags(
            minimal
                | WER_FAULT_REPORTING_FLAG_NO_HEAP_ON_QUEUE
                | WER_FAULT_REPORTING_DISABLE_SNAPSHOT_CRASH
                | WER_FAULT_REPORTING_DISABLE_SNAPSHOT_HANG,
        ) >= 0
            || WerSetFlags(minimal) >= 0
    }
}
pub fn message(s: &str) {
    let msg: Vec<_> = s.encode_utf16().chain([0]).collect();
    unsafe {
        MessageBoxW(
            null_mut(),
            msg.as_ptr(),
            windows_sys::w!("夜盾"),
            MB_OK | MB_ICONWARNING,
        );
    }
}
pub fn affinity(hwnd: HWND, enable: bool) -> bool {
    let requested = if enable {
        WDA_EXCLUDEFROMCAPTURE
    } else {
        WDA_NONE
    };
    let mut actual = 0;
    unsafe {
        !hwnd.is_null()
            && SetWindowDisplayAffinity(hwnd, requested) != 0
            && GetWindowDisplayAffinity(hwnd, &mut actual) != 0
            && actual == requested
    }
}
static INTERRUPT: AtomicBool = AtomicBool::new(false);
pub fn interrupted() -> bool {
    INTERRUPT.swap(false, Ordering::AcqRel)
}
unsafe extern "system" fn events(
    w: HWND,
    msg: u32,
    p: WPARAM,
    l: LPARAM,
    id: usize,
    _: usize,
) -> LRESULT {
    if (msg == WM_WTSSESSION_CHANGE
        && matches!(
            p as u32,
            WTS_SESSION_LOCK | WTS_CONSOLE_DISCONNECT | WTS_REMOTE_DISCONNECT
        ))
        || (msg == WM_POWERBROADCAST && p as u32 == PBT_APMSUSPEND)
        || msg == WM_ENDSESSION
    {
        INTERRUPT.store(true, Ordering::Release);
    }
    unsafe {
        if msg == WM_NCDESTROY {
            WTSUnRegisterSessionNotification(w);
            RemoveWindowSubclass(w, Some(events), id);
        }
        DefSubclassProc(w, msg, p, l)
    }
}
pub fn monitor(hwnd: HWND) -> bool {
    unsafe {
        !hwnd.is_null()
            && SetWindowSubclass(hwnd, Some(events), 1, 0) != 0
            && WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) != 0
    }
}
/// 动态加载 dwmapi.dll 设置沉浸深/浅系统标题栏（零新增静态 DLL 依赖）。
pub fn set_titlebar_theme(hwnd: HWND, light: bool) {
    if hwnd.is_null() {
        return;
    }
    #[link(name = "kernel32")]
    unsafe extern "system" {
        fn LoadLibraryW(name: *const u16) -> *mut core::ffi::c_void;
        fn GetProcAddress(
            module: *mut core::ffi::c_void,
            proc_name: *const u8,
        ) -> *mut core::ffi::c_void;
        fn FreeLibrary(module: *mut core::ffi::c_void) -> i32;
    }
    type DwmSetWindowAttributeFn =
        unsafe extern "system" fn(HWND, u32, *const core::ffi::c_void, u32) -> i32;
    const DWMWA_USE_IMMERSIVE_DARK_MODE_OLD: u32 = 19;
    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    const DWMWA_CAPTION_COLOR: u32 = 35;
    unsafe {
        let lib = LoadLibraryW(windows_sys::w!("dwmapi.dll"));
        if lib.is_null() {
            return;
        }
        let proc = GetProcAddress(lib, c"DwmSetWindowAttribute".as_ptr().cast());
        if !proc.is_null() {
            let func: DwmSetWindowAttributeFn = core::mem::transmute(proc);
            let dark: i32 = if light { 0 } else { 1 };
            let hr = func(
                hwnd,
                DWMWA_USE_IMMERSIVE_DARK_MODE,
                (&raw const dark).cast(),
                size_of::<i32>() as u32,
            );
            if hr < 0 {
                let _ = func(
                    hwnd,
                    DWMWA_USE_IMMERSIVE_DARK_MODE_OLD,
                    (&raw const dark).cast(),
                    size_of::<i32>() as u32,
                );
            }
            // COLORREF 0x00BBGGRR: 深色匹配 #11141B，浅色匹配 #ECE8DF
            let caption: u32 = if light { 0x00DFE8EC } else { 0x001B1411 };
            let _ = func(
                hwnd,
                DWMWA_CAPTION_COLOR,
                (&raw const caption).cast(),
                size_of::<u32>() as u32,
            );
        }
        let _ = FreeLibrary(lib);
    }
}
pub fn home() -> PathBuf {
    static HOME: OnceLock<PathBuf> = OnceLock::new();
    HOME.get_or_init(|| {
        let p = std::env::current_exe().expect("无法确定程序位置");
        let dir = p.parent().expect("程序目录无效");
        let s = dir.to_string_lossy();
        PathBuf::from(s.strip_prefix(r"\\?\").unwrap_or(&s))
    })
    .clone()
}

// 平台剪贴板需要一个有效的控制台所有者。按需创建并立即隐藏，禁止用户输入。
fn clipboard_owner() -> Res<()> {
    unsafe {
        if GetConsoleWindow().is_null() {
            if AllocConsole() == 0 {
                return Err("无法初始化受保护的剪贴板。");
            }
            let window = GetConsoleWindow();
            if window.is_null() {
                return Err("未能取得剪贴板窗口。");
            }
            ShowWindow(window, SW_HIDE);
        }
    }
    Ok(())
}
pub struct Clip {
    pub started: Instant,
    signal: mpsc::Sender<()>,
    worker: Option<thread::JoinHandle<Res<bool>>>,
}
impl Clip {
    pub fn publish(s: &str) -> Res<Self> {
        clipboard_owner()?;
        let mut clip =
            Clipboard::copy(s).map_err(|_| "复制失败，请关闭占用剪贴板的程序后重试。")?;
        let (signal, rx) = mpsc::channel();
        let started = Instant::now();
        // 独立于渲染帧，在窗口最小化或主线程繁忙时也执行到期检查。
        let worker = thread::spawn(move || {
            let _ = rx.recv_timeout(Duration::from_secs(CLIP).saturating_sub(started.elapsed()));
            clip.clear().map_err(|_| "剪贴板被占用，请手动检查并清空。")
        });
        Ok(Self {
            started,
            signal,
            worker: Some(worker),
        })
    }
    pub fn clear(&mut self) -> Res<bool> {
        let _ = self.signal.send(());
        self.worker
            .take()
            .ok_or("已清理。")?
            .join()
            .map_err(|_| "请手动检查剪贴板。")?
    }
}
impl Drop for Clip {
    fn drop(&mut self) {
        let _ = self.clear();
    }
}
pub fn redact_clip() -> Res<bool> {
    clipboard_owner()?;
    Clipboard::redact().map_err(|_| "剪贴板忙、内容过长或没有可处理的文本。")
}
const CF_UNICODETEXT_FMT: u32 = 13;
const MAX_CLIP_READ_BYTES: usize = 1024 * 1024;
struct ClipboardGuard;
impl Drop for ClipboardGuard {
    fn drop(&mut self) {
        // SAFETY: constructed only after a successful OpenClipboard on this thread.
        unsafe {
            CloseClipboard();
        }
    }
}
struct GlobalLockGuard(HGLOBAL);
impl Drop for GlobalLockGuard {
    fn drop(&mut self) {
        // SAFETY: constructed only after a successful GlobalLock on this handle.
        unsafe {
            GlobalUnlock(self.0);
        }
    }
}
pub fn read_clipboard_text() -> Res<String> {
    clipboard_owner()?;
    let _clip = {
        let mut opened = false;
        for _ in 0..10 {
            let window = unsafe { GetConsoleWindow() };
            if !window.is_null() && unsafe { OpenClipboard(window) } != 0 {
                opened = true;
                break;
            }
            thread::sleep(Duration::from_millis(35));
        }
        if !opened {
            return Err("剪贴板正被其他程序占用，请稍后重试。");
        }
        ClipboardGuard
    };
    // SAFETY: clipboard is open on this thread for the duration of _clip.
    unsafe {
        let handle = GetClipboardData(CF_UNICODETEXT_FMT);
        if handle.is_null() {
            return Err("剪贴板中没有文本内容。");
        }
        let byte_len = GlobalSize(handle);
        if byte_len < 2 {
            return Err("剪贴板文本为空。");
        }
        if byte_len > MAX_CLIP_READ_BYTES + 2 {
            return Err("剪贴板文本超过 1 MiB 上限，请分段处理。");
        }
        let ptr = GlobalLock(handle);
        if ptr.is_null() {
            return Err("无法锁定剪贴板数据，请重试。");
        }
        let max_units = byte_len / 2;
        let mut units = zeroize::Zeroizing::new(vec![0u16; max_units]);
        {
            let _lock = GlobalLockGuard(handle);
            std::ptr::copy_nonoverlapping(
                ptr.cast::<u8>(),
                units.as_mut_ptr().cast::<u8>(),
                max_units * 2,
            );
        }
        drop(_clip);
        let end = units.iter().position(|&u| u == 0).unwrap_or(max_units);
        let mut out = String::new();
        for ch in char::decode_utf16(units[..end].iter().copied()) {
            let c = ch.map_err(|_| "剪贴板文本编码无效。")?;
            if out.len() + c.len_utf8() > MAX_CLIP_READ_BYTES {
                return Err("剪贴板文本超过 1 MiB 上限，请分段处理。");
            }
            out.push(c);
        }
        Ok(out)
    }
}

#[derive(Clone, Default, PartialEq, Eq)]
pub struct Drive {
    pub letter: char,
    pub label: String,
    pub model: String,
    pub serial: String,
    pub volume: u32,
    pub bytes: u64,
    pub has_key: bool,
    pub usb: bool,
}
impl Drive {
    pub fn key_path(&self) -> PathBuf {
        PathBuf::from(format!(r"{}:\Private\vault.key", self.letter))
    }
    pub fn title(&self) -> String {
        format!(
            "{}:  [{}]",
            self.letter,
            if self.label.is_empty() {
                "未命名"
            } else {
                &self.label
            }
        )
    }
    pub fn preferred(&self) -> bool {
        self.label.eq_ignore_ascii_case("UVKEY")
    }
    pub fn same(&self, other: &Self) -> bool {
        self.letter == other.letter
            && self.volume == other.volume
            && self.serial == other.serial
            && self.bytes == other.bytes
            && self.model == other.model
            && self.usb == other.usb
    }
}
fn root(c: char) -> [u16; 4] {
    [c as u16, 58, 92, 0]
}
pub fn drive_label(c: char) -> String {
    let r = root(c);
    let mut label = [0u16; 261];
    // SAFETY: NUL-terminated drive root path and fixed output buffer.
    if unsafe {
        GetVolumeInformationW(
            r.as_ptr(),
            label.as_mut_ptr(),
            label.len() as u32,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            0,
        )
    } == 0
    {
        return String::new();
    }
    let end = label.iter().position(|&x| x == 0).unwrap_or(label.len());
    String::from_utf16_lossy(&label[..end])
}
pub fn local_drives() -> Vec<char> {
    let mask = unsafe { GetLogicalDrives() };
    ('A'..='Z')
        .filter(|&d| {
            mask & (1 << (d as u8 - b'A')) != 0
                && matches!(unsafe { GetDriveTypeW(root(d).as_ptr()) }, 2 | 3)
        })
        .collect()
}
fn descriptor(bytes: &[u8]) -> Option<(u32, String, String)> {
    type Desc = STORAGE_DEVICE_DESCRIPTOR;
    let word = |at: usize| Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?));
    let len = word(offset_of!(Desc, Size))? as usize;
    let bytes = bytes.get(..len)?;
    let part = |pos| -> Option<String> {
        let off = word(pos)? as usize;
        if off < offset_of!(Desc, RawDeviceProperties) {
            return None;
        }
        let raw = bytes.get(off..)?;
        let end = raw.iter().position(|b| *b == 0)?;
        if end > 512 || !raw[..end].iter().all(|c| matches!(c, 32..=126)) {
            return None;
        }
        Some(std::str::from_utf8(&raw[..end]).ok()?.trim().to_owned())
    };
    let vendor = part(offset_of!(Desc, VendorIdOffset)).unwrap_or_default();
    let model = part(offset_of!(Desc, ProductIdOffset)).unwrap_or_default();
    let serial = part(offset_of!(Desc, SerialNumberOffset)).unwrap_or_default();
    Some((
        word(offset_of!(Desc, BusType))?,
        format!("{vendor} {model}").trim().to_owned(),
        serial,
    ))
}
fn query(c: char) -> Option<(u32, String, String)> {
    let f = OpenOptions::new()
        .access_mode(0)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .open(format!(r"\\.\{c}:"))
        .ok()?;
    let request = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        ..Default::default()
    };
    let mut data = [0u8; 8192];
    let mut n = 0;
    // SAFETY: 同步读取设备描述，所有偏移和长度都由 descriptor 检查。
    if unsafe {
        DeviceIoControl(
            f.as_raw_handle(),
            IOCTL_STORAGE_QUERY_PROPERTY,
            std::ptr::from_ref(&request).cast(),
            size_of_val(&request) as u32,
            data.as_mut_ptr().cast(),
            data.len() as u32,
            &mut n,
            null_mut(),
        )
    } == 0
    {
        return None;
    }
    descriptor(data.get(..n as usize)?)
}
fn drive(c: char) -> Option<Drive> {
    let r = root(c);
    let kind = unsafe { GetDriveTypeW(r.as_ptr()) };
    let props = query(c);
    if !usb_candidate(kind, props.as_ref().map(|x| x.0)) {
        return None;
    }
    let (bus, model, serial) = props.unwrap_or_default();
    let mut label = [0u16; 261];
    let mut volume = 0;
    let mut bytes = 0;
    unsafe {
        if GetVolumeInformationW(
            r.as_ptr(),
            label.as_mut_ptr(),
            label.len() as u32,
            &mut volume,
            null_mut(),
            null_mut(),
            null_mut(),
            0,
        ) == 0
        {
            return None;
        }
        GetDiskFreeSpaceExW(r.as_ptr(), null_mut(), &mut bytes, null_mut());
    }
    let mut d = Drive {
        letter: c,
        label: String::from_utf16_lossy(&label[..label.iter().position(|&x| x == 0)?]),
        volume,
        bytes,
        model,
        serial,
        usb: bus == 7,
        has_key: false,
    };
    d.has_key = Files::portable()
        .ok()?
        .input(&d.key_path())
        .ok()
        .and_then(|f| f.metadata().ok())
        .is_some_and(|m| m.len() == 32);
    Some(d)
}
pub fn discover() -> Vec<Drive> {
    let mut out: Vec<_> = local_drives().into_iter().filter_map(drive).collect();
    out.sort_by_key(|d| usb_priority(&d.label, d.has_key));
    out
}
pub fn ordinary(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .is_ok_and(|m| m.is_file() && m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
}
fn info(f: &File) -> Res<BY_HANDLE_FILE_INFORMATION> {
    let mut details = BY_HANDLE_FILE_INFORMATION::default();
    if unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut details) } == 0
        || details.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT != 0
    {
        return Err("设备已变化，或路径含有链接。");
    }
    Ok(details)
}
pub fn pin_tree(dir: &Path) -> Res<Vec<File>> {
    if !crate::picker::local(dir) {
        return Err("请使用本地绝对路径。");
    }
    let parts: Vec<_> = dir.ancestors().collect();
    parts.into_iter().rev().map(pin_dir).collect()
}
pub fn pin_dir(dir: &Path) -> Res<File> {
    let f = OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES | FILE_TRAVERSE)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS)
        .open(dir)
        .map_err(|_| "无法打开目录，请检查权限。")?;
    if info(&f)?.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0 {
        return Err("请指定普通目录。");
    }
    Ok(f)
}
pub fn generate(d: &Drive) -> Res<()> {
    if !d.usb || !drive(d.letter).is_some_and(|other| other.same(d)) {
        return Err("无法确认 USB 设备身份，请重新选择。");
    }
    let path = d.key_path();
    let parent = path.parent().ok_or("路径无效。")?;
    match fs::create_dir(parent) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
            return Err("无法创建 Private 目录，请检查写保护。");
        }
        _ => (),
    }
    let pinned = pin_dir(parent)?;
    if info(&pinned)?.dwVolumeSerialNumber != d.volume {
        return Err("介质已变化。");
    }
    let raw = crypto::new_keyfile().map_err(|_| "随机源不可用。")?;
    let mut output = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .share_mode(0)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&path)
        .map_err(|_| "文件已存在或介质只读，夜盾不会覆盖已有钥匙。")?;
    if info(&output)?.dwVolumeSerialNumber != d.volume {
        return Err("介质已变化。");
    }
    output
        .write_all(&raw[..])
        .and_then(|()| output.sync_all())
        .and_then(|()| output.rewind())
        .map_err(|_| "写入失败，请检查不完整的钥匙文件。")?;
    if crypto::read_keyfile(&output).is_ok_and(|v| v == raw) {
        Ok(())
    } else {
        Err("钥匙回读失败，请勿使用该文件。")
    }
}
pub fn clone_keyfile(source: &Path, target: &Drive) -> Res<()> {
    if !target.usb || !drive(target.letter).is_some_and(|other| other.same(target)) {
        return Err("无法确认目标 USB 设备身份，请重新插拔后选择。");
    }
    let src_file = Files::portable()
        .and_then(|v| v.input(source))
        .map_err(|_| "无法安全读取源钥匙文件，请确认路径和设备。")?;
    let mut raw =
        crypto::read_keyfile(&src_file).map_err(|_| "源文件不是有效的 32 字节钥匙文件。")?;
    drop(src_file);
    let result = (|| -> Res<()> {
        let path = target.key_path();
        let parent = path.parent().ok_or("目标路径无效。")?;
        match fs::create_dir(parent) {
            Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
                return Err("无法在备用盘创建 Private 目录，请检查写保护和权限。");
            }
            _ => (),
        }
        let pinned = pin_dir(parent)?;
        if info(&pinned)?.dwVolumeSerialNumber != target.volume {
            return Err("目标介质已变化，请重新选择备用盘。");
        }
        let nonce = getrandom::u64().map_err(|_| "系统随机源不可用。")?;
        let tmp = parent.join(format!(".vault.key-{nonce:016x}.tmp"));
        let write_verify = (|| -> Res<()> {
            let mut output = OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .share_mode(0)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&tmp)
                .map_err(|_| "无法在备用盘创建临时钥匙文件，请检查写保护和权限。")?;
            if info(&output)?.dwVolumeSerialNumber != target.volume {
                return Err("目标介质已变化，请检查备用盘。");
            }
            output
                .write_all(&raw[..])
                .and_then(|()| output.sync_all())
                .and_then(|()| output.rewind())
                .map_err(|_| "写入备用钥匙失败，请检查目标盘剩余空间与写保护。")?;
            let mut readback = zeroize::Zeroizing::new(Vec::new());
            output
                .read_to_end(&mut readback)
                .map_err(|_| "备用钥匙回读失败，请勿使用该副本。")?;
            if readback.as_slice() != &raw[..] {
                return Err("备用钥匙逐字节回读校验失败，请勿使用该副本。");
            }
            Ok(())
        })();
        if let Err(e) = write_verify {
            let _ = fs::remove_file(&tmp);
            return Err(e);
        }
        // SAFETY: 同目录 NUL 结尾 UTF-16 路径，不设置覆盖标志以防覆盖已有钥匙。
        let moved = unsafe {
            MoveFileExW(
                wide_path(&tmp).as_ptr(),
                wide_path(&path).as_ptr(),
                MOVEFILE_WRITE_THROUGH,
            )
        };
        if moved == 0 {
            let _ = fs::remove_file(&tmp);
            return Err("备用盘已存在 Private\\vault.key 或写入受限，夜盾不会覆盖已有钥匙。");
        }
        Ok(())
    })();
    raw[..].zeroize();
    result
}
pub struct Watch {
    pub path: PathBuf,
    file: File,
    id: (u32, u32, u32),
}
impl Watch {
    pub fn open(path: PathBuf) -> Res<(Self, crypto::Keyfile)> {
        let file = Files::portable()
            .and_then(|v| v.input(&path))
            .map_err(|_| "无法安全读取钥匙。请确认设备和文件位置。")?;
        let id = Self::identity(&file)?;
        let raw = crypto::read_keyfile(&file).map_err(|_| "需要有效的 32 字节钥匙文件。")?;
        Ok((Self { path, file, id }, raw))
    }
    fn identity(f: &File) -> Res<(u32, u32, u32)> {
        let i = info(f)?;
        Ok((i.dwVolumeSerialNumber, i.nFileIndexHigh, i.nFileIndexLow))
    }
    pub fn live(&self) -> bool {
        Self::identity(&self.file) == Ok(self.id)
            && Files::portable()
                .and_then(|v| v.input(&self.path))
                .is_ok_and(|f| Self::identity(&f) == Ok(self.id))
    }
}

pub const DONGLE: &str = "usbvault-dongle.exe";
pub const PAPER: &str = "uv-paper.exe";
pub const CARD: &str = "emergency.html";
pub const PROXY: &str = "usbvault-proxy.exe";
pub fn proxy_available() -> bool {
    ordinary(&home().join(PROXY))
}
fn wide_path(path: &Path) -> Vec<u16> {
    path.as_os_str().encode_wide().chain([0]).collect()
}
fn atomic_write_opt(path: &Path, bytes: &[u8], replace: bool) -> Res<()> {
    let parent = path.parent().ok_or("目标路径无效。")?;
    let _pinned = pin_dir(parent)?;
    let name = path.file_name().and_then(|s| s.to_str()).unwrap_or("file");
    let nonce = getrandom::u64().map_err(|_| "系统随机源不可用。")?;
    let tmp = parent.join(format!(".{name}-{nonce:016x}.tmp"));
    let write_res = (|| -> std::io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .share_mode(0)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(&tmp)?;
        f.write_all(bytes)?;
        f.sync_all()
    })();
    if write_res.is_err() {
        let _ = fs::remove_file(&tmp);
        return Err("无法写入目标文件，请检查目录权限与剩余空间。");
    }
    let flags = MOVEFILE_WRITE_THROUGH
        | if replace {
            MOVEFILE_REPLACE_EXISTING
        } else {
            0
        };
    // SAFETY: same-directory NUL-terminated UTF-16 paths.
    let moved = unsafe { MoveFileExW(wide_path(&tmp).as_ptr(), wide_path(path).as_ptr(), flags) };
    if moved == 0 {
        let _ = fs::remove_file(&tmp);
        return Err(if replace {
            "未能替换目标文件，请检查文件是否被占用。"
        } else {
            "目标文件已存在，未覆盖。"
        });
    }
    Ok(())
}
pub fn write_proxy_routes(toml: &str) -> Res<PathBuf> {
    let path = home().join("proxy-routes.toml");
    atomic_write_opt(&path, toml.as_bytes(), true)?;
    Ok(path)
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProxyRouteRecord {
    pub route_id: String,
    pub host: String,
    pub paths: Vec<String>,
    pub header: String,
    pub prefix: String,
    pub reference: String,
    pub allow_stream: bool,
    pub pass_headers: Vec<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ProxyRoutesHealth {
    pub routes_count: usize,
    pub plaintext_suspect: bool,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MorningHealthProbe {
    pub presence_consent: bool,
    pub has_binding: bool,
    pub tpm_ready: bool,
    pub routes_exists: bool,
    pub routes_count: usize,
    pub routes_plaintext_suspect: bool,
    pub routes_error: Option<String>,
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escape = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                '#' => return &line[..idx],
                _ => (),
            }
        }
    }
    line
}

fn parse_toml_string(raw: &str) -> Res<String> {
    let s = raw.trim();
    if let Some(inner) = s.strip_prefix('"').and_then(|v| v.strip_suffix('"')) {
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    _ => return Err("proxy-routes.toml 中存在不支持的转义字符。"),
                }
            } else {
                out.push(c);
            }
        }
        Ok(out)
    } else if let Some(inner) = s.strip_prefix('\'').and_then(|v| v.strip_suffix('\'')) {
        Ok(inner.to_owned())
    } else {
        Err("proxy-routes.toml 字符串格式无效。")
    }
}

fn parse_toml_string_array(raw: &str) -> Res<Vec<String>> {
    let s = raw.trim();
    let inner = s
        .strip_prefix('[')
        .and_then(|v| v.strip_suffix(']'))
        .ok_or("proxy-routes.toml 数组格式无效。")?
        .trim();
    if inner.is_empty() {
        return Ok(Vec::new());
    }
    let mut items = Vec::new();
    let mut start = 0usize;
    let mut in_double = false;
    let mut in_single = false;
    let mut escape = false;
    for (idx, ch) in inner.char_indices() {
        if in_double {
            if escape {
                escape = false;
            } else if ch == '\\' {
                escape = true;
            } else if ch == '"' {
                in_double = false;
            }
        } else if in_single {
            if ch == '\'' {
                in_single = false;
            }
        } else {
            match ch {
                '"' => in_double = true,
                '\'' => in_single = true,
                ',' => {
                    let part = inner[start..idx].trim();
                    if !part.is_empty() {
                        items.push(parse_toml_string(part)?);
                    }
                    start = idx + 1;
                }
                _ => (),
            }
        }
    }
    let tail = inner[start..].trim();
    if !tail.is_empty() {
        items.push(parse_toml_string(tail)?);
    }
    Ok(items)
}

pub(crate) fn parse_proxy_routes_toml(content: &str) -> Res<Vec<ProxyRouteRecord>> {
    let mut routes: Vec<ProxyRouteRecord> = Vec::new();
    let mut current: Option<ProxyRouteRecord> = None;
    let mut in_route = false;
    for raw_line in content.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line == "[[routes]]" {
            if let Some(prev) = current.take()
                && !prev.route_id.is_empty()
            {
                routes.push(prev);
            }
            if routes.len() >= 64 {
                return Err("proxy-routes.toml 路由数量超过上限（64 条）。");
            }
            current = Some(ProxyRouteRecord::default());
            in_route = true;
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            if let Some(prev) = current.take()
                && !prev.route_id.is_empty()
            {
                routes.push(prev);
            }
            in_route = false;
            continue;
        }
        if !in_route {
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        let Some(rec) = current.as_mut() else {
            continue;
        };
        match key {
            "route_id" => rec.route_id = parse_toml_string(val)?,
            "host" => rec.host = parse_toml_string(val)?,
            "header" => rec.header = parse_toml_string(val)?,
            "prefix" => rec.prefix = parse_toml_string(val)?,
            "reference" => rec.reference = parse_toml_string(val)?,
            "paths" => rec.paths = parse_toml_string_array(val)?,
            "pass_headers" => rec.pass_headers = parse_toml_string_array(val)?,
            "allow_stream" => {
                rec.allow_stream = match val {
                    "true" => true,
                    "false" => false,
                    _ => return Err("proxy-routes.toml 中 allow_stream 值无效。"),
                };
            }
            _ => (),
        }
    }
    if let Some(last) = current.take()
        && !last.route_id.is_empty()
    {
        routes.push(last);
    }
    Ok(routes)
}

fn looks_like_plaintext_secret(text: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "sk-",
        "sk-ant-",
        "ghp_",
        "github_pat_",
        "akia",
        "aiza",
        "xoxb-",
        "xoxp-",
        "eyj",
        "-----begin ",
    ];
    let lower = text.to_ascii_lowercase();
    for p in PREFIXES {
        if let Some(pos) = lower.find(p) {
            let tail = &lower[pos..];
            if *p == "-----begin " {
                return true;
            }
            let token_len = tail
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
                .count();
            if token_len >= 16 {
                return true;
            }
        }
    }
    false
}

pub(crate) fn inspect_proxy_routes_text(content: &str) -> ProxyRoutesHealth {
    let mut suspect = content.lines().any(|raw| {
        let line = strip_toml_comment(raw).trim();
        !line.is_empty() && looks_like_plaintext_secret(line)
    });
    match parse_proxy_routes_toml(content) {
        Ok(routes) => {
            for r in &routes {
                if !r.reference.is_empty() && !r.reference.starts_with("uvref://") {
                    suspect = true;
                }
                let trimmed_prefix = r.prefix.trim();
                if !trimmed_prefix.is_empty()
                    && !matches!(
                        trimmed_prefix.to_ascii_lowercase().as_str(),
                        "bearer" | "token" | "basic" | "apikey" | "api-key"
                    )
                    && trimmed_prefix.len() >= 12
                {
                    suspect = true;
                }
            }
            ProxyRoutesHealth {
                routes_count: routes.len(),
                plaintext_suspect: suspect,
                error: None,
            }
        }
        Err(e) => ProxyRoutesHealth {
            routes_count: 0,
            plaintext_suspect: suspect,
            error: Some(e.to_owned()),
        },
    }
}

fn read_proxy_routes_file_bounded() -> Res<Option<zeroize::Zeroizing<String>>> {
    let path = home().join("proxy-routes.toml");
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("无法访问 proxy-routes.toml。"),
        Ok(meta) => {
            if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err("proxy-routes.toml 不是普通文件或存在链接风险。");
            }
            if meta.len() > 256 * 1024 {
                return Err("proxy-routes.toml 超过 256 KiB 安全上限。");
            }
        }
    }
    let f = Files::portable()
        .and_then(|fs| fs.input(&path))
        .map_err(|_| "无法安全读取 proxy-routes.toml。")?;
    let details = info(&f)?;
    if details.nNumberOfLinks != 1 {
        return Err("proxy-routes.toml 存在异常硬链接。");
    }
    let mut text = zeroize::Zeroizing::new(String::new());
    f.take(256 * 1024 + 1)
        .read_to_string(&mut text)
        .map_err(|_| "proxy-routes.toml 编码无效，需要 UTF-8。")?;
    if text.len() > 256 * 1024 {
        return Err("proxy-routes.toml 超过 256 KiB 安全上限。");
    }
    Ok(Some(text))
}

pub fn read_proxy_routes() -> Res<Vec<ProxyRouteRecord>> {
    let Some(text) = read_proxy_routes_file_bounded()? else {
        return Err("尚未找到 proxy-routes.toml，请先写入或保存至少一条路由。");
    };
    let routes = parse_proxy_routes_toml(&text)?;
    if routes.is_empty() {
        return Err("proxy-routes.toml 中未包含有效的 [[routes]] 配置。");
    }
    Ok(routes)
}

pub fn morning_health_probe() -> MorningHealthProbe {
    let presence_consent = presence_consent_enabled();
    let has_binding = has_binding();
    let tpm_ready = tpm_ready();
    match read_proxy_routes_file_bounded() {
        Ok(Some(text)) => {
            let h = inspect_proxy_routes_text(&text);
            MorningHealthProbe {
                presence_consent,
                has_binding,
                tpm_ready,
                routes_exists: true,
                routes_count: h.routes_count,
                routes_plaintext_suspect: h.plaintext_suspect,
                routes_error: h.error,
            }
        }
        Ok(None) => MorningHealthProbe {
            presence_consent,
            has_binding,
            tpm_ready,
            routes_exists: false,
            routes_count: 0,
            routes_plaintext_suspect: false,
            routes_error: None,
        },
        Err(e) => MorningHealthProbe {
            presence_consent,
            has_binding,
            tpm_ready,
            routes_exists: true,
            routes_count: 0,
            routes_plaintext_suspect: false,
            routes_error: Some(e.to_owned()),
        },
    }
}
pub fn vault_path() -> PathBuf {
    home().join("data").join("main.vault")
}
pub fn has_binding() -> bool {
    ordinary(&home().join("binding.dat"))
}
pub fn tpm_ready() -> bool {
    let mut info = TPM_DEVICE_INFO {
        structVersion: 1,
        ..Default::default()
    };
    // SAFETY: sized output structure for synchronous TBS device query.
    unsafe {
        Tbsi_GetDeviceInfo(
            size_of_val(&info) as u32,
            std::ptr::from_mut(&mut info).cast(),
        ) == 0
            && info.tpmVersion == TPM_VERSION_20
    }
}
pub fn companion(which: &'static str) -> Res<Command> {
    let dir = home();
    let path = dir.join(which);
    if !matches!(which, DONGLE | PAPER) || !ordinary(&path) {
        return Err("请先把可信的配套程序放到夜盾同一目录。");
    }
    let mut cmd = Command::new(path);
    cmd.current_dir(dir);
    Ok(cmd)
}
pub fn bind_dongle(path: &Path, backend: &str, live: impl Fn() -> bool) -> Res<String> {
    if has_binding() {
        return Err("已存在绑定记录（binding.dat），请先执行 unbind 或改用 add-device。");
    }
    if !matches!(backend, "tpm" | "dpapi") {
        return Err("不支持的配对后端。");
    }
    let mut cmd = companion(DONGLE)?;
    cmd.args(["bind", "--backend", backend, "--vault"])
        .arg(vault_path())
        .arg("--keyfile")
        .arg(path)
        .creation_flags(CREATE_NEW_CONSOLE);
    let mut child = cmd
        .spawn()
        .map_err(|_| "启动失败，请核对辅助程序版本和权限。")?;
    loop {
        if !live() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(crate::jobs::CANCEL);
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() && has_binding() {
                    return Ok(
                        "配对成功，已写入 binding.dat。现在可点击「启动托盘伴侣」并重新拔插 U 盘。"
                            .into(),
                    );
                }
                return Err(
                    "伴侣配对未完成（可能取消输入、主密码有误、本机无 TPM 2.0 或设备未通过校验）。",
                );
            }
            Ok(None) => thread::sleep(Duration::from_millis(100)),
            Err(_) => return Err("无法获取伴侣配对结果，请检查 binding.dat 是否生成。"),
        }
    }
}
pub fn launch(which: &'static str, action: &str, _path: Option<&Path>) -> Res<()> {
    let mut cmd = companion(which)?;
    match (which, action) {
        (DONGLE, "daemon") => {
            if !has_binding() {
                return Err("尚未配对，先点击「首次配对」。");
            }
            cmd.arg("daemon")
                .creation_flags(CREATE_NO_WINDOW)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null());
        }
        (PAPER, "") => {
            cmd.args(["print-card", &format!("card-{}.svg", crate::model::now())])
                .creation_flags(CREATE_NEW_CONSOLE);
        }
        _ => return Err("暂不支持此操作。"),
    }
    cmd.spawn()
        .map(|_| ())
        .map_err(|_| "启动失败，请核对辅助程序版本和权限。")
}
const CMD_STDOUT_LIMIT: usize = 64 * 1024;
const CMD_STDERR_LIMIT: usize = 8 * 1024;
const CMD_DEFAULT_TIMEOUT: Duration = Duration::from_secs(5);

struct CmdOutput {
    success: bool,
    stdout: zeroize::Zeroizing<Vec<u8>>,
    stderr: zeroize::Zeroizing<Vec<u8>>,
}

fn pipe_available(pipe: &impl AsRawHandle) -> Result<usize, u32> {
    let mut available = 0;
    // SAFETY: the borrowed pipe is live and the output count is writable.
    if unsafe {
        PeekNamedPipe(
            pipe.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            &mut available,
            null_mut(),
        )
    } == 0
    {
        // SAFETY: query the result of PeekNamedPipe immediately.
        return Err(unsafe { GetLastError() });
    }
    Ok(available as usize)
}

// Only consume bytes already buffered in the private, single-reader pipe.
// A descendant keeping a write handle open must never make us wait for EOF.
fn drain_ready(reader: &mut (impl Read + AsRawHandle), out: &mut Vec<u8>, limit: usize) -> Res<()> {
    let mut buf = zeroize::Zeroizing::new([0u8; 4096]);
    loop {
        let available = match pipe_available(reader) {
            Ok(0) | Err(ERROR_BROKEN_PIPE | ERROR_PIPE_NOT_CONNECTED) => return Ok(()),
            Err(_) => return Err("无法查询配套程序输出。"),
            Ok(n) => n,
        };
        if available > limit.saturating_sub(out.len()) {
            return Err("配套程序输出超过安全上限。");
        }
        let n = available.min(buf.len());
        reader
            .read_exact(&mut buf[..n])
            .map_err(|_| "无法读取配套程序输出。")?;
        out.extend_from_slice(&buf[..n]);
    }
}

fn run_command_with_timeout(
    cmd: &mut Command,
    timeout: Duration,
    live: impl Fn() -> bool,
) -> Res<CmdOutput> {
    if !live() {
        return Err(crate::jobs::CANCEL);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|_| "无法启动配套程序。")?;
    let mut stdout = zeroize::Zeroizing::new(Vec::new());
    let mut stderr = zeroize::Zeroizing::new(Vec::new());
    let deadline = Instant::now() + timeout;
    let failure = loop {
        if !live() {
            break crate::jobs::CANCEL;
        }
        let status = match child.try_wait() {
            Ok(status) => status,
            Err(_) => break "等待配套程序结果失败。",
        };
        // Drain after observing exit as well, so the child's final write is included.
        if let Err(e) = drain_ready(
            child.stdout.as_mut().unwrap(),
            &mut stdout,
            CMD_STDOUT_LIMIT,
        )
        .and_then(|_| {
            drain_ready(
                child.stderr.as_mut().unwrap(),
                &mut stderr,
                CMD_STDERR_LIMIT,
            )
        }) {
            break e;
        }
        if let Some(status) = status {
            return Ok(CmdOutput {
                success: status.success(),
                stdout,
                stderr,
            });
        }
        if Instant::now() >= deadline {
            break "配套程序响应超时，已终止本次调用。";
        }
        thread::sleep(Duration::from_millis(20));
    };
    if child.kill().is_ok() {
        let _ = child.wait();
    }
    Err(failure)
}

pub fn status() -> Res<&'static str> {
    let mut cmd = companion(DONGLE)?;
    cmd.arg("status").creation_flags(CREATE_NO_WINDOW);
    let mut out = run_command_with_timeout(&mut cmd, CMD_DEFAULT_TIMEOUT, || true)
        .map_err(|_| "无法查询伴侣。")?;
    out.stderr.zeroize();
    let msg = std::str::from_utf8(&out.stdout).unwrap_or_default();
    let answer = if !out.success {
        "状态读取失败，请检查绑定记录"
    } else if msg.contains("未绑定") {
        "尚未绑定"
    } else if msg.contains("已授权") {
        "已绑定 · 钥匙在位 · 已授权"
    } else if msg.contains("已锁定") {
        "已绑定 · 已锁定"
    } else {
        "守护未运行或无法确认授权"
    };
    out.stdout.zeroize();
    Ok(answer)
}

fn raw_dongle_status(live: &impl Fn() -> bool) -> Res<zeroize::Zeroizing<String>> {
    let mut cmd = companion(DONGLE)?;
    cmd.arg("status").creation_flags(CREATE_NO_WINDOW);
    let mut out = run_command_with_timeout(&mut cmd, CMD_DEFAULT_TIMEOUT, live)
        .map_err(|_| "无法查询伴侣。")?;
    out.stderr.zeroize();
    let ok = out.success;
    let text = zeroize::Zeroizing::new(
        std::str::from_utf8(&out.stdout)
            .unwrap_or_default()
            .to_owned(),
    );
    out.stdout.zeroize();
    if !ok {
        return Err("状态读取失败，请检查绑定记录");
    }
    Ok(text)
}

const REASON_STARTUP: u8 = 0;
const REASON_MANUAL: u8 = 2;
const REASON_EJECT: u8 = 3;
const REASON_SCREEN: u8 = 5;
const REASON_WORKING: u8 = 9;
const REASON_ROLLBACK: u8 = 10;
const REASON_IDLE: u8 = 11;

pub(crate) fn parse_dongle_status(buf: &[u8]) -> Res<(bool, bool, u8)> {
    if buf.len() != 3 || buf[0] != 2 {
        return Err("伴侣状态响应无效。");
    }
    let flags = buf[1];
    let present = (flags & 1) != 0;
    let granted = (flags & 2) != 0;
    let reason = buf[2];
    Ok((present, granted, reason))
}

fn parse_status_text_fallback(text: &str) -> Res<(bool, bool, u8)> {
    if text.contains("守护进程未运行") {
        return Err("守护进程未运行。");
    }
    let present = text.contains("在位") && !text.contains("不在位");
    if text.contains("已授权") {
        return Ok((true, true, 1));
    }
    if text.contains("回滚") || text.contains("版本回退") || text.contains("ROLLBACK") {
        return Ok((present, false, REASON_ROLLBACK));
    }
    if text.contains("正在认证") {
        return Ok((present, false, REASON_WORKING));
    }
    if text.contains("启动后待插入或显式解锁") {
        return Ok((present, false, REASON_STARTUP));
    }
    if text.contains("请求安全移除") {
        return Ok((present, false, REASON_EJECT));
    }
    if text.contains("手动锁定") {
        return Ok((present, false, REASON_MANUAL));
    }
    if text.contains("锁屏或会话断开") {
        return Ok((present, false, REASON_SCREEN));
    }
    if text.contains("长时间无操作") {
        return Ok((present, false, REASON_IDLE));
    }
    if text.contains("已锁定") {
        return Ok((present, false, REASON_MANUAL));
    }
    Err("无法确认伴侣状态。")
}

fn dongle_structured_status(live: &impl Fn() -> bool) -> Res<(bool, bool, u8)> {
    match gui_pipe_exchange_on("-guictl", b"gui-status-v1") {
        Ok(reply) => parse_dongle_status(&reply),
        Err(_) => {
            let text = raw_dongle_status(live)?;
            parse_status_text_fallback(&text)
        }
    }
}

pub fn ensure_dongle_ready(explicit: bool, live: impl Fn() -> bool) -> Res<()> {
    if !has_binding() || !ordinary(&home().join(DONGLE)) {
        return Err("未找到伴侣程序或尚未配对。");
    }
    let (present, granted, reason) = match dongle_structured_status(&live) {
        Ok(state) => state,
        Err(_) => {
            if !live() {
                return Err(crate::jobs::CANCEL);
            }
            launch(DONGLE, "daemon", None)?;
            let end = Instant::now() + Duration::from_millis(2500);
            let mut latest = None;
            while Instant::now() < end {
                thread::sleep(Duration::from_millis(100));
                if !live() {
                    return Err(crate::jobs::CANCEL);
                }
                if let Ok(state) = dongle_structured_status(&live) {
                    let settled =
                        state.1 || state.0 || !matches!(state.2, REASON_STARTUP | REASON_WORKING);
                    latest = Some(state);
                    if settled {
                        break;
                    }
                }
            }
            latest.ok_or("伴侣守护未能及时就绪，请稍后重试。")?
        }
    };
    if granted {
        return Ok(());
    }
    // explicit == false 仅允许 Startup(0) 且绝非 Rollback(10)/Eject(3)/Manual(2)/Screen(5)/Idle(11)；
    // explicit == true 允许非 Rollback(10) 且非 Working(9) 的在位状态。
    let can_unlock = if explicit {
        present && !matches!(reason, REASON_ROLLBACK | REASON_WORKING)
    } else {
        present && reason == REASON_STARTUP
    };
    if !can_unlock {
        return Err("伴侣尚未授权，请确认 U 盘已插好并解除锁定。");
    }
    if !live() {
        return Err(crate::jobs::CANCEL);
    }
    let mut cmd = companion(DONGLE)?;
    cmd.arg("unlock").creation_flags(CREATE_NO_WINDOW);
    let mut out = run_command_with_timeout(&mut cmd, Duration::from_secs(8), live)
        .map_err(|_| "无法请求伴侣解锁。")?;
    out.stdout.zeroize();
    out.stderr.zeroize();
    if out.success {
        Ok(())
    } else {
        Err("伴侣尚未授权，请确认 U 盘已插好。")
    }
}

struct LocalGuard(*mut std::ffi::c_void);
impl Drop for LocalGuard {
    fn drop(&mut self) {
        // SAFETY: only LocalAlloc-owned pointers enter this wrapper.
        unsafe {
            LocalFree(self.0);
        }
    }
}

#[derive(PartialEq, Eq)]
struct TokenUserInfo {
    sid: String,
    session: u32,
    login: (i32, u32),
    elevated: u32,
    integrity: String,
}

fn token_sid_string(sid: PSID) -> Res<String> {
    let mut ptr = null_mut();
    // SAFETY: SID belongs to a live token information buffer.
    unsafe {
        if ConvertSidToStringSidW(sid, &mut ptr) == 0 {
            return Err("无法读取当前用户标识。");
        }
        let _guard = LocalGuard(ptr.cast());
        let mut n = 0;
        while *ptr.add(n) != 0 {
            n += 1;
        }
        String::from_utf16(std::slice::from_raw_parts(ptr, n)).map_err(|_| "用户标识格式无效。")
    }
}

fn query_token(
    token: &OwnedHandle,
    kind: TOKEN_INFORMATION_CLASS,
    buf: &mut [u64; 512],
) -> Res<()> {
    let mut n = 0;
    let len = if kind == TokenSessionId || kind == TokenElevation {
        size_of::<u32>()
    } else if kind == TokenStatistics {
        size_of::<TOKEN_STATISTICS>()
    } else {
        size_of_val(buf)
    };
    // SAFETY: aligned output buffer matching the requested token class size.
    if unsafe {
        GetTokenInformation(
            token.as_raw_handle(),
            kind,
            buf.as_mut_ptr().cast(),
            len as u32,
            &mut n,
        )
    } == 0
    {
        return Err("无法读取进程令牌信息。");
    }
    Ok(())
}

fn process_user(process: HANDLE) -> Res<TokenUserInfo> {
    let mut raw = null_mut();
    // SAFETY: caller owns process handle or supplies current-process pseudo-handle.
    unsafe {
        if OpenProcessToken(process, TOKEN_QUERY, &mut raw) == 0 {
            return Err("无法打开进程令牌。");
        }
        let token = OwnedHandle::from_raw_handle(raw);
        let mut buf = [0u64; 512];
        query_token(&token, TokenUser, &mut buf)?;
        let sid = token_sid_string((*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid)?;
        query_token(&token, TokenStatistics, &mut buf)?;
        let id = (*buf.as_ptr().cast::<TOKEN_STATISTICS>()).AuthenticationId;
        query_token(&token, TokenSessionId, &mut buf)?;
        let session = *buf.as_ptr().cast::<u32>();
        query_token(&token, TokenElevation, &mut buf)?;
        let elevated = (*buf.as_ptr().cast::<TOKEN_ELEVATION>()).TokenIsElevated;
        query_token(&token, TokenIntegrityLevel, &mut buf)?;
        let integrity =
            token_sid_string((*buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid)?;
        Ok(TokenUserInfo {
            sid,
            session,
            login: (id.HighPart, id.LowPart),
            elevated,
            integrity,
        })
    }
}

pub(crate) fn parse_dongle_reply(buf: &[u8]) -> Res<(PathBuf, crypto::Secret)> {
    if buf.first() != Some(&1) || buf.len() < 5 {
        return Err("伴侣未授权或响应无效。");
    }
    let path_len = u16::from_le_bytes([buf[1], buf[2]]) as usize;
    let phrase_off = 3usize.checked_add(path_len).ok_or("伴侣响应长度无效。")?;
    let tail = buf.get(phrase_off..).ok_or("伴侣响应已截断。")?;
    if tail.len() < 2 {
        return Err("伴侣响应已截断。");
    }
    let phrase_len = u16::from_le_bytes([tail[0], tail[1]]) as usize;
    if path_len == 0 || phrase_len == 0 {
        return Err("伴侣响应内容为空。");
    }
    let path_bytes = &buf[3..phrase_off];
    let phrase_bytes = tail.get(2..2 + phrase_len).ok_or("伴侣响应已截断。")?;
    if tail.len() != 2 + phrase_len {
        return Err("伴侣响应包含多余数据。");
    }
    let path_str = std::str::from_utf8(path_bytes).map_err(|_| "伴侣返回的钥匙路径无效。")?;
    let path = PathBuf::from(path_str);
    if !crate::picker::local(&path) {
        return Err("伴侣返回的钥匙路径不受信任。");
    }
    Ok((path, crypto::Secret::new(phrase_bytes.to_vec())))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DongleDevice {
    pub id: String,
    pub mode: String,
}
fn valid_device_id(id: &str) -> bool {
    id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit())
}
fn binding_lock_exists() -> bool {
    !matches!(
        fs::symlink_metadata(home().join("binding.lock")),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound
    )
}
pub fn dongle_devices() -> Res<Vec<DongleDevice>> {
    let mut cmd = companion(DONGLE)?;
    cmd.arg("devices").creation_flags(CREATE_NO_WINDOW);
    let mut out = run_command_with_timeout(&mut cmd, CMD_DEFAULT_TIMEOUT, || true)
        .map_err(|_| "无法查询已绑定设备列表。")?;
    out.stderr.zeroize();
    if !out.success {
        out.stdout.zeroize();
        return Err("读取设备列表失败，请确认已完成首次配对且 binding.dat 未损坏。");
    }
    let text = std::str::from_utf8(&out.stdout).unwrap_or_default();
    let mut list = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if let Some((id, rest)) = trimmed.split_once(char::is_whitespace) {
            let mode = rest.trim();
            if valid_device_id(id) && !mode.is_empty() {
                list.push(DongleDevice {
                    id: id.to_ascii_lowercase(),
                    mode: mode.to_owned(),
                });
            }
        }
    }
    out.stdout.zeroize();
    Ok(list)
}
pub fn dongle_stop() -> Res<()> {
    let mut cmd = companion(DONGLE)?;
    cmd.arg("stop").creation_flags(CREATE_NO_WINDOW);
    let mut out = run_command_with_timeout(&mut cmd, CMD_DEFAULT_TIMEOUT, || true)
        .map_err(|_| "无法向托盘伴侣发送停止指令。")?;
    out.stdout.zeroize();
    out.stderr.zeroize();
    if !out.success {
        return Err("未能停止托盘伴侣（可能守护未运行）。");
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    while binding_lock_exists() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(50));
    }
    if binding_lock_exists() {
        return Err("停止指令已发送，但守护进程尚未释放 binding.lock。");
    }
    Ok(())
}
pub fn dongle_unlock_id(id: &str) -> Res<()> {
    if !valid_device_id(id) {
        return Err("设备 ID 无效，需要 32 位十六进制字符串。");
    }
    let mut cmd = companion(DONGLE)?;
    cmd.args(["unlock", id]).creation_flags(CREATE_NO_WINDOW);
    let mut out = run_command_with_timeout(&mut cmd, Duration::from_secs(8), || true)
        .map_err(|_| "无法执行按设备解锁。")?;
    out.stdout.zeroize();
    out.stderr.zeroize();
    if out.success {
        Ok(())
    } else {
        Err("按设备解锁失败，请确认对应 U 盘已插入且托盘伴侣正在运行。")
    }
}
pub fn dongle_revoke_device(id: &str) -> Res<String> {
    if !valid_device_id(id) {
        return Err("设备 ID 无效，需要 32 位十六进制字符串。");
    }
    let _ = dongle_stop();
    let mut cmd = companion(DONGLE)?;
    cmd.args(["revoke-device", id])
        .creation_flags(CREATE_NO_WINDOW);
    let mut out = run_command_with_timeout(&mut cmd, Duration::from_secs(8), || true)
        .map_err(|_| "无法执行设备吊销命令。")?;
    out.stdout.zeroize();
    out.stderr.zeroize();
    if !out.success {
        return Err("吊销设备失败，请确认设备 ID 存在且守护进程已停止。");
    }
    if has_binding() {
        let _ = launch(DONGLE, "daemon", None);
    }
    Ok(format!("已吊销设备 {id} 的本机授权。"))
}
pub fn dongle_unbind() -> Res<String> {
    let mut cmd = companion(DONGLE)?;
    cmd.arg("unbind").creation_flags(CREATE_NO_WINDOW);
    let mut out = run_command_with_timeout(&mut cmd, Duration::from_secs(8), || true)
        .map_err(|_| "无法执行解除绑定命令。")?;
    out.stdout.zeroize();
    out.stderr.zeroize();
    if out.success {
        Ok("已清除全部绑定记录（binding.dat）。".into())
    } else {
        Err("解除绑定失败，请确认守护进程已停止且目录可写。")
    }
}
pub fn add_dongle_device(path: &Path, backend: &str, live: impl Fn() -> bool) -> Res<String> {
    if !matches!(backend, "tpm" | "dpapi") {
        return Err("不支持的配对后端。");
    }
    if !has_binding() {
        return Err("尚未存在绑定记录（binding.dat），请先执行首次配对。");
    }
    let was_running = binding_lock_exists();
    if was_running {
        let _ = dongle_stop();
    }
    let mut cmd = companion(DONGLE)?;
    cmd.args(["add-device", "--backend", backend, "--vault"])
        .arg(vault_path())
        .arg("--keyfile")
        .arg(path)
        .creation_flags(CREATE_NEW_CONSOLE);
    let mut child = cmd
        .spawn()
        .map_err(|_| "启动追加设备向导失败，请核对辅助程序版本和权限。")?;
    loop {
        if !live() {
            let _ = child.kill();
            let _ = child.wait();
            return Err(crate::jobs::CANCEL);
        }
        match child.try_wait() {
            Ok(Some(status)) => {
                if status.success() {
                    let _ = launch(DONGLE, "daemon", None);
                    return Ok("备用设备已登记到 binding.dat，并已尝试重启托盘伴侣。".into());
                }
                if was_running {
                    let _ = launch(DONGLE, "daemon", None);
                }
                return Err(
                    "追加设备未完成（可能取消输入、主密码有误、本机无 TPM 2.0 或设备未通过校验）。",
                );
            }
            Ok(None) => thread::sleep(Duration::from_millis(100)),
            Err(_) => {
                if was_running {
                    let _ = launch(DONGLE, "daemon", None);
                }
                return Err("无法获取追加设备结果，请检查设备列表。");
            }
        }
    }
}
fn gui_pipe_exchange_on(suffix: &str, cmd: &[u8]) -> Res<zeroize::Zeroizing<Vec<u8>>> {
    use sha2::{Digest, Sha256};
    if !matches!(suffix, "-gui" | "-guictl") {
        return Err("不支持的伴侣管道端点。");
    }
    let dongle_path = home().join(DONGLE);
    if !ordinary(&dongle_path) || !has_binding() {
        return Err("未找到伴侣程序或尚未配对。");
    }
    let dongle_str = dongle_path.to_str().ok_or("伴侣程序路径无效。")?;
    let owner = process_user(unsafe { GetCurrentProcess() })?;
    let mut hasher = Sha256::new();
    hasher.update(b"usbvault-dongle/pipe/v1\0");
    hasher.update(dongle_str.as_bytes());
    let digest = hasher.finalize();
    let tag = u128::from_le_bytes(digest[..16].try_into().unwrap());
    let pipe_path = format!(
        r"\\.\pipe\usbvault-dongle-{}-{}-{tag:032x}{suffix}",
        owner.sid, owner.session
    );
    let end = Instant::now() + Duration::from_millis(700);
    let mut pipe = loop {
        match OpenOptions::new()
            .access_mode(FILE_READ_DATA | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE)
            .security_qos_flags(SECURITY_IDENTIFICATION | SECURITY_SQOS_PRESENT)
            .open(&pipe_path)
        {
            Ok(f) => break f,
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && Instant::now() < end => {
                thread::sleep(Duration::from_millis(5));
            }
            Err(_) => return Err("托盘伴侣未运行或不可达。"),
        }
    };
    let _server = unsafe {
        let mut pid = 0;
        if GetNamedPipeServerProcessId(pipe.as_raw_handle(), &mut pid) == 0 || pid == 0 {
            return Err("无法核验伴侣进程身份。");
        }
        let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid);
        if process.is_null() {
            return Err("无法打开伴侣进程进行验身。");
        }
        let owned = OwnedHandle::from_raw_handle(process);
        if process_user(process)? != owner {
            return Err("伴侣进程身份不匹配。");
        }
        let mut name = vec![0u16; 32768];
        let mut n = name.len() as u32;
        if QueryFullProcessImageNameW(process, 0, name.as_mut_ptr(), &mut n) == 0 {
            return Err("无法读取伴侣程序路径。");
        }
        let name = String::from_utf16(&name[..n as usize]).map_err(|_| "伴侣程序路径无效。")?;
        if !name.eq_ignore_ascii_case(dongle_str) || WaitForSingleObject(process, 0) != WAIT_TIMEOUT
        {
            return Err("伴侣程序路径不受信任或已退出。");
        }
        owned
    };
    let timeout = if suffix == "-gui" { 8000 } else { 1500 };
    exchange_message(&mut pipe, cmd, Duration::from_millis(timeout))
}

fn exchange_message(
    pipe: &mut File,
    cmd: &[u8],
    timeout: Duration,
) -> Res<zeroize::Zeroizing<Vec<u8>>> {
    // The daemon sends exactly one message. NOWAIT also bounds the request
    // and acknowledgement writes if the peer stops consuming messages.
    let mode = PIPE_READMODE_MESSAGE | PIPE_NOWAIT;
    // SAFETY: the client owns a live duplex handle with FILE_WRITE_ATTRIBUTES.
    if unsafe { SetNamedPipeHandleState(pipe.as_raw_handle(), &mode, null_mut(), null_mut()) } == 0
    {
        return Err("无法设置伴侣管道读取模式。");
    }
    if pipe.write(cmd).ok() != Some(cmd.len()) {
        return Err("向伴侣发送请求失败。");
    }
    let deadline = Instant::now() + timeout;
    // On Windows a nonblocking File::read can yield zero while the peer
    // is still preparing its response. Check readiness before reading.
    let size = loop {
        match pipe_available(pipe) {
            Ok(0) if Instant::now() < deadline => thread::sleep(Duration::from_millis(5)),
            Ok(0) => return Err("伴侣响应超时。"),
            Ok(n @ 1..=4096) => break n,
            Ok(_) => return Err("伴侣响应超过安全上限。"),
            Err(_) => return Err("读取伴侣响应失败。"),
        }
    };
    let mut buf = zeroize::Zeroizing::new(vec![0u8; size]);
    if pipe.read(&mut buf).ok() != Some(size) {
        return Err("伴侣响应不完整。");
    }
    let _ = pipe.write(&[1]);
    Ok(buf)
}
fn gui_pipe_exchange(cmd: &[u8]) -> Res<zeroize::Zeroizing<Vec<u8>>> {
    gui_pipe_exchange_on("-gui", cmd)
}
pub fn dongle_unlock() -> Res<(PathBuf, crypto::Secret)> {
    let reply = gui_pipe_exchange(b"gui-unlock-v1")?;
    parse_dongle_reply(&reply)
}
pub fn dongle_sync() -> Res<()> {
    let reply = gui_pipe_exchange(b"gui-sync-v1")?;
    if reply.as_slice() == [1] {
        Ok(())
    } else {
        Err("伴侣未能同步最新主库状态。")
    }
}
pub fn dongle_lock(eject: bool) -> Res<()> {
    let cmd: &[u8] = if eject {
        b"gui-eject-v1"
    } else {
        b"gui-lock-v1"
    };
    let reply = gui_pipe_exchange_on("-guictl", cmd)?;
    if reply.as_slice() == [1] {
        Ok(())
    } else {
        Err(if eject {
            "伴侣未能锁定并弹出设备。"
        } else {
            "伴侣未能锁定。"
        })
    }
}

const RUN_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";
const RUN_VALUE: &str = "NightShieldDongle";
struct RegKey(HKEY);
impl Drop for RegKey {
    fn drop(&mut self) {
        // SAFETY: only non-null registry handles returned by RegOpen/RegCreate enter RegKey.
        unsafe {
            RegCloseKey(self.0);
        }
    }
}
fn autostart_command() -> String {
    format!("\"{}\" daemon", home().join(DONGLE).to_string_lossy())
}
fn wide_str(s: &str) -> Vec<u16> {
    s.encode_utf16().chain([0]).collect()
}
pub fn autostart_enabled() -> bool {
    let subkey = wide_str(RUN_SUBKEY);
    let value = wide_str(RUN_VALUE);
    let mut hkey: HKEY = null_mut();
    // SAFETY: read-only query of current user's Run key.
    unsafe {
        if RegOpenKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            KEY_QUERY_VALUE,
            &mut hkey,
        ) != ERROR_SUCCESS
        {
            return false;
        }
        let _guard = RegKey(hkey);
        let mut kind: REG_VALUE_TYPE = 0;
        let mut size = 0u32;
        if RegQueryValueExW(
            hkey,
            value.as_ptr(),
            null(),
            &mut kind,
            null_mut(),
            &mut size,
        ) != ERROR_SUCCESS
            || kind != REG_SZ
            || !(2..=65536).contains(&size)
        {
            return false;
        }
        let mut buf = vec![0u16; (size as usize).div_ceil(2)];
        let mut actual = size;
        if RegQueryValueExW(
            hkey,
            value.as_ptr(),
            null(),
            &mut kind,
            buf.as_mut_ptr().cast(),
            &mut actual,
        ) != ERROR_SUCCESS
            || kind != REG_SZ
        {
            return false;
        }
        let units = (actual as usize / 2).min(buf.len());
        let end = buf[..units].iter().position(|&c| c == 0).unwrap_or(units);
        let current = String::from_utf16_lossy(&buf[..end]);
        current.eq_ignore_ascii_case(&autostart_command())
    }
}
fn is_fixed_drive(dir: &Path) -> bool {
    let s = dir.to_string_lossy();
    let b = s.as_bytes();
    if b.len() < 3 || !b[0].is_ascii_alphabetic() || b[1] != b':' || !matches!(b[2], b'\\' | b'/') {
        return false;
    }
    let r = root(b[0] as char);
    // SAFETY: NUL 结尾的驱动器根路径；DRIVE_FIXED == 3。
    unsafe { GetDriveTypeW(r.as_ptr()) == 3 }
}
pub fn set_autostart(enable: bool) -> Res<()> {
    let subkey = wide_str(RUN_SUBKEY);
    let value = wide_str(RUN_VALUE);
    let mut hkey: HKEY = null_mut();
    if enable {
        let dir = home();
        if !is_fixed_drive(&dir) || pin_tree(&dir).is_err() {
            return Err("仅本地固定磁盘支持开机自启，请勿从 U 盘开启。");
        }
        if !ordinary(&dir.join(DONGLE)) {
            return Err("未在当前目录找到 usbvault-dongle.exe，无法启用开机自启。");
        }
        let cmd = wide_str(&autostart_command());
        // SAFETY: create/open HKCU Run key for setting one REG_SZ value.
        unsafe {
            if RegCreateKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                null(),
                REG_OPTION_NON_VOLATILE,
                KEY_SET_VALUE,
                null(),
                &mut hkey,
                null_mut(),
            ) != ERROR_SUCCESS
            {
                return Err("无法写入当前用户的开机自启注册表项。");
            }
            let _guard = RegKey(hkey);
            if RegSetValueExW(
                hkey,
                value.as_ptr(),
                0,
                REG_SZ,
                cmd.as_ptr().cast(),
                (cmd.len() * 2) as u32,
            ) != ERROR_SUCCESS
            {
                return Err("未能保存开机自启启动命令。");
            }
        }
    } else {
        // SAFETY: open HKCU Run key to remove our single value if present.
        unsafe {
            match RegOpenKeyExW(
                HKEY_CURRENT_USER,
                subkey.as_ptr(),
                0,
                KEY_SET_VALUE,
                &mut hkey,
            ) {
                ERROR_FILE_NOT_FOUND => return Ok(()),
                ERROR_SUCCESS => (),
                _ => return Err("无法打开当前用户的开机自启注册表项。"),
            }
            let _guard = RegKey(hkey);
            match RegDeleteValueW(hkey, value.as_ptr()) {
                ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => (),
                _ => return Err("未能移除开机自启项。"),
            }
        }
    }
    Ok(())
}

pub const PRESENCE_MARKER: &str = "presence-consent.enabled";

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HarnessStatus {
    pub running: bool,
    pub granted: bool,
    pub proxy_ready: bool,
    pub proxy_addr: Option<String>,
    pub proxy_routes: Vec<String>,
    pub proxy_error: Option<String>,
}

pub fn presence_consent_enabled() -> bool {
    ordinary(&home().join(PRESENCE_MARKER))
}

fn check_regular_single_link(path: &Path) -> Res<bool> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err("无法检查标记文件属性，请确认目录权限。"),
        Ok(meta) => {
            if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err("检测到异常符号链接或非普通文件，已拒绝修改在位授权标记。");
            }
            let f = OpenOptions::new()
                .access_mode(FILE_READ_ATTRIBUTES)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)
                .map_err(|_| "无法打开在位授权标记文件核验链接数。")?;
            let details = info(&f)?;
            if details.nNumberOfLinks != 1 {
                return Err("检测到硬链接异常，已拒绝修改在位授权标记。");
            }
            Ok(true)
        }
    }
}

pub fn set_presence_consent(enable: bool) -> Res<String> {
    let dir = home();
    if !is_fixed_drive(&dir) || pin_tree(&dir).is_err() {
        return Err("仅本地固定磁盘支持在位自动授权，请勿从 U 盘开启。");
    }
    let marker = dir.join(PRESENCE_MARKER);
    let exists = check_regular_single_link(&marker)?;
    if enable {
        atomic_write_opt(&marker, b"enabled\n", true)?;
    } else if exists {
        fs::remove_file(&marker).map_err(|_| "无法移除在位自动授权标记文件。")?;
    }
    let was_running = binding_lock_exists();
    if was_running {
        dongle_stop()?;
        if has_binding() {
            launch(DONGLE, "daemon", None)?;
        }
    }
    Ok(if enable {
        if was_running {
            "已开启「U 盘在位即同意」，伴侣守护已重启生效。".into()
        } else {
            "已开启「U 盘在位即同意」，下次启动伴侣或 AI Harness 调用时自动生效。".into()
        }
    } else if was_running {
        "已关闭「U 盘在位即同意」，伴侣守护已恢复默认模式。".into()
    } else {
        "已关闭「U 盘在位即同意」。".into()
    })
}

fn json_bool(line: &str, key: &str) -> Option<bool> {
    let val = json_value_start(line, key)?;
    if val.starts_with("true") {
        Some(true)
    } else if val.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

pub fn dongle_harness_status() -> Option<HarnessStatus> {
    let mut cmd = companion(DONGLE).ok()?;
    cmd.arg("harness-status").creation_flags(CREATE_NO_WINDOW);
    let mut out = run_command_with_timeout(&mut cmd, Duration::from_secs(22), || true).ok()?;
    out.stderr.zeroize();
    let ok = out.success;
    let text = std::str::from_utf8(&out.stdout).ok()?;
    let line = text.lines().next().unwrap_or_default().trim();
    let status = if ok && !line.is_empty() {
        Some(HarnessStatus {
            running: json_bool(line, "running").unwrap_or(false),
            granted: json_bool(line, "granted").unwrap_or(false),
            proxy_ready: json_bool(line, "proxy_ready").unwrap_or(false),
            proxy_addr: json_str(line, "proxy_addr").filter(|s| !s.is_empty()),
            proxy_routes: json_str_array(line, "proxy_routes").unwrap_or_default(),
            proxy_error: json_str(line, "proxy_error").filter(|s| !s.is_empty()),
        })
    } else {
        None
    };
    out.stdout.zeroize();
    status
}

const EMERGENCY_CARD_HTML: &str = r#"<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>夜盾 | 离线空白应急卡</title>
<style>
@page { size: A4 portrait; margin: 14mm 15mm; }
* { box-sizing: border-box; }
body { margin: 0; color: #152b30; font: 10pt/1.55 "Microsoft YaHei", sans-serif; }
main { width: 100%; max-width: 180mm; margin: auto; }
header, footer, .row { display: flex; align-items: baseline; justify-content: space-between; gap: 4mm; }
header { border-top: 2mm solid #152b30; padding-top: 3mm; }
h1 { font-size: 20pt; letter-spacing: .4mm; margin: 0; }
.mark { font: bold 9pt monospace; }
h2 { font-size: 12pt; margin: 6mm 0 2.5mm; border-bottom: .35mm solid #152b30; padding-bottom: 1mm; }
.box { border: .45mm solid #152b30; padding: 3mm; margin: 4mm 0; font-size: 9.5pt; }
.row { margin: 3.5mm 0; }
.line { flex: 1; border-bottom: .25mm solid #4d6266; min-height: 6mm; }
.grid { display: grid; grid-template-columns: 1fr 1fr; gap: 4mm; margin: 3mm 0; }
.cell { border: .3mm solid #73868a; padding: 2.5mm 3mm; min-height: 18mm; font-size: 9pt; color: #3a5054; }
.checks { margin: 2mm 0; padding-left: 0; list-style: none; }
.checks li { margin: 1.8mm 0; }
footer { border-top: .45mm solid #152b30; margin-top: 7mm; padding-top: 2.5mm; font-size: 9pt; }
@media screen { body { padding: 8mm 4mm; } }
@media print { body { color: #000; } main { break-inside: avoid; } }
</style>
</head>
<body>
<main>
<header><h1>夜盾离线空白应急卡</h1><span class="mark">NIGHTSHIELD / A4</span></header>
<div class="box"><b>安全提示：</b>本卡仅用于手写线索与存放位置代号。<b>严禁</b>在此填写主密码明文、钥匙文件字节、助记词或完整路径。打印时请断网并使用无留存离线设备。</div>
<h2>01 主密码线索与双因子位置</h2>
<div class="row"><span>主密码记忆线索（仅本人理解）</span><span class="line"></span></div>
<div class="row"><span>主用 U 盘保管位置</span><span class="line"></span></div>
<div class="row"><span>备用 U 盘保管位置</span><span class="line"></span></div>
<div class="row"><span>纸质分片门限</span><span>____ / ____</span><span>分片封套编号</span><span class="line"></span></div>
<h2>02 离线备份索引（3-2-1 策略）</h2>
<div class="grid">
  <div class="cell"><b>主库日常位置</b></div>
  <div class="cell"><b>异品牌冷备 U 盘</b></div>
  <div class="cell"><b>离线归档介质</b></div>
  <div class="cell"><b>异地保管副本</b></div>
</div>
<div class="row"><span>最近一次确认代数（generation）</span><span class="line"></span></div>
<h2>03 应急恢复核对清单</h2>
<ul class="checks">
  <li>□ 断开网络，保留所有原件与候选副本，切勿先做覆盖写入。</li>
  <li>□ 在可信设备上核验主库与备用钥匙文件，确认代数未发生回退。</li>
  <li>□ 恢复完成后，立即导出新的冷备副本并更新本卡日期与代数。</li>
  <li>□ 检查废页与打印残留，将本卡密封存放于物理安全位置。</li>
</ul>
<h2>04 恢复演练记录</h2>
<div class="grid">
  <div class="cell">日期：____ / ____ / ____<br>代数 / 结果：</div>
  <div class="cell">日期：____ / ____ / ____<br>代数 / 结果：</div>
</div>
<footer><span>建卡日期：____ 年 ____ 月 ____ 日</span><span>建议每 90 天冷备、每 180 天演练</span></footer>
</main>
</body>
</html>
"#;

pub fn open_emergency_card() -> Res<()> {
    let path = home().join(CARD);
    if !ordinary(&path) {
        match fs::symlink_metadata(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                atomic_write_opt(&path, EMERGENCY_CARD_HTML.as_bytes(), false)?;
            }
            _ => return Err("emergency.html 路径异常或不是普通文件，请检查后重试。"),
        }
    }
    open_card()
}

pub fn open_card() -> Res<()> {
    let path = home().join(CARD);
    if !ordinary(&path) {
        return Err("请将 emergency.html 放到夜盾同一目录。");
    }
    let wide = wide_path(&path);
    if unsafe {
        ShellExecuteW(
            null_mut(),
            windows_sys::w!("open"),
            wide.as_ptr(),
            null(),
            null(),
            SW_SHOWNORMAL,
        )
    } as isize
        <= 32
    {
        Err("未能用系统默认浏览器打开应急卡。")
    } else {
        Ok(())
    }
}

#[derive(Clone, Default, Debug, PartialEq, Eq)]
pub struct UiMeta {
    pub last_cold_backup: u64,
    pub paper_confirmed: bool,
    pub last_drill: u64,
    pub light_theme: bool,
    pub aliases: BTreeMap<String, String>,
}
fn sanitize_meta_key(s: &str) -> String {
    s.chars()
        .filter(|&c| !c.is_control() && c != '=')
        .take(128)
        .collect::<String>()
        .trim()
        .to_owned()
}
fn sanitize_meta_value(s: &str) -> String {
    s.chars()
        .filter(|&c| !c.is_control())
        .take(128)
        .collect::<String>()
        .trim()
        .to_owned()
}
fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    use std::fmt::Write;
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(64);
    for b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}
pub(crate) fn encode_ui_meta(meta: &UiMeta) -> String {
    let mut out = String::new();
    out.push_str(&format!("last_cold_backup={}\n", meta.last_cold_backup));
    out.push_str(&format!(
        "paper_confirmed={}\n",
        u8::from(meta.paper_confirmed)
    ));
    out.push_str(&format!("last_drill={}\n", meta.last_drill));
    out.push_str(&format!("light_theme={}\n", u8::from(meta.light_theme)));
    for (k, v) in &meta.aliases {
        let key = sanitize_meta_key(k);
        let val = sanitize_meta_value(v);
        if !key.is_empty() && !val.is_empty() {
            out.push_str(&format!("alias.{key}={val}\n"));
        }
    }
    let sum = sha256_hex(out.as_bytes());
    out.push_str(&format!("checksum={sum}\n"));
    out
}
pub(crate) fn decode_ui_meta(s: &str) -> UiMeta {
    let mut checksum_entry: Option<(usize, usize, &str)> = None;
    let mut offset = 0usize;
    for chunk in s.split_inclusive('\n') {
        let trimmed = chunk.trim_end_matches(['\r', '\n']);
        if let Some((k, v)) = trimmed.split_once('=')
            && k.trim() == "checksum"
        {
            if checksum_entry.is_some() {
                return UiMeta::default();
            }
            checksum_entry = Some((offset, offset + chunk.len(), v.trim()));
        }
        offset += chunk.len();
    }
    let Some((start, end, actual_hex)) = checksum_entry else {
        return UiMeta::default();
    };
    if actual_hex.len() != 64 || !actual_hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return UiMeta::default();
    }
    if !s[end..].trim().is_empty() {
        return UiMeta::default();
    }
    let body = &s[..start];
    if !sha256_hex(body.as_bytes()).eq_ignore_ascii_case(actual_hex) {
        return UiMeta::default();
    }
    let mut meta = UiMeta::default();
    for line in body.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        let key = k.trim();
        let val = v.trim();
        match key {
            "last_cold_backup" => {
                if let Ok(n) = val.parse::<u64>() {
                    meta.last_cold_backup = n;
                }
            }
            "paper_confirmed" => {
                meta.paper_confirmed = matches!(val, "1" | "true");
            }
            "last_drill" => {
                if let Ok(n) = val.parse::<u64>() {
                    meta.last_drill = n;
                }
            }
            "light_theme" => {
                meta.light_theme = matches!(val, "1" | "true");
            }
            _ => {
                if let Some(raw_alias_key) = key.strip_prefix("alias.") {
                    let ak = sanitize_meta_key(raw_alias_key);
                    let av = sanitize_meta_value(val);
                    if !ak.is_empty() && !av.is_empty() && meta.aliases.len() < 128 {
                        meta.aliases.insert(ak, av);
                    }
                }
            }
        }
    }
    meta
}
fn ui_meta_path() -> PathBuf {
    home().join("data").join("ui-meta.txt")
}
pub fn load_ui_meta() -> UiMeta {
    let path = ui_meta_path();
    if !ordinary(&path) {
        return UiMeta::default();
    }
    let Ok(mut f) = Files::portable().and_then(|fs| fs.input(&path)) else {
        return UiMeta::default();
    };
    let Ok(meta) = f.metadata() else {
        return UiMeta::default();
    };
    if meta.len() > 65536 {
        return UiMeta::default();
    }
    let mut buf = String::new();
    if f.read_to_string(&mut buf).is_err() {
        return UiMeta::default();
    }
    decode_ui_meta(&buf)
}
pub fn save_ui_meta(meta: &UiMeta) -> Res<()> {
    let path = ui_meta_path();
    let dir = path.parent().ok_or("元数据路径无效。")?;
    match fs::create_dir(dir) {
        Err(e) if e.kind() != std::io::ErrorKind::AlreadyExists => {
            return Err("无法创建 data 目录，请检查权限。");
        }
        _ => (),
    }
    let text = encode_ui_meta(meta);
    atomic_write_opt(&path, text.as_bytes(), true)
}

const HOOK_MARKER: &str = "# NightShield pre-commit hook";
fn sh_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('\'');
    for ch in s.chars() {
        if ch == '\'' {
            out.push_str("'\\''");
        } else {
            out.push(ch);
        }
    }
    out.push('\'');
    out
}
pub fn install_git_hook(repo_dir: &Path) -> Res<PathBuf> {
    if !is_fixed_drive(repo_dir) || pin_tree(repo_dir).is_err() {
        return Err("仅支持在本地固定磁盘的普通 Git 仓库中安装钩子。");
    }
    let git_dir = repo_dir.join(".git");
    let _git_pin = pin_dir(&git_dir).map_err(|_| "未找到有效的 .git 目录。")?;
    let hooks_dir = git_dir.join("hooks");
    let _hooks_pin = pin_dir(&hooks_dir).map_err(|_| "未找到有效的 .git/hooks 目录。")?;
    let exe_path = home().join("usbvault.exe");
    let exe_str = exe_path
        .to_str()
        .ok_or("程序路径无效，无法生成钩子脚本。")?
        .replace('\\', "/");
    if exe_str.chars().any(char::is_control) {
        return Err("程序路径包含非法控制字符。");
    }
    let hook_path = hooks_dir.join("pre-commit");
    match fs::symlink_metadata(&hook_path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Ok(meta) => {
            if !meta.is_file() || meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                return Err("现有 pre-commit 不是普通文件，已取消安装。");
            }
            if meta.len() > 256 * 1024 {
                return Err("现有 pre-commit 体积过大，请手动检查后再安装。");
            }
            let existing = OpenOptions::new()
                .read(true)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(&hook_path)
                .and_then(|mut f| {
                    let mut buf = Vec::new();
                    f.read_to_end(&mut buf)?;
                    Ok(buf)
                })
                .map_err(|_| "无法读取现有 pre-commit 钩子。")?;
            if !String::from_utf8_lossy(&existing).contains(HOOK_MARKER) {
                let bak_path = hooks_dir.join("pre-commit.bak");
                if let Ok(bm) = fs::symlink_metadata(&bak_path)
                    && (!bm.is_file() || bm.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
                {
                    return Err("现有 pre-commit.bak 路径异常，已取消安装。");
                }
                atomic_write_opt(&bak_path, &existing, true)?;
            }
        }
        Err(_) => return Err("无法检查现有 pre-commit 钩子。"),
    }
    let script = format!(
        "#!/bin/sh\n{HOOK_MARKER}\nexec {} scan --staged\n",
        sh_quote(&exe_str)
    );
    atomic_write_opt(&hook_path, script.as_bytes(), true)?;
    Ok(hook_path)
}

#[derive(Clone, Default, Debug)]
pub struct ProxyStats {
    pub running: bool,
    pub addr: String,
    pub token: String,
    pub routes: Vec<String>,
    pub requests: u64,
    pub rx_bytes: u64,
    pub tx_bytes: u64,
    pub blocked_429: u64,
    pub redacted: u64,
    pub error: Option<String>,
}

pub(crate) fn json_value_start<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let bytes = line.as_bytes();
    let needle = key.as_bytes();
    let mut i = 0;
    let mut in_string = false;
    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if b == b'\\' {
                i = (i + 2).min(bytes.len());
                continue;
            }
            if b == b'"' {
                in_string = false;
            }
            i += 1;
            continue;
        }
        if b == b'"' {
            let start = i + 1;
            if start + needle.len() < bytes.len()
                && &bytes[start..start + needle.len()] == needle
                && bytes[start + needle.len()] == b'"'
            {
                let after = line[start + needle.len() + 1..].trim_start();
                if let Some(rest) = after.strip_prefix(':') {
                    return Some(rest.trim_start());
                }
            }
            in_string = true;
        }
        i += 1;
    }
    None
}

fn parse_json_string_prefix(s: &str) -> Option<(String, &str)> {
    let mut chars = s.strip_prefix('"')?.chars();
    let mut out = String::new();
    while let Some(c) = chars.next() {
        match c {
            '"' => return Some((out, chars.as_str())),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'b' => out.push('\x08'),
                'f' => out.push('\x0c'),
                'u' => {
                    let mut hex = [0u8; 4];
                    for slot in &mut hex {
                        let ch = chars.next()?;
                        if !ch.is_ascii_hexdigit() {
                            return None;
                        }
                        *slot = ch as u8;
                    }
                    let code = u32::from_str_radix(std::str::from_utf8(&hex).ok()?, 16).ok()?;
                    if let Some(decoded) = char::from_u32(code) {
                        out.push(decoded);
                    }
                }
                _ => return None,
            },
            other => out.push(other),
        }
    }
    None
}

fn json_str(line: &str, key: &str) -> Option<String> {
    let val = json_value_start(line, key)?;
    parse_json_string_prefix(val).map(|(s, _)| s)
}

fn json_u64(line: &str, key: &str) -> Option<u64> {
    let val = json_value_start(line, key)?;
    let digits_end = val
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(val.len());
    if digits_end == 0 {
        return None;
    }
    val[..digits_end].parse::<u64>().ok()
}

fn json_str_array(line: &str, key: &str) -> Option<Vec<String>> {
    let mut rest = json_value_start(line, key)?.strip_prefix('[')?.trim_start();
    let mut out = Vec::new();
    if rest.starts_with(']') {
        return Some(out);
    }
    loop {
        let (item, tail) = parse_json_string_prefix(rest)?;
        out.push(item);
        let tail = tail.trim_start();
        if let Some(next) = tail.strip_prefix(',') {
            rest = next.trim_start();
        } else if tail.starts_with(']') {
            return Some(out);
        } else {
            return None;
        }
    }
}

fn apply_proxy_event(line: &str, stats: &Arc<Mutex<ProxyStats>>) {
    let Some(event) = json_str(line, "event") else {
        return;
    };
    let mut st = stats.lock().unwrap_or_else(|p| p.into_inner());
    match event.as_str() {
        "ready" => {
            st.running = true;
            if let Some(addr) = json_str(line, "addr") {
                st.addr = addr;
            }
            if let Some(token) = json_str(line, "token") {
                st.token.zeroize();
                st.token = token;
            }
            if let Some(routes) = json_str_array(line, "routes") {
                st.routes = routes;
            }
        }
        "stats" => {
            if let Some(v) = json_u64(line, "requests") {
                st.requests = v;
            }
            if let Some(v) = json_u64(line, "rx_bytes") {
                st.rx_bytes = v;
            }
            if let Some(v) = json_u64(line, "tx_bytes") {
                st.tx_bytes = v;
            }
            if let Some(v) = json_u64(line, "blocked_429") {
                st.blocked_429 = v;
            }
            if let Some(v) = json_u64(line, "redacted") {
                st.redacted = v;
            }
        }
        "error" => {
            if let Some(msg) = json_str(line, "message").or_else(|| json_str(line, "error")) {
                st.error = Some(msg);
            }
        }
        _ => (),
    }
}

const PROXY_STDOUT_LINE_MAX: usize = 64 * 1024;
const PROXY_STDERR_LINE_MAX: usize = 8 * 1024;

fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    out: &mut zeroize::Zeroizing<Vec<u8>>,
    max_bytes: usize,
) -> std::io::Result<Option<bool>> {
    out.clear();
    let mut saw_any = false;
    let mut truncated = false;
    loop {
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            return Ok(saw_any.then_some(truncated));
        }
        saw_any = true;
        if let Some(nl) = chunk.iter().position(|&b| b == b'\n') {
            if !truncated {
                let take = nl.min(max_bytes.saturating_sub(out.len()));
                if take < nl {
                    truncated = true;
                }
                out.extend_from_slice(&chunk[..take]);
            }
            reader.consume(nl + 1);
            return Ok(Some(truncated));
        }
        let len = chunk.len();
        if !truncated {
            let take = len.min(max_bytes.saturating_sub(out.len()));
            if take < len {
                truncated = true;
            }
            out.extend_from_slice(&chunk[..take]);
        }
        reader.consume(len);
    }
}

fn create_kill_on_close_job() -> Option<OwnedHandle> {
    // SAFETY: creating an anonymous job object and configuring extended kill-on-close limits.
    unsafe {
        let handle = CreateJobObjectW(null(), null());
        if handle.is_null() {
            return None;
        }
        let job = OwnedHandle::from_raw_handle(handle);
        let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            std::ptr::from_ref(&info).cast(),
            size_of_val(&info) as u32,
        ) == 0
        {
            return None;
        }
        Some(job)
    }
}

pub struct LiveProxy {
    job: Option<OwnedHandle>,
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    stats: Arc<Mutex<ProxyStats>>,
    reader: Option<thread::JoinHandle<()>>,
    stderr_reader: Option<thread::JoinHandle<()>>,
}

impl LiveProxy {
    fn open_single_link_read_only(path: &Path) -> Res<File> {
        let meta = fs::symlink_metadata(path).map_err(|_| "未找到可信文件或路径不可访问。")?;
        if !meta.is_file() || meta.file_type().is_symlink() {
            return Err("拒绝使用符号链接或非常规文件。");
        }
        let file = OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)
            .map_err(|_| "无法以只读防写入共享方式打开文件。")?;
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        let h = file.as_raw_handle();
        // SAFETY: live disk handle opened above; BY_HANDLE_FILE_INFORMATION is valid output storage.
        let ok = unsafe {
            GetFileType(h) == FILE_TYPE_DISK && GetFileInformationByHandle(h, &mut info) != 0
        };
        if !ok
            || (info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY))
                != 0
            || info.nNumberOfLinks != 1
        {
            return Err("目标文件包含重解析点、目录标志或硬链接，已拒绝。");
        }
        Ok(file)
    }

    fn parse_pin_hex(buf: &[u8]) -> Option<[u8; 32]> {
        let text = std::str::from_utf8(buf).ok()?;
        let trimmed = text.trim_start();
        if trimmed.len() < 64 {
            return None;
        }
        let (hex, tail) = trimmed.split_at(64);
        if !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return None;
        }
        if !tail.is_empty() && !tail.starts_with(char::is_whitespace) {
            return None;
        }
        let mut out = [0u8; 32];
        let hb = hex.as_bytes();
        for i in 0..32 {
            out[i] =
                u8::from_str_radix(std::str::from_utf8(&hb[i * 2..i * 2 + 2]).ok()?, 16).ok()?;
        }
        Some(out)
    }

    fn verify_pinned_proxy(dir: &Path, proxy_path: &Path) -> Res<File> {
        use sha2::{Digest, Sha256};
        let pin_path = dir.join("proxy.sha256");
        let pin_file = Self::open_single_link_read_only(&pin_path)
            .map_err(|_| "缺失或不可信的 proxy.sha256，已拒绝启动未钉扎代理。")?;
        let mut pin_buf = Vec::with_capacity(128);
        pin_file
            .take(4097)
            .read_to_end(&mut pin_buf)
            .map_err(|_| "读取 proxy.sha256 失败。")?;
        if pin_buf.len() > 4096 {
            return Err("proxy.sha256 超出长度限制。");
        }
        let expected =
            Self::parse_pin_hex(&pin_buf).ok_or("proxy.sha256 格式无效，已拒绝启动代理。")?;

        let mut exe_file = Self::open_single_link_read_only(proxy_path)
            .map_err(|_| "未找到可信的 usbvault-proxy.exe。")?;
        let mut hasher = Sha256::new();
        let mut buf = vec![0u8; 64 * 1024];
        let mut total = 0u64;
        loop {
            let n = exe_file
                .read(&mut buf)
                .map_err(|_| "读取 usbvault-proxy.exe 失败。")?;
            if n == 0 {
                break;
            }
            total = total.checked_add(n as u64).ok_or("代理文件大小异常。")?;
            if total > 64 * 1024 * 1024 {
                return Err("usbvault-proxy.exe 超出安全体积上限。");
            }
            hasher.update(&buf[..n]);
        }
        let actual = hasher.finalize();
        let mut diff = 0u8;
        for (a, b) in actual.iter().zip(expected.iter()) {
            diff |= a ^ b;
        }
        if diff != 0 {
            return Err("usbvault-proxy.exe SHA-256 校验不匹配，已拒绝投递口令。");
        }
        Ok(exe_file)
    }

    pub fn start(routes: &Path, key: Option<&Path>, master: &[u8]) -> Res<Self> {
        let dir = home();
        let proxy_path = dir.join(PROXY);
        // 持有只读防写共享句柄跨过 spawn()，消除检查到执行间的替换 TOCTOU。
        let _pinned_proxy = Self::verify_pinned_proxy(&dir, &proxy_path)?;
        let mut cmd = Command::new(&proxy_path);
        cmd.current_dir(&dir)
            .args(["serve", "--vault"])
            .arg(vault_path());
        if let Some(k) = key {
            cmd.arg("--keyfile").arg(k);
        }
        cmd.arg("--routes")
            .arg(routes)
            .arg("--stdin-pass")
            .creation_flags(CREATE_NO_WINDOW)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());

        let job = create_kill_on_close_job();
        let mut child = cmd
            .spawn()
            .map_err(|_| "启动本地安全代理失败，请检查 usbvault-proxy.exe 与权限。")?;
        if let Some(j) = &job {
            // SAFETY: both handles are valid live Windows handles owned by this struct/child.
            let assigned =
                unsafe { AssignProcessToJobObject(j.as_raw_handle(), child.as_raw_handle()) };
            if assigned == 0 {
                // 忽略已嵌套在不支持嵌套作业中的罕见场景，但仍保留 stop()/Drop 回收逻辑。
            }
        }
        let mut stdin = match child.stdin.take() {
            Some(s) => s,
            None => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("无法建立代理标准输入通道。");
            }
        };
        let mut payload = zeroize::Zeroizing::new(Vec::with_capacity(master.len() + 1));
        payload.extend_from_slice(master);
        payload.push(b'\n');
        let send_res = stdin.write_all(&payload).and_then(|()| stdin.flush());
        payload.zeroize();
        if send_res.is_err() {
            drop(stdin);
            let _ = child.kill();
            let _ = child.wait();
            return Err("向代理传递解锁凭据失败。");
        }

        let stats = Arc::new(Mutex::new(ProxyStats {
            running: true,
            ..Default::default()
        }));
        let stdout_handle = child.stdout.take().map(|out| {
            let stats_clone = Arc::clone(&stats);
            thread::spawn(move || {
                let mut reader = BufReader::new(out);
                let mut raw = zeroize::Zeroizing::new(Vec::new());
                loop {
                    match read_bounded_line(&mut reader, &mut raw, PROXY_STDOUT_LINE_MAX) {
                        Ok(None) | Err(_) => break,
                        Ok(Some(true)) => {
                            raw.zeroize();
                            continue;
                        }
                        Ok(Some(false)) => {
                            if let Ok(text) = std::str::from_utf8(&raw) {
                                let trimmed = text.trim();
                                if !trimmed.is_empty() {
                                    apply_proxy_event(trimmed, &stats_clone);
                                }
                            }
                            raw.zeroize();
                        }
                    }
                }
                let mut st = stats_clone.lock().unwrap_or_else(|p| p.into_inner());
                st.running = false;
                st.token.zeroize();
                st.token.clear();
            })
        });
        let stderr_handle = child.stderr.take().map(|err| {
            let stats_clone = Arc::clone(&stats);
            thread::spawn(move || {
                let mut reader = BufReader::new(err);
                let mut raw = zeroize::Zeroizing::new(Vec::new());
                loop {
                    match read_bounded_line(&mut reader, &mut raw, PROXY_STDERR_LINE_MAX) {
                        Ok(None) | Err(_) => break,
                        Ok(Some(_)) => {
                            let text = String::from_utf8_lossy(&raw);
                            let trimmed = text.trim();
                            if !trimmed.is_empty() {
                                let mut st = stats_clone.lock().unwrap_or_else(|p| p.into_inner());
                                if st.error.is_none() {
                                    st.error = Some(trimmed.chars().take(512).collect());
                                }
                            }
                            raw.zeroize();
                        }
                    }
                }
            })
        });

        Ok(Self {
            job,
            child: Some(child),
            stdin: Some(stdin),
            stats,
            reader: stdout_handle,
            stderr_reader: stderr_handle,
        })
    }

    pub fn is_running(&self) -> bool {
        self.stats.lock().unwrap_or_else(|p| p.into_inner()).running
    }

    pub fn stats(&self) -> ProxyStats {
        self.stats.lock().unwrap_or_else(|p| p.into_inner()).clone()
    }

    pub fn stop(&mut self) {
        drop(self.stdin.take());
        if let Some(mut child) = self.child.take() {
            let deadline = Instant::now() + Duration::from_millis(300);
            loop {
                match child.try_wait() {
                    Ok(Some(_)) => break,
                    Ok(None) if Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(15));
                    }
                    _ => {
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                }
            }
        }
        drop(self.job.take());
        if let Some(handle) = self.reader.take() {
            let _ = handle.join();
        }
        if let Some(handle) = self.stderr_reader.take() {
            let _ = handle.join();
        }
        let mut st = self.stats.lock().unwrap_or_else(|p| p.into_inner());
        st.running = false;
        st.token.zeroize();
        st.token.clear();
    }
}

impl Drop for LiveProxy {
    fn drop(&mut self) {
        self.stop();
    }
}

#[cfg(test)]
mod ipc_tests {
    use super::*;
    use windows_sys::Win32::System::Pipes::{
        CreateNamedPipeW, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_MESSAGE,
    };

    fn local_pair() -> (File, File) {
        let name = format!(
            r"\\.\pipe\nightshield-test-{:016x}",
            getrandom::u64().unwrap()
        );
        // SAFETY: unique, local-only test pipe. Both ends are owned in this test.
        let raw = unsafe {
            CreateNamedPipeW(
                wide_str(&name).as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_REJECT_REMOTE_CLIENTS,
                1,
                8192,
                8192,
                100,
                null(),
            )
        };
        assert_ne!(raw, INVALID_HANDLE_VALUE);
        // SAFETY: take sole ownership of the newly-created server handle.
        let server = unsafe { File::from_raw_handle(raw) };
        let client = OpenOptions::new()
            .access_mode(FILE_READ_DATA | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE)
            .open(name)
            .unwrap();
        (server, client)
    }

    #[test]
    fn gui_message_accepts_one_byte_and_acknowledges() {
        let (mut server, mut client) = local_pair();
        let worker = thread::spawn(move || {
            let mut data = [0u8; 16];
            assert_eq!(server.read(&mut data).unwrap(), 4);
            server.write_all(&[1]).unwrap();
            assert_eq!(server.read(&mut data).unwrap(), 1);
        });
        let reply = exchange_message(&mut client, b"test", Duration::from_secs(2)).unwrap();
        assert!(reply.as_slice() == [1]);
        drop(client);
        worker.join().unwrap();
    }

    #[test]
    fn gui_message_rejects_oversize_and_times_out_without_a_reply() {
        let (mut server, mut client) = local_pair();
        let start = Instant::now();
        assert!(matches!(
            exchange_message(&mut client, b"test", Duration::from_millis(30)),
            Err("伴侣响应超时。")
        ));
        assert!(start.elapsed() < Duration::from_secs(2));
        server.write_all(&[0; 4097]).unwrap();
        assert!(matches!(
            exchange_message(&mut client, b"test", Duration::from_secs(1)),
            Err("伴侣响应超过安全上限。")
        ));
    }

    #[test]
    fn helper_captures_final_output_without_waiting_for_an_open_pipe() {
        let mut cmd = Command::new(std::env::current_exe().unwrap());
        cmd.arg("--list").creation_flags(CREATE_NO_WINDOW);
        let output = run_command_with_timeout(&mut cmd, Duration::from_secs(5), || true).unwrap();
        assert!(output.success && !output.stdout.is_empty() && output.stderr.is_empty());
        let (mut server, mut client) = local_pair();
        server.write_all(b"test").unwrap();
        let mut bytes = vec![];
        drain_ready(&mut client, &mut bytes, 4).unwrap();
        assert!(bytes == b"test");
        server.write_all(b"extra").unwrap();
        assert!(drain_ready(&mut client, &mut bytes, 4).is_err());
    }
}
