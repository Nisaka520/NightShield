use crate::{
    ERR, Result, binding,
    command::{self, MAX, Request},
    ensure, protection, wide,
};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr::{from_mut, null_mut},
    thread,
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::*,
    Security::{
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
        },
        Cryptography::*,
        *,
    },
    Storage::FileSystem::*,
    System::{Pipes::*, Threading::*},
};

pub const NOT_RUNNING: &str = "守护进程未运行";
const UNAVAILABLE: &str = "守护进程未运行或正在处理其他请求";
const WAIT: Duration = Duration::from_millis(5);
pub type Reply = [u8; 3];
pub const OK: Reply = [1, 0, 0];
pub const DENIED: Reply = [0, 0, 0];

struct Local(*mut std::ffi::c_void);
impl Drop for Local {
    fn drop(&mut self) {
        // SAFETY: only LocalAlloc-owned pointers enter this wrapper.
        unsafe {
            LocalFree(self.0);
        }
    }
}

#[derive(PartialEq, Eq)]
struct User {
    sid: String,
    session: u32,
    login: (i32, u32),
    elevated: u32,
    integrity: String,
}
fn sid_string(sid: PSID) -> Result<String> {
    let mut ptr = null_mut();
    // SAFETY: SID belongs to a live token information buffer. The resulting
    // system-allocated string is terminated and released on scope exit.
    unsafe {
        ensure(ConvertSidToStringSidW(sid, &mut ptr) != 0)?;
        let _guard = Local(ptr.cast());
        let mut n = 0;
        while *ptr.add(n) != 0 {
            n += 1
        }
        String::from_utf16(std::slice::from_raw_parts(ptr, n)).map_err(|_| ERR)
    }
}
fn info(token: &OwnedHandle, kind: TOKEN_INFORMATION_CLASS, buf: &mut [u64; 512]) -> Result<()> {
    let mut n = 0;
    // Some fixed-size token classes reject an oversized result buffer.
    let len = if kind == TokenSessionId || kind == TokenElevation {
        size_of::<u32>()
    } else if kind == TokenStatistics {
        size_of::<TOKEN_STATISTICS>()
    } else {
        size_of_val(buf)
    };
    // SAFETY: aligned output with the actual available byte length.
    ensure(
        unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                kind,
                buf.as_mut_ptr().cast(),
                len as u32,
                &mut n,
            )
        } != 0,
    )
}
fn user(process: HANDLE) -> Result<User> {
    let mut raw = null_mut();
    // SAFETY: the caller owns the process handle or supplies the pseudo-handle.
    // Every cast below corresponds exactly to its successful token query.
    unsafe {
        ensure(OpenProcessToken(process, TOKEN_QUERY, &mut raw) != 0)?;
        let token = OwnedHandle::from_raw_handle(raw);
        let mut buf = [0u64; 512];
        info(&token, TokenUser, &mut buf)?;
        let sid = sid_string((*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid)?;
        info(&token, TokenStatistics, &mut buf)?;
        let id = (*buf.as_ptr().cast::<TOKEN_STATISTICS>()).AuthenticationId;
        info(&token, TokenSessionId, &mut buf)?;
        let session = *buf.as_ptr().cast::<u32>();
        info(&token, TokenElevation, &mut buf)?;
        let elevated = (*buf.as_ptr().cast::<TOKEN_ELEVATION>()).TokenIsElevated;
        info(&token, TokenIntegrityLevel, &mut buf)?;
        let integrity = sid_string((*buf.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid)?;
        Ok(User {
            sid,
            session,
            login: (id.HighPart, id.LowPart),
            elevated,
            integrity,
        })
    }
}

struct Endpoint {
    path: String,
    owner: User,
    image: String,
}
impl Endpoint {
    fn new_kind(kind: &str) -> Result<Self> {
        // SAFETY: a borrowed current-process pseudo-handle.
        let owner = user(unsafe { GetCurrentProcess() })?;
        let image = binding::image()?;
        let hash = protection::digest(b"usbvault-dongle/pipe/v1\0", &[image.as_bytes()])?;
        let tag = u128::from_le_bytes(hash[..16].try_into().unwrap());
        let path = format!(
            r"\\.\pipe\usbvault-dongle-{}-{}-{tag:032x}-{kind}",
            owner.sid, owner.session
        );
        Ok(Self { path, owner, image })
    }

    fn new(control: bool) -> Result<Self> {
        Self::new_kind(if control { "control" } else { "job" })
    }

    fn peer(&self, pipe: &File, server_end: bool) -> Result<OwnedHandle> {
        let mut pid = 0;
        let h = pipe.as_raw_handle();
        // SAFETY: the pipe stays connected. Pin the peer object while checking
        // its token and executable and retain it through the transaction.
        unsafe {
            let ok = if server_end {
                GetNamedPipeClientProcessId(h, &mut pid)
            } else {
                GetNamedPipeServerProcessId(h, &mut pid)
            };
            ensure(ok != 0 && pid != 0)?;
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid);
            ensure(!process.is_null())?;
            let owned = OwnedHandle::from_raw_handle(process);
            ensure(user(process)? == self.owner)?;
            let mut name = vec![0u16; 32768];
            let mut n = name.len() as u32;
            ensure(QueryFullProcessImageNameW(process, 0, name.as_mut_ptr(), &mut n) != 0)?;
            let name = String::from_utf16(&name[..n as usize]).map_err(|_| ERR)?;
            ensure(
                name.eq_ignore_ascii_case(&self.image)
                    && WaitForSingleObject(process, 0) == WAIT_TIMEOUT,
            )?;
            Ok(owned)
        }
    }

    fn open(&self) -> Result<File> {
        self.open_access(FILE_READ_DATA | FILE_WRITE_DATA | SYNCHRONIZE)
    }

    fn open_access(&self, access: u32) -> Result<File> {
        let end = Instant::now() + Duration::from_millis(2000);
        loop {
            match OpenOptions::new()
                .access_mode(access)
                .security_qos_flags(SECURITY_IDENTIFICATION | SECURITY_SQOS_PRESENT)
                .open(&self.path)
            {
                Ok(f) => return Ok(f),
                Err(e) if e.raw_os_error() == Some(ERROR_FILE_NOT_FOUND as i32) => {
                    return Err(NOT_RUNNING);
                }
                Err(e)
                    if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && Instant::now() < end =>
                {
                    thread::sleep(WAIT)
                }
                Err(_) => return Err(UNAVAILABLE),
            }
        }
    }
}

pub enum Response {
    Status(Reply),
    Exit(u32),
}
impl From<Reply> for Response {
    fn from(r: Reply) -> Self {
        Self::Status(r)
    }
}
pub fn client(control: bool, packet: &[u8]) -> Result<Reply> {
    match exchange(control, packet)? {
        Response::Status(r) => Ok(r),
        Response::Exit(_) => Err(ERR),
    }
}
pub fn exchange(control: bool, packet: &[u8]) -> Result<Response> {
    let ep = Endpoint::new(control)?;
    let mut pipe = ep.open()?;
    let _peer = ep.peer(&pipe, false)?;
    ensure(pipe.write(packet).map_err(|_| ERR)? == packet.len())?;
    let mut reply = DENIED;
    pipe.read_exact(&mut reply).map_err(|_| ERR)?;
    let result = if reply == [4, 0, 0] {
        let mut raw = [0u8; 4];
        pipe.read_exact(&mut raw).map_err(|_| ERR)?;
        Response::Exit(u32::from_le_bytes(raw))
    } else {
        Response::Status(reply)
    };
    let _ = pipe.write(&[1]);
    Ok(result)
}

pub struct Server {
    ep: Endpoint,
    pipe: File,
    control: bool,
}

#[cfg(test)]
pub fn test_path() -> String {
    Endpoint::new(true).unwrap().path
}

#[cfg(test)]
pub fn test_foreign_client(path: String) {
    let mut ep = Endpoint::new(true).unwrap();
    assert!(ep.path != path && path.starts_with(r"\\.\pipe\usbvault-dongle-"));
    ep.path = path;
    let mut pipe = ep.open().unwrap();
    // The synthetic foreign executable can open the owner's pipe, but the
    // server must disconnect it before processing even a status request.
    if pipe.write_all(b"status").is_ok() {
        assert!(pipe.read_exact(&mut [0u8; 3]).is_err());
    }
}

impl Server {
    pub fn new(control: bool) -> Result<Self> {
        let ep = Endpoint::new(control)?;
        let pipe = owner_pipe(&ep.path, false)?;
        Ok(Self { ep, pipe, control })
    }
}

pub fn owner_pipe(path: &str, ssh: bool) -> Result<File> {
    owner_pipe_sized(path, ssh, if ssh { 16384 } else { 4096 })
}

fn owner_pipe_sized(path: &str, ssh: bool, out_buf: u32) -> Result<File> {
    // SSH clients use GENERIC_READ | GENERIC_WRITE. Only the owner can
    // open this random endpoint, with exactly one instance allowed.
    let rights = if ssh { "GRGW" } else { "0x0012019b" };
    let owner = user(unsafe { GetCurrentProcess() })?;
    let sddl = wide(&format!("O:{0}D:P(A;;{rights};;;{0})", owner.sid));
    let mut sd = null_mut();
    // SAFETY: the descriptor is live until CreateNamedPipeW has copied it.
    let pipe = unsafe {
        ensure(
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut sd,
                null_mut(),
            ) != 0,
        )?;
        let _sd = Local(sd.cast());
        let attr = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let h = CreateNamedPipeW(
            wide(path).as_ptr(),
            PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE,
            (if ssh {
                PIPE_TYPE_BYTE
            } else {
                PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE
            }) | PIPE_REJECT_REMOTE_CLIENTS
                | PIPE_NOWAIT,
            1,
            out_buf,
            MAX as u32,
            500,
            &attr,
        );
        if h == INVALID_HANDLE_VALUE {
            return Err("无法独占本地管道，可能已有守护进程");
        }
        File::from_raw_handle(h)
    };
    Ok(pipe)
}
impl Server {
    fn receive(&mut self, buf: &mut [u8]) -> Result<usize> {
        let end = Instant::now() + Duration::from_millis(800);
        loop {
            let mut n = 0;
            // SAFETY: synchronous nonblocking message mode, one bounded read.
            if unsafe {
                ReadFile(
                    self.pipe.as_raw_handle(),
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    from_mut(&mut n),
                    null_mut(),
                )
            } != 0
            {
                ensure(n > 0)?;
                return Ok(n as usize);
            }
            // SAFETY: no intervening Win32 call after ReadFile.
            if unsafe { GetLastError() } != ERROR_NO_DATA || Instant::now() >= end {
                return Err(ERR);
            }
            thread::sleep(WAIT);
        }
    }

    fn serve<R: Into<Response>>(
        &mut self,
        handle: &mut impl FnMut(Request<'_>) -> R,
    ) -> Result<()> {
        let peer = self.ep.peer(&self.pipe, true)?;
        let mut packet = vec![0u8; MAX];
        let n = self.receive(&mut packet)?;
        // SAFETY: pinned peer must still be alive after sending the request.
        ensure(unsafe { WaitForSingleObject(peer.as_raw_handle(), 0) } == WAIT_TIMEOUT)?;
        let response = command::decode(&packet[..n])
            .and_then(|args| {
                let req = Request::parse(&args)?;
                ensure(req.control() == self.control)?;
                Ok(handle(req).into())
            })
            .unwrap_or(Response::Status(DENIED));
        let reply = match response {
            Response::Status(r) => r,
            Response::Exit(_) => [4, 0, 0],
        };
        ensure(self.pipe.write(&reply).map_err(|_| ERR)? == reply.len())?;
        if let Response::Exit(code) = response {
            ensure(self.pipe.write(&code.to_le_bytes()).map_err(|_| ERR)? == 4)?;
        }
        // Bound the wait before disconnecting. A reader acknowledges receipt
        // to avoid FlushFileBuffers blocking the control loop indefinitely.
        let _ = self.receive(&mut [0u8; 1]);
        Ok(())
    }

    pub fn listen<R: Into<Response>>(
        mut self,
        stop: impl Fn() -> bool,
        mut handle: impl FnMut(Request<'_>) -> R,
    ) {
        let h = self.pipe.as_raw_handle();
        while !stop() {
            // SAFETY: an exclusively owned synchronous PIPE_NOWAIT instance.
            let status = unsafe {
                if ConnectNamedPipe(h, null_mut()) != 0 {
                    continue;
                }
                GetLastError()
            };
            match status {
                ERROR_PIPE_LISTENING => {
                    thread::sleep(WAIT);
                    continue;
                }
                ERROR_PIPE_CONNECTED => {
                    let _ = self.serve(&mut handle);
                }
                ERROR_NO_DATA => (),
                _ => break,
            }
            // SAFETY: the request and its pinned peer are out of scope.
            unsafe {
                DisconnectNamedPipe(h);
            }
        }
    }
}

pub(crate) fn encode_gui_reply(path: &str, phrase: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let pb = path.as_bytes();
    ensure(!pb.is_empty() && !phrase.is_empty())?;
    let total = 1usize
        .checked_add(2)
        .and_then(|v| v.checked_add(pb.len()))
        .and_then(|v| v.checked_add(2))
        .and_then(|v| v.checked_add(phrase.len()))
        .ok_or(ERR)?;
    ensure(total <= 4096 && pb.len() <= u16::MAX as usize && phrase.len() <= u16::MAX as usize)?;
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(total));
    out.push(1);
    out.extend_from_slice(&(pb.len() as u16).to_le_bytes());
    out.extend_from_slice(pb);
    out.extend_from_slice(&(phrase.len() as u16).to_le_bytes());
    out.extend_from_slice(phrase);
    Ok(out)
}

const MAX_GUI_IMAGE_BYTES: u64 = 256 * 1024 * 1024;
const MAX_PIN_FILE_BYTES: u64 = 4096;

struct AlgGuard(BCRYPT_ALG_HANDLE);
impl Drop for AlgGuard {
    fn drop(&mut self) {
        // SAFETY: owned CNG algorithm provider opened by BCryptOpenAlgorithmProvider.
        unsafe {
            BCryptCloseAlgorithmProvider(self.0, 0);
        }
    }
}

struct HashGuard(BCRYPT_HASH_HANDLE);
impl Drop for HashGuard {
    fn drop(&mut self) {
        // SAFETY: owned CNG hash handle created by BCryptCreateHash.
        unsafe {
            BCryptDestroyHash(self.0);
        }
    }
}

pub(crate) fn digest_eq(a: &[u8; 32], b: &[u8; 32]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn hex_val(b: u8) -> Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(ERR),
    }
}

pub(crate) fn parse_hex_sha256(raw: &[u8]) -> Result<[u8; 32]> {
    let raw = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(raw);
    let start = raw
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .ok_or(ERR)?;
    let hex = raw.get(start..start + 64).ok_or(ERR)?;
    let mut out = [0u8; 32];
    for (i, pair) in hex.as_chunks::<2>().0.iter().enumerate() {
        out[i] = (hex_val(pair[0])? << 4) | hex_val(pair[1])?;
    }
    let tail = &raw[start + 64..];
    if !tail.is_empty() && !tail.iter().all(|b| b.is_ascii_whitespace()) {
        let name = tail.strip_prefix(b"  ").ok_or(ERR)?;
        let name = name
            .strip_suffix(b"\r\n")
            .or_else(|| name.strip_suffix(b"\n"))
            .or_else(|| name.strip_suffix(b"\r"))
            .unwrap_or(name);
        ensure(!name.is_empty() && name.iter().all(|&b| b >= 0x20 && b != 0x7f))?;
    }
    Ok(out)
}

#[repr(C)]
#[derive(Default)]
struct FileBasicInfo {
    creation_time: i64,
    last_access_time: i64,
    last_write_time: i64,
    change_time: i64,
    file_attributes: u32,
}

const FILE_BASIC_INFO: i32 = 0;

unsafe extern "system" {
    fn GetFileInformationByHandleEx(
        hfile: HANDLE,
        file_information_class: i32,
        lp_file_information: *mut std::ffi::c_void,
        dw_buffer_size: u32,
    ) -> i32;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct FileStamp {
    volume_serial: u32,
    index_high: u32,
    index_low: u32,
    size_high: u32,
    size_low: u32,
    write_high: u32,
    write_low: u32,
    change_time: i64,
}

impl FileStamp {
    fn from_info(info: &BY_HANDLE_FILE_INFORMATION, change_time: i64) -> Self {
        Self {
            volume_serial: info.dwVolumeSerialNumber,
            index_high: info.nFileIndexHigh,
            index_low: info.nFileIndexLow,
            size_high: info.nFileSizeHigh,
            size_low: info.nFileSizeLow,
            write_high: info.ftLastWriteTime.dwHighDateTime,
            write_low: info.ftLastWriteTime.dwLowDateTime,
            change_time,
        }
    }
}

pub(crate) fn open_regular_no_write_share(path: &str) -> Result<(File, FileStamp)> {
    let meta = std::fs::symlink_metadata(path).map_err(|_| ERR)?;
    ensure(meta.is_file() && !meta.is_symlink())?;
    let file = OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .map_err(|_| ERR)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    let mut basic = FileBasicInfo::default();
    let h = file.as_raw_handle();
    // SAFETY: live disk handle opened above; output structs have exact sizes.
    unsafe {
        ensure(GetFileType(h) == FILE_TYPE_DISK)?;
        ensure(GetFileInformationByHandle(h, &mut info) != 0)?;
        ensure(
            GetFileInformationByHandleEx(
                h,
                FILE_BASIC_INFO,
                from_mut(&mut basic).cast(),
                size_of::<FileBasicInfo>() as u32,
            ) != 0,
        )?;
    }
    ensure(info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DIRECTORY) == 0)?;
    ensure(info.nNumberOfLinks == 1)?;
    Ok((file, FileStamp::from_info(&info, basic.change_time)))
}

pub(crate) fn hash_open_file(file: &mut File) -> Result<[u8; 32]> {
    file.seek(SeekFrom::Start(0)).map_err(|_| ERR)?;
    let mut alg = null_mut();
    let mut hash = null_mut();
    let mut out = [0u8; 32];
    let mut buf = vec![0u8; 64 * 1024];
    let mut total = 0u64;
    // SAFETY: stable input/output buffers; AlgGuard outlives HashGuard via declaration order.
    unsafe {
        ensure(
            BCryptOpenAlgorithmProvider(&mut alg, BCRYPT_SHA256_ALGORITHM, std::ptr::null(), 0)
                >= 0,
        )?;
        let alg = AlgGuard(alg);
        ensure(BCryptCreateHash(alg.0, &mut hash, null_mut(), 0, std::ptr::null(), 0, 0) >= 0)?;
        let hash = HashGuard(hash);
        loop {
            let n = file.read(&mut buf).map_err(|_| ERR)?;
            if n == 0 {
                break;
            }
            total = total.checked_add(n as u64).ok_or(ERR)?;
            ensure(total <= MAX_GUI_IMAGE_BYTES)?;
            ensure(BCryptHashData(hash.0, buf.as_ptr(), n as u32, 0) >= 0)?;
        }
        ensure(BCryptFinishHash(hash.0, out.as_mut_ptr(), out.len() as u32, 0) >= 0)?;
    }
    Ok(out)
}

fn hash_file_exclusive(path: &str) -> Result<[u8; 32]> {
    let (mut file, _) = open_regular_no_write_share(path)?;
    hash_open_file(&mut file)
}

#[cfg(test)]
pub(crate) fn verify_pinned_hash(path: &str, expected: &[u8; 32]) -> Result<()> {
    let actual = hash_file_exclusive(path)?;
    ensure(digest_eq(&actual, expected))
}

fn verify_pinned_hash_cached(
    path: &str,
    expected: &[u8; 32],
    cache: &std::sync::Mutex<Option<FileStamp>>,
) -> Result<()> {
    let (mut file, stamp) = open_regular_no_write_share(path)?;
    if let Ok(guard) = cache.lock()
        && *guard == Some(stamp)
    {
        return Ok(());
    }
    let actual = hash_open_file(&mut file)?;
    ensure(digest_eq(&actual, expected))?;
    if let Ok(mut guard) = cache.lock() {
        *guard = Some(stamp);
    }
    drop(file);
    Ok(())
}

pub(crate) fn load_pinned_hash(pin_path: &Path, _target_image: &str) -> Option<[u8; 32]> {
    let meta = std::fs::symlink_metadata(pin_path).ok()?;
    if !meta.is_file() || meta.is_symlink() {
        return None;
    }
    let (file, _) = open_regular_no_write_share(pin_path.to_str()?).ok()?;
    let mut buf = Vec::with_capacity(128);
    file.take(MAX_PIN_FILE_BYTES + 1)
        .read_to_end(&mut buf)
        .ok()?;
    if buf.len() as u64 > MAX_PIN_FILE_BYTES {
        return None;
    }
    parse_hex_sha256(&buf).ok()
}

fn load_pinned_gui_hash(home: &Path, gui_image: &str) -> Option<[u8; 32]> {
    load_pinned_hash(&home.join("gui.sha256"), gui_image)
}

fn gui_pipe_path(owner: &User, suffix: &str) -> Result<String> {
    let image = binding::image()?;
    let hash = protection::digest(b"usbvault-dongle/pipe/v1\0", &[image.as_bytes()])?;
    let tag = u128::from_le_bytes(hash[..16].try_into().unwrap());
    Ok(format!(
        r"\\.\pipe\usbvault-dongle-{}-{}-{tag:032x}-{suffix}",
        owner.sid, owner.session
    ))
}

fn pipe_receive(pipe: &File, buf: &mut [u8]) -> Result<usize> {
    let end = Instant::now() + Duration::from_millis(800);
    loop {
        let mut n = 0;
        // SAFETY: synchronous nonblocking message mode, one bounded read.
        if unsafe {
            ReadFile(
                pipe.as_raw_handle(),
                buf.as_mut_ptr(),
                buf.len() as u32,
                from_mut(&mut n),
                null_mut(),
            )
        } != 0
        {
            ensure(n > 0)?;
            return Ok(n as usize);
        }
        // SAFETY: no intervening Win32 call after ReadFile.
        if unsafe { GetLastError() } != ERROR_NO_DATA || Instant::now() >= end {
            return Err(ERR);
        }
        thread::sleep(WAIT);
    }
}

pub enum GuiRequest {
    Unlock,
    Sync,
    Lock,
    Eject,
}

pub enum GuiReply {
    Unlocked(
        String,
        usbvault_platform::security::LockedSecret<usbvault_core::crypto::Secret>,
    ),
    Ok,
    Denied,
}

pub enum GuiControlRequest {
    Lock,
    Eject,
    Status,
}

pub enum GuiControlReply {
    Ok,
    Status(Reply),
}

pub(crate) enum GuiControlBytes {
    One([u8; 1]),
    Three([u8; 3]),
}

impl GuiControlBytes {
    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            Self::One(b) => b,
            Self::Three(b) => b,
        }
    }
}

pub(crate) fn dispatch_gui_control(
    packet: &[u8],
    handle: &mut impl FnMut(GuiControlRequest) -> GuiControlReply,
) -> Result<GuiControlBytes> {
    let req = match packet {
        b"gui-lock-v1" => GuiControlRequest::Lock,
        b"gui-eject-v1" => GuiControlRequest::Eject,
        b"gui-status-v1" => GuiControlRequest::Status,
        _ => return Err(ERR),
    };
    Ok(match handle(req) {
        GuiControlReply::Ok => GuiControlBytes::One([1u8]),
        GuiControlReply::Status(reply) => GuiControlBytes::Three(reply),
    })
}

struct GuiEndpoint {
    owner: User,
    gui_image: String,
    pinned_gui_hash: Option<[u8; 32]>,
    verified_stamp: std::sync::Mutex<Option<FileStamp>>,
    use_cache: bool,
}

impl GuiEndpoint {
    fn new(suffix: &str, use_cache: bool) -> Result<(Self, File)> {
        // SAFETY: a borrowed current-process pseudo-handle.
        let owner = user(unsafe { GetCurrentProcess() })?;
        let path = gui_pipe_path(&owner, suffix)?;
        let home = binding::home()?;
        let gui_path = home.join("nightshield-gui.exe");
        let gui_image = gui_path.to_str().ok_or(ERR)?.to_owned();
        let pinned_gui_hash = load_pinned_gui_hash(&home, &gui_image);
        let pipe = owner_pipe(&path, false)?;
        Ok((
            Self {
                owner,
                gui_image,
                pinned_gui_hash,
                verified_stamp: std::sync::Mutex::new(None),
                use_cache,
            },
            pipe,
        ))
    }

    fn peer_gui(&self, pipe: &File) -> Result<OwnedHandle> {
        let Some(expected) = &self.pinned_gui_hash else {
            return Err(ERR);
        };
        let meta = std::fs::symlink_metadata(&self.gui_image).map_err(|_| ERR)?;
        ensure(meta.is_file() && !meta.is_symlink())?;
        let mut pid = 0;
        let h = pipe.as_raw_handle();
        // SAFETY: the pipe stays connected while checking client token, path, and liveness.
        let owned = unsafe {
            ensure(GetNamedPipeClientProcessId(h, &mut pid) != 0 && pid != 0)?;
            let process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, 0, pid);
            ensure(!process.is_null())?;
            let owned = OwnedHandle::from_raw_handle(process);
            ensure(user(process)? == self.owner)?;
            let mut name = vec![0u16; 32768];
            let mut n = name.len() as u32;
            ensure(QueryFullProcessImageNameW(process, 0, name.as_mut_ptr(), &mut n) != 0)?;
            let name = String::from_utf16(&name[..n as usize]).map_err(|_| ERR)?;
            ensure(
                name.eq_ignore_ascii_case(&self.gui_image)
                    && WaitForSingleObject(process, 0) == WAIT_TIMEOUT,
            )?;
            owned
        };
        if self.use_cache {
            verify_pinned_hash_cached(&self.gui_image, expected, &self.verified_stamp)?;
        } else {
            let actual = hash_file_exclusive(&self.gui_image)?;
            ensure(digest_eq(&actual, expected))?;
        }
        Ok(owned)
    }
}

pub struct GuiServer {
    ep: GuiEndpoint,
    pipe: File,
}

impl GuiServer {
    pub fn new() -> Result<Self> {
        let (ep, pipe) = GuiEndpoint::new("gui", false)?;
        Ok(Self { ep, pipe })
    }

    fn serve(&mut self, handle: &mut impl FnMut(GuiRequest) -> GuiReply) -> Result<()> {
        let peer = self.ep.peer_gui(&self.pipe)?;
        let mut packet = [0u8; 64];
        let n = pipe_receive(&self.pipe, &mut packet)?;
        // SAFETY: pinned peer must still be alive after sending the request.
        ensure(unsafe { WaitForSingleObject(peer.as_raw_handle(), 0) } == WAIT_TIMEOUT)?;
        let req = match &packet[..n] {
            b"gui-unlock-v1" => GuiRequest::Unlock,
            b"gui-sync-v1" => GuiRequest::Sync,
            b"gui-lock-v1" => GuiRequest::Lock,
            b"gui-eject-v1" => GuiRequest::Eject,
            _ => return Err(ERR),
        };
        match handle(req) {
            GuiReply::Unlocked(path, phrase) => match encode_gui_reply(&path, phrase.as_slice()) {
                Ok(reply) => {
                    ensure(self.pipe.write(&reply).map_err(|_| ERR)? == reply.len())?;
                }
                Err(_) => {
                    ensure(self.pipe.write(&[0u8]).map_err(|_| ERR)? == 1)?;
                }
            },
            GuiReply::Ok => {
                ensure(self.pipe.write(&[1u8]).map_err(|_| ERR)? == 1)?;
            }
            GuiReply::Denied => {
                ensure(self.pipe.write(&[0u8]).map_err(|_| ERR)? == 1)?;
            }
        }
        let _ = pipe_receive(&self.pipe, &mut [0u8; 1]);
        Ok(())
    }

    pub fn listen(
        mut self,
        stop: impl Fn() -> bool,
        mut handle: impl FnMut(GuiRequest) -> GuiReply,
    ) {
        let h = self.pipe.as_raw_handle();
        while !stop() {
            // SAFETY: an exclusively owned synchronous PIPE_NOWAIT instance.
            let status = unsafe {
                if ConnectNamedPipe(h, null_mut()) != 0 {
                    continue;
                }
                GetLastError()
            };
            match status {
                ERROR_PIPE_LISTENING => {
                    thread::sleep(WAIT);
                    continue;
                }
                ERROR_PIPE_CONNECTED => {
                    let _ = self.serve(&mut handle);
                }
                ERROR_NO_DATA => (),
                _ => break,
            }
            // SAFETY: the request and its pinned peer are out of scope.
            unsafe {
                DisconnectNamedPipe(h);
            }
        }
    }
}

pub struct GuiControlServer {
    ep: GuiEndpoint,
    pipe: File,
}

impl GuiControlServer {
    pub fn new() -> Result<Self> {
        let (ep, pipe) = GuiEndpoint::new("guictl", true)?;
        Ok(Self { ep, pipe })
    }

    fn serve(
        &mut self,
        handle: &mut impl FnMut(GuiControlRequest) -> GuiControlReply,
    ) -> Result<()> {
        let peer = self.ep.peer_gui(&self.pipe)?;
        let mut packet = [0u8; 64];
        let n = pipe_receive(&self.pipe, &mut packet)?;
        // SAFETY: pinned peer must still be alive after sending the request.
        ensure(unsafe { WaitForSingleObject(peer.as_raw_handle(), 0) } == WAIT_TIMEOUT)?;
        let out = dispatch_gui_control(&packet[..n], handle)?;
        let bytes = out.as_slice();
        ensure(self.pipe.write(bytes).map_err(|_| ERR)? == bytes.len())?;
        let _ = pipe_receive(&self.pipe, &mut [0u8; 1]);
        Ok(())
    }

    pub fn listen(
        mut self,
        stop: impl Fn() -> bool,
        mut handle: impl FnMut(GuiControlRequest) -> GuiControlReply,
    ) {
        let h = self.pipe.as_raw_handle();
        while !stop() {
            // SAFETY: an exclusively owned synchronous PIPE_NOWAIT instance.
            let status = unsafe {
                if ConnectNamedPipe(h, null_mut()) != 0 {
                    continue;
                }
                GetLastError()
            };
            match status {
                ERROR_PIPE_LISTENING => {
                    thread::sleep(WAIT);
                    continue;
                }
                ERROR_PIPE_CONNECTED => {
                    let _ = self.serve(&mut handle);
                }
                ERROR_NO_DATA => (),
                _ => break,
            }
            // SAFETY: the request and its pinned peer are out of scope.
            unsafe {
                DisconnectNamedPipe(h);
            }
        }
    }
}

const HARNESS_MAX_REPLY: usize = 16384;
const HARNESS_MAX_REQUEST: usize = 32768;
const HARNESS_OVERFLOW_JSON: &[u8] = "{\"ready\":false,\"reason\":\"响应超出上限\"}".as_bytes();

fn pipe_read_message(
    pipe: &File,
    max_len: usize,
    deadline: Instant,
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(512));
    let mut chunk = zeroize::Zeroizing::new([0u8; 4096]);
    loop {
        let mut n = 0u32;
        // SAFETY: message-mode pipe read loop handling ERROR_MORE_DATA and ERROR_NO_DATA.
        let ok = unsafe {
            ReadFile(
                pipe.as_raw_handle(),
                chunk.as_mut_ptr(),
                chunk.len() as u32,
                &mut n,
                null_mut(),
            )
        };
        if ok != 0 {
            if n > 0 {
                ensure(out.len() + n as usize <= max_len)?;
                out.extend_from_slice(&chunk[..n as usize]);
            }
            break;
        }
        // SAFETY: read last error immediately after ReadFile.
        let err = unsafe { GetLastError() };
        if err == ERROR_MORE_DATA {
            if n > 0 {
                ensure(out.len() + n as usize <= max_len)?;
                out.extend_from_slice(&chunk[..n as usize]);
            }
            continue;
        }
        if err == ERROR_NO_DATA && Instant::now() < deadline {
            thread::sleep(WAIT);
            continue;
        }
        return Err(ERR);
    }
    ensure(!out.is_empty())?;
    Ok(out)
}

fn pipe_write_all(pipe: &File, mut data: &[u8]) -> Result<()> {
    let end = Instant::now() + Duration::from_millis(1500);
    while !data.is_empty() {
        let mut written = 0u32;
        // SAFETY: live pipe handle and valid input slice.
        let ok = unsafe {
            WriteFile(
                pipe.as_raw_handle(),
                data.as_ptr(),
                data.len() as u32,
                &mut written,
                null_mut(),
            )
        };
        if ok != 0 {
            if written == 0 {
                ensure(Instant::now() < end)?;
                thread::sleep(WAIT);
                continue;
            }
            data = &data[written as usize..];
            continue;
        }
        // SAFETY: read last error immediately after WriteFile.
        let err = unsafe { GetLastError() };
        if err == ERROR_NO_DATA && Instant::now() < end {
            thread::sleep(WAIT);
            continue;
        }
        return Err(ERR);
    }
    Ok(())
}

pub fn harness_exchange(cmd: &[u8]) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    ensure(!cmd.is_empty() && cmd.len() <= HARNESS_MAX_REQUEST)?;
    let ep = Endpoint::new_kind("harness")?;
    let mut pipe =
        ep.open_access(FILE_READ_DATA | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE)?;
    let _peer = ep.peer(&pipe, false)?;
    let mode = PIPE_READMODE_MESSAGE;
    // SAFETY: live client handle opened with read/write access on a message pipe.
    unsafe {
        ensure(SetNamedPipeHandleState(pipe.as_raw_handle(), &mode, null_mut(), null_mut()) != 0)?;
    }
    pipe_write_all(&pipe, cmd)?;
    let deadline = Instant::now() + Duration::from_millis(3000);
    loop {
        let mut avail = 0u32;
        // SAFETY: live synchronous pipe handle, query pending bytes only.
        let ok = unsafe {
            PeekNamedPipe(
                pipe.as_raw_handle(),
                null_mut(),
                0,
                null_mut(),
                &mut avail,
                null_mut(),
            )
        };
        ensure(ok != 0)?;
        if avail > 0 {
            break;
        }
        ensure(Instant::now() < deadline)?;
        thread::sleep(WAIT);
    }
    let out = pipe_read_message(&pipe, HARNESS_MAX_REPLY, deadline)?;
    let _ = pipe.write_all(&[1]);
    Ok(out)
}

pub struct HarnessServer {
    ep: Endpoint,
    pipe: File,
}

impl HarnessServer {
    pub fn new() -> Result<Self> {
        let ep = Endpoint::new_kind("harness")?;
        let pipe = owner_pipe_sized(&ep.path, false, HARNESS_MAX_REPLY as u32)?;
        Ok(Self { ep, pipe })
    }

    fn serve(
        &mut self,
        handle: &mut impl FnMut(&[u8]) -> zeroize::Zeroizing<Vec<u8>>,
    ) -> Result<()> {
        let peer = self.ep.peer(&self.pipe, true)?;
        let packet = pipe_read_message(
            &self.pipe,
            HARNESS_MAX_REQUEST,
            Instant::now() + Duration::from_millis(800),
        )?;
        // SAFETY: pinned peer must still be alive after sending the request.
        ensure(unsafe { WaitForSingleObject(peer.as_raw_handle(), 0) } == WAIT_TIMEOUT)?;
        let reply = handle(&packet[..]);
        drop(packet);
        let payload = if reply.len() > HARNESS_MAX_REPLY {
            HARNESS_OVERFLOW_JSON
        } else {
            &reply[..]
        };
        pipe_write_all(&self.pipe, payload)?;
        let _ = pipe_receive(&self.pipe, &mut [0u8; 1]);
        Ok(())
    }

    pub fn listen(
        mut self,
        stop: impl Fn() -> bool,
        mut handle: impl FnMut(&[u8]) -> zeroize::Zeroizing<Vec<u8>>,
    ) {
        let h = self.pipe.as_raw_handle();
        while !stop() {
            // SAFETY: an exclusively owned synchronous PIPE_NOWAIT instance.
            let status = unsafe {
                if ConnectNamedPipe(h, null_mut()) != 0 {
                    continue;
                }
                GetLastError()
            };
            match status {
                ERROR_PIPE_LISTENING => {
                    thread::sleep(WAIT);
                    continue;
                }
                ERROR_PIPE_CONNECTED => {
                    let _ = self.serve(&mut handle);
                }
                ERROR_NO_DATA => (),
                _ => break,
            }
            // SAFETY: the request and its pinned peer are out of scope.
            unsafe {
                DisconnectNamedPipe(h);
            }
        }
    }
}
