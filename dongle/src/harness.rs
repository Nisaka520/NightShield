use crate::{
    ERR, Result, binding,
    ipc::{FileStamp, digest_eq, hash_open_file, load_pinned_hash, open_regular_no_write_share},
    session::Session,
};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    net::SocketAddrV4,
    os::windows::{fs::MetadataExt, io::AsRawHandle, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, ChildStdin, Command, Stdio},
    sync::{Arc, Mutex, mpsc},
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, HANDLE},
    Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT,
    System::Threading::{CREATE_NO_WINDOW, CreateProcessW, PROCESS_INFORMATION, STARTUPINFOW},
};
use zeroize::{Zeroize, Zeroizing};

pub const MARKER: &str = "presence-consent.enabled";
pub const PROXY_EXE: &str = "usbvault-proxy.exe";
pub const PROXY_PIN_FILE: &str = "proxy.sha256";
pub const ROUTES_FILE: &str = "proxy-routes.toml";
const MAX_ROUTES_BYTES: u64 = 256 * 1024;
const MAX_STDOUT_LINE: usize = 64 * 1024;
const MAX_STDERR_LINE: usize = 8 * 1024;
const MAX_ERR_SUMMARY_BYTES: usize = 256;
const READY_TIMEOUT: Duration = Duration::from_secs(10);
const STOP_WAIT: Duration = Duration::from_millis(250);
const BACKOFF_SECS: [u64; 5] = [1, 2, 5, 15, 30];
const BACKOFF_RESET_AFTER: Duration = Duration::from_secs(30);

#[repr(C)]
#[derive(Default)]
struct IoCounters {
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[repr(C)]
#[derive(Default)]
struct JobObjectBasicLimitInformation {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: u32,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: u32,
    affinity: usize,
    priority_class: u32,
    scheduling_class: u32,
}

#[repr(C)]
#[derive(Default)]
struct JobObjectExtendedLimitInformation {
    basic_limit_information: JobObjectBasicLimitInformation,
    io_info: IoCounters,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: u32 = 0x2000;

unsafe extern "system" {
    fn CreateJobObjectW(lp_job_attributes: *const std::ffi::c_void, lp_name: *const u16) -> HANDLE;
    fn SetInformationJobObject(
        h_job: HANDLE,
        job_object_information_class: i32,
        lp_job_object_information: *const std::ffi::c_void,
        cb_job_object_information_length: u32,
    ) -> i32;
    fn AssignProcessToJobObject(h_job: HANDLE, h_process: HANDLE) -> i32;
}

struct JobHandle(HANDLE);
// SAFETY: Job object handle is owned exclusively by ManagedProxy and closed on drop.
unsafe impl Send for JobHandle {}
impl Drop for JobHandle {
    fn drop(&mut self) {
        // SAFETY: valid owned handle returned by CreateJobObjectW.
        unsafe {
            CloseHandle(self.0);
        }
    }
}

fn attach_kill_on_close_job(child: &Child) -> Option<JobHandle> {
    // SAFETY: unnamed job object configured with KILL_ON_JOB_CLOSE and bound to child handle.
    unsafe {
        let raw = CreateJobObjectW(std::ptr::null(), std::ptr::null());
        if raw.is_null() {
            return None;
        }
        let job = JobHandle(raw);
        let mut info = JobObjectExtendedLimitInformation::default();
        info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        if SetInformationJobObject(
            job.0,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            std::ptr::from_ref(&info).cast(),
            size_of::<JobObjectExtendedLimitInformation>() as u32,
        ) == 0
        {
            return None;
        }
        if AssignProcessToJobObject(job.0, child.as_raw_handle()) == 0 {
            return None;
        }
        Some(job)
    }
}

fn ordinary_file(path: &Path) -> bool {
    match fs::symlink_metadata(path) {
        Ok(m) => {
            m.is_file()
                && !m.file_type().is_symlink()
                && (m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) == 0
        }
        Err(_) => false,
    }
}

pub fn consent_marker_enabled() -> bool {
    binding::home().is_ok_and(|dir| ordinary_file(&dir.join(MARKER)))
}

fn proxy_files() -> Option<(PathBuf, PathBuf)> {
    let dir = binding::home().ok()?;
    let exe = dir.join(PROXY_EXE);
    let routes = dir.join(ROUTES_FILE);
    if !ordinary_file(&exe) || !ordinary_file(&routes) {
        return None;
    }
    let meta = fs::symlink_metadata(&routes).ok()?;
    if meta.len() == 0 || meta.len() > MAX_ROUTES_BYTES {
        return None;
    }
    Some((exe, routes))
}

fn read_stamp(path: &Path) -> Option<FileStamp> {
    let s = path.to_str()?;
    open_regular_no_write_share(s).ok().map(|(_, stamp)| stamp)
}

fn json_escape_into(out: &mut String, input: &str) {
    for ch in input.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            c if c.is_control() => {
                use std::fmt::Write;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
}

pub fn json_escape(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    json_escape_into(&mut out, input);
    out
}

pub fn json_escape_zeroizing(input: &str) -> Zeroizing<String> {
    let mut out = Zeroizing::new(String::with_capacity(input.len()));
    json_escape_into(&mut out, input);
    out
}

fn parse_json_str_prefix(s: &str) -> Option<(String, &str)> {
    let rest = s.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.char_indices();
    while let Some((i, ch)) = chars.next() {
        match ch {
            '"' => return Some((out, &rest[i + 1..])),
            '\\' => {
                let (_, esc) = chars.next()?;
                match esc {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    '/' => out.push('/'),
                    'n' => out.push('\n'),
                    'r' => out.push('\r'),
                    't' => out.push('\t'),
                    'b' => out.push('\u{08}'),
                    'f' => out.push('\u{0c}'),
                    'u' => {
                        let mut hex = [0u8; 4];
                        for slot in &mut hex {
                            let (_, c) = chars.next()?;
                            if !c.is_ascii_hexdigit() {
                                return None;
                            }
                            *slot = c as u8;
                        }
                        let code = u32::from_str_radix(std::str::from_utf8(&hex).ok()?, 16).ok()?;
                        if let Some(decoded) = char::from_u32(code) {
                            out.push(decoded);
                        }
                    }
                    _ => return None,
                }
            }
            c => out.push(c),
        }
    }
    None
}

fn skip_json_str(s: &str) -> Option<&str> {
    let bytes = s.as_bytes();
    if bytes.first() != Some(&b'"') {
        return None;
    }
    let mut i = 1;
    let mut escaped = false;
    while i < bytes.len() {
        let b = bytes[i];
        if escaped {
            escaped = false;
            i += 1;
            continue;
        }
        if b == b'\\' {
            escaped = true;
            i += 1;
            continue;
        }
        if b == b'"' {
            return Some(&s[i + 1..]);
        }
        i += 1;
    }
    None
}

fn skip_json_value(s: &str, depth: usize) -> Option<&str> {
    if depth > 16 {
        return None;
    }
    let s = s.trim_start();
    let first = s.as_bytes().first().copied()?;
    match first {
        b'"' => skip_json_str(s),
        b'{' => {
            let mut rest = s[1..].trim_start();
            if let Some(after) = rest.strip_prefix('}') {
                return Some(after);
            }
            loop {
                rest = skip_json_str(rest)?.trim_start();
                rest = rest.strip_prefix(':')?.trim_start();
                rest = skip_json_value(rest, depth + 1)?.trim_start();
                if let Some(next) = rest.strip_prefix(',') {
                    rest = next.trim_start();
                } else {
                    return rest.strip_prefix('}');
                }
            }
        }
        b'[' => {
            let mut rest = s[1..].trim_start();
            if let Some(after) = rest.strip_prefix(']') {
                return Some(after);
            }
            loop {
                rest = skip_json_value(rest, depth + 1)?.trim_start();
                if let Some(next) = rest.strip_prefix(',') {
                    rest = next.trim_start();
                } else {
                    return rest.strip_prefix(']');
                }
            }
        }
        b't' => s.strip_prefix("true"),
        b'f' => s.strip_prefix("false"),
        b'n' => s.strip_prefix("null"),
        b'-' | b'0'..=b'9' => {
            let end = s
                .bytes()
                .position(|b| !matches!(b, b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'))
                .unwrap_or(s.len());
            Some(&s[end..])
        }
        _ => None,
    }
}

fn json_top_level_value<'a>(line: &'a str, target_key: &str) -> Option<&'a str> {
    let mut rest = line.trim().strip_prefix('{')?.trim_start();
    if rest.starts_with('}') {
        return None;
    }
    loop {
        let (key, after_key) = parse_json_str_prefix(rest)?;
        let val = after_key.trim_start().strip_prefix(':')?.trim_start();
        if key == target_key {
            return Some(val);
        }
        rest = skip_json_value(val, 1)?.trim_start();
        rest = rest.strip_prefix(',')?.trim_start();
    }
}

pub(crate) fn json_str(line: &str, key: &str) -> Option<String> {
    let val = json_top_level_value(line, key)?;
    parse_json_str_prefix(val).map(|(s, _)| s)
}

pub(crate) fn json_bool(line: &str, key: &str) -> Option<bool> {
    let val = json_top_level_value(line, key)?;
    if let Some(tail) = val.strip_prefix("true")
        && tail
            .bytes()
            .next()
            .is_none_or(|b| matches!(b, b',' | b'}' | b' ' | b'\t' | b'\r' | b'\n'))
    {
        return Some(true);
    }
    if let Some(tail) = val.strip_prefix("false")
        && tail
            .bytes()
            .next()
            .is_none_or(|b| matches!(b, b',' | b'}' | b' ' | b'\t' | b'\r' | b'\n'))
    {
        return Some(false);
    }
    None
}

pub(crate) fn json_u64(line: &str, key: &str) -> Option<u64> {
    let val = json_top_level_value(line, key)?;
    let end = val
        .bytes()
        .position(|b| !b.is_ascii_digit())
        .unwrap_or(val.len());
    if end == 0 {
        return None;
    }
    let tail = &val[end..];
    if !tail
        .bytes()
        .next()
        .is_none_or(|b| matches!(b, b',' | b'}' | b' ' | b'\t' | b'\r' | b'\n'))
    {
        return None;
    }
    val[..end].parse::<u64>().ok()
}

#[cfg(test)]
pub(crate) fn json_is_null(line: &str, key: &str) -> bool {
    let Some(val) = json_top_level_value(line, key) else {
        return false;
    };
    val.strip_prefix("null").is_some_and(|tail| {
        tail.bytes()
            .next()
            .is_none_or(|b| matches!(b, b',' | b'}' | b' ' | b'\t' | b'\r' | b'\n'))
    })
}

pub(crate) fn json_str_array(line: &str, key: &str) -> Option<Vec<String>> {
    let mut rest = json_top_level_value(line, key)?
        .strip_prefix('[')?
        .trim_start();
    let mut out = Vec::new();
    if rest.starts_with(']') {
        return Some(out);
    }
    loop {
        let (item, tail) = parse_json_str_prefix(rest)?;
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

fn is_valid_route(route: &str) -> bool {
    !route.is_empty()
        && route.len() <= 48
        && route
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub(crate) struct ReadyInfo {
    pub addr: String,
    pub token: Zeroizing<String>,
    pub routes: Vec<String>,
}

pub(crate) fn parse_ready_line(line: &str) -> Option<ReadyInfo> {
    if json_str(line, "event").as_deref() != Some("ready") {
        return None;
    }
    let addr = json_str(line, "addr")?;
    let parsed_addr: SocketAddrV4 = addr.parse().ok()?;
    if !parsed_addr.ip().is_loopback() || parsed_addr.port() == 0 {
        return None;
    }
    let token = Zeroizing::new(json_str(line, "token")?);
    let routes = json_str_array(line, "routes")?;
    if token.is_empty() || !routes.iter().all(|r| is_valid_route(r)) {
        return None;
    }
    Some(ReadyInfo {
        addr,
        token,
        routes,
    })
}

fn format_routes_json(routes: &[String]) -> String {
    let mut out = String::from("[");
    for (i, r) in routes.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push('"');
        out.push_str(&json_escape(r));
        out.push('"');
    }
    out.push(']');
    out
}

fn sanitize_err_line(raw: &[u8]) -> Option<String> {
    let lossy = String::from_utf8_lossy(raw);
    let mut clean = String::new();
    for ch in lossy.trim().chars() {
        if ch.is_control() {
            continue;
        }
        if clean.len() + ch.len_utf8() > MAX_ERR_SUMMARY_BYTES {
            break;
        }
        clean.push(ch);
    }
    (!clean.is_empty()).then_some(clean)
}

fn read_line_bounded(
    reader: &mut impl BufRead,
    buf: &mut Zeroizing<Vec<u8>>,
    max_bytes: usize,
) -> std::io::Result<(usize, bool)> {
    buf.zeroize();
    buf.clear();
    let mut total = 0usize;
    let mut overflow = false;
    loop {
        let available = match reader.fill_buf() {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if available.is_empty() {
            return Ok((total, overflow));
        }
        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            let chunk = &available[..=pos];
            total += chunk.len();
            if !overflow {
                let remain = max_bytes.saturating_sub(buf.len());
                if chunk.len() <= remain {
                    buf.extend_from_slice(chunk);
                } else {
                    overflow = true;
                    buf.zeroize();
                    buf.clear();
                }
            }
            reader.consume(pos + 1);
            return Ok((total, overflow));
        }
        let len = available.len();
        total += len;
        if !overflow {
            let remain = max_bytes.saturating_sub(buf.len());
            if len <= remain {
                buf.extend_from_slice(available);
            } else {
                overflow = true;
                buf.zeroize();
                buf.clear();
            }
        }
        reader.consume(len);
    }
}

struct Inner {
    epoch: Option<u64>,
    addr: String,
    token: Zeroizing<String>,
    routes: Vec<String>,
    last_error: Option<String>,
}

impl Default for Inner {
    fn default() -> Self {
        Self {
            epoch: None,
            addr: String::new(),
            token: Zeroizing::new(String::new()),
            routes: Vec::new(),
            last_error: None,
        }
    }
}

#[derive(Default)]
pub struct HarnessState {
    inner: Mutex<Inner>,
}

impl HarnessState {
    pub fn clear(&self) {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        st.epoch = None;
        st.addr.clear();
        st.token.zeroize();
        st.token.clear();
        st.routes.clear();
        st.last_error = None;
    }

    pub fn set_ready(&self, epoch: u64, info: ReadyInfo) {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        st.epoch = Some(epoch);
        st.addr = info.addr;
        st.token.zeroize();
        st.token = info.token;
        st.routes = info.routes;
        st.last_error = None;
    }

    pub fn set_error(&self, epoch: u64, err: impl Into<String>) {
        let mut st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        st.epoch = Some(epoch);
        st.addr.clear();
        st.token.zeroize();
        st.token.clear();
        st.routes.clear();
        st.last_error = Some(err.into());
    }

    pub fn status_json(&self, session: &Session) -> String {
        let (present, granted, reason_code, ready_epoch) = session.status_snapshot();
        let reason_label = crate::session::label(reason_code);
        let has_proxy_files = proxy_files().is_some();
        let st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        let proxy_ready = ready_epoch.is_some() && st.epoch == ready_epoch && !st.addr.is_empty();
        let addr_str = if proxy_ready {
            format!("\"{}\"", json_escape(&st.addr))
        } else {
            "null".to_owned()
        };
        let routes_json = if proxy_ready {
            format_routes_json(&st.routes)
        } else {
            "[]".to_owned()
        };
        let err_json = match st.last_error.as_deref() {
            Some(e) if st.epoch == ready_epoch || !proxy_ready => {
                format!("\"{}\"", json_escape(e))
            }
            _ => "null".to_owned(),
        };
        format!(
            "{{\"bound\":true,\"running\":true,\"presence_consent\":{},\"present\":{},\"granted\":{},\"reason_code\":{},\"reason\":\"{}\",\"proxy_files\":{},\"proxy_ready\":{},\"proxy_addr\":{},\"proxy_routes\":{},\"proxy_error\":{}}}",
            session.presence_consent(),
            present,
            granted,
            reason_code,
            json_escape(reason_label),
            has_proxy_files,
            proxy_ready,
            addr_str,
            routes_json,
            err_json
        )
    }

    pub fn proxy_json(&self, session: &Session) -> Zeroizing<String> {
        let ready_epoch = session.ready_epoch();
        let st = self.inner.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(ep) = ready_epoch
            && st.epoch == Some(ep)
            && !st.addr.is_empty()
            && !st.token.is_empty()
        {
            let routes_json = format_routes_json(&st.routes);
            let esc_addr = json_escape(&st.addr);
            let esc_token = json_escape_zeroizing(&st.token);
            return Zeroizing::new(format!(
                "{{\"ready\":true,\"addr\":\"{esc_addr}\",\"token\":\"{}\",\"routes\":{routes_json}}}",
                esc_token.as_str(),
            ));
        }
        let reason = if ready_epoch.is_none() {
            let reply = session.control(crate::command::Request::Status);
            crate::session::label(reply[2])
        } else if let Some(err) = st.last_error.as_deref() {
            err
        } else if proxy_files().is_none() {
            "未检测到 usbvault-proxy.exe 或 proxy-routes.toml"
        } else {
            "代理正在启动或不可用"
        };
        Zeroizing::new(format!(
            "{{\"ready\":false,\"reason\":\"{}\"}}",
            json_escape(reason)
        ))
    }
}

struct ManagedProxy {
    child: Child,
    _job: Option<JobHandle>,
    stdin: Option<ChildStdin>,
    stdout_reader: Option<JoinHandle<()>>,
    stderr_reader: Option<JoinHandle<()>>,
    routes_path: PathBuf,
    routes_stamp: Option<FileStamp>,
    epoch: u64,
    started_at: Instant,
}

impl ManagedProxy {
    fn is_alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }

    fn stop(&mut self) {
        drop(self.stdin.take());
        let deadline = Instant::now() + STOP_WAIT;
        loop {
            match self.child.try_wait() {
                Ok(Some(_)) => break,
                Ok(None) if Instant::now() < deadline => thread::sleep(Duration::from_millis(15)),
                _ => {
                    let _ = self.child.kill();
                    let _ = self.child.wait();
                    break;
                }
            }
        }
        drop(self._job.take());
        if let Some(h) = self.stdout_reader.take() {
            let _ = h.join();
        }
        if let Some(h) = self.stderr_reader.take() {
            let _ = h.join();
        }
    }
}

impl Drop for ManagedProxy {
    fn drop(&mut self) {
        self.stop();
    }
}

fn format_err_with_stderr(prefix: &str, last_stderr: &Arc<Mutex<Option<String>>>) -> String {
    match last_stderr
        .lock()
        .unwrap_or_else(|p| p.into_inner())
        .as_deref()
    {
        Some(detail) if !detail.is_empty() => format!("{prefix}: {detail}"),
        _ => prefix.to_owned(),
    }
}

fn spawn_managed_proxy(
    session: &Session,
    epoch: u64,
    proxy_exe: &Path,
    routes_path: &Path,
    pinned_hash: &mut Option<[u8; 32]>,
) -> std::result::Result<(ManagedProxy, ReadyInfo), String> {
    let exe_str = proxy_exe
        .to_str()
        .ok_or_else(|| "代理路径无效".to_owned())?;
    let (mut exe_file, _exe_stamp) = open_regular_no_write_share(exe_str)
        .map_err(|_| "无法安全打开 usbvault-proxy.exe".to_owned())?;
    let actual_hash = hash_open_file(&mut exe_file)
        .map_err(|_| "无法校验 usbvault-proxy.exe 完整性".to_owned())?;
    let expected = match *pinned_hash {
        Some(h) => h,
        None => {
            let resolved = match proxy_exe.parent().map(|d| d.join(PROXY_PIN_FILE)) {
                Some(pin_path) => load_pinned_hash(&pin_path, exe_str)
                    .ok_or_else(|| "缺失或无效的 proxy.sha256，已拒绝启动未钉扎代理".to_owned())?,
                None => return Err("代理路径无效".to_owned()),
            };
            *pinned_hash = Some(resolved);
            resolved
        }
    };
    if !digest_eq(&actual_hash, &expected) {
        return Err("usbvault-proxy.exe 完整性校验失败".to_owned());
    }

    let stamp =
        read_stamp(routes_path).ok_or_else(|| "无法安全读取 proxy-routes.toml".to_owned())?;
    let (vault_path, key_path, phrase) = session
        .proxy_unlock(Some(epoch))
        .map_err(|e| e.to_owned())?;

    let mut cmd = Command::new(proxy_exe);
    if let Some(parent) = proxy_exe.parent() {
        cmd.current_dir(parent);
    }
    cmd.args(["serve", "--vault", &vault_path, "--keyfile", &key_path])
        .arg("--routes")
        .arg(routes_path)
        .arg("--stdin-pass")
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    // Hold exe_file (FILE_SHARE_READ) across Command::spawn() to prevent swap TOCTOU.
    let spawn_res = cmd.spawn();
    drop(exe_file);
    let mut child = spawn_res.map_err(|_| "无法启动 usbvault-proxy.exe".to_owned())?;
    let job = attach_kill_on_close_job(&child);
    let mut stdin = match child.stdin.take() {
        Some(s) => s,
        None => {
            let _ = child.kill();
            let _ = child.wait();
            return Err("无法建立代理输入通道".to_owned());
        }
    };
    let mut payload = Zeroizing::new(Vec::with_capacity(phrase.len() + 1));
    payload.extend_from_slice(phrase.as_slice());
    payload.push(b'\n');
    drop(phrase);
    if session.ready_epoch() != Some(epoch) {
        payload.zeroize();
        drop(stdin);
        let _ = child.kill();
        let _ = child.wait();
        return Err("授权状态已变更".to_owned());
    }
    let write_res = stdin.write_all(&payload).and_then(|()| stdin.flush());
    payload.zeroize();
    if write_res.is_err() {
        drop(stdin);
        let _ = child.kill();
        let _ = child.wait();
        return Err("向代理传递解锁凭据失败".to_owned());
    }

    let (ready_tx, ready_rx) = mpsc::channel::<ReadyInfo>();
    let stdout_reader = child.stdout.take().map(|out| {
        thread::spawn(move || {
            let mut reader = BufReader::new(out);
            let mut line = Zeroizing::new(Vec::new());
            let mut sent_ready = false;
            loop {
                match read_line_bounded(&mut reader, &mut line, MAX_STDOUT_LINE) {
                    Ok((0, _)) | Err(_) => break,
                    Ok((_, overflow)) => {
                        if !sent_ready && !overflow {
                            let text = Zeroizing::new(String::from_utf8_lossy(&line).into_owned());
                            if let Some(info) = parse_ready_line(text.trim()) {
                                let _ = ready_tx.send(info);
                                sent_ready = true;
                            }
                        }
                    }
                }
            }
        })
    });
    let last_stderr = Arc::new(Mutex::new(None::<String>));
    let stderr_sink = last_stderr.clone();
    let stderr_reader = child.stderr.take().map(|err| {
        thread::spawn(move || {
            let mut reader = BufReader::new(err);
            let mut line = Zeroizing::new(Vec::new());
            loop {
                match read_line_bounded(&mut reader, &mut line, MAX_STDERR_LINE) {
                    Ok((0, _)) | Err(_) => break,
                    Ok((_, overflow)) => {
                        if !overflow && let Some(clean) = sanitize_err_line(&line) {
                            *stderr_sink.lock().unwrap_or_else(|p| p.into_inner()) = Some(clean);
                        }
                    }
                }
            }
        })
    });

    let mut managed = ManagedProxy {
        child,
        _job: job,
        stdin: Some(stdin),
        stdout_reader,
        stderr_reader,
        routes_path: routes_path.to_path_buf(),
        routes_stamp: Some(stamp),
        epoch,
        started_at: Instant::now(),
    };

    let deadline = Instant::now() + READY_TIMEOUT;
    loop {
        if session.ready_epoch() != Some(epoch) {
            managed.stop();
            return Err("授权状态已变更".to_owned());
        }
        match ready_rx.recv_timeout(Duration::from_millis(50)) {
            Ok(info) => return Ok((managed, info)),
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                managed.stop();
                return Err(format_err_with_stderr(
                    "代理进程未返回就绪信息",
                    &last_stderr,
                ));
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if !managed.is_alive() {
                    managed.stop();
                    return Err(format_err_with_stderr("代理进程提前退出", &last_stderr));
                }
                if Instant::now() >= deadline {
                    managed.stop();
                    return Err(format_err_with_stderr("等待代理就绪超时", &last_stderr));
                }
            }
        }
    }
}

pub fn supervisor(session: &Session, state: &HarnessState) {
    if !session.presence_consent() {
        return;
    }
    let mut active: Option<ManagedProxy> = None;
    let mut pinned_hash: Option<[u8; 32]> = None;
    let mut last_epoch: Option<u64> = None;
    let mut last_stamp: Option<FileStamp> = None;
    let mut fail_count: usize = 0;
    let mut retry_at: Option<Instant> = None;

    while !session.stopped() {
        let ready_epoch = session.ready_epoch();
        if let Some(mut proc) = active.take() {
            let still_valid = ready_epoch == Some(proc.epoch)
                && proc.is_alive()
                && proc.routes_stamp.is_some()
                && read_stamp(&proc.routes_path) == proc.routes_stamp;
            if still_valid {
                active = Some(proc);
            } else {
                let lived = proc.started_at.elapsed();
                let crashed = ready_epoch == Some(proc.epoch)
                    && proc.routes_stamp.is_some()
                    && read_stamp(&proc.routes_path) == proc.routes_stamp;
                state.clear();
                proc.stop();
                if crashed {
                    if lived > BACKOFF_RESET_AFTER {
                        fail_count = 0;
                    }
                    let delay = BACKOFF_SECS[fail_count.min(BACKOFF_SECS.len() - 1)];
                    fail_count = fail_count.saturating_add(1);
                    retry_at = Some(Instant::now() + Duration::from_secs(delay));
                } else {
                    fail_count = 0;
                    retry_at = None;
                }
            }
        }

        if let Some(epoch) = ready_epoch {
            if active.is_none() {
                if let Some((proxy_exe, routes_path)) = proxy_files() {
                    let stamp = read_stamp(&routes_path);
                    if last_epoch != Some(epoch) || last_stamp != stamp {
                        last_epoch = Some(epoch);
                        last_stamp = stamp;
                        fail_count = 0;
                        retry_at = None;
                    }
                    let can_try = retry_at.is_none_or(|t| Instant::now() >= t);
                    if can_try {
                        match spawn_managed_proxy(
                            session,
                            epoch,
                            &proxy_exe,
                            &routes_path,
                            &mut pinned_hash,
                        ) {
                            Ok((proc, info)) => {
                                if session.ready_epoch() == Some(epoch) {
                                    state.set_ready(epoch, info);
                                    active = Some(proc);
                                    retry_at = None;
                                } else {
                                    let mut p = proc;
                                    p.stop();
                                    state.clear();
                                }
                            }
                            Err(e) => {
                                state.set_error(epoch, e);
                                let delay = BACKOFF_SECS[fail_count.min(BACKOFF_SECS.len() - 1)];
                                fail_count = fail_count.saturating_add(1);
                                retry_at = Some(Instant::now() + Duration::from_secs(delay));
                            }
                        }
                    }
                } else {
                    state.clear();
                    last_epoch = Some(epoch);
                    last_stamp = None;
                    fail_count = 0;
                    retry_at = None;
                }
            }
        } else {
            state.clear();
            last_epoch = None;
            last_stamp = None;
            fail_count = 0;
            retry_at = None;
        }

        let wait = retry_at
            .map(|t| t.saturating_duration_since(Instant::now()))
            .unwrap_or(Duration::from_millis(250))
            .min(Duration::from_millis(250));
        session.wait_epoch_change(ready_epoch, wait);
    }

    state.clear();
    if let Some(mut proc) = active.take() {
        proc.stop();
    }
}

// Redirecting the three standard streams alone can still pass other
// inheritable handles belonging to the shell that launched this CLI.
fn spawn_detached(exe: &str, args: &'static str) -> Result<std::os::windows::io::OwnedHandle> {
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use std::ptr::null;

    let dir = Path::new(exe).parent().and_then(Path::to_str).ok_or(ERR)?;
    let mut command = crate::wide(&format!(r#""{exe}" {args}"#));
    let startup = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut info = PROCESS_INFORMATION::default();
    // SAFETY: the executable and directory are absolute, NUL-terminated
    // paths from the current image. No shell, user arguments or inherited
    // handles. The writable command line stays live through CreateProcessW.
    unsafe {
        if CreateProcessW(
            crate::wide(exe).as_ptr(),
            command.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_NO_WINDOW,
            null(),
            crate::wide(dir).as_ptr(),
            &startup,
            &mut info,
        ) == 0
        {
            return Err("无法启动托盘伴侣守护进程");
        }
        CloseHandle(info.hThread);
        Ok(OwnedHandle::from_raw_handle(info.hProcess))
    }
}

fn ensure_consent_daemon() -> Result<()> {
    if !binding::exists()? || !consent_marker_enabled() {
        return Err("守护进程未运行或未启用在位自动授权");
    }
    let exe = binding::image()?;
    let _daemon = spawn_detached(&exe, "daemon --presence-consent")?;
    let deadline = Instant::now() + Duration::from_secs(12);
    while Instant::now() < deadline {
        if let Ok(reply) = crate::ipc::harness_exchange(b"harness-status-v1") {
            let text = std::str::from_utf8(&reply).unwrap_or_default();
            let settled = json_bool(text, "proxy_ready") == Some(true)
                || (json_bool(text, "granted") == Some(true)
                    && (json_bool(text, "proxy_files") == Some(false)
                        || json_str(text, "proxy_error").is_some()))
                || json_bool(text, "present") == Some(false)
                || matches!(
                    json_u64(text, "reason_code"),
                    Some(code) if code != 0 && code != 1 && code != 9
                );
            if settled {
                return Ok(());
            }
        }
        thread::sleep(Duration::from_millis(120));
    }
    Ok(())
}

fn query_harness(cmd: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    match crate::ipc::harness_exchange(cmd) {
        Ok(reply) => Ok(reply),
        Err(crate::ipc::NOT_RUNNING) => {
            let _ = ensure_consent_daemon();
            crate::ipc::harness_exchange(cmd)
        }
        Err(e) => Err(e),
    }
}

pub fn cli_status() -> Result<()> {
    if !binding::exists()? {
        println!(
            "{{\"bound\":false,\"running\":false,\"presence_consent\":{},\"present\":false,\"granted\":false,\"reason_code\":0,\"reason\":\"尚未配对\",\"proxy_files\":{},\"proxy_ready\":false,\"proxy_addr\":null,\"proxy_routes\":[],\"proxy_error\":null}}",
            consent_marker_enabled(),
            proxy_files().is_some()
        );
        return Ok(());
    }
    match query_harness(b"harness-status-v1") {
        Ok(reply) => {
            let text = std::str::from_utf8(&reply).map_err(|_| ERR)?;
            println!("{text}");
            Ok(())
        }
        Err(_) => {
            println!(
                "{{\"bound\":true,\"running\":false,\"presence_consent\":{},\"present\":false,\"granted\":false,\"reason_code\":0,\"reason\":\"守护进程未运行或不可达\",\"proxy_files\":{},\"proxy_ready\":false,\"proxy_addr\":null,\"proxy_routes\":[],\"proxy_error\":null}}",
                consent_marker_enabled(),
                proxy_files().is_some()
            );
            Ok(())
        }
    }
}

pub fn cli_proxy() -> Result<()> {
    if !binding::exists()? {
        println!("{{\"ready\":false,\"reason\":\"尚未配对\"}}");
        return Err("尚未配对");
    }
    match query_harness(b"harness-proxy-v1") {
        Ok(reply) => {
            let text = std::str::from_utf8(&reply).map_err(|_| ERR)?;
            println!("{text}");
            if json_bool(text, "ready") == Some(true) {
                Ok(())
            } else {
                Err("代理未就绪")
            }
        }
        Err(_) => {
            println!("{{\"ready\":false,\"reason\":\"守护进程未运行或不可达\"}}");
            Err("守护进程未运行或不可达")
        }
    }
}

pub const INGEST_PREFIX: &[u8] = b"harness-ingest-v1\0";
const MAX_INGEST_SECRET: usize = 8192;

fn put_field(out: &mut Zeroizing<Vec<u8>>, s: &str) -> Result<()> {
    let len = u16::try_from(s.len()).map_err(|_| "盲录字段过长")?;
    out.extend_from_slice(&len.to_le_bytes());
    out.extend_from_slice(s.as_bytes());
    Ok(())
}

fn take_field<'a>(cur: &mut &'a [u8]) -> Result<&'a str> {
    let (len_bytes, rest) = cur.split_at_checked(2).ok_or(ERR)?;
    let len = u16::from_le_bytes([len_bytes[0], len_bytes[1]]) as usize;
    let (bytes, tail) = rest.split_at_checked(len).ok_or(ERR)?;
    *cur = tail;
    std::str::from_utf8(bytes).map_err(|_| ERR)
}

pub(crate) fn encode_ingest_packet(
    input: &crate::session::IngestInput,
) -> Result<Zeroizing<Vec<u8>>> {
    crate::session::validate_ingest(input)?;
    let mut out = Zeroizing::new(Vec::with_capacity(256 + input.secret.len()));
    out.extend_from_slice(INGEST_PREFIX);
    put_field(&mut out, &input.group)?;
    put_field(&mut out, &input.title)?;
    put_field(&mut out, &input.username)?;
    put_field(&mut out, &input.url)?;
    put_field(&mut out, &input.notes)?;
    put_field(&mut out, &input.tags.join(","))?;
    put_field(&mut out, &input.secret)?;
    Ok(out)
}

pub(crate) fn decode_ingest_packet(raw: &[u8]) -> Result<crate::session::IngestInput> {
    let mut cur = raw.strip_prefix(INGEST_PREFIX).ok_or(ERR)?;
    let group = take_field(&mut cur)?.to_owned();
    let title = take_field(&mut cur)?.to_owned();
    let username = take_field(&mut cur)?.to_owned();
    let url = take_field(&mut cur)?.to_owned();
    let notes = take_field(&mut cur)?.to_owned();
    let tags_raw = take_field(&mut cur)?;
    let secret = Zeroizing::new(take_field(&mut cur)?.to_owned());
    if !cur.is_empty() {
        return Err(ERR);
    }
    let tags = normalize_tags(tags_raw);
    let input = crate::session::IngestInput {
        group,
        title,
        username,
        url,
        notes,
        tags,
        secret,
    };
    crate::session::validate_ingest(&input)?;
    Ok(input)
}

fn normalize_tags(raw: &str) -> Vec<String> {
    let mut tags: Vec<String> = raw
        .split([',', '，'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_owned)
        .collect();
    tags.sort();
    tags.dedup();
    tags
}

pub fn handle_ingest(session: &Session, packet: &[u8]) -> Zeroizing<Vec<u8>> {
    let result = decode_ingest_packet(packet).and_then(|input| session.ingest(input));
    match result {
        Ok((uvref, generation)) => Zeroizing::new(
            format!(
                "{{\"ok\":true,\"uvref\":\"{}\",\"generation\":{generation}}}",
                json_escape(&uvref)
            )
            .into_bytes(),
        ),
        Err(reason) => Zeroizing::new(
            format!("{{\"ok\":false,\"reason\":\"{}\"}}", json_escape(reason)).into_bytes(),
        ),
    }
}

pub fn cli_ingest(args: &[&str]) -> Result<()> {
    use std::io::{IsTerminal, Read};
    let mut group = None;
    let mut title = None;
    let mut username = String::new();
    let mut url = String::new();
    let mut notes = String::new();
    let mut tags_raw = String::new();
    let mut i = 0;
    while i < args.len() {
        let key = args[i];
        let val = args.get(i + 1).copied().ok_or(crate::command::USAGE)?;
        match key {
            "--group" if group.is_none() => group = Some(val.to_owned()),
            "--title" if title.is_none() => title = Some(val.to_owned()),
            "--username" => username = val.to_owned(),
            "--url" => url = val.to_owned(),
            "--notes" => notes = val.to_owned(),
            "--tags" => tags_raw = val.to_owned(),
            _ => return Err(crate::command::USAGE),
        }
        i += 2;
    }
    let group = group.ok_or("缺少必需参数 --group")?;
    let title = title.ok_or("缺少必需参数 --title")?;

    let stdin = std::io::stdin();
    if stdin.is_terminal() {
        return Err("盲录密钥必须通过标准输入管道传入，禁止交互式终端回显");
    }
    let mut buf = Zeroizing::new(Vec::with_capacity(256));
    stdin
        .lock()
        .take((MAX_INGEST_SECRET + 3) as u64)
        .read_to_end(&mut buf)
        .map_err(|_| "读取标准输入失败")?;
    while matches!(buf.last(), Some(b'\n' | b'\r')) {
        buf.pop();
    }
    if buf.is_empty() || buf.len() > MAX_INGEST_SECRET {
        return Err("盲录密钥为空或超出 8192 字节上限");
    }
    let secret_str = std::str::from_utf8(&buf).map_err(|_| "盲录密钥必须为有效 UTF-8")?;
    let input = crate::session::IngestInput {
        group,
        title,
        username,
        url,
        notes,
        tags: normalize_tags(&tags_raw),
        secret: Zeroizing::new(secret_str.to_owned()),
    };
    let packet = encode_ingest_packet(&input)?;
    drop(input);
    drop(buf);

    if !binding::exists()? {
        println!("{{\"ok\":false,\"reason\":\"尚未配对\"}}");
        return Err("尚未配对");
    }
    match query_harness(&packet) {
        Ok(reply) => {
            let text = std::str::from_utf8(&reply).map_err(|_| ERR)?;
            println!("{text}");
            if json_bool(text, "ok") == Some(true) {
                Ok(())
            } else {
                Err("盲录失败")
            }
        }
        Err(_) => {
            println!("{{\"ok\":false,\"reason\":\"守护进程未运行或不可达\"}}");
            Err("守护进程未运行或不可达")
        }
    }
}

#[cfg(test)]
#[test]
fn detached_start_does_not_hold_caller_pipe() {
    use std::os::windows::io::{FromRawHandle, OwnedHandle};
    use std::ptr::null_mut;
    use windows_sys::Win32::{
        Foundation::{ERROR_BROKEN_PIPE, GetLastError, WAIT_OBJECT_0},
        Security::SECURITY_ATTRIBUTES,
        System::{
            Pipes::{CreatePipe, PeekNamedPipe},
            Threading::WaitForSingleObject,
        },
    };
    let mut reader = null_mut();
    let mut writer = null_mut();
    let attrs = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    };
    // SAFETY: each local handle is transferred to one owner. Only the
    // synthetic pipe participates, no daemon or device is started.
    unsafe {
        assert_ne!(CreatePipe(&mut reader, &mut writer, &attrs, 0), 0);
        let _read = OwnedHandle::from_raw_handle(reader);
        let write = OwnedHandle::from_raw_handle(writer);
        let child = spawn_detached(&binding::image().unwrap(), "--list").unwrap();
        drop(write);
        let mut available = 0;
        let result = PeekNamedPipe(
            reader,
            null_mut(),
            0,
            null_mut(),
            &mut available,
            null_mut(),
        );
        let error = GetLastError();
        assert_eq!(
            WaitForSingleObject(child.as_raw_handle(), 5000),
            WAIT_OBJECT_0
        );
        assert_eq!(result, 0);
        assert_eq!(error, ERROR_BROKEN_PIPE);
    }
}
