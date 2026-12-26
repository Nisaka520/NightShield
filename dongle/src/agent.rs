//! Byte-stream SSH agent (RFC 9987). A permit owns the only pipe handle and
//! the protected seeds. All operations on it, including I/O, are nonblocking.
use crate::{
    ERR, Result, ensure, ipc,
    protection::{Digest, Pending},
};
use ed25519_dalek::{Signer, SigningKey};
use std::{
    fs::File,
    io::{Read, Write},
    os::windows::io::AsRawHandle,
    ptr::null_mut,
    time::{Duration, Instant},
};
use usbvault_core::vault::Vault;
use windows_sys::Win32::{
    Foundation::{ERROR_NO_DATA, ERROR_PIPE_CONNECTED, ERROR_PIPE_LISTENING, GetLastError},
    System::Pipes::{ConnectNamedPipe, DisconnectNamedPipe},
};
use zeroize::{Zeroize, Zeroizing};

const ALG: &[u8] = b"ssh-ed25519";
const PREFIX: &str = "ed25519:";
const MAX: usize = 256 * 1024;
pub fn ordinary(v: &str) -> Result<&str> {
    ensure(!v.starts_with(PREFIX))?;
    Ok(v)
}

fn string(buf: &mut Vec<u8>, v: &[u8]) {
    buf.extend_from_slice(&(v.len() as u32).to_be_bytes());
    buf.extend_from_slice(v)
}
fn field<'a>(p: &mut &'a [u8]) -> Result<&'a [u8]> {
    let (n, rest) = p.split_at_checked(4).ok_or(ERR)?;
    let (v, tail) = rest
        .split_at_checked(u32::from_be_bytes(n.try_into().unwrap()) as usize)
        .ok_or(ERR)?;
    *p = tail;
    Ok(v)
}
struct Identity {
    blob: Vec<u8>,
    seed: Pending,
}
impl Identity {
    fn new(value: &str) -> Result<Self> {
        let hex = value.strip_prefix(PREFIX).ok_or(ERR)?;
        ensure(hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()))?;
        let mut seed = Digest::default();
        for (i, b) in seed.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).map_err(|_| ERR)?;
        }
        let mut blob = vec![];
        string(&mut blob, ALG);
        string(
            &mut blob,
            SigningKey::from_bytes(&seed).verifying_key().as_bytes(),
        );
        Ok(Self {
            blob,
            seed: Pending::new(&seed[..])?,
        })
    }
}

fn response(keys: &[Identity], packet: &[u8]) -> Result<Vec<u8>> {
    match packet {
        [11] => {
            let mut out = vec![12];
            out.extend_from_slice(&(keys.len() as u32).to_be_bytes());
            for k in keys {
                string(&mut out, &k.blob);
                string(&mut out, b"usbvault")
            }
            Ok(out)
        }
        [13, tail @ ..] => {
            let mut rest = tail;
            let blob = field(&mut rest)?;
            let data = field(&mut rest)?;
            ensure(rest == [0; 4])?;
            let k = keys.iter().find(|k| k.blob == blob).ok_or(ERR)?;
            let signature = {
                let bytes = k.seed.reveal()?;
                SigningKey::from_bytes(bytes.as_slice().try_into().map_err(|_| ERR)?).sign(data)
            };
            let mut inner = vec![];
            string(&mut inner, ALG);
            string(&mut inner, &signature.to_bytes());
            let mut out = vec![14];
            string(&mut out, &inner);
            Ok(out)
        }
        _ => Err(ERR),
    }
}

pub struct Agent {
    pub path: String,
    pipe: File,
    keys: Vec<Identity>,
    buffer: Zeroizing<Vec<u8>>,
    used: usize,
    connected: bool,
    last: Instant,
}
impl Agent {
    pub fn new(v: &Vault<'_>, refs: &[(String, String)]) -> Result<Self> {
        ensure((1..=64).contains(&refs.len()))?;
        let mut keys = Vec::<Identity>::new();
        for (group, title) in refs {
            let mut rows = v
                .entries
                .iter()
                .map(|e| &e.current)
                .filter(|s| s.group == group && s.title == title);
            let key = Identity::new(rows.next().ok_or(ERR)?.password)?;
            ensure(rows.next().is_none() && keys.iter().all(|k| k.blob != key.blob))?;
            keys.push(key);
        }
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|_| ERR)?;
        let path = format!(r"\\.\pipe\usbvault-ssh-{:032x}", u128::from_le_bytes(id));
        let pipe = ipc::owner_pipe(&path, true)?;
        Ok(Self {
            path,
            pipe,
            keys,
            buffer: Zeroizing::new(vec![0; MAX + 4]),
            used: 0,
            connected: false,
            last: Instant::now(),
        })
    }
    fn reset(&mut self) {
        // SAFETY: the handle is owned exclusively, in PIPE_NOWAIT mode.
        unsafe {
            DisconnectNamedPipe(self.pipe.as_raw_handle());
        }
        self.connected = false;
        self.buffer[..self.used].zeroize();
        self.used = 0;
    }
    pub fn ready(&mut self) -> bool {
        match self.poll() {
            Ok(v) => v,
            Err(_) => {
                self.reset();
                false
            }
        }
    }
    fn poll(&mut self) -> Result<bool> {
        if !self.connected {
            // SAFETY: synchronous nonblocking pipe, no pending overlapped I/O.
            unsafe {
                if ConnectNamedPipe(self.pipe.as_raw_handle(), null_mut()) != 0 {
                    return Ok(false);
                } else {
                    match GetLastError() {
                        ERROR_PIPE_CONNECTED => (),
                        ERROR_PIPE_LISTENING => return Ok(false),
                        _ => return Err(ERR),
                    }
                }
            }
            self.connected = true;
            self.last = Instant::now();
        }
        ensure(self.last.elapsed() < Duration::from_secs(60))?;
        let end = if self.used < 4 {
            4
        } else {
            let n = u32::from_be_bytes(self.buffer[..4].try_into().unwrap()) as usize;
            ensure((1..=MAX).contains(&n))?;
            n + 4
        };
        let mut available = 0;
        // SAFETY: probe the synchronous pipe before a bounded byte read.
        ensure(
            unsafe {
                windows_sys::Win32::System::Pipes::PeekNamedPipe(
                    self.pipe.as_raw_handle(),
                    null_mut(),
                    0,
                    null_mut(),
                    &mut available,
                    null_mut(),
                )
            } != 0,
        )?;
        if available == 0 {
            return Ok(false);
        }
        match self.pipe.read(&mut self.buffer[self.used..end]) {
            Ok(0) => return Err(ERR),
            Ok(n) => {
                self.used += n;
                self.last = Instant::now()
            }
            Err(e) if e.raw_os_error() == Some(ERROR_NO_DATA as i32) => return Ok(false),
            Err(_) => return Err(ERR),
        }
        Ok(end > 4 && self.used == end)
    }
    pub fn reply(&mut self) {
        let answer = response(&self.keys, &self.buffer[4..self.used]).unwrap_or_else(|_| vec![5]);
        self.buffer[..self.used].zeroize();
        self.used = 0;
        let mut frame = Vec::new();
        string(&mut frame, &answer);
        if self.pipe.write(&frame).ok() != Some(frame.len()) {
            self.reset()
        }
    }
}
impl Drop for Agent {
    fn drop(&mut self) {
        self.reset()
    }
}
