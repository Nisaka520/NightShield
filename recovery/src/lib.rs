#![deny(unsafe_op_in_unsafe_fn)]
#[cfg(not(all(target_os = "windows", target_arch = "x86_64")))]
compile_error!("usbvault-recover currently requires Windows x64");
mod archive;
mod crypto;
mod paths;
mod platform;
mod vault;
use crypto::Key;
use std::{
    fs::File,
    io::{Read, Seek},
    path::Path,
};
pub use vault::{Entry, Snapshot, Totp, Vault};
use zeroize::Zeroizing;

type Result<T> = std::result::Result<T, Error>;
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    Header,
    Auth,
    Format,
    Path,
    Io,
    Resource,
    Crypto,
    Cancelled,
    Cleanup,
    Terminal,
    Usage,
}
impl From<std::io::Error> for Error {
    fn from(_: std::io::Error) -> Self {
        Self::Io
    }
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self{
            Self::Header=>"不支持的头、参数或容器长度",
            Self::Auth=>"解锁失败或数据损坏",
            Self::Format=>"载荷不符合 v1 规范",
            Self::Path=>"路径、卷、对象类型或目标名称不安全，或目标已存在",
            Self::Io=>"文件操作失败或输入发生变化",
            Self::Resource=>"内存、磁盘空间或目标卷容量不足",
            Self::Crypto=>"原生库初始化或派生失败",
            Self::Cancelled=>"操作已取消或已锁定",
            Self::Cleanup=>"恢复未完成，无法确认已清理。请检查程序旁 out 下本次指定的目录及其父目录，勿使用残留文件",
            Self::Terminal=>"需要安全的本地交互控制台",
            Self::Usage=>"用法 usbvault-recover verify|view <密文> [--keyfile <文件>] 或 extract <密文> <新目录名> [--keyfile <文件>]",
        })
    }
}
pub(crate) fn bytes(size: usize) -> Result<Zeroizing<Vec<u8>>> {
    let mut v = Vec::new();
    v.try_reserve_exact(size).map_err(|_| Error::Resource)?;
    v.resize(size, 0);
    Ok(Zeroizing::new(v))
}
const BLOCK: usize = 1 << 20;
struct Header {
    raw: [u8; 80],
    memory: u32,
    len: u64,
    frames: u64,
}
impl Header {
    fn read(file: &mut File) -> Result<Self> {
        let physical = file.metadata()?.len();
        let mut raw = [0; 80];
        file.read_exact(&mut raw).map_err(|_| Error::Header)?;
        let word = |i| u32::from_le_bytes(raw[i..i + 4].try_into().unwrap());
        let memory = word(16);
        if raw[8..15] != [1, 0, 80, 0, 1, 19, 1]
            || raw[15] > 1
            || !matches!(memory, 65536 | 262144)
            || word(20) != 3
            || word(24) != 4
        {
            return Err(Error::Header);
        }
        let len = u64::from_le_bytes(raw[72..].try_into().unwrap());
        let frames = match &raw[..8] {
            b"USBVLT01" if word(28) == 0 && (32..=1 << 24).contains(&len) => 0,
            b"USBENC01" if word(28) == BLOCK as u32 && (25..=1 << 40).contains(&len) => {
                len.div_ceil(BLOCK as u64)
            }
            _ => return Err(Error::Header),
        };
        // Bounds above imply frames <= 2^20 and total < 2^41.
        if physical != 80 + len + if frames == 0 { 16 } else { 32 * frames } {
            return Err(Error::Header);
        }
        let h = Self {
            raw,
            memory,
            len,
            frames,
        };
        h.nonce(frames.saturating_sub(1))?;
        Ok(h)
    }
    fn nonce(&self, mut carry: u64) -> Result<[u8; 24]> {
        let mut n: [u8; 24] = self.raw[48..72].try_into().unwrap();
        for b in &mut n {
            carry += u64::from(*b);
            *b = carry as u8;
            carry >>= 8;
        }
        if carry != 0 {
            return Err(Error::Header);
        }
        Ok(n)
    }
}
fn eof(f: &mut File) -> Result<()> {
    if f.read(&mut [0])? != 0 {
        return Err(Error::Io);
    }
    Ok(())
}
pub struct Source {
    anchor: platform::Chain,
    file: File,
    h: Header,
    id: platform::Identity,
}
pub struct Unlocked {
    source: Source,
    key: Key,
}
impl Source {
    /// Absolute local path or a relative path under the executable's directory.
    pub fn open(path: &Path) -> Result<Self> {
        let anchor = platform::anchor()?;
        let mut file = platform::input(path)?;
        let id = platform::identity(&file, false)?;
        let h = Header::read(&mut file)?;
        Ok(Self {
            file,
            h,
            id,
            anchor,
        })
    }
    pub fn monitor(&self) -> Result<Monitor> {
        Ok(Monitor(
            self.file.try_clone()?,
            self.id,
            platform::anchor()?,
        ))
    }
    pub fn is_vault(&self) -> bool {
        self.h.frames == 0
    }
    pub fn needs_keyfile(&self) -> bool {
        self.h.raw[15] == 1
    }
    pub fn unlock(self, pwd: Zeroizing<Vec<u8>>, keyfile: Option<&Path>) -> Result<Unlocked> {
        if self.needs_keyfile() != keyfile.is_some() {
            return Err(Error::Auth);
        }
        let secret = if let Some(path) = keyfile {
            let mut f = platform::input(path).map_err(|_| Error::Auth)?;
            let id = platform::identity(&f, false).map_err(|_| Error::Auth)?;
            if id.volume == self.id.volume {
                eprintln!("警告：Keyfile 和密文在同一卷，请分开保管。")
            }
            let mut k = bytes(32)?;
            f.read_exact(&mut k)
                .and_then(|_| f.read(&mut [0]))
                .ok()
                .filter(|v| *v == 0)
                .ok_or(Error::Auth)?;
            k
        } else {
            bytes(0)?
        };
        Ok(Unlocked {
            key: Key::derive(&self.h, pwd, secret)?,
            source: self,
        })
    }
    fn rewind_checked(&mut self) -> Result<()> {
        self.file.rewind()?;
        if platform::identity(&self.file, false)? != self.id
            || Header::read(&mut self.file)?.raw != self.h.raw
        {
            return Err(Error::Io);
        }
        Ok(())
    }
}
#[derive(Clone, Copy)]
pub struct Progress {
    pub pass: u8,
    pub done: u64,
    pub total: u64,
}
pub type ProgressFn<'a> = dyn FnMut(Progress) -> std::result::Result<(), Error> + 'a;
impl Unlocked {
    pub fn verify(self, progress: &mut ProgressFn<'_>) -> Result<()> {
        if self.source.is_vault() {
            self.vault(|_| Ok(()))
        } else {
            self.archive(None, progress)
        }
    }
    pub fn extract(self, name: &str, progress: &mut ProgressFn<'_>) -> Result<()> {
        if self.source.is_vault() {
            return Err(Error::Usage);
        }
        self.archive(Some(name), progress)
    }
    /// The validated view borrows one zeroizing allocation and cannot outlive it.
    pub fn vault<T>(self, show: impl FnOnce(&Vault<'_>) -> Result<T>) -> Result<T> {
        let Self { mut source, key } = self;
        if !source.is_vault() {
            return Err(Error::Usage);
        }
        let h = &source.h;
        let mut data = bytes(h.len as usize)?;
        let mut tag = [0; 16];
        source.file.read_exact(&mut data)?;
        source.file.read_exact(&mut tag)?;
        eof(&mut source.file)?;
        key.open(&mut data, &tag, &h.raw, &h.nonce(0)?)?;
        drop(key);
        drop(source);
        show(&Vault::parse(&data)?)
    }
}

pub struct Monitor(File, platform::Identity, platform::Chain);
impl Monitor {
    pub fn check(&self) -> Result<()> {
        self.2.check_live()?;
        if platform::identity(&self.0, false)? != self.1 {
            return Err(Error::Cancelled);
        }
        Ok(())
    }
}

/// The Windows interop driver supplies the expected synthetic VDB1 bytes in memory.
/// No passphrase, database dump or test switch is added to the production CLI.
#[cfg(test)]
#[test]
#[ignore = "requires the private fixture from scripts/four-way.ps1"]
fn four_way_payload() {
    use std::io::Read as _;
    let mut expected = zeroize::Zeroizing::new(Vec::new());
    std::io::stdin()
        .take(4097)
        .read_to_end(&mut expected)
        .unwrap();
    assert!((32..=4096).contains(&expected.len()) && expected.starts_with(b"VDB1"));
    let phrase = zeroize::Zeroizing::new(" example-only 演练e\u{301} ".as_bytes().to_vec());
    let dir = std::env::current_dir().unwrap();
    let src = Source::open(&dir.join("data/main.vault")).unwrap();
    let Unlocked { mut source, key } = src.unlock(phrase, Some(&dir.join("test.key"))).unwrap();
    let h = &source.h;
    assert!(source.is_vault() && h.len == expected.len() as u64);
    let mut data = bytes(h.len as usize).unwrap();
    let mut tag = [0; 16];
    source.file.read_exact(&mut data).unwrap();
    source.file.read_exact(&mut tag).unwrap();
    eof(&mut source.file).unwrap();
    key.open(&mut data, &tag, &h.raw, &h.nonce(0).unwrap())
        .unwrap();
    Vault::parse(&data).unwrap();
    assert!(data == expected);
}
