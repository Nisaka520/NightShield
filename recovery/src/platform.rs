//! Windows handle boundary. The only path-based open is the drive root. Each other
//! operation consumes exactly one component and is relative to a live directory handle.
use crate::{
    Error::{self, Io, Path as Unsafe, Resource},
    Progress, ProgressFn, Result,
    paths::{Record, component},
};
use std::{
    fs::{File, OpenOptions},
    io::Write,
    mem::size_of,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle},
    },
    path::{Path, PathBuf},
    ptr::{null, null_mut},
};
use windows_sys::{
    Wdk::{
        Foundation::OBJECT_ATTRIBUTES,
        Storage::FileSystem as nt,
        System::SystemServices::{FILE_FS_FULL_SIZE_INFORMATION, RtlUpcaseUnicodeChar},
    },
    Win32::{
        Foundation::*,
        Security::{
            Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW,
            SECURITY_DESCRIPTOR,
        },
        Storage::FileSystem::*,
        System::IO::IO_STATUS_BLOCK,
    },
};
use zeroize::Zeroizing;

pub fn uppercase(unit: u16) -> u16 {
    // SAFETY: pure conversion of one code unit, including unpaired surrogate halves.
    unsafe { RtlUpcaseUnicodeChar(unit) }
}
#[derive(PartialEq, Eq, Clone, Copy)]
pub struct Identity {
    pub volume: u32,
    index: u64,
}
pub fn identity(file: &File, dir: bool) -> Result<Identity> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the borrowed File owns a live handle, info is writable and correctly sized.
    if unsafe { GetFileType(file.as_raw_handle()) } != FILE_TYPE_DISK
        || unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0
    {
        return Err(Io);
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != dir
        || info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE) != 0
        || (!dir && info.nNumberOfLinks != 1)
    {
        return Err(Unsafe);
    }
    Ok(Identity {
        volume: info.dwVolumeSerialNumber,
        index: ((info.nFileIndexHigh as u64) << 32) | info.nFileIndexLow as u64,
    })
}
struct Security(*mut SECURITY_DESCRIPTOR);
impl Security {
    fn restricted(acls: bool) -> Result<Self> {
        if !acls {
            eprintln!("警告：输出卷不支持持久 ACL，其他用户可能读到恢复内容。");
            return Ok(Self(null_mut()));
        }
        let sddl: Vec<u16> = "D:P(A;;FA;;;OW)(A;;FA;;;SY)\0".encode_utf16().collect();
        let mut desc = null_mut();
        // SAFETY: null-terminated SDDL and writable out pointer. Owned until LocalFree in Drop.
        if unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                1,
                &mut desc,
                null_mut(),
            )
        } == 0
        {
            return Err(Unsafe);
        }
        Ok(Self(desc.cast()))
    }
}
impl Drop for Security {
    fn drop(&mut self) {
        // SAFETY: this allocation comes from ConvertStringSecurityDescriptor..., freed once.
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0.cast());
            }
        }
    }
}
enum Action<'a> {
    Open(bool),
    Create(bool, &'a Security),
    Probe,
}

fn child(base: &File, name: &str, action: Action<'_>) -> Result<Option<File>> {
    component(name)?;
    let mut buf = Zeroizing::new([0u16; 256]);
    let mut len = 0;
    for unit in name.encode_utf16() {
        buf[len] = unit;
        len += 1
    }
    let string = UNICODE_STRING {
        Buffer: buf.as_mut_ptr(),
        Length: 2 * len as u16,
        MaximumLength: 512,
    };
    let (dir, create, sd) = match action {
        Action::Open(d) => (Some(d), false, null()),
        Action::Probe => (None, false, null()),
        Action::Create(d, security) => (Some(d), true, security.0.cast_const()),
    };
    const OBJ_DONT_REPARSE: u32 = 0x1000;
    let attrs = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: base.as_raw_handle(),
        ObjectName: &string,
        Attributes: OBJ_CASE_INSENSITIVE | OBJ_DONT_REPARSE,
        SecurityDescriptor: sd,
        SecurityQualityOfService: null(),
    };
    let mut ios = IO_STATUS_BLOCK::default();
    let mut handle = null_mut();
    let mode = match dir {
        Some(true) => nt::FILE_DIRECTORY_FILE,
        Some(false) => nt::FILE_NON_DIRECTORY_FILE,
        None => 0,
    };
    let (rights, share, how) = if create {
        (
            DELETE
                | if dir == Some(true) {
                    FILE_TRAVERSE | FILE_LIST_DIRECTORY
                } else {
                    FILE_GENERIC_WRITE
                },
            0,
            nt::FILE_CREATE,
        )
    } else if dir == Some(false) {
        (FILE_GENERIC_READ, FILE_SHARE_READ, nt::FILE_OPEN)
    } else {
        (
            if dir.is_some() { FILE_TRAVERSE } else { 0 },
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            nt::FILE_OPEN,
        )
    };
    // SAFETY: all inputs (including parent, SD and counted UTF-16) outlive this synchronous
    // single-component call. File takes sole ownership of a successful returned handle.
    let status = unsafe {
        nt::NtCreateFile(
            &mut handle,
            SYNCHRONIZE | FILE_READ_ATTRIBUTES | rights,
            &attrs,
            &mut ios,
            null(),
            FILE_ATTRIBUTE_NORMAL,
            share,
            how,
            nt::FILE_OPEN_REPARSE_POINT | nt::FILE_SYNCHRONOUS_IO_NONALERT | mode,
            null(),
            0,
        )
    };
    if !create && matches!(status, STATUS_OBJECT_NAME_NOT_FOUND | STATUS_NO_SUCH_FILE) {
        return Ok(None);
    }
    if status != 0 || handle.is_null() {
        return Err(Unsafe);
    }
    // SAFETY: success above returned a new synchronous file handle.
    Ok(Some(unsafe { File::from_raw_handle(handle) }))
}
pub(crate) struct Chain {
    dirs: Vec<File>,
    vol: u32,
}
impl Chain {
    pub(crate) fn check_live(&self) -> Result<()> {
        if identity(self.last(), true)?.volume != self.vol {
            return Err(Unsafe);
        }
        Ok(())
    }
    fn last(&self) -> &File {
        self.dirs.last().unwrap()
    }
    fn push(&mut self, name: &str) -> Result<bool> {
        let Some(file) = child(self.last(), name, Action::Open(true))? else {
            return Ok(false);
        };
        if identity(&file, true)?.volume != self.vol {
            return Err(Unsafe);
        }
        self.dirs.push(file);
        Ok(true)
    }
    fn open(path: &Path) -> Result<Self> {
        let s = path.to_str().ok_or(Unsafe)?;
        let raw = s.as_bytes();
        if raw.len() < 3
            || !raw[0].is_ascii_alphabetic()
            || raw[1] != b':'
            || !matches!(raw[2], b'\\' | b'/')
        {
            return Err(Unsafe);
        }
        let drive = [raw[0] as u16, 58, 92, 0];
        // SAFETY: drive is a NUL-terminated drive root. Only local removable/fixed media.
        if !matches!(unsafe { GetDriveTypeW(drive.as_ptr()) }, 2 | 3) {
            return Err(Unsafe);
        }
        let root = OpenOptions::new()
            .access_mode(FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
            .open(&s[..3])?;
        let vol = identity(&root, true)?.volume;
        let mut chain = Self {
            dirs: vec![root],
            vol,
        };
        if s.len() > 3 {
            for name in s[3..].split(['\\', '/']) {
                if !chain.push(name)? {
                    return Err(Unsafe);
                }
            }
        }
        Ok(chain)
    }
}
pub(crate) fn anchor() -> Result<Chain> {
    Chain::open(&home()?)
}
fn home() -> Result<PathBuf> {
    let exe = std::env::current_exe()?;
    let dir = exe.parent().and_then(Path::to_str).ok_or(Unsafe)?;
    Ok(PathBuf::from(dir.strip_prefix(r"\\?\").unwrap_or(dir)))
}
pub fn input(path: &Path) -> Result<File> {
    let text = path.to_str().ok_or(Unsafe)?;
    if text.is_empty()
        || text.ends_with(['\\', '/'])
        || text.split(['\\', '/']).any(|s| matches!(s, "." | ".."))
    {
        return Err(Unsafe);
    }
    let path = if path.is_absolute() {
        path.to_owned()
    } else {
        if path.has_root() || text.contains(':') {
            return Err(Unsafe);
        }
        home()?.join(path)
    };
    let base = Chain::open(path.parent().ok_or(Unsafe)?)?;
    let leaf = path.file_name().and_then(|v| v.to_str()).ok_or(Unsafe)?;
    let f = child(base.last(), leaf, Action::Open(false))?.ok_or(Io)?;
    if identity(&f, false)?.volume != base.vol {
        return Err(Unsafe);
    }
    Ok(f)
}
#[repr(C)]
#[derive(Default)]
struct Attributes {
    flags: u32,
    max: i32,
    len: u32,
    name: [u16; 32],
}
struct Volume {
    unit: u64,
    available: u64,
    acls: bool,
    fat: bool,
    short_names: bool,
    limit: usize,
}
impl Volume {
    fn info(file: &File) -> Result<Self> {
        let mut size = FILE_FS_FULL_SIZE_INFORMATION::default();
        let mut attrs = Attributes::default();
        let mut io = IO_STATUS_BLOCK::default();
        // SAFETY: fixed-layout output buffers match the corresponding information classes.
        // The handle is synchronous, and the variable filesystem name has space for 32 units.
        let s = unsafe {
            nt::NtQueryVolumeInformationFile(
                file.as_raw_handle(),
                &mut io,
                (&mut size as *mut FILE_FS_FULL_SIZE_INFORMATION).cast(),
                size_of::<FILE_FS_FULL_SIZE_INFORMATION>() as u32,
                nt::FileFsFullSizeInformation,
            )
        };
        let a = unsafe {
            nt::NtQueryVolumeInformationFile(
                file.as_raw_handle(),
                &mut io,
                (&mut attrs as *mut Attributes).cast(),
                size_of::<Attributes>() as u32,
                nt::FileFsAttributeInformation,
            )
        };
        if s != 0
            || a != 0
            || size.CallerAvailableAllocationUnits < 0
            || attrs.len > 64
            || attrs.max <= 0
        {
            return Err(Unsafe);
        }
        let unit = u64::from(size.SectorsPerAllocationUnit) * u64::from(size.BytesPerSector);
        let fs = String::from_utf16(&attrs.name[..attrs.len as usize / 2]).map_err(|_| Unsafe)?;
        if unit == 0 || !matches!(fs.as_str(), "NTFS" | "exFAT" | "FAT32" | "FAT" | "ReFS") {
            return Err(Unsafe);
        }
        Ok(Self {
            unit,
            available: size.CallerAvailableAllocationUnits as u64,
            acls: attrs.flags & 8 != 0,
            fat: fs.starts_with("FAT"),
            short_names: fs.starts_with("FAT") || fs == "NTFS",
            limit: attrs.max as usize,
        })
    }
}
fn not_temp(base: &Path) -> Result<()> {
    let mut buf = [0u16; 32768];
    // SAFETY: writable array of the advertised length. Do not create any temp files.
    let n = unsafe { GetTempPathW(buf.len() as u32, buf.as_mut_ptr()) } as usize;
    if n == 0 || n >= buf.len() {
        return Err(Unsafe);
    }
    let p = base.to_str().ok_or(Unsafe)?.to_uppercase();
    let temp = String::from_utf16(&buf[..n])
        .map_err(|_| Unsafe)?
        .to_uppercase();
    if Path::new(&p).starts_with(&temp)
        || Path::new(&p)
            .components()
            .any(|c| matches!(c.as_os_str().to_str(), Some("TEMP" | "TMP")))
    {
        return Err(Unsafe);
    }
    Ok(())
}
pub struct Destination {
    base: Chain,
    has_out: bool,
    security: Security,
}
impl Destination {
    pub fn check(anchor: &Chain, name: &str, records: &[Record]) -> Result<Self> {
        component(name)?;
        let path = home()?;
        not_temp(&path)?;
        let mut base = Chain::open(&path)?;
        if identity(base.last(), true)? != identity(anchor.last(), true)? {
            return Err(Unsafe);
        }
        let has_out = base.push("out")?;
        if has_out {
            not_temp(&path.join("out"))?;
        }
        not_temp(&path.join("out").join(name))?;
        if has_out && child(base.last(), name, Action::Probe)?.is_some() {
            return Err(Unsafe);
        }
        let v = Volume::info(base.last())?;
        if name.encode_utf16().count() > v.limit {
            return Err(Unsafe);
        }
        let prefix = path.as_os_str().len() + name.len() + 8;
        let mut required = 2u64;
        // Short aliases are allocated by the filesystem at creation time. On filesystems
        // that may auto-assign DOS names, conservatively reject ambiguous sibling sets.
        let mut aliases = Vec::<u8>::new();
        aliases
            .try_reserve_exact(records.len() + 1)
            .map_err(|_| Resource)?;
        aliases.resize(records.len() + 1, 0);
        for r in records {
            if r.leaf().encode_utf16().count() > v.limit || prefix + r.path.len() >= 32767 {
                return Err(Unsafe);
            }
            if v.short_names {
                let leaf = r.leaf();
                let stem = leaf.split('.').next().unwrap_or_default();
                let ext = leaf.split_once('.').map_or("", |(_, ext)| ext);
                let idx = r.parent.unwrap_or(records.len());
                if stem.len() > 8
                    || ext.len() > 3
                    || ext.contains('.')
                    || !leaf.is_ascii()
                    || leaf.contains([' ', '+', ',', ';', '=', '[', ']'])
                {
                    aliases[idx] |= 1;
                } else if stem.rsplit_once('~').is_some_and(|(p, d)| {
                    !p.is_empty() && !d.is_empty() && d.bytes().all(|c| c.is_ascii_digit())
                }) {
                    aliases[idx] |= 2;
                }
                if aliases[idx] == 3 {
                    return Err(Unsafe);
                }
            }
            if v.fat && r.size > u32::MAX as u64 {
                return Err(Resource);
            }
            // Include directory/metadata allowance and account for per-file rounding.
            required = required
                .checked_add(1 + r.size.div_ceil(v.unit))
                .ok_or(Resource)?;
        }
        if required > v.available {
            return Err(Resource);
        }
        Ok(Self {
            base,
            has_out,
            security: Security::restricted(v.acls)?,
        })
    }
    pub fn begin(self, name: &str, count: usize) -> Result<Transaction> {
        let mut created = Vec::new();
        created.try_reserve_exact(count + 2).map_err(|_| Resource)?;
        let mut tx = Transaction {
            dest: self,
            created,
            first: 0,
            complete: false,
        };
        let open = (|| {
            if !tx.dest.has_out {
                tx.add(None, "out", true)?
            }
            tx.add(tx.created.len().checked_sub(1), name, true)?;
            tx.first = tx.created.len();
            Ok(())
        })();
        if let Err(e) = open {
            tx.rollback()?;
            return Err(e);
        }
        Ok(tx)
    }
}

struct Created {
    file: File,
    dir: bool,
    id: Option<Identity>,
}
pub struct Transaction {
    dest: Destination,
    created: Vec<Created>,
    first: usize,
    complete: bool,
}
impl Transaction {
    fn add(&mut self, parent: Option<usize>, name: &str, dir: bool) -> Result<()> {
        let base = parent
            .map(|i| &self.created[i].file)
            .unwrap_or(self.dest.base.last());
        let file = child(base, name, Action::Create(dir, &self.dest.security))?.ok_or(Unsafe)?;
        self.created.push(Created {
            file,
            dir,
            id: None,
        });
        let node = self.created.last_mut().unwrap();
        let id = identity(&node.file, dir)?;
        if id.volume != self.dest.base.vol {
            return Err(Unsafe);
        }
        node.id = Some(id);
        Ok(())
    }
    pub fn create(&mut self, r: &Record) -> Result<()> {
        let parent = r.parent.map_or(self.first - 1, |i| self.first + i);
        self.add(Some(parent), r.leaf(), r.dir)
    }
    pub fn write(&mut self, data: &[u8]) -> Result<()> {
        self.created.last_mut().ok_or(Io)?.file.write_all(data)?;
        Ok(())
    }
    pub fn finish_record(&self, r: &Record) -> Result<()> {
        let node = self.created.last().ok_or(Io)?;
        if !r.dir {
            node.file.sync_all()?;
            if node.file.metadata()?.len() != r.size {
                return Err(Io);
            }
        }
        Ok(())
    }
    pub fn commit(&mut self, records: &[Record], progress: &mut ProgressFn<'_>) -> Result<()> {
        if self.created.len() != records.len() + self.first {
            return Err(Io);
        }
        for (i, node) in self.created.iter().enumerate() {
            if Some(identity(&node.file, node.dir)?) != node.id {
                return Err(Unsafe);
            }
            if i >= self.first
                && !node.dir
                && node.file.metadata()?.len() != records[i - self.first].size
            {
                return Err(Io);
            }
            if i % 256 == 0 || i + 1 == self.created.len() {
                progress(Progress {
                    pass: 3,
                    done: (i + 1) as u64,
                    total: self.created.len() as u64,
                })?;
            }
        }
        self.complete = true;
        Ok(())
    }
    pub fn rollback(&mut self) -> Result<()> {
        let mut failed = false;
        while let Some(node) = self.created.pop() {
            if node.id.is_none() || identity(&node.file, node.dir).ok() != node.id {
                failed = true;
                continue;
            }
            let info = FILE_DISPOSITION_INFO { DeleteFile: true };
            // SAFETY: still-exclusive original handle from FILE_CREATE. Delete on close
            // never looks up a pathname, and children are closed before parents.
            if unsafe {
                SetFileInformationByHandle(
                    node.file.as_raw_handle(),
                    FileDispositionInfo,
                    (&info as *const FILE_DISPOSITION_INFO).cast(),
                    size_of::<FILE_DISPOSITION_INFO>() as u32,
                )
            } == 0
            {
                failed = true
            }
        }
        self.complete = true;
        if failed { Err(Error::Cleanup) } else { Ok(()) }
    }
}
impl Drop for Transaction {
    fn drop(&mut self) {
        if !self.complete {
            let _ = self.rollback();
        }
    }
}
