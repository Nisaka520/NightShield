//! Single-component Windows operations. No path lookup after anchoring the drive.
use super::{Mode, Space, invalid, valid};
use std::io::{self, Result};
use std::{
    fs::{File, OpenOptions},
    mem::size_of,
    os::windows::{
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle},
    },
    path::Path,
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

pub(crate) fn uppercase(unit: u16) -> u16 {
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
        return Err(io::Error::last_os_error());
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY != 0) != dir
        || info.dwFileAttributes & (FILE_ATTRIBUTE_REPARSE_POINT | FILE_ATTRIBUTE_DEVICE) != 0
        || (!dir && info.nNumberOfLinks != 1)
    {
        return Err(invalid());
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
            eprintln!("警告：输出卷不支持持久 ACL，其他用户可能读到文件。");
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
            return Err(invalid());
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

pub fn root(path: &Path) -> Result<(File, &str)> {
    let raw = path.to_str().ok_or_else(invalid)?;
    let s = raw.strip_prefix(r"\\?\").unwrap_or(raw);
    if s.len() < 3
        || !s.as_bytes()[0].is_ascii_alphabetic()
        || &s.as_bytes()[1..3] != b":\\" && &s.as_bytes()[1..3] != b":/"
    {
        return Err(invalid());
    }
    let drive = [s.as_bytes()[0] as u16, 58, 92, 0];
    // SAFETY: the drive is a terminated absolute root, kept alive for the call.
    if !matches!(unsafe { GetDriveTypeW(drive.as_ptr()) }, 2 | 3) {
        return Err(invalid());
    }
    let f = OpenOptions::new()
        .access_mode(FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE)
        .open(&s[..3])?;
    Ok((f, &s[3..]))
}
fn error(status: i32) -> io::Error {
    // SAFETY: converts a returned NTSTATUS value without dereferencing pointers.
    io::Error::from_raw_os_error(unsafe { RtlNtStatusToDosError(status) } as i32)
}
pub fn at(base: &File, name: &str, mode: Mode) -> Result<File> {
    valid(name)?;
    let volume = identity(base, true)?.volume;
    let mut buf = Zeroizing::new([0u16; 256]);
    let len = name.encode_utf16().count();
    if len > 255 {
        return Err(invalid());
    }
    for (b, c) in buf.iter_mut().zip(name.encode_utf16()) {
        *b = c
    }
    let string = UNICODE_STRING {
        Buffer: buf.as_mut_ptr(),
        Length: 2 * len as u16,
        MaximumLength: 512,
    };
    let security = if matches!(mode, Mode::Create(_) | Mode::Lock) {
        Security::restricted(space(base)?.acls)?
    } else {
        Security(null_mut())
    };
    let attrs = OBJECT_ATTRIBUTES {
        Length: size_of::<OBJECT_ATTRIBUTES>() as u32,
        RootDirectory: base.as_raw_handle(),
        ObjectName: &string,
        Attributes: OBJ_CASE_INSENSITIVE | 0x1000, // OBJ_DONT_REPARSE
        SecurityDescriptor: security.0.cast_const(),
        SecurityQualityOfService: null(),
    };
    let shared = FILE_SHARE_READ | FILE_SHARE_WRITE;
    let (access, share, how, kind) = match mode {
        Mode::Dir => (
            FILE_TRAVERSE | FILE_LIST_DIRECTORY,
            shared,
            nt::FILE_OPEN,
            nt::FILE_DIRECTORY_FILE,
        ),
        Mode::Read => (
            FILE_GENERIC_READ,
            FILE_SHARE_READ,
            nt::FILE_OPEN,
            nt::FILE_NON_DIRECTORY_FILE,
        ),
        Mode::Any => (FILE_GENERIC_READ, FILE_SHARE_READ, nt::FILE_OPEN, 0),
        Mode::Lock => (
            FILE_GENERIC_READ | FILE_GENERIC_WRITE,
            shared,
            nt::FILE_OPEN_IF,
            nt::FILE_NON_DIRECTORY_FILE,
        ),
        Mode::Remove => (
            FILE_GENERIC_READ | DELETE,
            0,
            nt::FILE_OPEN,
            nt::FILE_NON_DIRECTORY_FILE,
        ),
        Mode::Create(true) => (
            FILE_TRAVERSE | FILE_LIST_DIRECTORY | DELETE,
            0,
            nt::FILE_CREATE,
            nt::FILE_DIRECTORY_FILE,
        ),
        Mode::Create(false) => (
            FILE_GENERIC_WRITE | FILE_GENERIC_READ | DELETE,
            0,
            nt::FILE_CREATE,
            nt::FILE_NON_DIRECTORY_FILE,
        ),
    };
    let mut ios = IO_STATUS_BLOCK::default();
    let mut handle = null_mut();
    // SAFETY: the counted component, security descriptor, parent and outputs remain
    // live for this synchronous operation. File takes ownership once on success.
    let status = unsafe {
        nt::NtCreateFile(
            &mut handle,
            SYNCHRONIZE | FILE_READ_ATTRIBUTES | access,
            &attrs,
            &mut ios,
            null(),
            FILE_ATTRIBUTE_NORMAL,
            share,
            how,
            nt::FILE_OPEN_REPARSE_POINT | nt::FILE_SYNCHRONOUS_IO_NONALERT | kind,
            null(),
            0,
        )
    };
    if status != 0 || handle.is_null() {
        return Err(error(status));
    }
    // SAFETY: NtCreateFile returned a fresh owned synchronous handle.
    let file = unsafe { File::from_raw_handle(handle) };
    if identity(&file, file.metadata()?.is_dir())?.volume != volume {
        return Err(invalid());
    }
    Ok(file)
}

pub fn publish(base: &File, file: &File, _from: &str, to: &str, replace: bool) -> Result<()> {
    valid(to)?;
    if identity(file, false)?.volume != identity(base, true)?.volume {
        return Err(invalid());
    }
    let mut buf = [0u64; 70];
    let len = to.encode_utf16().count();
    if len > 255 {
        return Err(invalid());
    }
    let offset = std::mem::offset_of!(nt::FILE_RENAME_INFORMATION, FileName);
    let total = offset + len * 2;
    if total > size_of_val(&buf) {
        return Err(invalid());
    }
    let mut io = IO_STATUS_BLOCK::default();
    // SAFETY: the u64 storage is aligned for this struct; total includes exactly
    // the counted UTF-16 name. Both live handles remain owned by the caller.
    let status = unsafe {
        let info = buf.as_mut_ptr().cast::<nt::FILE_RENAME_INFORMATION>();
        (*info).Anonymous.ReplaceIfExists = replace;
        (*info).RootDirectory = base.as_raw_handle();
        (*info).FileNameLength = (2 * len) as u32;
        let dst = buf.as_mut_ptr().cast::<u8>().add(offset).cast::<u16>();
        for (i, c) in to.encode_utf16().enumerate() {
            dst.add(i).write(c)
        }
        nt::NtSetInformationFile(
            file.as_raw_handle(),
            &mut io,
            info.cast(),
            total as u32,
            nt::FileRenameInformation,
        )
    };
    if status != 0 {
        return Err(error(status));
    }
    Ok(())
}
pub fn unlink(_base: &File, _name: &str, file: &File, dir: bool) -> Result<()> {
    identity(file, dir)?;
    let info = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: a live exclusive handle and a correctly sized borrowed struct.
    if unsafe {
        SetFileInformationByHandle(
            file.as_raw_handle(),
            FileDispositionInfo,
            (&info as *const FILE_DISPOSITION_INFO).cast(),
            size_of::<FILE_DISPOSITION_INFO>() as u32,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
pub fn sync_dir(base: &File) -> Result<()> {
    // Windows does not guarantee directory flushes on a non-privileged handle.
    identity(base, true).map(|_| ())
}
pub fn list(dir: &File, mut visit: impl FnMut(&str) -> Result<()>) -> Result<()> {
    let mut buf = Zeroizing::new(vec![0u64; 8192]);
    let len = buf.len() * 8;
    let mut class = FileIdBothDirectoryRestartInfo;
    loop {
        // SAFETY: aligned writable allocation, live borrowed directory and exact byte size.
        if unsafe {
            GetFileInformationByHandleEx(
                dir.as_raw_handle(),
                class,
                buf.as_mut_ptr().cast(),
                len as u32,
            )
        } == 0
        {
            let e = io::Error::last_os_error();
            return if e.raw_os_error() == Some(ERROR_NO_MORE_FILES as i32) {
                Ok(())
            } else {
                Err(e)
            };
        }
        class = FileIdBothDirectoryInfo;
        let mut pos = 0;
        loop {
            let names = std::mem::offset_of!(FILE_ID_BOTH_DIR_INFO, FileName);
            if pos + names > len {
                return Err(invalid());
            }
            // SAFETY: read fixed fields within the checked prefix. Bound the variable
            // length name against both the record and allocation before borrowing it.
            let (next, n, ptr) = unsafe {
                let p = buf.as_ptr().cast::<u8>().add(pos);
                let r = p.cast::<FILE_ID_BOTH_DIR_INFO>();
                (
                    (*r).NextEntryOffset as usize,
                    (*r).FileNameLength as usize,
                    p.add(names).cast::<u16>(),
                )
            };
            if n % 2 != 0
                || n > 510
                || pos + names + n > len
                || next != 0 && (next < names + n || next % 8 != 0)
            {
                return Err(invalid());
            }
            // SAFETY: offset is u16-aligned and length checked above. The buffer
            // is not reused until after conversion and the callback.
            let units = unsafe { std::slice::from_raw_parts(ptr, n / 2) };
            let mut name = Zeroizing::new(String::with_capacity(3 * n / 2));
            for c in char::decode_utf16(units.iter().copied()) {
                name.push(c.map_err(|_| invalid())?)
            }
            if !matches!(name.as_str(), "." | "..") {
                visit(&name)?
            }
            if next == 0 {
                break;
            }
            pos += next;
        }
    }
}
#[repr(C)]
#[derive(Default)]
struct Attributes {
    flags: u32,
    max: i32,
    len: u32,
    name: [u16; 32],
}
pub fn space(file: &File) -> Result<Space> {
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
        return Err(invalid());
    }
    let unit = u64::from(size.SectorsPerAllocationUnit) * u64::from(size.BytesPerSector);
    let fs = String::from_utf16(&attrs.name[..attrs.len as usize / 2]).map_err(|_| invalid())?;
    if unit == 0 || !matches!(fs.as_str(), "NTFS" | "exFAT" | "FAT32" | "FAT" | "ReFS") {
        return Err(invalid());
    }
    Ok(Space {
        unit,
        available: size.CallerAvailableAllocationUnits as u64,
        acls: attrs.flags & 8 != 0,
        fat: fs.starts_with("FAT"),
        short_names: fs.starts_with("FAT") || fs == "NTFS",
        limit: attrs.max as usize,
    })
}
