use super::{Mode, Space, invalid, valid};
use std::{
    ffi::{CStr, CString},
    fs::File,
    io::{self, Result},
    os::unix::{
        fs::MetadataExt,
        io::{AsRawFd, FromRawFd},
    },
    path::Path,
};

#[derive(PartialEq, Eq, Clone, Copy)]
pub struct Identity {
    pub volume: u64,
    index: u64,
}
pub fn identity(file: &File, dir: bool) -> Result<Identity> {
    let meta = file.metadata()?;
    if (dir && !meta.is_dir()) || (!dir && (!meta.is_file() || meta.nlink() != 1)) {
        return Err(invalid());
    }
    Ok(Identity {
        volume: meta.dev(),
        index: meta.ino(),
    })
}
pub fn root(path: &Path) -> Result<(File, &str)> {
    let s = path
        .to_str()
        .and_then(|s| s.strip_prefix('/'))
        .ok_or_else(invalid)?;
    if s.contains('\\') {
        return Err(invalid());
    }
    Ok((File::open("/")?, s))
}
fn component(name: &str) -> Result<CString> {
    valid(name)?;
    CString::new(name).map_err(|_| invalid())
}
fn ok(n: i32) -> Result<()> {
    if n < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}
pub fn at(base: &File, name: &str, mode: Mode) -> Result<File> {
    let name = component(name)?;
    let fd = base.as_raw_fd();
    let dir = matches!(mode, Mode::Dir | Mode::Create(true));
    if matches!(mode, Mode::Create(true)) {
        // SAFETY: single checked, terminated name relative to a live parent.
        ok(unsafe { libc::mkdirat(fd, name.as_ptr(), 0o700) })?;
    }
    let flags = libc::O_NOFOLLOW
        | libc::O_NONBLOCK
        | libc::O_CLOEXEC
        | match mode {
            Mode::Dir | Mode::Create(true) => libc::O_DIRECTORY | libc::O_RDONLY,
            Mode::Create(false) => libc::O_CREAT | libc::O_EXCL | libc::O_RDWR,
            Mode::Lock => libc::O_CREAT | libc::O_RDWR,
            _ => libc::O_RDONLY,
        };
    // SAFETY: caller owns fd, the name lives for this call, and mode is supplied.
    let raw = unsafe { libc::openat(fd, name.as_ptr(), flags, 0o600 as libc::c_uint) };
    ok(raw)?;
    // SAFETY: successful openat transferred a new owned descriptor.
    let file = unsafe { File::from_raw_fd(raw) };
    let is_dir = if matches!(mode, Mode::Any) {
        file.metadata()?.is_dir()
    } else {
        dir
    };
    if identity(&file, is_dir)?.volume != identity(base, true)?.volume {
        return Err(invalid());
    }
    if !is_dir && matches!(mode, Mode::Read | Mode::Any) {
        file.try_lock_shared().map_err(|_| invalid())?
    }
    Ok(file)
}
pub fn publish(base: &File, file: &File, from: &str, to: &str, replace: bool) -> Result<()> {
    if identity(file, false)? != identity(&at(base, from, Mode::Read)?, false)? {
        return Err(invalid());
    }
    let (a, b) = (component(from)?, component(to)?);
    let fd = base.as_raw_fd();
    // SAFETY: both relative names and the common directory outlive the syscall.
    unsafe {
        if replace {
            return ok(libc::renameat(fd, a.as_ptr(), fd, b.as_ptr()));
        }
        #[cfg(target_os = "linux")]
        return ok(libc::syscall(
            libc::SYS_renameat2,
            fd,
            a.as_ptr(),
            fd,
            b.as_ptr(),
            libc::RENAME_NOREPLACE,
        ) as i32);
        #[cfg(target_os = "macos")]
        return ok(libc::renameatx_np(
            fd,
            a.as_ptr(),
            fd,
            b.as_ptr(),
            libc::RENAME_EXCL,
        ));
        #[cfg(not(any(target_os = "linux", target_os = "macos")))]
        Err(io::ErrorKind::Unsupported.into())
    }
}
pub fn unlink(base: &File, name: &str, file: &File, dir: bool) -> Result<()> {
    if identity(file, dir)?
        != identity(
            &at(base, name, if dir { Mode::Dir } else { Mode::Read })?,
            dir,
        )?
    {
        return Err(invalid());
    }
    let name = component(name)?;
    // SAFETY: parent and checked relative name remain live through unlinkat.
    ok(unsafe {
        libc::unlinkat(
            base.as_raw_fd(),
            name.as_ptr(),
            if dir { libc::AT_REMOVEDIR } else { 0 },
        )
    })
}
pub fn sync_dir(base: &File) -> Result<()> {
    base.sync_all()
}
pub fn space(file: &File) -> Result<Space> {
    let mut v = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: writable output initialized only on successful fstatvfs.
    ok(unsafe { libc::fstatvfs(file.as_raw_fd(), v.as_mut_ptr()) })?;
    let v = unsafe { v.assume_init() };
    if v.f_frsize == 0 {
        return Err(invalid());
    }
    // statvfs uses different unsigned widths across Darwin and Linux.
    fn widen(value: impl Into<u64>) -> u64 {
        value.into()
    }
    Ok(Space {
        unit: widen(v.f_frsize),
        available: widen(v.f_bavail),
        limit: v.f_namemax as usize,
        fat: false,
        short_names: false,
    })
}
pub fn list(dir: &File, mut visit: impl FnMut(&str) -> Result<()>) -> Result<()> {
    struct Iter(*mut libc::DIR);
    impl Drop for Iter {
        fn drop(&mut self) {
            // SAFETY: unique stream obtained from fdopendir, closed exactly once.
            unsafe {
                libc::closedir(self.0);
            }
        }
    }
    // SAFETY: open an independent directory cursor, transfer ownership on success.
    let fd = unsafe {
        libc::openat(
            dir.as_raw_fd(),
            c".".as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    ok(fd)?;
    let ptr = unsafe { libc::fdopendir(fd) };
    if ptr.is_null() {
        let err = io::Error::last_os_error();
        unsafe {
            libc::close(fd);
        }
        return Err(err);
    }
    let iter = Iter(ptr);
    loop {
        // SAFETY: thread-local errno and unique live DIR. Name is consumed before next readdir.
        unsafe {
            #[cfg(target_os = "macos")]
            let errno = libc::__error();
            #[cfg(target_os = "linux")]
            let errno = libc::__errno_location();
            *errno = 0;
            let ent = libc::readdir(iter.0);
            if ent.is_null() {
                return if *errno == 0 {
                    Ok(())
                } else {
                    Err(io::Error::last_os_error())
                };
            }
            let name = CStr::from_ptr((*ent).d_name.as_ptr())
                .to_str()
                .map_err(|_| invalid())?;
            if !matches!(name, "." | "..") {
                visit(name)?
            }
        }
    }
}
