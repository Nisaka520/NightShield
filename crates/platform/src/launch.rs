//! Launch only a user-selected local executable with a private environment.
use std::{io, path::Path};
use zeroize::Zeroizing;
fn invalid() -> io::Error {
    io::ErrorKind::InvalidInput.into()
}
pub fn valid_name(s: &str) -> bool {
    if !(1..=128).contains(&s.len())
        || s.as_bytes()[0].is_ascii_digit()
        || !s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
    {
        return false;
    }
    let k = s.to_ascii_uppercase();
    ![
        "PATH",
        "SSL_CERT_FILE",
        "PATHEXT",
        "SYSTEMROOT",
        "SYSTEMDRIVE",
        "HOMEDRIVE",
        "HOMEPATH",
        "ALLUSERSPROFILE",
        "PUBLIC",
        "PROGRAMW6432",
        "COMMONPROGRAMFILES",
        "COMMONPROGRAMW6432",
        "OS",
        "PROCESSOR_ARCHITECTURE",
        "PROCESSOR_ARCHITEW6432",
        "USERNAME",
        "USERDOMAIN",
        "COMPUTERNAME",
        "APP_PATH",
        "WINDIR",
        "COMSPEC",
        "TEMP",
        "TMP",
        "TMPDIR",
        "HOME",
        "USERPROFILE",
        "SHELL",
        "IFS",
        "ENV",
        "BASH_ENV",
        "PSMODULEPATH",
        "APPDATA",
        "LOCALAPPDATA",
        "PROGRAMDATA",
        "PROGRAMFILES",
        "LANG",
        "TERM",
        "CLASSPATH",
        "JAVA_TOOL_OPTIONS",
        "_JAVA_OPTIONS",
        "JDK_JAVA_OPTIONS",
        "JDK_JAVAC_OPTIONS",
        "JAVA_HOME",
        "JRE_HOME",
        "PSHOME",
        "PHPRC",
        "PHP_INI_SCAN_DIR",
        "LUA_PATH",
        "LUA_CPATH",
        "LUA_INIT",
        "RUSTFLAGS",
        "RUSTC_WRAPPER",
        "PROMPT",
        "TZ",
    ]
    .contains(&k.as_str())
        && ![
            "LD_",
            "DYLD_",
            "PYTHON",
            "NODE_",
            "RUBY",
            "PERL",
            "GIT_",
            "DOTNET_",
            "COMPLUS_",
            "COR_",
            "CORECLR_",
            "BASH_FUNC_",
            "GCONV_",
            "POWERSHELL_",
            "USBVAULT_",
            "__",
        ]
        .iter()
        .any(|p| k.starts_with(p))
}
fn validate(env: &[(&str, &str)]) -> io::Result<()> {
    if !(1..=64).contains(&env.len()) {
        return Err(invalid());
    }
    for (i, (name, value)) in env.iter().enumerate() {
        if !valid_name(name)
            || value.contains('\0')
            || env[..i].iter().any(|(n, _)| name.eq_ignore_ascii_case(n))
        {
            return Err(invalid());
        }
    }
    Ok(())
}
const HOST: &[&str] = &["PATH", "TEMP", "TMP", "USERPROFILE", "SSL_CERT_FILE"];
pub fn validate_host(host: &[String], names: &[&str]) -> io::Result<()> {
    for (i, k) in host.iter().enumerate() {
        if !HOST.contains(&k.as_str())
            || host[..i].contains(k)
            || names.iter().any(|n| n.eq_ignore_ascii_case(k))
        {
            return Err(invalid());
        }
    }
    Ok(())
}
#[cfg(windows)]
fn quote(arg: &str, cmd: &mut Vec<u16>) {
    cmd.push(34);
    let mut slashes = 0;
    for c in arg.encode_utf16() {
        if c == 92 {
            slashes += 1;
            continue;
        }
        cmd.extend(std::iter::repeat_n(
            92,
            if c == 34 { 2 * slashes + 1 } else { slashes },
        ));
        slashes = 0;
        cmd.push(c);
    }
    cmd.extend(std::iter::repeat_n(92, slashes * 2));
    cmd.push(34);
}
#[cfg(windows)]
use windows_sys::Win32::{Foundation::*, System::Threading::*};
#[cfg(windows)]
pub struct Child(HANDLE);
// SAFETY: process handles are not thread-affine and this type is the sole owner.
#[cfg(windows)]
unsafe impl Send for Child {}
#[cfg(windows)]
impl Drop for Child {
    fn drop(&mut self) {
        // SAFETY: the process handle is exclusively owned until this drop.
        unsafe {
            CloseHandle(self.0);
        }
    }
}
#[cfg(windows)]
impl Child {
    pub fn wait_while(self, keep: impl Fn() -> bool) -> io::Result<u32> {
        while keep() {
            // SAFETY: Self owns the handle for this entire wait.
            match unsafe { WaitForSingleObject(self.0, 100) } {
                WAIT_TIMEOUT => continue,
                WAIT_OBJECT_0 => return self.wait(),
                _ => return Err(io::Error::last_os_error()),
            }
        }
        Err(io::ErrorKind::Interrupted.into())
    }
    pub fn wait(self) -> io::Result<u32> {
        let mut exit = 0;
        // SAFETY: process handle remains live, exit is a writable DWORD.
        if unsafe { WaitForSingleObject(self.0, INFINITE) } != WAIT_OBJECT_0
            || unsafe { GetExitCodeProcess(self.0, &mut exit) } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(exit)
    }
}
#[cfg(windows)]
fn windows_root() -> io::Result<String> {
    use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;
    let mut buf = [0u16; 32768];
    // SAFETY: writable UTF-16 array and its capacity in code units.
    let len = unsafe { GetSystemWindowsDirectoryW(buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if len == 0 || len >= buf.len() {
        return Err(invalid());
    }
    String::from_utf16(&buf[..len]).map_err(|_| invalid())
}
#[cfg(windows)]
fn environment(env: &[(&str, &str)], host: &[String]) -> io::Result<Zeroizing<Vec<u16>>> {
    validate(env)?;
    let names = env.iter().map(|v| v.0).collect::<Vec<_>>();
    validate_host(host, &names)?;
    let inherited = host
        .iter()
        .map(|k| {
            std::env::var(k)
                .map(|value| (k, Zeroizing::new(value)))
                .map_err(|_| invalid())
        })
        .collect::<io::Result<Vec<_>>>()?;
    let root = windows_root()?;
    let mut vars = env.to_vec();
    for (k, v) in &inherited {
        vars.push((k.as_str(), v.as_str()));
    }
    vars.push(("SystemRoot", &root));
    vars.sort_unstable_by_key(|(n, _)| n.to_ascii_uppercase());
    let mut block = Zeroizing::new(Vec::with_capacity(32768));
    for (name, value) in vars {
        if block.len() + name.len() + value.encode_utf16().count() + 3 > 32767 {
            return Err(invalid());
        }
        block.extend(name.encode_utf16());
        block.push(61);
        block.extend(value.encode_utf16());
        block.push(0)
    }
    block.push(0);
    Ok(block)
}
#[cfg(windows)]
pub fn start(path: &Path, args: &[&str], env: &[(&str, &str)]) -> io::Result<Child> {
    start_in(path, args, env, path.parent().ok_or_else(invalid)?, &[])
}
#[cfg(windows)]
pub fn start_in(
    path: &Path,
    args: &[&str],
    env: &[(&str, &str)],
    cwd: &Path,
    host: &[String],
) -> io::Result<Child> {
    use std::ptr::null;
    let _cwd = crate::fs_guard::chain(cwd)?;
    if !path.is_absolute()
        || !path
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
        || args.len() > 64
        || args.iter().any(|v| v.contains('\0'))
    {
        return Err(invalid());
    }
    let path = path.to_str().ok_or_else(invalid)?;
    let parent = Path::new(path).parent().ok_or_else(invalid)?;
    let dirs = crate::fs_guard::chain(parent)?;
    let leaf = Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(invalid)?;
    let _image = crate::fs_guard::at(dirs.last().unwrap(), leaf, crate::fs_guard::Mode::Read)?;
    let exe = path.encode_utf16().chain([0]).collect::<Vec<_>>();
    let wd = cwd
        .to_str()
        .ok_or_else(invalid)?
        .encode_utf16()
        .chain([0])
        .collect::<Vec<_>>();
    let mut cmd = Zeroizing::new(Vec::with_capacity(32768));
    for arg in std::iter::once(path).chain(args.iter().copied()) {
        if arg.len() > 16380 || cmd.len() + arg.len() * 2 + 3 >= 32767 {
            return Err(invalid());
        }
        if !cmd.is_empty() {
            cmd.push(32)
        }
        quote(arg, &mut cmd)
    }
    cmd.push(0);
    let block = environment(env, host)?;
    let si = STARTUPINFOW {
        cb: size_of::<STARTUPINFOW>() as u32,
        ..Default::default()
    };
    let mut pi = PROCESS_INFORMATION::default();
    // SAFETY: a fixed executable, mutable terminated command line, double-NUL
    // Unicode block and startup structs all outlive the call. No inherited handles.
    if unsafe {
        CreateProcessW(
            exe.as_ptr(),
            cmd.as_mut_ptr(),
            null(),
            null(),
            0,
            CREATE_UNICODE_ENVIRONMENT | CREATE_DEFAULT_ERROR_MODE,
            block.as_ptr().cast(),
            wd.as_ptr(),
            &si,
            &mut pi,
        )
    } == 0
    {
        return Err(io::Error::last_os_error());
    }
    drop(block);
    // SAFETY: the process handle moves to Child, release the thread now.
    unsafe {
        CloseHandle(pi.hThread);
    }
    Ok(Child(pi.hProcess))
}
#[cfg(unix)]
pub struct Child(libc::pid_t);
#[cfg(unix)]
impl Child {
    pub fn wait(self) -> io::Result<u32> {
        let mut status = 0;
        // SAFETY: wait only on our own child with a live status pointer.
        if unsafe { libc::waitpid(self.0, &mut status, 0) } < 0 {
            return Err(io::Error::last_os_error());
        }
        if libc::WIFEXITED(status) {
            Ok(libc::WEXITSTATUS(status) as u32)
        } else {
            Err(invalid())
        }
    }
}
#[cfg(unix)]
pub fn start(path: &Path, args: &[&str], env: &[(&str, &str)]) -> io::Result<Child> {
    use std::{
        ffi::CString,
        ptr::{null, null_mut},
    };
    validate(env)?;
    if !path.is_absolute() || args.len() > 64 {
        return Err(invalid());
    }
    let dirs = crate::fs_guard::chain(path.parent().ok_or_else(invalid)?)?;
    let leaf = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(invalid)?;
    let _image = crate::fs_guard::at(dirs.last().unwrap(), leaf, crate::fs_guard::Mode::Read)?;
    let cmd = std::iter::once(path.to_str().ok_or_else(invalid)?)
        .chain(args.iter().copied())
        .map(CString::new)
        .collect::<Result<Vec<_>, _>>()
        .map_err(|_| invalid())?;
    let argv = cmd
        .iter()
        .map(|v| v.as_ptr().cast_mut())
        .chain([null_mut()])
        .collect::<Vec<_>>();
    let block = Zeroizing::new(
        env.iter()
            .map(|(k, v)| {
                let mut buf = Vec::with_capacity(k.len() + v.len() + 2);
                buf.extend_from_slice(k.as_bytes());
                buf.push(b'=');
                buf.extend_from_slice(v.as_bytes());
                buf.push(0);
                buf
            })
            .collect::<Vec<_>>(),
    );
    let vars = block
        .iter()
        .map(|v| v.as_ptr().cast_mut().cast::<libc::c_char>())
        .chain([null_mut()])
        .collect::<Vec<_>>();
    let mut pid = 0;
    // SAFETY: all strings and pointer arrays are terminated and live until the spawn returns.
    let err = unsafe {
        libc::posix_spawn(
            &mut pid,
            cmd[0].as_ptr(),
            null(),
            null(),
            argv.as_ptr(),
            vars.as_ptr(),
        )
    };
    if err != 0 {
        return Err(io::Error::from_raw_os_error(err));
    }
    Ok(Child(pid))
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_duplicates_and_loader_names() {
        for n in [
            "",
            "2A",
            "PATH",
            "SystemRoot",
            "LD_PRELOAD",
            "COMSPEC",
            "PYTHONPATH",
            "NODE_OPTIONS",
            "CoreClr_Profiler_Path",
            "_java_options",
            "jdk_java_options",
            "systemdrive",
            "phprc",
            "BASH_FUNC_probe",
            "A=B",
        ] {
            assert!(!valid_name(n))
        }
        assert!(valid_name("EXAMPLE_TOKEN"));
        assert!(validate(&[("A", "test-only"), ("a", "test-only")]).is_err());
        assert!(validate(&[("A", "a\0b")]).is_err());
    }
    #[cfg(windows)]
    #[test]
    fn private_block_is_bounded_sorted_and_terminated() {
        use zeroize::Zeroize;
        let mut block = environment(&[("Z", "🙂"), ("a", "中")], &[]).unwrap();
        let rows: Vec<_> = block.split(|n| *n == 0).collect();
        assert!(rows.len() == 5 && rows[3].is_empty() && rows[4].is_empty());
        let names: Vec<_> = rows[..3]
            .iter()
            .map(|r| r.split(|u| *u == 61).next().unwrap())
            .collect();
        for (name, expected) in names.iter().zip(["a", "SystemRoot", "Z"]) {
            assert!(name.iter().copied().eq(expected.encode_utf16()));
        }
        block.zeroize();
        assert!(block.is_empty());
        assert!(environment(&[("Z", &"中".repeat(32767))], &[]).is_err());
        assert!(environment(&[("SystemRoot", "")], &[]).is_err());
    }
}

#[test]
fn host_channel_is_exclusive() {
    for name in HOST {
        assert!(!valid_name(name));
        assert!(validate_host(&[name.to_string()], &["DEMO"]).is_ok());
        assert!(validate_host(&[name.to_string()], &[&name.to_lowercase()]).is_err());
    }
    assert!(validate_host(&["PATH".into(), "PATH".into()], &[]).is_err());
    assert!(validate_host(&["PYTHONPATH".into()], &[]).is_err());
}

#[cfg(windows)]
pub fn pin(path: &Path) -> io::Result<Vec<std::fs::File>> {
    let mut dirs = crate::fs_guard::chain(path.parent().ok_or_else(invalid)?)?;
    let name = path
        .file_name()
        .and_then(|s| s.to_str())
        .ok_or_else(invalid)?;
    dirs.push(crate::fs_guard::at(
        dirs.last().unwrap(),
        name,
        crate::fs_guard::Mode::Read,
    )?);
    Ok(dirs)
}
