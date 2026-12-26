//! Process-local safeguards. Never change machine policy or inspect other processes.
use std::ops::Deref;
use usbvault_core::{
    credentials::Text,
    crypto::{Factors, Keyfile, Secret},
};
use zeroize::{Zeroize, Zeroizing};

#[cfg(windows)]
mod win {
    use std::{
        collections::BTreeMap,
        sync::{Mutex, Once, OnceLock},
    };
    use windows_sys::Win32::{
        Foundation::*,
        System::{
            Diagnostics::Debug::*, ErrorReporting::*, Memory::*, SystemInformation::*, Threading::*,
        },
    };

    // No allocation, lock acquisition, unwinding or dereferencing application
    // objects in an already damaged process. Let the OS terminate it.
    unsafe extern "system" fn fatal(_: *const EXCEPTION_POINTERS) -> i32 {
        EXCEPTION_EXECUTE_HANDLER
    }

    pub fn harden() {
        // SAFETY: current process only. These four policy structs each consist
        // of one DWORD of documented flags. Install before reading any input.
        unsafe {
            SetErrorMode(GetErrorMode() | SEM_NOGPFAULTERRORBOX | SEM_FAILCRITICALERRORS);
            SetUnhandledExceptionFilter(Some(fatal));
            if WerSetFlags(WER_FAULT_REPORTING_FLAG_NOHEAP | WER_FAULT_REPORTING_NO_UI) < 0 {
                eprintln!("警告：WER 堆信息排除请求失败");
            }
            for (kind, bits, name) in [
                (ProcessSignaturePolicy, 1u32, "CIG"),
                (ProcessDynamicCodePolicy, 1, "ACG"),
                (ProcessExtensionPointDisablePolicy, 1, "ExtensionPoint"),
                (ProcessImageLoadPolicy, 3, "ImageLoad"),
            ] {
                if SetProcessMitigationPolicy(
                    kind,
                    std::ptr::from_ref(&bits).cast(),
                    size_of::<u32>(),
                ) == 0
                {
                    eprintln!("警告：进程保护 {name} 未启用");
                }
            }
        }
    }

    // VirtualLock is not reference counted by Windows. Small independent
    // allocations may share a page, including with other daemon threads.
    static PAGES: Mutex<BTreeMap<usize, usize>> = Mutex::new(BTreeMap::new());
    fn page_size() -> usize {
        static SIZE: OnceLock<usize> = OnceLock::new();
        *SIZE.get_or_init(|| {
            let mut info = SYSTEM_INFO::default();
            // SAFETY: valid writable output.
            unsafe { GetSystemInfo(&mut info) };
            info.dwPageSize as usize
        })
    }
    fn lock_page(addr: usize, size: usize) -> bool {
        static ADJUST: Once = Once::new();
        // SAFETY: a live, stable allocation intersects this page. Only increase
        // the process quota once and never request additional privileges.
        unsafe {
            if VirtualLock(addr as *const _, size) != 0 {
                return true;
            }
            if GetLastError() != ERROR_WORKING_SET_QUOTA {
                return false;
            }
            ADJUST.call_once(|| {
                let p = GetCurrentProcess();
                let (mut min, mut max) = (0, 0);
                if GetProcessWorkingSetSize(p, &mut min, &mut max) != 0 {
                    let goal = min.saturating_add(8 << 20);
                    SetProcessWorkingSetSize(p, goal, max.max(goal));
                }
            });
            VirtualLock(addr as *const _, size) != 0
        }
    }
    #[derive(Default)]
    pub(super) struct Pages(Vec<usize>);
    impl Pages {
        pub fn pin(&mut self, ptr: *const u8, len: usize) {
            if len == 0 {
                return;
            }
            let size = page_size();
            let start = ptr as usize;
            let mut pages = PAGES.lock().unwrap_or_else(|p| p.into_inner());
            for addr in ((start / size) * size..start + len).step_by(size) {
                if !pages.contains_key(&addr) && !lock_page(addr, size) {
                    static WARN: Once = Once::new();
                    WARN.call_once(|| eprintln!("警告：内存锁页失败，部分敏感数据可能被换出。"));
                    break;
                }
                *pages.entry(addr).or_default() += 1;
                self.0.push(addr);
            }
        }
    }
    impl Drop for Pages {
        fn drop(&mut self) {
            let mut pages = PAGES.lock().unwrap_or_else(|p| p.into_inner());
            for &addr in &self.0 {
                if let Some(n) = pages.get_mut(&addr) {
                    *n -= 1;
                    if *n == 0 {
                        pages.remove(&addr);
                        // SAFETY: last lease for a still allocated page.
                        unsafe {
                            VirtualUnlock(addr as *const _, page_size());
                        }
                    }
                }
            }
        }
    }
}
#[cfg(windows)]
use win::Pages;
#[cfg(windows)]
pub use win::harden;
#[cfg(not(windows))]
pub fn harden() {}
#[cfg(not(windows))]
#[derive(Default)]
struct Pages {}
#[cfg(not(windows))]
impl Pages {
    fn pin(&mut self, _: *const u8, _: usize) {}
}

/// Only stable heap allocations may be wrapped. No general DerefMut, because
/// growing a Vec or replacing a Box would invalidate the lease.
pub struct LockedSecret<T: Zeroize> {
    _pages: Pages,
    value: Option<T>,
}
impl<T: Zeroize> Deref for LockedSecret<T> {
    type Target = T;
    fn deref(&self) -> &T {
        self.value.as_ref().unwrap()
    }
}
impl<T: Zeroize> Drop for LockedSecret<T> {
    fn drop(&mut self) {
        if let Some(v) = self.value.as_mut() {
            v.zeroize();
        }
        // Fields drop in declaration order, releasing pages before allocation.
    }
}
impl<T: Zeroize> LockedSecret<T> {
    fn wrap(value: T, ptr: *const u8, len: usize) -> Self {
        let mut pages = Pages::default();
        pages.pin(ptr, len);
        Self {
            _pages: pages,
            value: Some(value),
        }
    }
    pub fn release(mut self) -> T {
        self.value.take().unwrap()
    }
}
impl LockedSecret<Text> {
    pub fn input(capacity: usize) -> Self {
        let value = Text::new(String::with_capacity(capacity));
        let ptr = value.as_ptr();
        Self::wrap(value, ptr, capacity)
    }
    pub fn push_bounded(&mut self, c: char) -> Option<()> {
        if self.len() + c.len_utf8() > self.capacity() {
            return None;
        }
        self.value.as_mut()?.push(c);
        Some(())
    }
    pub fn text_mut(&mut self) -> &mut str {
        self.value.as_mut().unwrap().as_mut_str()
    }
    pub fn truncate(&mut self, n: usize) {
        self.value.as_mut().unwrap().truncate(n)
    }
}
impl LockedSecret<Secret> {
    pub fn bytes(value: Secret) -> Self {
        let ptr = value.as_ptr();
        let len = value.capacity();
        Self::wrap(value, ptr, len)
    }
    pub fn buffer(&mut self) -> &mut [u8] {
        self.value.as_mut().unwrap().as_mut_slice()
    }
}
impl LockedSecret<Zeroizing<Vec<u16>>> {
    pub fn wide(size: usize) -> Self {
        let value = Zeroizing::new(vec![0u16; size]);
        let ptr = value.as_ptr().cast();
        Self::wrap(value, ptr, size * 2)
    }
    pub fn units(&mut self) -> &mut [u16] {
        self.value.as_mut().unwrap().as_mut_slice()
    }
}
pub struct LockedKey(pub Keyfile);
impl Zeroize for LockedKey {
    fn zeroize(&mut self) {
        self.0[..].zeroize();
    }
}
impl Deref for LockedKey {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0[..]
    }
}
impl LockedSecret<LockedKey> {
    pub fn wipe(&mut self) {
        self.value.as_mut().unwrap().zeroize();
    }
    pub fn key(value: Keyfile) -> Self {
        let ptr = value.as_ptr();
        Self::wrap(LockedKey(value), ptr, 32)
    }
}
impl LockedSecret<Factors> {
    pub fn factors(password: Secret, key: Option<Keyfile>) -> usbvault_core::crypto::Result<Self> {
        let mut pages = Pages::default();
        let buf = (password.as_ptr(), password.capacity());
        let raw = key.as_ref().map(|k| k.as_ptr());
        let value = Factors::new(password, key)?;
        pages.pin(buf.0, buf.1);
        if let Some(ptr) = raw {
            pages.pin(ptr, 32);
        }
        Ok(Self {
            _pages: pages,
            value: Some(value),
        })
    }
}
#[test]
fn locked_input_stays_stable_and_bounded() {
    let mut v = LockedSecret::input(4);
    let ptr = v.as_ptr();
    assert!(v.push_bounded('🙂').is_some() && v.push_bounded('a').is_none());
    assert!(v.release().as_ptr() == ptr);
}

#[cfg(windows)]
#[test]
fn policies_are_effective_in_a_fresh_process() {
    use windows_sys::Win32::System::{Diagnostics::Debug::*, Threading::*};
    const NAME: &str = "USBVAULT_SYNTHETIC_POLICY_TEST";
    if std::env::var_os(NAME).is_none() {
        let result = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "security::policies_are_effective_in_a_fresh_process",
            ])
            .env(NAME, "1")
            .output()
            .unwrap();
        assert!(result.status.success());
        return;
    }
    harden();
    // SAFETY: current-process pseudo-handle and a writable DWORD for each policy.
    unsafe {
        assert_ne!(GetErrorMode() & SEM_NOGPFAULTERRORBOX, 0);
        for (kind, mask) in [
            (ProcessDynamicCodePolicy, 1),
            (ProcessExtensionPointDisablePolicy, 1),
            (ProcessImageLoadPolicy, 3),
            (ProcessSignaturePolicy, 1),
        ] {
            let mut bits = 0u32;
            assert_ne!(
                GetProcessMitigationPolicy(
                    GetCurrentProcess(),
                    kind,
                    std::ptr::from_mut(&mut bits).cast(),
                    size_of::<u32>()
                ),
                0
            );
            assert_eq!(bits & mask, mask);
        }
    }
}
