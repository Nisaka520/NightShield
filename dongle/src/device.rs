use crate::{ERR, Result, command::absolute, ensure, protection};
use std::{
    fs::{File, OpenOptions},
    os::windows::{fs::OpenOptionsExt, io::AsRawHandle},
    path::Path,
    ptr::null_mut,
};
use usbvault_core::crypto::{self, Keyfile};
use usbvault_platform::files::Files;
use windows_sys::Win32::{
    Foundation::HWND,
    Storage::FileSystem::*,
    System::{IO::DeviceIoControl, Ioctl::*},
    UI::WindowsAndMessaging::*,
};

#[derive(Clone, PartialEq, Eq)]
pub struct Id {
    pub device: [u8; 32],
    pub volume: u32,
    pub fingerprint: [u8; 32],
    pub path: String,
}

pub struct Found {
    pub raw: Keyfile,
    pub drive: u8,
    pub watch: Option<Watch>,
}
pub trait Media: Send + Sync {
    fn find(&self, id: &Id, drive: Option<u8>, window: Option<isize>) -> Result<Found>;
    fn detached(&self, drive: u8) -> bool;
}

pub struct Usb;

fn root(d: u8) -> [u16; 4] {
    [d as u16, 58, 92, 0]
}
pub fn fixed(path: &str) -> Result<()> {
    let d = absolute(path)?;
    // SAFETY: a NUL-terminated drive root.
    ensure(unsafe { GetDriveTypeW(root(d).as_ptr()) } == 3)
}

fn descriptor(data: &[u8]) -> Result<[u8; 32]> {
    use std::mem::offset_of;
    let word = |at: usize| -> Result<u32> {
        let bytes = data.get(at..at + 4).ok_or(ERR)?;
        Ok(u32::from_le_bytes(bytes.try_into().unwrap()))
    };
    let size = word(offset_of!(STORAGE_DEVICE_DESCRIPTOR, Size))? as usize;
    let offset = word(offset_of!(STORAGE_DEVICE_DESCRIPTOR, SerialNumberOffset))? as usize;
    // STORAGE_BUS_TYPE::BusTypeUsb
    ensure(word(offset_of!(STORAGE_DEVICE_DESCRIPTOR, BusType))? == 7)?;
    ensure(
        size <= data.len()
            && offset >= offset_of!(STORAGE_DEVICE_DESCRIPTOR, RawDeviceProperties)
            && offset < size,
    )?;
    let tail = &data[offset..size];
    let len = tail.iter().position(|&c| c == 0).ok_or(ERR)?;
    ensure((1..=512).contains(&len) && tail[..len].is_ascii())?;
    let serial = tail[..len].trim_ascii();
    ensure(
        !serial.is_empty()
            && serial.iter().all(|c| (32..127).contains(c))
            && serial.iter().any(|&c| c != b'0' && c != b' '),
    )?;
    Ok(**protection::digest(
        b"usbvault-dongle/serial/v1\0",
        &[serial],
    )?)
}

fn query(d: u8) -> Result<(File, [u8; 32], u32)> {
    ensure(d.is_ascii_uppercase())?;
    // SAFETY: root is terminated and remains valid during each call.
    ensure(matches!(unsafe { GetDriveTypeW(root(d).as_ptr()) }, 2 | 3))?;
    let volume = OpenOptions::new()
        .access_mode(0)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .open(format!(r"\\.\{}:", d as char))
        .map_err(|_| ERR)?;
    let property = STORAGE_PROPERTY_QUERY {
        PropertyId: StorageDeviceProperty,
        QueryType: PropertyStandardQuery,
        ..Default::default()
    };
    let mut data = [0u8; 8192];
    let mut n = 0;
    let mut serial = 0;
    // SAFETY: the query is initialized, the driver receives bounded buffers,
    // and the handle is owned throughout this synchronous request.
    unsafe {
        ensure(
            DeviceIoControl(
                volume.as_raw_handle(),
                IOCTL_STORAGE_QUERY_PROPERTY,
                std::ptr::from_ref(&property).cast(),
                size_of_val(&property) as u32,
                data.as_mut_ptr().cast(),
                data.len() as u32,
                &mut n,
                null_mut(),
            ) != 0,
        )?;
        let device = descriptor(data.get(..n as usize).ok_or(ERR)?)?;
        ensure(
            GetVolumeInformationW(
                root(d).as_ptr(),
                null_mut(),
                0,
                &mut serial,
                null_mut(),
                null_mut(),
                null_mut(),
                0,
            ) != 0,
        )?;
        Ok((volume, device, serial))
    }
}

fn read(d: u8, path: &str, serial: u32) -> Result<Keyfile> {
    let name = format!("{}:\\{}", d as char, path);
    let file = Files::portable()
        .map_err(|_| ERR)?
        .input(Path::new(&name))
        .map_err(|_| ERR)?;
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the opened file handle pins the live object being measured.
    ensure(
        unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } != 0
            && info.dwVolumeSerialNumber == serial
            && info.nFileSizeHigh == 0
            && info.nFileSizeLow == 32,
    )?;
    crypto::read_keyfile(file).map_err(|_| ERR)
}

pub fn identify(path: &str) -> Result<(Id, Keyfile)> {
    let drive = absolute(path)?;
    let (_handle, device, volume) = query(drive).map_err(|_| "无法确认 USB 设备序列号或卷")?;
    let relative = &path[3..];
    let raw = read(drive, relative, volume).map_err(|_| "需要 USB 卷上的 32 字节普通文件")?;
    let id = Id {
        device,
        volume,
        fingerprint: protection::fingerprint(&raw[..])?,
        path: relative.to_owned(),
    };
    Ok((id, raw))
}

impl Media for Usb {
    fn detached(&self, drive: u8) -> bool {
        // SAFETY: no buffers. A failed probe cannot re-arm a manual lock.
        let drives = unsafe { GetLogicalDrives() };
        drives != 0 && drives & (1 << (drive - b'A')) == 0
    }
    fn find(&self, id: &Id, drive: Option<u8>, window: Option<isize>) -> Result<Found> {
        // SAFETY: only a bit mask is returned. Unmatched volumes are never searched for files.
        let drives = unsafe { GetLogicalDrives() };
        for d in b'A'..=b'Z' {
            if drive.is_some_and(|v| v != d) || drives & (1 << (d - b'A')) == 0 {
                continue;
            }
            let Ok((file, device, volume)) = query(d) else {
                continue;
            };
            if device != id.device || volume != id.volume {
                continue;
            }
            let Ok(raw) = read(d, &id.path, volume) else {
                continue;
            };
            let actual = Id {
                device,
                volume,
                fingerprint: protection::fingerprint(&raw[..])?,
                path: id.path.clone(),
            };
            if &actual == id {
                let watch = match window {
                    Some(w) => Some(Watch::register(file, w)?),
                    None => None,
                };
                return Ok(Found {
                    raw,
                    drive: d,
                    watch,
                });
            }
        }
        Err(ERR)
    }
}

// The notification handle may be unregistered from another thread. The
// volume handle must be closed before allowing DBT_DEVICEQUERYREMOVE.
pub struct Watch {
    registration: isize,
    _volume: File,
}
impl Watch {
    fn register(file: File, window: isize) -> Result<Self> {
        let mut filter = DEV_BROADCAST_HANDLE {
            dbch_size: size_of::<DEV_BROADCAST_HANDLE>() as u32,
            dbch_devicetype: DBT_DEVTYP_HANDLE,
            dbch_handle: file.as_raw_handle(),
            ..Default::default()
        };
        // SAFETY: window belongs to our event loop. The OS copies the filter.
        let registration = unsafe {
            RegisterDeviceNotificationW(
                window as HWND,
                std::ptr::from_mut(&mut filter).cast(),
                DEVICE_NOTIFY_WINDOW_HANDLE,
            )
        } as isize;
        ensure(registration != 0)?;
        Ok(Self {
            registration,
            _volume: file,
        })
    }
}
impl Drop for Watch {
    fn drop(&mut self) {
        // SAFETY: one matching registration, followed by automatic File drop.
        unsafe {
            UnregisterDeviceNotification(self.registration as _);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reject_missing_non_usb_and_malformed_serial() {
        let mut data = [0u8; 64];
        data[4] = 64;
        data[24] = 48;
        data[48..52].copy_from_slice(b"mock");
        assert!(descriptor(&data).is_err());
        data[28] = 7;
        assert!(descriptor(&data).is_ok());
        data[24] = 0;
        assert!(descriptor(&data).is_err());
        data[24] = 255;
        assert!(descriptor(&data).is_err());
        assert!(descriptor(&data[..4]).is_err());
    }
}
