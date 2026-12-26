use crate::{
    ERR, Result,
    binding::{Authenticated, Catalog, ROLLBACK, Stamp},
    command::Request,
    device::{self, Found, Media, Watch},
    ensure,
    ipc::{DENIED, OK, Reply},
};
use std::{
    path::Path,
    sync::{Condvar, Mutex, MutexGuard},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use usbvault_core::{archive, credentials, vault::Vault};
use usbvault_platform::security::{LockedKey, LockedSecret};
use usbvault_platform::{files::Files, launch, session::Clipboard};

#[derive(Copy, Clone, PartialEq, Eq)]
#[repr(u8)]
pub enum Reason {
    Startup,
    Ready,
    Manual,
    Eject,
    Removed,
    Screen,
    Suspend,
    Failed,
    Stop,
    Working,
    Rollback,
    Idle,
}
pub fn label(n: u8) -> &'static str {
    [
        "启动后待插入或显式解锁",
        "已通过认证",
        "手动锁定",
        "请求安全移除",
        "已拔盘或设备不匹配",
        "锁屏或会话断开",
        "睡眠或休眠",
        "认证失败或库已变更",
        "正在停止",
        "正在认证",
        ROLLBACK,
        "系统长时间无操作已自动锁定",
    ]
    .get(n as usize)
    .copied()
    .unwrap_or("未知")
}

const IDLE_LOCK_MS: u64 = 900_000;

fn system_idle_ms() -> u64 {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetLastInputInfo, LASTINPUTINFO};
    unsafe extern "system" {
        fn GetTickCount64() -> u64;
    }
    let mut lii = LASTINPUTINFO {
        cbSize: size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    // SAFETY: cbSize is initialized to the exact size of LASTINPUTINFO.
    if unsafe { GetLastInputInfo(&mut lii) } == 0 {
        return 0;
    }
    // SAFETY: kernel32 GetTickCount64 takes no arguments and cannot fail.
    let now = unsafe { GetTickCount64() } as u32;
    now.wrapping_sub(lii.dwTime) as u64
}

struct Permit {
    revision: LockedSecret<LockedKey>,
    stamp: Stamp,
    _watch: Option<Watch>,
    agent: Option<crate::agent::Agent>,
}
impl Permit {
    fn wipe(&mut self) {
        self.agent = None;
        self.revision.wipe()
    }
}
impl Drop for Permit {
    fn drop(&mut self) {
        self.wipe()
    }
}

struct Gate {
    epoch: u64,
    probes: usize,
    permit: Option<Permit>,
    reason: Reason,
    last_lock: Reason,
    drive: Option<u8>,
    slot: usize,
    present: bool,
    armed: bool,
    ejecting: bool,
    hard_locked: bool,
    wake: bool,
}

// Count only short USB operations, never DPAPI, the KDF or a file job.
// This lets a removal query drain existing handles after closing admission.
struct Probe<'a>(&'a Session);
impl Drop for Probe<'_> {
    fn drop(&mut self) {
        let mut s = self.0.state();
        s.probes -= 1;
        if s.probes == 0 && s.ejecting {
            self.0.signal.notify_all();
        }
    }
}
impl Gate {
    fn invalidate(&mut self, why: Reason) {
        self.epoch = self.epoch.wrapping_add(1);
        self.permit = None;
        self.armed = false;
        if matches!(why, Reason::Manual | Reason::Eject | Reason::Rollback) {
            self.hard_locked = true;
        }
        if why == Reason::Eject {
            self.ejecting = true;
        }
        if why == Reason::Removed {
            self.present = false;
            self.ejecting = false;
            if self.reason != Reason::Rollback && self.last_lock != Reason::Rollback {
                self.hard_locked = false;
            }
        }
        let preserve_hard = matches!(why, Reason::Screen | Reason::Suspend)
            && matches!(
                self.reason,
                Reason::Manual | Reason::Eject | Reason::Rollback
            );
        if self.reason != Reason::Stop && !preserve_hard {
            self.reason = why;
            if !matches!(why, Reason::Working | Reason::Stop) {
                self.last_lock = why;
            }
        }
        self.wake = true;
    }
}

pub struct Session {
    binding: Catalog,
    media: Box<dyn Media>,
    window: isize,
    active: fn() -> bool,
    idle_ms: fn() -> u64,
    presence_consent: bool,
    gate: Mutex<Gate>,
    signal: Condvar,
    clipboard: Mutex<Option<(u64, Instant, Clipboard)>>,
}
impl Session {
    #[cfg(test)]
    pub fn new(
        binding: impl Into<Catalog>,
        media: Box<dyn Media>,
        window: isize,
        active: fn() -> bool,
    ) -> Self {
        Self::new_with_consent(binding, media, window, active, false)
    }
    pub fn new_with_consent(
        binding: impl Into<Catalog>,
        media: Box<dyn Media>,
        window: isize,
        active: fn() -> bool,
        presence_consent: bool,
    ) -> Self {
        Self {
            binding: binding.into(),
            media,
            window,
            active,
            idle_ms: system_idle_ms,
            presence_consent,
            gate: Mutex::new(Gate {
                epoch: 0,
                probes: 0,
                permit: None,
                reason: Reason::Startup,
                last_lock: Reason::Startup,
                drive: None,
                slot: 0,
                present: false,
                armed: presence_consent,
                ejecting: false,
                hard_locked: false,
                wake: presence_consent,
            }),
            signal: Condvar::new(),
            clipboard: Mutex::new(None),
        }
    }
    pub fn presence_consent(&self) -> bool {
        self.presence_consent
    }
    pub fn ready_epoch(&self) -> Option<u64> {
        let s = self.state();
        (s.permit.is_some() && s.reason == Reason::Ready).then_some(s.epoch)
    }
    pub fn status_snapshot(&self) -> (bool, bool, u8, Option<u64>) {
        let s = self.state();
        let granted = s.permit.is_some();
        let ready_epoch = (granted && s.reason == Reason::Ready).then_some(s.epoch);
        (s.present, granted, s.reason as u8, ready_epoch)
    }
    pub fn wait_epoch_change(&self, last: Option<u64>, timeout: Duration) {
        let s = self.state();
        let _ = self.signal.wait_timeout_while(s, timeout, |g| {
            let cur = (g.permit.is_some() && g.reason == Reason::Ready).then_some(g.epoch);
            cur == last && g.reason != Reason::Stop
        });
    }
    pub fn resume_if_consent(&self) {
        if !self.presence_consent {
            return;
        }
        let mut s = self.state();
        if !s.hard_locked
            && !s.ejecting
            && matches!(s.reason, Reason::Screen | Reason::Suspend)
            && (self.active)()
        {
            s.armed = true;
            s.wake = true;
            self.signal.notify_all();
        }
    }
    #[cfg(test)]
    pub fn set_idle_probe(&mut self, f: fn() -> u64) {
        self.idle_ms = f;
    }
    fn state(&self) -> MutexGuard<'_, Gate> {
        self.gate.lock().unwrap()
    }
    pub fn stopped(&self) -> bool {
        self.state().reason == Reason::Stop
    }
    pub fn revoke(&self, why: Reason) {
        let mut s = self.state();
        s.invalidate(why);
        self.signal.notify_all();
        if why == Reason::Eject && s.probes != 0 {
            // The grant is already wiped. Bound this courtesy wait so a
            // stalled driver cannot hang the window procedure.
            drop(
                self.signal
                    .wait_timeout_while(s, Duration::from_millis(15), |g| {
                        g.ejecting && g.probes != 0
                    })
                    .unwrap(),
            );
        }
    }
    fn probe(&self, epoch: u64) -> Result<Probe<'_>> {
        let mut s = self.state();
        ensure(s.epoch == epoch && !s.ejecting && s.reason != Reason::Stop)?;
        s.probes += 1;
        Ok(Probe(self))
    }
    pub fn arrival(&self) {
        let mut s = self.state();
        s.ejecting = false;
        s.wake = true;
        self.signal.notify_all();
    }
    pub fn current(&self, epoch: u64) -> bool {
        let s = self.state();
        s.epoch == epoch && s.permit.is_some() && s.reason == Reason::Ready
    }
    pub fn status(&self) -> (u64, Reason, Reason) {
        let s = self.state();
        (s.epoch, s.reason, s.last_lock)
    }
    pub fn countdown(&self, epoch: u64) -> u64 {
        self.clipboard
            .try_lock()
            .ok()
            .and_then(|c| {
                c.as_ref()
                    .filter(|(e, _, _)| *e == epoch)
                    .map(|(_, until, _)| {
                        until
                            .saturating_duration_since(Instant::now())
                            .as_millis()
                            .div_ceil(1000) as u64
                    })
            })
            .unwrap_or(0)
    }
    pub fn check_stamp(&self) {
        let (epoch, stamp, slot) = {
            let s = self.state();
            let Some(p) = &s.permit else { return };
            (s.epoch, p.stamp, s.slot)
        };
        if self
            .binding
            .entries
            .get(slot)
            .unwrap_or(&self.binding.entries[0])
            .stamp()
            != Ok(stamp)
        {
            self.fail(epoch, Reason::Failed)
        }
    }
    fn fail(&self, epoch: u64, reason: Reason) {
        let mut s = self.state();
        if s.epoch == epoch {
            s.invalidate(reason);
            self.signal.notify_all();
        }
    }
    pub fn control(&self, req: Request<'_>) -> Reply {
        match req {
            Request::Status => {
                let s = self.state();
                [
                    2,
                    s.present as u8 | ((s.permit.is_some() as u8) << 1),
                    s.reason as u8,
                ]
            }
            Request::Lock => {
                self.revoke(Reason::Manual);
                OK
            }
            Request::Stop => {
                self.revoke(Reason::Stop);
                OK
            }
            _ => DENIED,
        }
    }

    // Reserve an epoch before any blocking calls. Authentication never runs
    // under the mutex, and a late result cannot publish across a revocation.
    pub fn unlock(&self, automatic: Option<u64>) -> Result<()> {
        self.unlock_if(automatic, None)
    }
    pub fn unlock_if(&self, automatic: Option<u64>, requested: Option<u64>) -> Result<()> {
        self.unlock_selected(automatic, requested, None)
    }
    fn unlock_selected(
        &self,
        automatic: Option<u64>,
        requested: Option<u64>,
        number: Option<u128>,
    ) -> Result<()> {
        let epoch = {
            let mut s = self.state();
            ensure(requested.is_none_or(|e| e == s.epoch))?;
            ensure(!s.ejecting && s.reason != Reason::Stop && s.reason != Reason::Working)?;
            if let Some(e) = automatic {
                ensure(s.epoch == e && s.armed)?;
            } else {
                s.hard_locked = false;
            }
            s.invalidate(Reason::Working);
            s.epoch
        };
        let result = self.unlock_at(epoch, number);
        if let Err(e) = result {
            self.auth_failure(epoch, e)
        }
        result
    }
    fn auth_failure(&self, epoch: u64, error: &str) {
        if error == ROLLBACK {
            eprintln!("{ROLLBACK}");
            self.fail(epoch, Reason::Rollback)
        } else {
            self.fail(epoch, Reason::Failed)
        }
    }
    fn locate(
        &self,
        number: Option<u128>,
        drive: Option<u8>,
        unique: bool,
    ) -> Result<(usize, Found)> {
        let mut found = None;
        for (i, b) in self.binding.entries.iter().enumerate() {
            if number.is_some_and(|id| id != b.number()) {
                continue;
            }
            if let Ok(item) = self.media.find(&b.id, drive, None) {
                if found.is_some() {
                    return Err(crate::binding::AMBIGUOUS);
                }
                found = Some((i, item));
                if !unique {
                    break;
                }
            }
        }
        found.ok_or(ERR)
    }
    fn authenticate(
        &self,
        slot: usize,
        raw: usbvault_core::crypto::Keyfile,
    ) -> Result<Authenticated> {
        let auth = self.binding.entries[slot].authenticate(raw)?;
        self.binding.observe(auth.generation)?;
        Ok(auth)
    }
    fn unlock_at(&self, epoch: u64, number: Option<u128>) -> Result<()> {
        ensure((self.active)())?;
        let (slot, found) = {
            let _probe = self.probe(epoch)?;
            self.locate(number, None, true)?
        };
        {
            let mut s = self.state();
            ensure(s.epoch == epoch)?;
            s.drive = Some(found.drive);
            s.slot = slot;
            s.present = true;
        }
        let Authenticated {
            revision, _pinned, ..
        } = self.authenticate(slot, found.raw)?;
        let stamp = Stamp::read(&_pinned)?;
        ensure((self.active)())?;
        let _probe = self.probe(epoch)?;
        let fresh = self.media.find(
            &self.binding.entries[slot].id,
            Some(found.drive),
            Some(self.window),
        )?;
        drop(fresh.raw);
        let mut s = self.state();
        ensure(s.epoch == epoch && !s.ejecting)?;
        s.permit = Some(Permit {
            revision: LockedSecret::key(revision),
            stamp,
            _watch: fresh.watch,
            agent: None,
        });
        s.reason = Reason::Ready;
        Ok(())
    }

    pub fn poll(&self) {
        let (epoch, drive, granted, ejecting, reason, slot) = {
            let s = self.state();
            (
                s.epoch,
                s.drive,
                s.permit.is_some(),
                s.ejecting,
                s.reason,
                s.slot,
            )
        };
        if matches!(reason, Reason::Stop | Reason::Working) {
            return;
        }
        if granted && !(self.active)() {
            self.fail(epoch, Reason::Screen);
            return;
        }
        if granted && !self.presence_consent && (self.idle_ms)() >= IDLE_LOCK_MS {
            self.fail(epoch, Reason::Idle);
            return;
        }
        let absent = drive.is_some_and(|d| self.media.detached(d));
        // Do not reopen a volume during a pending safe removal.
        if ejecting && !absent {
            return;
        }
        let found = if absent {
            None
        } else {
            let Ok(_probe) = self.probe(epoch) else {
                return;
            };
            let number = granted.then(|| {
                self.binding
                    .entries
                    .get(slot)
                    .unwrap_or(&self.binding.entries[0])
                    .number()
            });
            self.locate(number, drive, false).ok().map(|(_, p)| p.drive)
        };
        let mut s = self.state();
        if s.epoch != epoch {
            return;
        }
        s.present = found.is_some();
        if let Some(d) = found {
            s.drive = Some(d);
            if s.armed && !granted {
                drop(s);
                let _ = self.unlock(Some(epoch));
            }
        } else {
            if granted {
                s.invalidate(Reason::Removed);
            }
            // A read failure on a still-mounted drive is not a new insertion.
            if drive.is_none() || absent {
                s.drive = None;
                s.ejecting = false;
                if absent && s.reason != Reason::Rollback && s.last_lock != Reason::Rollback {
                    s.hard_locked = false;
                }
                if !s.hard_locked && s.reason != Reason::Rollback && s.last_lock != Reason::Rollback
                {
                    s.armed = true;
                }
            }
        }
    }

    #[cfg(test)]
    pub fn socket(&self) -> Option<String> {
        self.state()
            .permit
            .as_ref()?
            .agent
            .as_ref()
            .map(|a| a.path.clone())
    }
    fn install(&self, epoch: u64, agent: Option<crate::agent::Agent>) -> Result<()> {
        let mut s = self.state();
        ensure(s.epoch == epoch)?;
        s.permit.as_mut().ok_or(ERR)?.agent = agent;
        Ok(())
    }

    // Do not hold the gate over a USB read. Recheck both epoch and pipe
    // identity before decrypting a seed or sending a reply.
    pub fn ssh(&self) {
        loop {
            let request = {
                let mut s = self.state();
                if s.reason == Reason::Stop {
                    return;
                }
                let epoch = s.epoch;
                let drive = s.drive;
                let slot = s.slot;
                match s.permit.as_mut().and_then(|p| p.agent.as_mut()) {
                    Some(a) => a
                        .ready()
                        .then(|| (epoch, drive.unwrap(), slot, a.path.clone())),
                    None => {
                        drop(
                            self.signal
                                .wait_timeout(s, Duration::from_millis(40))
                                .unwrap(),
                        );
                        continue;
                    }
                }
            };
            if let Some((epoch, drive, slot, path)) = request {
                let Ok((_pin, hash)) = self
                    .binding
                    .entries
                    .get(slot)
                    .unwrap_or(&self.binding.entries[0])
                    .pin_revision()
                else {
                    self.fail(epoch, Reason::Failed);
                    continue;
                };
                if self.confirm(epoch, drive).is_ok() {
                    let mut s = self.state();
                    if s.epoch != epoch {
                        continue;
                    }
                    if let Some(permit) = s.permit.as_mut() {
                        if permit.revision[..] != hash[..] {
                            s.invalidate(Reason::Failed)
                        } else if let Some(a) = &mut permit.agent
                            && a.path == path
                        {
                            a.reply()
                        }
                    }
                }
            } else {
                std::thread::sleep(Duration::from_millis(3))
            }
        }
    }
    pub fn monitor(&self) {
        while !self.stopped() {
            self.poll();
            let s = self.state();
            let interval = if s.permit.is_some() { 100 } else { 400 };
            let (mut s, _) = self
                .signal
                .wait_timeout_while(s, Duration::from_millis(interval), |g| {
                    !g.wake && g.reason != Reason::Stop
                })
                .unwrap();
            s.wake = false;
        }
    }

    // Clipboard contention must never stall the event or IPC control threads.
    pub fn cleaner(&self) {
        loop {
            let mut pending = self.clipboard.lock().unwrap();
            let stop = self.stopped();
            if stop
                || pending.as_ref().is_some_and(|(epoch, until, _)| {
                    !self.current(*epoch) || Instant::now() >= *until
                })
            {
                let old = pending.take();
                drop(pending);
                drop(old);
            } else {
                drop(pending);
            }
            if stop {
                return;
            }
            std::thread::sleep(Duration::from_millis(15));
        }
    }

    fn confirm(&self, epoch: u64, drive: u8) -> Result<usbvault_core::crypto::Keyfile> {
        ensure(self.current(epoch))?;
        if !(self.active)() {
            self.fail(epoch, Reason::Screen);
            return Err(ERR);
        }
        let _probe = self.probe(epoch)?;
        let slot = self.state().slot;
        let found = self
            .media
            .find(&self.binding.entries[slot].id, Some(drive), None)
            .inspect_err(|_| self.fail(epoch, Reason::Removed))?;
        ensure(self.current(epoch))?;
        Ok(found.raw)
    }

    fn finish(
        &self,
        child: launch::Child,
        pins: Vec<std::fs::File>,
        wait: bool,
    ) -> Result<Option<u32>> {
        if wait {
            return child
                .wait_while(|| !self.stopped())
                .map(Some)
                .map_err(|_| ERR);
        }
        if !pins.is_empty() {
            // Retain the file and its ancestors while the interpreter consumes it.
            std::thread::Builder::new()
                .spawn(move || {
                    let _ = child.wait();
                    drop(pins);
                })
                .map_err(|_| ERR)?;
        }
        Ok(None)
    }
    fn authorized(&self, expected: Option<u64>) -> Result<(u64, u8, usize, Authenticated)> {
        let (epoch, drive, slot) = {
            let s = self.state();
            ensure(s.permit.is_some() && expected.is_none_or(|e| s.epoch == e))?;
            (s.epoch, s.drive.ok_or(ERR)?, s.slot)
        };
        let raw = self.confirm(epoch, drive)?;
        let auth = self
            .authenticate(slot, raw)
            .inspect_err(|err| self.auth_failure(epoch, err))?;
        {
            let mut s = self.state();
            ensure(s.epoch == epoch)?;
            if s.permit
                .as_ref()
                .is_none_or(|p| p.revision[..] != auth.revision[..])
            {
                s.invalidate(Reason::Failed);
                return Err(ERR);
            }
        }
        Ok((epoch, drive, slot, auth))
    }

    pub fn gui_sync(&self) -> Result<()> {
        ensure((self.active)())?;
        let (epoch, number) = {
            let mut s = self.state();
            ensure(matches!(s.reason, Reason::Ready | Reason::Failed) && !s.ejecting)?;
            let number = s
                .drive
                .and_then(|_| self.binding.entries.get(s.slot).map(|b| b.number()));
            s.invalidate(Reason::Working);
            (s.epoch, number)
        };
        let result = self.unlock_at(epoch, number);
        if let Err(e) = result {
            self.auth_failure(epoch, e)
        }
        result
    }

    pub fn gui_lock(&self, eject: bool) {
        self.revoke(if eject { Reason::Eject } else { Reason::Manual });
        crate::quick::close();
    }

    fn unseal_for_trusted(
        &self,
        require_home_vault: bool,
        expected_epoch: Option<u64>,
    ) -> Result<(String, String, LockedSecret<usbvault_core::crypto::Secret>)> {
        let (epoch, drive, slot) = {
            let s = self.state();
            ensure(
                s.permit.is_some()
                    && s.reason == Reason::Ready
                    && expected_epoch.is_none_or(|e| s.epoch == e),
            )?;
            (s.epoch, s.drive.ok_or(ERR)?, s.slot)
        };
        let entry = self.binding.entries.get(slot).ok_or(ERR)?;
        if require_home_vault {
            let expected_vault = crate::binding::home()?.join("data").join("main.vault");
            let expected_str = expected_vault.to_str().ok_or(ERR)?;
            ensure(entry.vault.eq_ignore_ascii_case(expected_str))?;
        }
        let raw = self.confirm(epoch, drive)?;
        let (phrase, revision, generation) = entry
            .unseal_gui(raw)
            .inspect_err(|err| self.auth_failure(epoch, err))?;
        self.binding
            .observe(generation)
            .inspect_err(|err| self.auth_failure(epoch, err))?;
        {
            let mut s = self.state();
            ensure(s.epoch == epoch && expected_epoch.is_none_or(|e| s.epoch == e))?;
            if s.permit
                .as_ref()
                .is_none_or(|p| p.revision[..] != revision[..])
            {
                s.invalidate(Reason::Failed);
                return Err(ERR);
            }
        }
        let fresh = self.confirm(epoch, drive)?;
        drop(fresh);
        ensure(expected_epoch.is_none_or(|e| self.current(e)))?;
        let key_path = format!("{}:\\{}", drive as char, entry.id.path);
        Ok((entry.vault.clone(), key_path, phrase))
    }

    pub fn gui_unlock(&self) -> Result<(String, LockedSecret<usbvault_core::crypto::Secret>)> {
        let (_vault, key_path, phrase) = self.unseal_for_trusted(true, None)?;
        Ok((key_path, phrase))
    }

    pub(crate) fn proxy_unlock(
        &self,
        expected_epoch: Option<u64>,
    ) -> Result<(String, String, LockedSecret<usbvault_core::crypto::Secret>)> {
        self.unseal_for_trusted(false, expected_epoch)
    }

    pub fn ingest(&self, input: IngestInput) -> Result<(String, u64)> {
        validate_ingest(&input)?;
        let (epoch, slot) = {
            let s = self.state();
            ensure(s.permit.is_some() && s.reason == Reason::Ready)
                .map_err(|_| "伴侣当前未授权，请先插入夜盾 U 盘或解除锁定")?;
            (s.epoch, s.slot)
        };
        let entry = self.binding.entries.get(slot).ok_or(ERR)?;
        if !entry.policy.allows(&input.group, None) {
            return Err("当前绑定策略不允许向该分组盲录");
        }
        let expected_vault = crate::binding::home()?.join("data").join("main.vault");
        let expected_str = expected_vault.to_str().ok_or(ERR)?;
        if !entry.vault.eq_ignore_ascii_case(expected_str) {
            return Err("盲录仅支持伴侣同目录的 data\\main.vault");
        }
        let (_ep, _drive, _slot, auth) = self.authorized(Some(epoch))?;
        drop(auth.plain);
        let store =
            usbvault_platform::storage::Store::portable().map_err(|_| "无法安全打开主库目录")?;
        let (rev, raw) = store
            .read(&auth.factors)
            .map_err(|_| "读取主库失败，请检查 U 盘或主库状态")?;
        let mut vault = Vault::parse(&raw).map_err(|_| ERR)?;
        if vault
            .entries
            .iter()
            .any(|e| e.current.group == input.group && e.current.title == input.title)
        {
            return Err("已存在同名条目，盲录禁止覆盖旧密钥");
        }
        if !self.current(epoch) {
            return Err("授权状态已变更，已取消盲录");
        }
        let modified = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ERR)?
            .as_secs();
        let tag_refs: Vec<&str> = input.tags.iter().map(String::as_str).collect();
        vault
            .add(usbvault_core::vault::Snapshot {
                modified,
                title: &input.title,
                username: &input.username,
                password: &input.secret,
                url: &input.url,
                notes: &input.notes,
                group: &input.group,
                tags: tag_refs,
                totp: None,
            })
            .map_err(|_| "条目内容超出格式限制")?;
        let next = vault.encode().map_err(|_| "编码新主库快照失败")?;
        drop(vault);
        drop(raw);
        // Windows 原子替换要求释放同进程持有的只读共享句柄。
        drop(auth._pinned);
        let saved = store
            .save_checked(&rev, next, &auth.factors, || self.current(epoch))
            .map_err(|_| "原子提交主库失败或存在并发冲突")?;
        drop(auth.factors);
        let (pinned, new_rev) = entry.pin_revision()?;
        let new_stamp = Stamp::read(&pinned)?;
        self.binding.observe(saved.revision.generation())?;
        {
            let mut s = self.state();
            if s.epoch == epoch
                && let Some(p) = s.permit.as_mut()
            {
                p.revision = LockedSecret::key(new_rev);
                p.stamp = new_stamp;
            }
        }
        Ok((
            format!("uvref://{}/{}", input.group, input.title),
            saved.revision.generation(),
        ))
    }

    fn publish(&self, epoch: u64, value: &str, live: impl Fn() -> bool) -> Result<()> {
        let mut pending = self.clipboard.lock().unwrap();
        let valid = || live() && self.current(epoch);
        ensure(valid())?;
        let copy = Clipboard::copy_if(value, valid).map_err(|_| ERR)?;
        ensure(valid())?;
        *pending = Some((epoch, Instant::now() + Duration::from_secs(15), copy));
        Ok(())
    }

    pub fn index(&self, epoch: u64, live: impl Fn() -> bool) -> Result<Vec<crate::quick::Row>> {
        ensure(live())?;
        let (_, drive, slot, auth) = self.authorized(Some(epoch))?;
        drop(auth.factors);
        ensure(live())?;
        let vault = Vault::parse(&auth.plain).map_err(|_| ERR)?;
        self.confirm(epoch, drive)?;
        let policy = &self
            .binding
            .entries
            .get(slot)
            .unwrap_or(&self.binding.entries[0])
            .policy;
        let mut rows = Vec::new();
        for (i, e) in vault.entries.iter().enumerate() {
            ensure(live() && self.current(epoch))?;
            if policy.allows(e.current.group, None) {
                rows.push(crate::quick::Row::new(i, &e.current));
            }
        }
        Ok(rows)
    }

    pub fn quick_copy(
        &self,
        epoch: u64,
        index: usize,
        kind: u8,
        live: impl Fn() -> bool,
    ) -> Result<()> {
        ensure(live())?;
        let (_, drive, slot, auth) = self.authorized(Some(epoch))?;
        drop(auth.factors);
        ensure(live())?;
        let vault = Vault::parse(&auth.plain).map_err(|_| ERR)?;
        let row = &vault.entries.get(index).ok_or(ERR)?.current;
        let policy = &self
            .binding
            .entries
            .get(slot)
            .unwrap_or(&self.binding.entries[0])
            .policy;
        ensure(policy.allows(row.group, None))?;
        self.confirm(epoch, drive)?;
        if kind == 1 {
            let now = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| ERR)?
                .as_secs();
            let code = credentials::code(row.totp.ok_or(ERR)?, now).map_err(|_| ERR)?;
            self.publish(epoch, &code, live)
        } else {
            self.publish(epoch, quick_value(row, kind)?, live)
        }
    }

    pub fn job(&self, request: Request<'_>) -> Result<Option<u32>> {
        ensure(!request.control())?;
        if let Request::Unlock(number) = request {
            return self.unlock_selected(None, None, number).map(|_| None);
        }
        let slot = self.state().slot;
        request.check(
            &self
                .binding
                .entries
                .get(slot)
                .unwrap_or(&self.binding.entries[0])
                .policy,
        )?;
        let (epoch, drive, slot, auth) = self.authorized(None)?;
        let policy = &self
            .binding
            .entries
            .get(slot)
            .unwrap_or(&self.binding.entries[0])
            .policy;
        request.check(policy)?;
        match request {
            Request::Run {
                wait,
                group,
                map,
                exe,
                args,
            } => {
                drop(auth.factors);
                device::fixed(exe)?;
                ensure(crate::command::absolute(exe)? != drive)?;
                let vault = Vault::parse(&auth.plain).map_err(|_| ERR)?;
                let vars: Vec<_> = map
                    .iter()
                    .map(|&(name, title)| Ok((name, entry(&vault, group, title)?)))
                    .collect::<Result<_>>()?;
                self.confirm(epoch, drive)?;
                let child = launch::start(Path::new(exe), args, &vars).map_err(|_| ERR)?;
                drop(auth.plain);
                drop(auth._pinned);
                self.finish(child, vec![], wait)
            }
            Request::Plan {
                path,
                name,
                args,
                wait,
            } => {
                drop(auth.factors);
                let path = crate::binding::home()?.join(path);
                let target = crate::manifest::load(path.to_str().ok_or(ERR)?, name)?;
                target.check(policy)?;
                let pins = target.pin()?;
                let vault = Vault::parse(&auth.plain).map_err(|_| ERR)?;
                let vars = target.resolve(&vault)?;
                let agent = if target.ssh.is_empty() {
                    None
                } else {
                    Some(crate::agent::Agent::new(&vault, &target.ssh)?)
                };
                let socket = agent.as_ref().map(|a| a.path.clone());
                drop(auth.plain);
                let mut values = vars
                    .iter()
                    .map(|(n, v)| (*n, v.as_str()))
                    .collect::<Vec<_>>();
                let argv = target
                    .args
                    .iter()
                    .map(String::as_str)
                    .chain(args.iter().copied())
                    .collect::<Vec<_>>();
                self.confirm(epoch, drive)?;
                if let Some(path) = &socket {
                    values.push(("SSH_AUTH_SOCK", path));
                    self.install(epoch, agent)?;
                }
                let child = launch::start_in(
                    Path::new(&target.exe),
                    &argv,
                    &values,
                    Path::new(&target.cwd),
                    &target.host,
                )
                .map_err(|_| {
                    if socket.is_some() {
                        let _ = self.install(epoch, None);
                    }
                    ERR
                })?;
                drop(vars);
                drop(auth._pinned);
                self.finish(child, pins, wait)
            }
            Request::Clip(group, title) => {
                drop(auth.factors);
                let vault = Vault::parse(&auth.plain).map_err(|_| ERR)?;
                let value = entry(&vault, group, title)?;
                self.confirm(epoch, drive)?;
                self.publish(epoch, value, || true)?;
                Ok(None)
            }
            Request::Extract(name, dest) => {
                drop(auth.plain);
                if Path::new(name).is_absolute() {
                    device::fixed(name)?;
                    ensure(crate::command::absolute(name)? != drive)?;
                }
                let files = Files::portable().map_err(|_| ERR)?;
                let mut archive = files.archive(Path::new(name)).map_err(|_| ERR)?;
                ensure(archive.header().requires_keyfile())?;
                self.confirm(epoch, drive)?;
                files
                    .extract(&mut archive, &auth.factors, dest, &mut |_, _, _| {
                        if self.current(epoch) {
                            Ok(())
                        } else {
                            Err(archive::Error::Cancelled)
                        }
                    })
                    .map(|_| None)
                    .map_err(|e| match e {
                        archive::Error::Cleanup => "回滚失败，请检查输出目录",
                        _ => ERR,
                    })
            }
            _ => Err(ERR),
        }
    }
}

pub struct IngestInput {
    pub group: String,
    pub title: String,
    pub username: String,
    pub url: String,
    pub notes: String,
    pub tags: Vec<String>,
    pub secret: zeroize::Zeroizing<String>,
}

fn valid_uvref_part(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 1024
        && !s.contains(['/', '\\', '?', '#', '{', '}'])
        && !s.chars().any(char::is_control)
}

pub fn validate_ingest(input: &IngestInput) -> Result<()> {
    if !valid_uvref_part(&input.group) || !valid_uvref_part(&input.title) {
        return Err("分组或标题无效（不可为空，且不能含 / \\ ? # { } 或控制字符）");
    }
    if input.username.len() > 4096 || input.username.contains('\0') {
        return Err("账号字段无效");
    }
    if input.url.len() > 8192 || input.url.contains('\0') {
        return Err("地址字段无效");
    }
    if input.notes.len() > 8192 || input.notes.contains('\0') {
        return Err("备注字段过长或含非法字符（上限 8192 字节）");
    }
    if input.secret.is_empty() || input.secret.len() > 8192 || input.secret.contains('\0') {
        return Err("密钥为空或超出 8192 字节上限");
    }
    if input
        .secret
        .trim_start()
        .to_ascii_lowercase()
        .starts_with("ed25519:")
    {
        return Err("盲录禁止写入 ed25519: SSH 私钥");
    }
    if input.tags.len() > 16 {
        return Err("标签数量超出上限（最多 16 个）");
    }
    let mut prev: Option<&str> = None;
    for tag in &input.tags {
        if tag.is_empty()
            || tag.len() > 256
            || tag.chars().any(char::is_control)
            || prev.is_some_and(|p| p >= tag.as_str())
        {
            return Err("标签格式无效或未去重排序");
        }
        prev = Some(tag.as_str());
    }
    Ok(())
}

pub(crate) fn quick_value<'a>(
    row: &'a usbvault_core::vault::Snapshot<'a>,
    kind: u8,
) -> Result<&'a str> {
    match kind {
        0 => crate::agent::ordinary(row.password),
        2 => {
            ensure(!row.username.is_empty())?;
            Ok(row.username)
        }
        _ => Err(ERR),
    }
}

fn entry<'a>(vault: &Vault<'a>, group: &str, title: &str) -> Result<&'a str> {
    let mut rows = vault
        .entries
        .iter()
        .map(|e| &e.current)
        .filter(|s| s.group == group && s.title == title);
    let s = rows.next().ok_or(ERR)?;
    ensure(rows.next().is_none())?;
    crate::agent::ordinary(s.password)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn permit_scrubs_before_release() {
        let mut p = Permit {
            revision: LockedSecret::key(Box::new(zeroize::Zeroizing::new([0x55; 32]))),
            stamp: Stamp::read(&std::fs::File::open(std::env::current_exe().unwrap()).unwrap())
                .unwrap(),
            _watch: None,
            agent: None,
        };
        p.wipe();
        assert!(p.revision.iter().all(|&b| b == 0));
    }
}
