use crate::{
    ERR, Result, ensure, quick,
    session::{Reason, Session, label},
    wide,
};
use std::{
    cell::{Cell, RefCell},
    ptr::null,
    rc::Rc,
    sync::mpsc::SyncSender,
    time::Instant,
};
use windows_sys::Win32::{
    Foundation::*,
    UI::{Input::KeyboardAndMouse::*, Shell::*, WindowsAndMessaging::*},
};

const CALLBACK: u32 = WM_APP + 17;
const KEY: i32 = 17;
thread_local! {
    // The shell and TrackPopupMenu can re-enter the window procedure.
    static ICON: RefCell<Option<Rc<Tray>>> = const { RefCell::new(None) };
}

#[derive(Copy, Clone)]
pub struct Hotkey(u32, u32);
impl Hotkey {
    pub fn parse(chord: &str) -> Result<Self> {
        let mut parts = chord.split('+');
        let letter = parts.next_back().ok_or(ERR)?.as_bytes();
        ensure(letter.len() == 1 && letter[0].is_ascii_alphanumeric())?;
        let mut mods = MOD_NOREPEAT;
        for part in parts {
            let flag = match part.to_ascii_lowercase().as_str() {
                "alt" => MOD_ALT,
                "ctrl" => MOD_CONTROL,
                "shift" => MOD_SHIFT,
                _ => return Err(ERR),
            };
            ensure(mods & flag == 0)?;
            mods |= flag;
        }
        ensure((mods & (MOD_CONTROL | MOD_ALT | MOD_SHIFT)).count_ones() >= 2)?;
        Ok(Self(mods, letter[0].to_ascii_uppercase() as u32))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Lamp {
    Green,
    Amber,
    Red,
    Grey,
    Dim,
}
fn lamp(reason: Option<Reason>, seconds: u64, blink: bool) -> Lamp {
    match reason {
        None | Some(Reason::Failed) => Lamp::Grey,
        Some(Reason::Ready) if seconds > 0 => {
            if blink {
                Lamp::Amber
            } else {
                Lamp::Dim
            }
        }
        Some(Reason::Ready) => Lamp::Green,
        _ => Lamp::Red,
    }
}

const SHIELD_PTS: [(f32, f32); 16] = [
    (15.0, 2.5),
    (19.0, 3.3),
    (22.5, 4.4),
    (25.5, 5.8),
    (25.8, 12.2),
    (24.7, 18.2),
    (22.0, 23.0),
    (18.6, 26.8),
    (15.0, 28.8),
    (11.4, 26.8),
    (8.0, 23.0),
    (5.3, 18.2),
    (4.2, 12.2),
    (4.5, 5.8),
    (7.5, 4.4),
    (11.0, 3.3),
];

fn sd_shield_32(x: f32, y: f32) -> f32 {
    let mut min_d2 = f32::INFINITY;
    let mut inside = true;
    for i in 0..SHIELD_PTS.len() {
        let a = SHIELD_PTS[i];
        let b = SHIELD_PTS[(i + 1) % SHIELD_PTS.len()];
        let ex = b.0 - a.0;
        let ey = b.1 - a.1;
        let wx = x - a.0;
        let wy = y - a.1;
        if ex * wy - ey * wx < 0.0 {
            inside = false;
        }
        let t = ((wx * ex + wy * ey) / (ex * ex + ey * ey)).clamp(0.0, 1.0);
        let dx = wx - ex * t;
        let dy = wy - ey * t;
        min_d2 = min_d2.min(dx * dx + dy * dy);
    }
    let dist = min_d2.sqrt();
    (if inside { -dist } else { dist }) - 0.8
}

#[inline]
fn cov(d: f32, aa: f32) -> f32 {
    let t = ((0.5 * aa - d) / aa).clamp(0.0, 1.0);
    t * t * (3.0 - 2.0 * t)
}

#[inline]
fn unpack_rgb(rgb: u32) -> [f32; 3] {
    [
        ((rgb >> 16) & 0xff) as f32,
        ((rgb >> 8) & 0xff) as f32,
        (rgb & 0xff) as f32,
    ]
}

#[inline]
fn mix3(a: [f32; 3], b: [f32; 3], t: f32) -> [f32; 3] {
    let t = t.clamp(0.0, 1.0);
    [
        a[0] + (b[0] - a[0]) * t,
        a[1] + (b[1] - a[1]) * t,
        a[2] + (b[2] - a[2]) * t,
    ]
}

struct Icon(HICON);
impl Icon {
    fn pixels(accent_rgb: u32, grey_border: bool) -> ([u32; 1024], [u8; 128]) {
        // 32 x 32 BGRA with 2x2 supersampled obsidian-gold mini shield + status bead.
        let mut pixels = [0u32; 1024];
        let mut mask = [0xffu8; 128];
        let bead_rgb = unpack_rgb(accent_rgb);
        let border_hi = if grey_border {
            [178.0, 186.0, 198.0]
        } else {
            [247.0, 220.0, 154.0]
        };
        let border_lo = if grey_border {
            [102.0, 112.0, 126.0]
        } else {
            [172.0, 130.0, 56.0]
        };
        let obsidian_l = [19.0, 24.0, 34.0];
        let obsidian_r = [34.0, 41.0, 56.0];
        let ring_col = [10.0, 12.0, 16.0];

        const SUB: [f32; 2] = [0.25, 0.75];
        for y in 0..32usize {
            for x in 0..32usize {
                let mut pr = 0.0_f32;
                let mut pg = 0.0_f32;
                let mut pb = 0.0_f32;
                let mut pa = 0.0_f32;
                for sy in SUB {
                    let fy = y as f32 + sy;
                    for sx in SUB {
                        let fx = x as f32 + sx;
                        let mut rgb = [0.0_f32; 3];
                        let mut a = 0.0_f32;

                        // 迷你黑金盾牌
                        let d_sh = sd_shield_32(fx, fy);
                        let sh_cov = cov(d_sh, 0.8);
                        if sh_cov > 0.0 {
                            let inner_cov = cov(d_sh + 2.65, 0.8);
                            let grad = ((fx * 0.45 + fy * 0.65) / 30.0).clamp(0.0, 1.0);
                            let border = mix3(border_hi, border_lo, grad);
                            let face =
                                mix3(obsidian_l, obsidian_r, ((fx - 14.5) / 1.2).clamp(0.0, 1.0));
                            // 迷你钥匙孔（圆 + 竖槽）
                            let d_kc = ((fx - 15.0).powi(2) + (fy - 12.5).powi(2)).sqrt() - 3.1;
                            let half_width = 1.4 + (fy - 14.0).clamp(0., 6.) * 0.12;
                            let d_ks =
                                ((fx - 15.0).abs() - half_width).max((fy - 17.4).abs() - 3.0);
                            let k_cov = cov(d_kc.min(d_ks), 0.9);
                            let mut col = mix3(face, border_hi, k_cov);
                            col = mix3(col, border, 1.0 - inner_cov);
                            rgb = col;
                            a = sh_cov;
                        }

                        // 右下角状态光珠（带深黑曜隔离环）
                        let d_bead = ((fx - 24.5).powi(2) + (fy - 24.5).powi(2)).sqrt() - 5.1;
                        let ring_cov = cov(d_bead - 1.8, 0.85);
                        if ring_cov > 0.0 {
                            let bead_cov = cov(d_bead, 0.9);
                            let hl = (1.0
                                - (((fx - 23.0).powi(2) + (fy - 22.8).powi(2)).sqrt() / 4.2))
                                .clamp(0.0, 1.0)
                                * 0.35;
                            let bead_col = mix3(bead_rgb, [255.0, 255.0, 255.0], hl);
                            let layer_rgb = mix3(ring_col, bead_col, bead_cov);
                            let out_a = ring_cov + a * (1.0 - ring_cov);
                            if out_a > 0.0 {
                                rgb = [
                                    (layer_rgb[0] * ring_cov + rgb[0] * a * (1.0 - ring_cov))
                                        / out_a,
                                    (layer_rgb[1] * ring_cov + rgb[1] * a * (1.0 - ring_cov))
                                        / out_a,
                                    (layer_rgb[2] * ring_cov + rgb[2] * a * (1.0 - ring_cov))
                                        / out_a,
                                ];
                                a = out_a;
                            }
                        }

                        pr += rgb[0] * a;
                        pg += rgb[1] * a;
                        pb += rgb[2] * a;
                        pa += a;
                    }
                }
                let idx = y * 32 + x;
                let avg_a = (pa * 0.25).clamp(0.0, 1.0);
                if avg_a > 0.02 {
                    let inv = 1.0 / pa;
                    let r = (pr * inv).round().clamp(0.0, 255.0) as u32;
                    let g = (pg * inv).round().clamp(0.0, 255.0) as u32;
                    let b = (pb * inv).round().clamp(0.0, 255.0) as u32;
                    let a = (avg_a * 255.0).round().clamp(0.0, 255.0) as u32;
                    pixels[idx] = (a << 24) | (r << 16) | (g << 8) | b;
                    if avg_a >= 0.5 {
                        mask[idx / 8] &= !(0x80 >> (idx % 8));
                    }
                }
            }
        }
        (pixels, mask)
    }

    fn new(accent_rgb: u32, grey_border: bool) -> Result<Self> {
        let (pixels, mask) = Self::pixels(accent_rgb, grey_border);
        // SAFETY: 32 aligned scan lines of one-bit AND and 32-bit XOR data.
        let h = unsafe {
            CreateIcon(
                std::ptr::null_mut(),
                32,
                32,
                1,
                32,
                mask.as_ptr(),
                pixels.as_ptr().cast(),
            )
        };
        ensure(!h.is_null())?;
        Ok(Self(h))
    }
}
impl Drop for Icon {
    fn drop(&mut self) {
        // SAFETY: privately owned CreateIcon result.
        unsafe {
            DestroyIcon(self.0);
        }
    }
}

struct Tray {
    hwnd: HWND,
    created: u32,
    icons: [Icon; 5],
    jobs: Option<SyncSender<quick::Task>>,
    registered: bool,
    since: Instant,
    shown: Cell<Option<(Lamp, Option<Reason>, u64)>>,
    retry: Cell<Option<Instant>>,
    menu_open: Cell<bool>,
    notice_open: Cell<bool>,
    refreshing: Cell<bool>,
}

pub struct Guard;
impl Guard {
    pub fn install(hwnd: HWND, jobs: Option<SyncSender<quick::Task>>, key: Hotkey) -> Result<Self> {
        let icons = [
            Icon::new(0x22d399, false)?, // Green
            Icon::new(0xf5b041, false)?, // Amber
            Icon::new(0xf06a78, false)?, // Red
            Icon::new(0x8e98a8, true)?,  // Grey
            Icon::new(0x9a6b1a, false)?, // Dim
        ];
        // SAFETY: the owner window is live for this guard's lifetime.
        let created = unsafe { RegisterWindowMessageW(wide("TaskbarCreated").as_ptr()) };
        let registered = jobs.is_some() && unsafe { RegisterHotKey(hwnd, KEY, key.0, key.1) != 0 };
        if jobs.is_some() && !registered {
            eprintln!("快搜热键不可用。请用 --hotkey 指定其他组合。");
        }
        let tray = Rc::new(Tray {
            hwnd,
            created,
            icons,
            jobs,
            registered,
            since: Instant::now(),
            shown: Cell::new(None),
            retry: Cell::new(None),
            menu_open: Cell::new(false),
            notice_open: Cell::new(false),
            refreshing: Cell::new(false),
        });
        ICON.set(Some(tray));
        Ok(Self)
    }
}
impl Drop for Guard {
    fn drop(&mut self) {
        quick::close();
        let old = ICON.take();
        drop(old);
    }
}

impl Tray {
    fn data(&self) -> NOTIFYICONDATAW {
        NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.hwnd,
            uID: 1,
            ..Default::default()
        }
    }
    fn refresh(&self, s: Option<&Session>) {
        let (reason, left) = s.map_or((None, 0), |s| {
            let (epoch, reason, _) = s.status();
            (Some(reason), s.countdown(epoch))
        });
        let light = lamp(reason, left, self.since.elapsed().as_millis() % 1000 < 500);
        let next = (light, reason, left);
        if self.shown.get() == Some(next)
            || self.retry.get().is_some_and(|t| t.elapsed().as_secs() < 2)
        {
            return;
        }
        let mut data = self.data();
        data.uFlags = NIF_ICON | NIF_MESSAGE | NIF_TIP;
        data.uCallbackMessage = CALLBACK;
        data.hIcon = self.icons[light as usize].0;
        let tip = if reason == Some(Reason::Ready) && left != 0 {
            format!("夜盾 · 剪贴板 {left} 秒")
        } else {
            format!("夜盾 · {}", reason.map_or("未绑定", |r| label(r as u8)))
        };
        for (to, c) in data.szTip.iter_mut().take(127).zip(tip.encode_utf16()) {
            *to = c;
        }
        data.szTip[127] = 0;
        let op = if self.shown.get().is_some() {
            NIM_MODIFY
        } else {
            NIM_ADD
        };
        // Shell notifications can pump window messages before returning.
        if self.refreshing.replace(true) {
            return;
        }
        // SAFETY: only a static status and countdown go to the shell. No balloons.
        let ok = unsafe { Shell_NotifyIconW(op, &data) } != 0;
        self.refreshing.set(false);
        self.shown.set(ok.then_some(next));
        self.retry.set((!ok).then(Instant::now));
    }
    fn menu(&self, s: Option<&Session>) {
        if self.menu_open.replace(true) {
            return;
        }
        let (requested, summary, lock_flags, unlock_flags, eject_flags) = match s {
            None => (
                None,
                String::from("状态：未绑定"),
                MF_STRING | MF_GRAYED,
                MF_STRING | MF_GRAYED,
                MF_STRING | MF_GRAYED,
            ),
            Some(s) => {
                let (present, granted, reason_code, ready_epoch) = s.status_snapshot();
                let epoch = ready_epoch.unwrap_or_else(|| s.status().0);
                let left = s.countdown(epoch);
                let presence = if present { "在位" } else { "不在位" };
                let summary = if granted && left > 0 {
                    format!("状态：已授权 · {presence} · 剪贴板 {left}s")
                } else {
                    format!("状态：{} · {presence}", label(reason_code))
                };
                let lock_flags = if granted || left > 0 {
                    MF_STRING
                } else {
                    MF_STRING | MF_GRAYED
                };
                let unlock_flags = if !granted
                    && reason_code != Reason::Working as u8
                    && reason_code != Reason::Stop as u8
                {
                    MF_STRING
                } else {
                    MF_STRING | MF_GRAYED
                };
                let eject_flags = if (present || granted)
                    && reason_code != Reason::Eject as u8
                    && reason_code != Reason::Stop as u8
                {
                    MF_STRING
                } else {
                    MF_STRING | MF_GRAYED
                };
                (Some(epoch), summary, lock_flags, unlock_flags, eject_flags)
            }
        };
        // SAFETY: the menu, cursor position and string buffers are local to
        // this GUI thread. TrackPopupMenu returns an ID, never a caller pointer.
        let selected = unsafe {
            let menu = CreatePopupMenu();
            let mut p = POINT::default();
            let mut choice = 0;
            if !menu.is_null() {
                AppendMenuW(menu, MF_STRING | MF_GRAYED, 0, wide(&summary).as_ptr());
                AppendMenuW(menu, MF_SEPARATOR, 0, null());
                AppendMenuW(menu, MF_STRING, 5, wide("打开夜盾主窗口").as_ptr());
                AppendMenuW(menu, MF_SEPARATOR, 0, null());
                AppendMenuW(menu, lock_flags, 1, wide("立即锁定并清理剪贴板").as_ptr());
                AppendMenuW(menu, unlock_flags, 2, wide("快速解锁").as_ptr());
                AppendMenuW(menu, eject_flags, 6, wide("安全释放 U 盘").as_ptr());
                AppendMenuW(menu, MF_SEPARATOR, 0, null());
                AppendMenuW(menu, MF_STRING, 3, wide("最近锁定原因").as_ptr());
                AppendMenuW(menu, MF_STRING, 4, wide("停止守护进程").as_ptr());
                if GetCursorPos(&mut p) != 0 {
                    SetForegroundWindow(self.hwnd);
                    choice = TrackPopupMenu(
                        menu,
                        TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY,
                        p.x,
                        p.y,
                        0,
                        self.hwnd,
                        null(),
                    );
                    PostMessageW(self.hwnd, WM_NULL, 0, 0);
                }
                DestroyMenu(menu);
            }
            choice
        };
        self.menu_open.set(false);
        match (selected, s) {
            (5, _) => self.launch_gui(),
            (1, Some(s)) => {
                s.revoke(Reason::Manual);
                quick::close();
            }
            (2, Some(_)) => {
                if let (Some(tx), Some(epoch)) = (&self.jobs, requested)
                    && tx.try_send(quick::Task::Unlock(epoch)).is_err()
                {
                    self.notice("操作进行中，请稍后重试");
                }
            }
            (6, Some(s)) => {
                s.revoke(Reason::Eject);
                quick::close();
            }
            (3, _) => {
                self.notice(s.map_or("未绑定。请停止守护并先执行 bind。", |s| {
                    label(s.status().2 as u8)
                }))
            }
            (4, _) => {
                if let Some(s) = s {
                    s.revoke(Reason::Stop);
                }
                quick::close();
                // SAFETY: stop the owning message loop, including unbound mode.
                unsafe {
                    PostMessageW(self.hwnd, WM_CLOSE, 0, 0);
                }
            }
            _ => (),
        }
    }
    fn launch_gui(&self) {
        if self.open_gui().is_err() {
            self.notice("无法打开夜盾主窗口，请确认同目录存在 nightshield-gui.exe");
        }
    }
    fn open_gui(&self) -> Result<()> {
        let path = crate::binding::home()?.join("nightshield-gui.exe");
        let meta = std::fs::symlink_metadata(&path).map_err(|_| ERR)?;
        ensure(meta.is_file() && !meta.is_symlink())?;
        let target = path.to_str().ok_or(ERR)?;
        let dir = path.parent().and_then(|p| p.to_str()).ok_or(ERR)?;
        // SAFETY: launches a verified ordinary executable in the same directory
        // with no command-line arguments or secrets.
        let res = unsafe {
            ShellExecuteW(
                self.hwnd,
                wide("open").as_ptr(),
                wide(target).as_ptr(),
                null(),
                wide(dir).as_ptr(),
                SW_SHOWNORMAL,
            )
        };
        ensure(res as isize > 32)
    }
    fn notice(&self, text: &'static str) {
        if self.notice_open.replace(true) {
            return;
        }
        // SAFETY: fixed local message, no notification centre or clipboard data.
        unsafe {
            MessageBoxW(self.hwnd, wide(text).as_ptr(), wide("夜盾").as_ptr(), MB_OK);
        }
        self.notice_open.set(false);
    }
}
impl Drop for Tray {
    fn drop(&mut self) {
        // SAFETY: release registrations before the owner HWND and icons.
        unsafe {
            if self.registered {
                UnregisterHotKey(self.hwnd, KEY);
            }
            Shell_NotifyIconW(NIM_DELETE, &self.data());
        }
    }
}

pub fn dispatch(s: Option<&Session>, msg: u32, w: WPARAM, l: LPARAM) -> bool {
    let Some(t) = ICON.with_borrow(Clone::clone) else {
        return false;
    };
    if (t.menu_open.get() || t.notice_open.get())
        && ((msg == CALLBACK && w == 1) || (msg == WM_HOTKEY && w == KEY as usize))
    {
        return true;
    }
    if msg == t.created && msg != 0 {
        t.shown.set(None);
        t.retry.set(None);
    } else if msg == CALLBACK && w == 1 && l as u32 == WM_RBUTTONUP {
        t.menu(s);
    } else if msg == CALLBACK && w == 1 && l as u32 == WM_LBUTTONDBLCLK {
        t.launch_gui();
    } else if msg == WM_HOTKEY && w == KEY as usize && t.registered && !t.menu_open.get() {
        if let (Some(s), Some(tx)) = (s, &t.jobs) {
            let (epoch, reason, _) = s.status();
            if reason != Reason::Ready {
                t.notice("当前未授权，请先解锁。");
            } else if quick::open(epoch, tx.clone()).is_err() {
                t.notice("无法安全打开快搜。请检查系统支持和窗口焦点。");
            }
        }
    } else if !matches!(
        msg,
        WM_TIMER
            | WM_DEVICECHANGE
            | WM_WTSSESSION_CHANGE
            | WM_POWERBROADCAST
            | WM_CLOSE
            | WM_ENDSESSION
    ) {
        return false;
    }
    quick::tick(s);
    t.refresh(s);
    msg == CALLBACK || msg == WM_HOTKEY
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mini_shield_separates_keyhole_status_and_background() {
        for (color, grey) in [(0x22d399, false), (0xf06a78, false), (0x8e98a8, true)] {
            let (pixels, mask) = Icon::pixels(color, grey);
            assert_eq!(pixels[0], 0);
            let light = |x: usize, y: usize| (pixels[y * 32 + x] >> 16) & 255;
            assert!(light(15, 12) > light(9, 12) + 120);
            assert!(light(15, 18) > light(9, 18) + 120);
            assert_eq!(pixels[26 * 32 + 26] & 0xffffff, color);
            for (i, pixel) in pixels.iter().enumerate() {
                assert_eq!(mask[i / 8] & (0x80 >> (i % 8)) != 0, pixel >> 24 < 128);
            }
        }
    }

    #[test]
    fn chords_and_status() {
        for color in [0x12b981, 0xffb31a, 0xf54b52, 0x919ba9] {
            assert!(Icon::new(color, false).is_ok());
        }
        assert!(Hotkey::parse("Ctrl+Alt+V").is_ok());
        assert!(Hotkey::parse("shift+ctrl+7").is_ok());
        for bad in ["x", "alt+v", "ctrl+ctrl+v", "Ctrl+Alt+F12", "Ctrl+Alt+"] {
            assert!(Hotkey::parse(bad).is_err());
        }
        assert!(lamp(None, 0, false) == Lamp::Grey);
        assert!(lamp(Some(Reason::Failed), 10, true) == Lamp::Grey);
        assert!(lamp(Some(Reason::Manual), 10, true) == Lamp::Red);
        assert!(lamp(Some(Reason::Ready), 0, true) == Lamp::Green);
        assert!(lamp(Some(Reason::Ready), 15, true) == Lamp::Amber);
        assert!(lamp(Some(Reason::Ready), 15, false) == Lamp::Dim);
    }
}
