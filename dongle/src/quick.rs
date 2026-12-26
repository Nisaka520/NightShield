//! All search text and results belong to the popup, never to the daemon, IPC
//! or a system edit control. Worker requests carry only an epoch and row number.
use crate::{ERR, Result, ensure, session::Session, wide};
use std::{
    cell::RefCell,
    ptr::{null, null_mut},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError},
    },
    time::{Duration, Instant},
};
use usbvault_core::vault::Snapshot;
use windows_sys::Win32::{
    Foundation::*,
    Graphics::Gdi::*,
    System::LibraryLoader::GetModuleHandleW,
    UI::{Input::KeyboardAndMouse::*, WindowsAndMessaging::*},
};
use zeroize::{Zeroize, Zeroizing};

#[link(name = "user32")]
unsafe extern "system" {
    fn GetDpiForWindow(hwnd: HWND) -> u32;
}

fn dpi_of(hwnd: HWND) -> u32 {
    if hwnd.is_null() {
        return 96;
    }
    // SAFETY: queries current monitor DPI for the live popup window.
    let dpi = unsafe { GetDpiForWindow(hwnd) };
    if dpi == 0 { 96 } else { dpi }
}

fn scale(v: i32, dpi: u32) -> i32 {
    (v * dpi as i32 + 48) / 96
}

fn make_fonts(dpi: u32) -> (HFONT, HFONT) {
    let face = wide("Microsoft YaHei UI");
    // SAFETY: GDI font creation with valid static typeface name.
    unsafe {
        let font = CreateFontW(
            -scale(17, dpi),
            0,
            0,
            0,
            FW_NORMAL as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET as u32,
            0,
            0,
            0,
            0,
            face.as_ptr(),
        );
        let badge_font = CreateFontW(
            -scale(13, dpi),
            0,
            0,
            0,
            FW_SEMIBOLD as i32,
            0,
            0,
            0,
            DEFAULT_CHARSET as u32,
            0,
            0,
            0,
            0,
            face.as_ptr(),
        );
        (font, badge_font)
    }
}

pub struct Row {
    id: usize,
    fields: [Zeroizing<String>; 3],
    has_totp: bool,
}
#[cfg(test)]
impl Row {
    pub fn position(&self) -> usize {
        self.id
    }
}
impl Row {
    pub fn new(id: usize, s: &Snapshot<'_>) -> Self {
        Self {
            id,
            fields: [s.title, s.group, s.username].map(|v| Zeroizing::new(v.to_owned())),
            has_totp: s.totp.is_some(),
        }
    }
    fn matches_lower(&self, terms: &[&str]) -> bool {
        terms.iter().all(|term| {
            self.fields.iter().any(|field| {
                let mut chars = field.chars().flat_map(char::to_lowercase);
                term.chars().all(|c| chars.any(|x| x == c))
            })
        })
    }
    fn score_lower(&self, ql: &str, terms: &[&str]) -> u8 {
        let title_l = Zeroizing::new(self.fields[0].to_lowercase());
        if title_l.starts_with(ql) {
            return 0;
        }
        if title_l.contains(ql) {
            return 1;
        }
        let group_l = Zeroizing::new(self.fields[1].to_lowercase());
        let user_l = Zeroizing::new(self.fields[2].to_lowercase());
        if group_l.contains(ql) || user_l.contains(ql) {
            return 2;
        }
        if terms.len() > 1
            && terms
                .iter()
                .all(|t| title_l.contains(t) || group_l.contains(t) || user_l.contains(t))
        {
            return 3;
        }
        if terms
            .iter()
            .any(|t| title_l.contains(t) || group_l.contains(t) || user_l.contains(t))
        {
            return 4;
        }
        5
    }
}
impl Drop for Row {
    fn drop(&mut self) {
        self.id.zeroize();
        self.has_totp.zeroize();
    }
}

type Reply = Result<Option<Vec<Row>>>;
pub enum Task {
    Unlock(u64),
    Search {
        epoch: u64,
        selected: Option<(usize, u8)>,
        live: Arc<AtomicBool>,
        out: SyncSender<Reply>,
    },
}
pub fn worker(s: &Session, rx: Receiver<Task>) {
    let mut last = Instant::now();
    while !s.stopped() {
        if last.elapsed() >= Duration::from_secs(1) {
            s.check_stamp();
            last = Instant::now();
        }
        match rx.recv_timeout(Duration::from_millis(100)) {
            Ok(Task::Unlock(epoch)) => {
                let _ = s.unlock_if(None, Some(epoch));
            }
            Ok(Task::Search {
                epoch,
                selected,
                live,
                out,
            }) => {
                let valid = || live.load(Ordering::Acquire);
                let reply = match selected {
                    None => s.index(epoch, valid).map(Some),
                    Some((id, kind)) => s.quick_copy(epoch, id, kind, valid).map(|()| None),
                };
                let _ = out.try_send(reply);
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Err(mpsc::RecvTimeoutError::Timeout) => (),
        }
    }
}

const VISIBLE: usize = 7;
const WIDTH: i32 = 600;
const HEIGHT: i32 = 360;
const BG_COLOR: u32 = 0x140e0b; // #0B0E14
const PANEL_COLOR: u32 = 0x211611; // #111621
const BORDER_COLOR: u32 = 0x4d382d; // #2D384D
const ROW_ACTIVE: u32 = 0x363515; // #153536
const ACCENT: u32 = 0xb5d14f; // #4FD1B5
const TEXT_MAIN: u32 = 0xf7f2ee; // #EEF2F7
const GROUP_COLOR: u32 = 0xffa86a; // #6AA8FF
const BADGE_BG: u32 = 0x3a2920; // #20293A
const HINT_NORMAL: u32 = 0xb0988b; // #8B98B0
const HINT_OK: u32 = 0xb5d14f; // #4FD1B5
const HINT_ERR: u32 = 0x786af0; // #F06A78
const HINT_READY: &str = "↑↓选择  Enter密码  Ctrl+T动态码  Ctrl+U账号  双击复制  Esc关闭";
#[derive(Default)]
struct Search {
    rows: Vec<Row>,
    hits: Zeroizing<Vec<usize>>,
    at: usize,
    query: Zeroizing<String>,
    high: Zeroizing<u16>,
}
impl Search {
    fn filter(&mut self) {
        self.at = 0;
        self.hits.zeroize();
        let q = self.query.trim();
        if q.is_empty() {
            self.hits.extend(0..self.rows.len());
            return;
        }
        let ql = Zeroizing::new(q.to_lowercase());
        let terms: Vec<&str> = ql.split_whitespace().collect();
        self.hits.extend(
            self.rows
                .iter()
                .enumerate()
                .filter(|(_, r)| r.matches_lower(&terms))
                .map(|(i, _)| i),
        );
        let rows = &self.rows;
        self.hits
            .sort_by_key(|&i| (rows[i].score_lower(ql.as_str(), &terms), i));
    }
    fn delete_word(&mut self) {
        let trimmed = self.query.trim_end().len();
        let start = self.query[..trimmed]
            .char_indices()
            .rfind(|&(_, c)| c.is_whitespace())
            .map_or(0, |(idx, c)| idx + c.len_utf8());
        if start < self.query.len() {
            self.query[start..].zeroize();
            self.query.truncate(start);
            self.filter();
        }
    }
    fn input(&mut self, unit: u16) {
        if (0xd800..=0xdbff).contains(&unit) {
            *self.high = unit;
            return;
        }
        let ch = if (0xdc00..=0xdfff).contains(&unit) {
            char::decode_utf16([*self.high, unit])
                .next()
                .and_then(|c| c.ok())
        } else {
            char::from_u32(unit as u32)
        };
        self.high.zeroize();
        match ch {
            Some('\u{8}') => {
                if let Some((n, _)) = self.query.char_indices().next_back() {
                    self.query[n..].zeroize();
                    self.query.truncate(n);
                }
            }
            Some(c)
                if !c.is_control() && self.query.len() + c.len_utf8() <= self.query.capacity() =>
            {
                self.query.push(c)
            }
            _ => return,
        }
        self.filter();
    }
}

#[cfg(test)]
pub fn rank_positions(rows: Vec<Row>, query: &str) -> Vec<usize> {
    let mut s = Search {
        rows,
        query: Zeroizing::new(query.to_owned()),
        ..Default::default()
    };
    s.filter();
    s.hits.iter().map(|&i| s.rows[i].id).collect()
}

struct View {
    hwnd: HWND,
    dpi: u32,
    font: HFONT,
    badge_font: HFONT,
    epoch: u64,
    jobs: SyncSender<Task>,
    live: Arc<AtomicBool>,
    reply: Option<Receiver<Reply>>,
    search: Search,
    hint: &'static str,
    hint_color: u32,
    close_at: Option<Instant>,
    last: Instant,
}
impl Drop for View {
    fn drop(&mut self) {
        self.live.store(false, Ordering::Release);
        self.search.at.zeroize();
        // SAFETY: owned GDI font handles created for this View on the UI thread.
        unsafe {
            if !self.badge_font.is_null() {
                DeleteObject(self.badge_font);
                self.badge_font = null_mut();
            }
            if !self.font.is_null() {
                DeleteObject(self.font);
                self.font = null_mut();
            }
        }
    }
}
impl View {
    fn copying(&self) -> bool {
        (self.reply.is_some() && !self.search.rows.is_empty()) || self.close_at.is_some()
    }
    fn row_at(&self, y: i32) -> Option<usize> {
        let top = scale(58, self.dpi);
        let row_h = scale(35, self.dpi);
        if y < top {
            return None;
        }
        let rel = ((y - top) / row_h) as usize;
        if rel >= VISIBLE {
            return None;
        }
        let first = self.search.at.saturating_sub(VISIBLE - 1);
        let idx = first + rel;
        (idx < self.search.hits.len()).then_some(idx)
    }
    fn request(&mut self, selected: Option<(usize, u8)>) -> Result<()> {
        let (out, rx) = mpsc::sync_channel(1);
        self.jobs
            .try_send(Task::Search {
                epoch: self.epoch,
                selected,
                live: self.live.clone(),
                out,
            })
            .map_err(|_| ERR)?;
        self.reply = Some(rx);
        self.hint_color = HINT_NORMAL;
        self.hint = if selected.is_some() {
            "正在重新认证…"
        } else {
            "正在读取允许的条目…"
        };
        Ok(())
    }
    fn copy_selected(&mut self, kind: u8) {
        if self.reply.is_some() || self.close_at.is_some() {
            return;
        }
        if let Some(&index) = self.search.hits.get(self.search.at) {
            let id = self.search.rows[index].id;
            if self.request(Some((id, kind))).is_err() {
                self.hint_color = HINT_ERR;
                self.hint = "操作进行中，请稍后重试";
            }
        }
    }
    fn key(&mut self, k: u16, ctrl: bool) {
        if self.copying() {
            return;
        }
        self.last = Instant::now();
        match k {
            VK_UP => self.search.at = self.search.at.saturating_sub(1),
            VK_DOWN => {
                self.search.at = (self.search.at + 1).min(self.search.hits.len().saturating_sub(1))
            }
            VK_BACK if ctrl => self.search.delete_word(),
            VK_RETURN => self.copy_selected(0),
            VK_T if ctrl => self.copy_selected(1),
            VK_U if ctrl => self.copy_selected(2),
            _ => (),
        }
    }
}
thread_local! {
    static VIEW:RefCell<Option<View>>=const { RefCell::new(None) };
}
pub fn close() {
    // Drop the receiver, candidates and query before re-entering user32.
    if let Some(view) = VIEW.take() {
        let hwnd = view.hwnd;
        drop(view);
        // SAFETY: the popup belongs to the calling GUI thread.
        unsafe {
            DestroyWindow(hwnd);
        }
    }
}
fn invalidate(hwnd: HWND) {
    // SAFETY: redraw this window in the next paint cycle.
    unsafe {
        InvalidateRect(hwnd, null(), 0);
    }
}
pub fn tick(s: Option<&Session>) {
    let foreground = unsafe { GetForegroundWindow() };
    let mut redraw = None;
    let dismiss = VIEW.with_borrow_mut(|slot| {
        let Some(v) = slot else { return false };
        if foreground != v.hwnd
            || !s.is_some_and(|s| s.current(v.epoch))
            || v.last.elapsed() >= Duration::from_secs(60)
            || v.close_at.is_some_and(|t| Instant::now() >= t)
        {
            return true;
        }
        if v.close_at.is_some() {
            return false;
        }
        let Some(rx) = &v.reply else { return false };
        match rx.try_recv() {
            Ok(Ok(Some(rows))) => {
                v.search.rows = rows;
                v.search.filter();
                v.hint = HINT_READY;
                v.hint_color = HINT_NORMAL;
            }
            Ok(Ok(None)) => {
                v.reply = None;
                v.hint = "✓ 已复制，15 秒后自动清空剪贴板";
                v.hint_color = HINT_OK;
                v.close_at = Some(Instant::now() + Duration::from_millis(480));
                redraw = Some(v.hwnd);
                return false;
            }
            Err(TryRecvError::Empty) => return false,
            _ => {
                v.hint = "操作失败，请检查授权、动态码或剪贴板";
                v.hint_color = HINT_ERR;
            }
        }
        v.reply = None;
        redraw = Some(v.hwnd);
        false
    });
    if dismiss {
        close()
    } else if let Some(hwnd) = redraw {
        invalidate(hwnd)
    }
}

fn create() -> Result<HWND> {
    let name = wide("USBVaultQuickSearchV1");
    // SAFETY: no user data or visible style. Set affinity before showing the
    // top-level window or requesting any metadata from the worker.
    unsafe {
        let instance = GetModuleHandleW(null());
        let class = WNDCLASSW {
            style: CS_DBLCLKS,
            lpfnWndProc: Some(procedure),
            hInstance: instance,
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            lpszClassName: name.as_ptr(),
            ..Default::default()
        };
        ensure(RegisterClassW(&class) != 0 || GetLastError() == ERROR_CLASS_ALREADY_EXISTS)?;
        let mut area = RECT::default();
        ensure(SystemParametersInfoW(SPI_GETWORKAREA, 0, (&mut area as *mut RECT).cast(), 0) != 0)?;
        let hwnd = CreateWindowExW(
            WS_EX_TOOLWINDOW | WS_EX_TOPMOST,
            name.as_ptr(),
            null(),
            WS_POPUP,
            (area.left + area.right - WIDTH) / 2,
            (area.top + area.bottom - HEIGHT) / 2,
            WIDTH,
            HEIGHT,
            null_mut(),
            null_mut(),
            instance,
            null(),
        );
        ensure(!hwnd.is_null())?;
        if SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) == 0 {
            DestroyWindow(hwnd);
            return Err(ERR);
        }
        let dpi = dpi_of(hwnd);
        if dpi != 96 {
            let w = scale(WIDTH, dpi);
            let h = scale(HEIGHT, dpi);
            SetWindowPos(
                hwnd,
                null_mut(),
                (area.left + area.right - w) / 2,
                (area.top + area.bottom - h) / 2,
                w,
                h,
                SWP_NOZORDER | SWP_NOACTIVATE,
            );
        }
        Ok(hwnd)
    }
}
pub fn open(epoch: u64, jobs: SyncSender<Task>) -> Result<()> {
    if VIEW.with_borrow(Option::is_some) {
        close();
        return Ok(());
    }
    let hwnd = create()?;
    let dpi = dpi_of(hwnd);
    let (font, badge_font) = make_fonts(dpi);
    let view = View {
        hwnd,
        dpi,
        font,
        badge_font,
        epoch,
        jobs,
        live: Arc::new(AtomicBool::new(true)),
        reply: None,
        search: Search {
            query: Zeroizing::new(String::with_capacity(256)),
            ..Default::default()
        },
        hint: "",
        hint_color: HINT_NORMAL,
        close_at: None,
        last: Instant::now(),
    };
    VIEW.set(Some(view));
    // SAFETY: no RefCell borrow spans a focus or activation callback.
    unsafe {
        ShowWindow(hwnd, SW_SHOW);
        SetForegroundWindow(hwnd);
        if GetForegroundWindow() != hwnd {
            close();
            return Err(ERR);
        }
    }
    // Do not request even a transient index when Windows denies activation.
    let queued = VIEW.with_borrow_mut(|v| v.as_mut().ok_or(ERR)?.request(None));
    if queued.is_err() {
        close();
        return Err(ERR);
    }
    Ok(())
}

// Render bounded, sanitized UTF-16 directly. Never set window text, item labels
// or a control's undo buffer to any search or vault data.
fn sanitize_utf16(text: &str, buf: &mut [u16; 384]) -> usize {
    let mut n = 0;
    for c in text.chars().take(190) {
        let c = if c.is_control() || matches!(c,'\u{202a}'..='\u{202e}'|'\u{2066}'..='\u{2069}') {
            '\u{fffd}'
        } else {
            c
        };
        n += c.encode_utf16(&mut buf[n..]).len();
    }
    n
}

fn line(dc: HDC, x: i32, y: i32, right: i32, height: i32, color: u32, text: &str) {
    let mut buf = Zeroizing::new([0u16; 384]);
    let n = sanitize_utf16(text, &mut buf);
    let mut rect = RECT {
        left: x,
        top: y,
        right,
        bottom: y + height,
    };
    // SAFETY: live paint DC, explicit bounded length and no DT_MODIFYSTRING.
    unsafe {
        SetTextColor(dc, color);
        DrawTextW(
            dc,
            buf.as_ptr(),
            n as i32,
            &mut rect,
            DT_NOPREFIX | DT_SINGLELINE | DT_END_ELLIPSIS | DT_VCENTER,
        );
    }
}
fn paint(hwnd: HWND) {
    // SAFETY: cached GDI fonts are selected/restored cleanly and released in View::drop.
    unsafe {
        let mut ps = PAINTSTRUCT::default();
        let dc = BeginPaint(hwnd, &mut ps);
        if dc.is_null() {
            return;
        }
        let dpi = dpi_of(hwnd);
        let sc = |v: i32| scale(v, dpi);
        let win_w = sc(WIDTH);
        let win_h = sc(HEIGHT);
        let line_h = sc(30);
        let brush = GetStockObject(DC_BRUSH) as HBRUSH;
        SetDCBrushColor(dc, BG_COLOR);
        FillRect(dc, &ps.rcPaint, brush);
        SetDCBrushColor(dc, PANEL_COLOR);
        FillRect(
            dc,
            &RECT {
                left: 1,
                top: 1,
                right: win_w - 1,
                bottom: sc(50),
            },
            brush,
        );
        FillRect(
            dc,
            &RECT {
                left: 1,
                top: sc(308),
                right: win_w - 1,
                bottom: win_h - 1,
            },
            brush,
        );
        SetDCBrushColor(dc, BORDER_COLOR);
        FrameRect(
            dc,
            &RECT {
                left: 0,
                top: 0,
                right: win_w,
                bottom: win_h,
            },
            brush,
        );
        FillRect(
            dc,
            &RECT {
                left: 1,
                top: sc(50),
                right: win_w - 1,
                bottom: sc(50) + 1,
            },
            brush,
        );
        FillRect(
            dc,
            &RECT {
                left: 1,
                top: sc(308),
                right: win_w - 1,
                bottom: sc(308) + 1,
            },
            brush,
        );
        SetBkMode(dc, TRANSPARENT as i32);
        let badge_text = wide("码");
        VIEW.with_borrow(|slot| {
            let Some(v) = slot else { return };
            let old = if !v.font.is_null() {
                SelectObject(dc, v.font)
            } else {
                null_mut()
            };
            let m = &v.search;
            line(dc, sc(20), sc(10), sc(146), line_h, ACCENT, "夜盾  /");
            let query_x = sc(150);
            let query_y = sc(10);
            let query_right = sc(512);
            line(
                dc,
                query_x,
                query_y,
                query_right,
                line_h,
                if m.query.is_empty() {
                    HINT_NORMAL
                } else {
                    TEXT_MAIN
                },
                if m.query.is_empty() {
                    "搜索标题、分组或用户名"
                } else {
                    &m.query
                },
            );
            // Vertical caret in search box.
            let mut qbuf = Zeroizing::new([0u16; 384]);
            let qn = sanitize_utf16(&m.query, &mut qbuf);
            let mut extent = SIZE::default();
            let caret_offset = if qn > 0
                && GetTextExtentPoint32W(dc, qbuf.as_ptr(), qn as i32, &mut extent) != 0
            {
                extent.cx
            } else {
                0
            };
            let caret_x = (query_x + caret_offset + 1).min(query_right - 2);
            SetDCBrushColor(dc, ACCENT);
            FillRect(
                dc,
                &RECT {
                    left: caret_x,
                    top: query_y + sc(6),
                    right: caret_x + sc(2).max(1),
                    bottom: query_y + line_h - sc(6),
                },
                brush,
            );
            // Hit counter "当前 / 总数".
            let counter = if m.hits.is_empty() {
                format!("0 / {}", m.rows.len())
            } else {
                format!("{} / {}", m.at + 1, m.hits.len())
            };
            line(dc, sc(516), query_y, sc(582), line_h, HINT_NORMAL, &counter);
            if m.hits.is_empty() && v.reply.is_none() {
                let empty = if m.rows.is_empty() {
                    "密码库暂无条目"
                } else {
                    "没有匹配结果"
                };
                line(dc, sc(20), sc(64), sc(578), line_h, HINT_NORMAL, empty);
            }
            let first = m.at.saturating_sub(VISIBLE - 1);
            for (j, &i) in m.hits.iter().enumerate().skip(first).take(VISIBLE) {
                let y = sc(58) + (j - first) as i32 * sc(35);
                let row_bottom = y + sc(31);
                if j == m.at {
                    SetDCBrushColor(dc, ROW_ACTIVE);
                    FillRect(
                        dc,
                        &RECT {
                            left: sc(10),
                            top: y,
                            right: sc(590),
                            bottom: row_bottom,
                        },
                        brush,
                    );
                    SetDCBrushColor(dc, ACCENT);
                    FillRect(
                        dc,
                        &RECT {
                            left: sc(10),
                            top: y,
                            right: sc(13),
                            bottom: row_bottom,
                        },
                        brush,
                    );
                }
                let row = &m.rows[i];
                let [title, group, user] = &row.fields;
                line(dc, sc(20), y, sc(246), line_h, TEXT_MAIN, title);
                line(dc, sc(255), y, sc(379), line_h, GROUP_COLOR, group);
                if row.has_totp {
                    line(dc, sc(390), y, sc(528), line_h, HINT_NORMAL, user);
                    let mut badge = RECT {
                        left: sc(534),
                        top: y + sc(4),
                        right: sc(582),
                        bottom: y + sc(26),
                    };
                    SetDCBrushColor(dc, BADGE_BG);
                    FillRect(dc, &badge, brush);
                    SetDCBrushColor(dc, ACCENT);
                    FrameRect(dc, &badge, brush);
                    if !v.badge_font.is_null() {
                        SelectObject(dc, v.badge_font);
                    }
                    SetTextColor(dc, ACCENT);
                    DrawTextW(
                        dc,
                        badge_text.as_ptr(),
                        badge_text.len() as i32 - 1,
                        &mut badge,
                        DT_NOPREFIX | DT_SINGLELINE | DT_CENTER | DT_VCENTER,
                    );
                    if !v.badge_font.is_null() && !v.font.is_null() {
                        SelectObject(dc, v.font);
                    }
                } else {
                    line(dc, sc(390), y, sc(578), line_h, HINT_NORMAL, user);
                }
            }
            line(dc, sc(20), sc(318), sc(586), line_h, v.hint_color, v.hint);
            if !old.is_null() {
                SelectObject(dc, old);
            }
        });
        EndPaint(hwnd, &ps);
    }
}
unsafe extern "system" fn procedure(hwnd: HWND, msg: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    match msg {
        WM_KILLFOCUS | WM_CLOSE => close(),
        WM_ACTIVATE if w & 0xffff == WA_INACTIVE as usize => close(),
        WM_NCDESTROY => {
            if VIEW.with_borrow(|v| v.as_ref().is_some_and(|v| v.hwnd == hwnd)) {
                VIEW.take();
            }
            return unsafe { DefWindowProcW(hwnd, msg, w, l) };
        }
        WM_KEYDOWN if w == VK_ESCAPE as usize => close(),
        WM_KEYDOWN | WM_CHAR => {
            let ctrl = unsafe { GetKeyState(VK_CONTROL as i32) } < 0;
            VIEW.with_borrow_mut(|v| {
                if let Some(v) = v {
                    if msg == WM_KEYDOWN {
                        v.key(w as u16, ctrl);
                    } else if !v.copying() {
                        v.search.input(w as u16);
                    }
                }
            });
            invalidate(hwnd);
        }
        WM_LBUTTONDOWN | WM_LBUTTONDBLCLK => {
            let y = ((l >> 16) & 0xffff) as i16 as i32;
            VIEW.with_borrow_mut(|v| {
                if let Some(v) = v
                    && !v.copying()
                    && let Some(idx) = v.row_at(y)
                {
                    v.last = Instant::now();
                    v.search.at = idx;
                    if msg == WM_LBUTTONDBLCLK {
                        v.copy_selected(0);
                    }
                }
            });
            invalidate(hwnd);
        }
        WM_MOUSEWHEEL => {
            let delta = ((w >> 16) & 0xffff) as i16;
            VIEW.with_borrow_mut(|v| {
                if let Some(v) = v
                    && !v.copying()
                    && !v.search.hits.is_empty()
                {
                    v.last = Instant::now();
                    if delta > 0 {
                        v.search.at = v.search.at.saturating_sub(1);
                    } else if delta < 0 {
                        v.search.at = (v.search.at + 1).min(v.search.hits.len().saturating_sub(1));
                    }
                }
            });
            invalidate(hwnd);
        }
        WM_PAINT => paint(hwnd),
        _ => return unsafe { DefWindowProcW(hwnd, msg, w, l) },
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn protected_window_destroys_view_on_focus_loss_and_escape() {
        for (msg, w) in [(WM_KILLFOCUS, 0), (WM_KEYDOWN, VK_ESCAPE as usize)] {
            let hwnd = create().expect("protected popup unavailable");
            let (jobs, _rx) = mpsc::sync_channel(1);
            let live = Arc::new(AtomicBool::new(true));
            VIEW.set(Some(View {
                hwnd,
                dpi: 96,
                font: null_mut(),
                badge_font: null_mut(),
                epoch: 1,
                jobs,
                live: live.clone(),
                reply: None,
                search: Search::default(),
                hint: "",
                hint_color: HINT_NORMAL,
                close_at: None,
                last: Instant::now(),
            }));
            // SAFETY: synthetic input only to this thread's hidden test window.
            unsafe {
                assert_eq!(IsWindowVisible(hwnd), 0);
                SendMessageW(hwnd, msg, w, 0);
                assert_eq!(IsWindow(hwnd), 0);
            }
            assert!(!live.load(Ordering::Acquire));
            assert!(VIEW.with_borrow(Option::is_none));
        }
    }
    #[test]
    fn unicode_search_and_cancellation() {
        let row = Row::new(
            7,
            &Snapshot {
                title: "Demo",
                group: "测试",
                username: "用户🙂",
                ..Default::default()
            },
        );
        let mut m = Search {
            query: Zeroizing::new(String::with_capacity(256)),
            rows: vec![row],
            ..Default::default()
        };
        for c in "dm 测 🙂".encode_utf16() {
            m.input(c)
        }
        assert!(m.hits.len() == 1);
        m.input(8);
        m.input(b'x' as u16);
        assert!(m.hits.is_empty());
        m.input(8);
        assert!(m.hits.len() == 1);
        let (jobs, _rx) = mpsc::sync_channel(1);
        let live = Arc::new(AtomicBool::new(true));
        let v = View {
            hwnd: null_mut(),
            dpi: 96,
            font: null_mut(),
            badge_font: null_mut(),
            epoch: 1,
            jobs,
            live: live.clone(),
            reply: None,
            search: m,
            hint: "",
            hint_color: HINT_NORMAL,
            close_at: None,
            last: Instant::now(),
        };
        drop(v);
        assert!(!live.load(Ordering::Acquire));
    }
    #[test]
    fn delete_word_and_row_hit_testing() {
        let mut m = Search {
            query: Zeroizing::new(String::with_capacity(256)),
            rows: vec![Row::new(
                0,
                &Snapshot {
                    title: "alpha",
                    group: "beta",
                    username: "gamma",
                    ..Default::default()
                },
            )],
            ..Default::default()
        };
        m.query.push_str("alpha  beta  ");
        m.delete_word();
        assert_eq!(m.query.as_str(), "alpha  ");
        m.delete_word();
        assert_eq!(m.query.as_str(), "");
        m.delete_word();
        assert_eq!(m.query.as_str(), "");
        m.filter();
        let (jobs, _rx) = mpsc::sync_channel(1);
        let v = View {
            hwnd: null_mut(),
            dpi: 96,
            font: null_mut(),
            badge_font: null_mut(),
            epoch: 1,
            jobs,
            live: Arc::new(AtomicBool::new(true)),
            reply: None,
            search: m,
            hint: "",
            hint_color: HINT_NORMAL,
            close_at: None,
            last: Instant::now(),
        };
        assert_eq!(v.row_at(57), None);
        assert_eq!(v.row_at(58), Some(0));
        assert_eq!(v.row_at(92), Some(0));
        assert_eq!(v.row_at(93), None);
    }
}
