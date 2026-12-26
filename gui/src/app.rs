use crate::{
    jobs::{self, Job, Mode, Outcome, Report, Session},
    model::{self, CLIP, Draft, Filter, Finding, IDLE, Res, Step, field},
    native::{self, Clip, Drive},
    picker::{Pick, Picker},
    style::*,
};
use eframe::egui::*;
use std::{
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use usbvault_core::{credentials::Text, crypto::Cost, vault::Id as EntryId};
use windows_sys::Win32::Foundation::HWND;
use zeroize::Zeroize;
pub(crate) mod book;
mod tools;
mod wizard;

#[derive(Default, Clone, Copy, PartialEq, Eq)]
enum Page {
    #[default]
    Book,
    Audit,
    Files,
    Privacy,
    Tools,
}
type NavItem = (Page, &'static str, u8);
const NAV_GROUPS: [(&str, &[NavItem]); 2] = [
    (
        "核心",
        &[(Page::Book, "密钥库管理", 0), (Page::Audit, "安全体检", 1)],
    ),
    (
        "安全工具",
        &[
            (Page::Files, "文件加解密", 2),
            (Page::Privacy, "AI 安全台", 3),
            (Page::Tools, "灾备钥匙串", 4),
        ],
    ),
];
#[derive(Clone)]
pub(crate) struct ProxyRouteDraft {
    pub id: Text,
    pub host: Text,
    pub paths: Text,
    pub header: Text,
    pub prefix: Text,
    pub pass_headers: Text,
    pub entry_ref: Text,
    pub allow_stream: bool,
    pub preset: usize,
}
impl ProxyRouteDraft {
    pub(crate) fn zeroize_all(&mut self) {
        self.id.zeroize();
        self.host.zeroize();
        self.paths.zeroize();
        self.header.zeroize();
        self.prefix.zeroize();
        self.pass_headers.zeroize();
        self.entry_ref.zeroize();
        self.allow_stream = false;
        self.preset = 0;
    }
}
#[derive(Default)]
pub(crate) struct ProxyUiCache {
    pub addr: String,
    pub token: String,
    pub masked: String,
    pub token_display: String,
    pub openai_display: String,
    pub openai_cmd: String,
    pub anthropic_display: String,
    pub anthropic_cmd: String,
    pub both_display: String,
    pub both_cmd: String,
    pub last_stats_at: Option<Instant>,
    pub stats: native::ProxyStats,
}
impl ProxyUiCache {
    pub(crate) fn zeroize_all(&mut self) {
        self.addr.zeroize();
        self.token.zeroize();
        self.masked.zeroize();
        self.token_display.zeroize();
        self.openai_display.zeroize();
        self.openai_cmd.zeroize();
        self.anthropic_display.zeroize();
        self.anthropic_cmd.zeroize();
        self.both_display.zeroize();
        self.both_cmd.zeroize();
        self.stats.token.zeroize();
        self.last_stats_at = None;
    }
}
enum Confirm {
    Delete(EntryId),
    Restore(EntryId, usize),
    Baseline,
    Paper,
    Bind {
        tpm: bool,
        dpapi: bool,
    },
    AddDevice {
        path: PathBuf,
        tpm: bool,
        dpapi: bool,
    },
    RevokeDevice(String),
    UnbindAll,
    DisableGuard,
    CloneKey {
        source: PathBuf,
        target: Drive,
    },
    ProxyStart,
    DiscardClose,
}
#[derive(Default)]
struct View {
    step: Step,
    two: bool,
    master: Text,
    again: Text,
    cost: Cost,
    pair: bool,
    key_path: Option<PathBuf>,
    selected_key: Option<native::Watch>,
    page: Page,
    filter: Filter,
    selected: Option<EntryId>,
    draft: Option<Draft>,
    edit_return_page: Option<Page>,
    reveal: Option<Instant>,
    history: Option<usize>,
    confirm: Option<Confirm>,
    audit: Option<Vec<Finding>>,
    kind: Option<usize>,
    mode: Mode,
    source: Option<(PathBuf, bool)>,
    out: Text,
    picker: Option<Picker>,
    privacy: usize,
    folder: Option<PathBuf>,
    report: Option<Report>,
    paste: Text,
    env: Option<PathBuf>,
    group: Text,
    backups: Option<Vec<Option<u64>>>,
}
impl View {
    fn reset(&mut self) -> Res<()> {
        *self = Self {
            group: field("迁移"),
            out: field("本次恢复"),
            ..Default::default()
        };
        let header = jobs::probe()?;
        self.step = Step::start(header.is_some());
        self.two = header.is_none_or(|h| h.requires_keyfile());
        Ok(())
    }
    fn select(&mut self, id: Option<EntryId>) {
        self.selected = id;
        self.reveal = None;
        self.history = None;
    }
}
type DongleSnapshot = (
    u64,
    Vec<native::DongleDevice>,
    bool,
    bool,
    Option<native::HarnessStatus>,
);
type UsbSnapshot = (Vec<Drive>, Option<(PathBuf, bool)>);
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CloseState {
    Open,
    Draining(Instant),
    Sent,
}

pub struct App {
    hwnd: HWND,
    guarded: bool,
    protected: bool,
    test: bool,
    frames: usize,
    view: View,
    session: Option<Box<Session>>,
    job: Option<Job>,
    job_started: Option<Instant>,
    clip: Option<Clip>,
    drives: Vec<Drive>,
    key_seen: bool,
    last_scan: Instant,
    last_input: Instant,
    last_check: Instant,
    notice: Option<(bool, String)>,
    notice_at: Option<Instant>,
    theme_synced: bool,
    released: bool,
    refresh: bool,
    close: CloseState,
    blocked: bool,
    auto_dongle: bool,
    meta: native::UiMeta,
    devices: Vec<native::DongleDevice>,
    dongle_gen: u64,
    dongle_rx: Option<std::sync::mpsc::Receiver<DongleSnapshot>>,
    usb_rx: Option<std::sync::mpsc::Receiver<UsbSnapshot>>,
    lock_rx: Option<std::sync::mpsc::Receiver<Option<&'static str>>>,
    stop_proxy_rx: Option<std::sync::mpsc::Receiver<()>>,
    alias_edit: Option<(String, Text)>,
    autostart: bool,
    presence_consent: bool,
    harness_status: Option<native::HarnessStatus>,
    morning_probe: Option<(Instant, native::MorningHealthProbe)>,
    morning_rx: Option<std::sync::mpsc::Receiver<native::MorningHealthProbe>>,
    live_proxy: Option<native::LiveProxy>,
    proxy_ui_cache: Option<ProxyUiCache>,
    proxy_routes: Vec<ProxyRouteDraft>,
    proxy_preset: usize,
    proxy_route_id: Text,
    proxy_host: Text,
    proxy_path: Text,
    proxy_header: Text,
    proxy_prefix: Text,
    proxy_pass_headers: Text,
    proxy_entry_ref: Text,
    proxy_ref_filter: Text,
    proxy_editing_idx: Option<usize>,
    proxy_cmd: Text,
    proxy_exe: Text,
    proxy_stream: bool,
    csv_path: Option<PathBuf>,
    import_kind: usize,
    reauth_pass: Text,
    rekey_old: Text,
    rekey_new: Text,
    rekey_again: Text,
    rekey_hint_rebind: bool,
    scrub_stats: Option<String>,
}
fn theme_toggle(ui: &mut Ui, p: Palette) -> bool {
    let tip = if p.light {
        "切换至深色主题"
    } else {
        "切换至浅色主题"
    };
    let (r, res) = ui.allocate_exact_size(vec2(30., 30.), Sense::click());
    if res.hovered() {
        ui.painter().rect_filled(r, R_SM, p.elevated);
    }
    nav_icon(
        ui.painter(),
        Rect::from_center_size(r.center(), Vec2::splat(18.)),
        5,
        if res.hovered() { p.mint } else { p.ink },
        false,
    );
    res.on_hover_text(tip)
        .on_hover_cursor(CursorIcon::PointingHand)
        .clicked()
}
impl App {
    pub fn new(hwnd: HWND, guarded: bool, protected: bool, test: bool) -> Self {
        let now = Instant::now();
        let mut app = Self {
            hwnd,
            guarded,
            protected,
            test,
            frames: 0,
            view: View::default(),
            session: None,
            job: None,
            job_started: None,
            clip: None,
            drives: vec![],
            key_seen: false,
            last_scan: now,
            last_input: now,
            last_check: now,
            notice: None,
            notice_at: None,
            theme_synced: false,
            released: false,
            refresh: false,
            close: CloseState::Open,
            blocked: false,
            auto_dongle: !test,
            meta: if test {
                native::UiMeta {
                    last_cold_backup: 0,
                    paper_confirmed: false,
                    last_drill: 0,
                    aliases: std::collections::BTreeMap::new(),
                    light_theme: false,
                }
            } else {
                native::load_ui_meta()
            },
            devices: vec![],
            dongle_gen: 0,
            dongle_rx: None,
            usb_rx: None,
            lock_rx: None,
            stop_proxy_rx: None,
            alias_edit: None,
            autostart: false,
            presence_consent: false,
            harness_status: None,
            morning_probe: None,
            morning_rx: None,
            live_proxy: None,
            proxy_ui_cache: None,
            proxy_routes: vec![],
            proxy_preset: 0,
            proxy_route_id: field("openai-chat"),
            proxy_host: field("api.openai.com"),
            proxy_path: field("/v1/chat/completions"),
            proxy_header: field("Authorization"),
            proxy_prefix: field("Bearer "),
            proxy_pass_headers: field("Accept"),
            proxy_entry_ref: Text::default(),
            proxy_ref_filter: Text::default(),
            proxy_editing_idx: None,
            proxy_cmd: Text::default(),
            proxy_exe: Text::default(),
            proxy_stream: true,
            csv_path: None,
            import_kind: 0,
            reauth_pass: Text::default(),
            rekey_old: Text::default(),
            rekey_new: Text::default(),
            rekey_again: Text::default(),
            rekey_hint_rebind: false,
            scrub_stats: None,
        };
        if test {
            app.view.two = true;
        } else {
            app.reset();
            app.refresh_dongle();
        }
        app
    }
    fn reset(&mut self) {
        self.released = false;
        self.key_seen = false;
        self.blocked = false;
        if let Err(e) = self.view.reset() {
            self.blocked = true;
            self.fail(e);
        }
        if !self.test && self.view.two {
            self.scan_usb();
        }
        self.last_input = Instant::now();
    }
    fn scan_usb(&mut self) {
        if self.test || self.usb_rx.is_some() {
            return;
        }
        self.last_scan = Instant::now();
        let existing_key = if self.view.two {
            self.view.key_path.clone()
        } else {
            None
        };
        let want_auto = self.view.two && existing_key.is_none();
        let (tx, rx) = std::sync::mpsc::channel();
        self.usb_rx = Some(rx);
        std::thread::spawn(move || {
            let drives = native::discover();
            let candidate = existing_key.or_else(|| {
                want_auto
                    .then(|| drives.iter().find(|d| d.has_key).map(Drive::key_path))
                    .flatten()
            });
            let key_probe = candidate.map(|p| {
                let seen = native::Watch::open(p.clone()).is_ok();
                (p, seen)
            });
            let _ = tx.send((drives, key_probe));
        });
    }
    fn refresh_dongle(&mut self) {
        if self.test {
            return;
        }
        self.dongle_gen = self.dongle_gen.wrapping_add(1);
        let generation = self.dongle_gen;
        let (tx, rx) = std::sync::mpsc::channel();
        self.dongle_rx = Some(rx);
        std::thread::spawn(move || {
            let devices = native::dongle_devices().unwrap_or_default();
            let autostart = native::autostart_enabled();
            let consent = native::presence_consent_enabled();
            let harness = if consent {
                native::dongle_harness_status()
            } else {
                None
            };
            let _ = tx.send((generation, devices, autostart, consent, harness));
        });
    }
    fn refresh_morning_probe(&mut self, force: bool) {
        if self.test {
            return;
        }
        let stale = self
            .morning_probe
            .as_ref()
            .is_none_or(|(at, _)| at.elapsed() >= Duration::from_secs(5));
        if (force || stale) && self.morning_rx.is_none() {
            let (tx, rx) = std::sync::mpsc::channel();
            self.morning_rx = Some(rx);
            std::thread::spawn(move || {
                let _ = tx.send(native::morning_health_probe());
            });
        }
    }
    fn ok(&mut self, msg: impl Into<String>) {
        self.notice = Some((true, msg.into()));
        self.notice_at = Some(Instant::now());
    }
    fn fail(&mut self, msg: impl Into<String>) {
        self.notice = Some((false, msg.into()));
        self.notice_at = Some(Instant::now());
    }
    fn clear_notice(&mut self) {
        self.notice = None;
        self.notice_at = None;
    }
    fn toggle_theme(&mut self, ctx: &Context) {
        self.meta.light_theme = !self.meta.light_theme;
        apply_theme(ctx, self.meta.light_theme);
        if !self.test {
            native::set_titlebar_theme(self.hwnd, self.meta.light_theme);
            let _ = native::save_ui_meta(&self.meta);
        }
    }
    fn toggle_guard(&mut self) {
        if self.guarded {
            if self.session.is_some() {
                self.reauth_pass.zeroize();
                self.view.confirm = Some(Confirm::DisableGuard);
            } else {
                self.fail("已锁定状态无需关闭防截屏；请先解锁后再调整。");
            }
        } else if native::affinity(self.hwnd, true) {
            self.guarded = true;
        } else {
            self.fail("系统未能确认防截屏设置，请核对显示驱动。");
        }
    }
    fn copy(&mut self, s: &str) {
        if s.is_empty() {
            self.fail("此字段为空。");
            return;
        }
        self.clear_clip();
        match Clip::publish(s) {
            Ok(clip) => {
                self.clip = Some(clip);
                self.clear_notice();
            }
            Err(e) => self.fail(e),
        }
    }
    fn clear_clip(&mut self) {
        if let Some(mut old) = self.clip.take()
            && let Err(e) = old.clear()
        {
            self.fail(e);
        }
    }
    fn stop_live_proxy_async(&mut self) {
        if let Some(mut lp) = self.live_proxy.take() {
            if let Some(mut cache) = self.proxy_ui_cache.take() {
                cache.zeroize_all();
            }
            let (tx, rx) = std::sync::mpsc::channel();
            self.stop_proxy_rx = Some(rx);
            std::thread::spawn(move || {
                lp.stop();
                let _ = tx.send(());
            });
        }
    }
    fn lock(&mut self, release: bool, reason: &str) {
        // 1. 立即取走托管零明文代理与缓存，将耗时停止动作移出 UI 阻塞主路径。
        self.stop_live_proxy_async();
        if let Some(mut cache) = self.proxy_ui_cache.take() {
            cache.zeroize_all();
        }
        // 2. 清理剪贴板、取消后台任务并丢弃会话。
        self.auto_dongle = false;
        let pending_clip = self.clip.take();
        if let Some(j) = &mut self.job {
            j.discard = true;
            j.cancel();
        }
        self.session = None;
        // 3. 彻底清零全部视图状态与敏感/代理缓冲。
        self.view = View::default();
        self.drives.clear();
        self.devices.clear();
        self.dongle_gen = self.dongle_gen.wrapping_add(1);
        self.dongle_rx = None;
        self.usb_rx = None;
        self.harness_status = None;
        self.morning_probe = None;
        self.morning_rx = None;
        self.alias_edit = None;
        self.csv_path = None;
        self.proxy_cmd.zeroize();
        self.proxy_prefix.zeroize();
        self.proxy_pass_headers.zeroize();
        self.proxy_exe.zeroize();
        self.proxy_host.zeroize();
        self.proxy_path.zeroize();
        self.proxy_header.zeroize();
        self.proxy_route_id.zeroize();
        self.proxy_entry_ref.zeroize();
        self.proxy_ref_filter.zeroize();
        self.proxy_editing_idx = None;
        self.reauth_pass.zeroize();
        self.rekey_old.zeroize();
        self.rekey_new.zeroize();
        self.rekey_again.zeroize();
        self.rekey_hint_rebind = false;
        for route in &mut self.proxy_routes {
            route.zeroize_all();
        }
        self.proxy_routes.clear();
        self.scrub_stats = None;
        self.key_seen = false;
        // 4. 伴侣联动与代理关闭互不等待，后台结果回传告警。
        let check_dongle = !self.test;
        if pending_clip.is_some() || check_dongle {
            let (tx, rx) = std::sync::mpsc::channel();
            self.lock_rx = Some(rx);
            std::thread::spawn(move || {
                let clip_failed = pending_clip.and_then(|mut old| old.clear().err());
                let dongle_failed =
                    check_dongle && native::has_binding() && native::dongle_lock(release).is_err();
                let warn = if dongle_failed {
                    Some("已锁库，但未能通知托盘伴侣锁定，请在托盘右键手动锁定！")
                } else {
                    clip_failed
                };
                let _ = tx.send(warn);
            });
        }
        self.ok(reason);
        self.refresh = true;
        self.released = release;
        self.last_input = Instant::now();
        if !release && self.job.is_none() {
            self.job_started = None;
            self.reset();
        }
    }
    const CLOSE_TIMEOUT: Duration = Duration::from_secs(4);

    fn begin_close(&mut self) {
        if self.close == CloseState::Open {
            self.close = CloseState::Draining(Instant::now());
            if !self.released {
                self.lock(true, "正在关闭");
            }
        }
    }

    // Only one command per frame. A Close echoed by eframe must pass through.
    fn close_command(&mut self, requested: bool) -> Option<ViewportCommand> {
        if requested && self.close == CloseState::Open {
            if self.view.draft.is_some() {
                self.view.confirm = Some(Confirm::DiscardClose);
                return Some(ViewportCommand::CancelClose);
            }
            self.begin_close();
        }
        let CloseState::Draining(start) = self.close else {
            return None;
        };
        let pending = self.job.is_some() || self.lock_rx.is_some() || self.stop_proxy_rx.is_some();
        if pending && start.elapsed() < Self::CLOSE_TIMEOUT {
            return requested.then_some(ViewportCommand::CancelClose);
        }
        self.close = CloseState::Sent;
        Some(ViewportCommand::Close)
    }

    fn pause_idle(&self) -> bool {
        self.job.as_ref().is_some_and(|job| {
            self.job_started
                .is_some_and(|t| t.elapsed() < Duration::from_secs(600))
                && job
                    .pipe
                    .consent
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .is_none()
        })
    }
    fn task(&mut self, j: Job) {
        self.clear_notice();
        self.job = Some(j);
        self.job_started = Some(Instant::now());
        self.view.reveal = None;
    }
    fn poll(&mut self) {
        if self.job.as_ref().is_none_or(|j| !j.finished()) {
            return;
        }
        let j = self.job.take().unwrap();
        self.job_started = None;
        if j.discard {
            // A proxy may have finished starting just before cancellation.
            // Never stop its process and readers on the UI thread.
            if let Ok(Outcome::ProxyStarted(lp, _)) = j.finish() {
                self.live_proxy = Some(*lp);
                self.stop_live_proxy_async();
            }
            if !self.released {
                self.reset();
            }
            return;
        }
        let label = j.label;
        match j.finish() {
            Ok(Outcome::Opened(s, warning, id)) => {
                if !s.auth.live() {
                    self.lock(false, "钥匙已移除，已锁库。");
                    return;
                }
                let next = self
                    .view
                    .step
                    .next(self.view.two, true)
                    .unwrap_or(Step::Home);
                if self.session.is_none() {
                    self.view.step = next;
                }
                if let Some(w) = &s.auth.watch {
                    self.view.key_path = Some(w.path.clone());
                }
                self.session = Some(s);
                self.view.selected_key = None;
                self.view.draft = None;
                if let Some(ret) = self.view.edit_return_page.take() {
                    self.view.page = ret;
                }
                self.view.audit = None;
                self.view.backups = None;
                self.view.select(id);
                self.view.filter = Filter::default();
                self.view.confirm = None;
                if warning {
                    self.lock(
                        false,
                        "主库已提交，但备份轮转异常。请停止写入并另存密文副本。",
                    )
                } else if label == "迁移旧环境文件" {
                    self.ok("已原子导入，已在原目录生成映射和示例，原文件保留。")
                } else if label == "导入密码器 CSV" {
                    self.csv_path = None;
                    self.ok("CSV 已成功导入并保存为新版本！请立即安全删除桌面等处的明文 CSV 文件。")
                } else if label == "保存密码库" {
                    self.ok("已保存并回读验证，新版本已生效。")
                } else if label == "修改主密码" {
                    let had_devices = !self.devices.is_empty() || native::has_binding();
                    self.rekey_old.zeroize();
                    self.rekey_new.zeroize();
                    self.rekey_again.zeroize();
                    self.rekey_hint_rebind = had_devices;
                    if had_devices {
                        self.ok("主密码已更新！检测到已配对 U 盘伴侣，请立刻在本页重新绑定以刷新 binding.dat。")
                    } else {
                        self.ok("主密码已更新并通过回读校验。旧冷备副本仍对应旧主密码。")
                    }
                }
            }
            Ok(Outcome::DongleUnavailable) => (),
            Ok(Outcome::RekeyNeedsUnlock(message)) => {
                self.lock(false, "已锁库。");
                self.fail(message);
            }
            Ok(Outcome::ProxyStarted(lp, msg)) => {
                self.stop_live_proxy_async();
                self.live_proxy = Some(*lp);
                self.proxy_ui_cache = None;
                self.ok(msg);
            }
            Ok(Outcome::ProxyNeedsPassword) => {
                self.reauth_pass.zeroize();
                self.view.confirm = Some(Confirm::ProxyStart);
            }
            Ok(Outcome::Report(r)) => self.view.report = Some(r),
            Ok(Outcome::Backups(rows)) => self.view.backups = Some(rows),
            Ok(Outcome::RecoveryDrill {
                generation,
                entries,
            }) => {
                self.meta.last_drill = model::now();
                let _ = native::save_ui_meta(&self.meta);
                self.ok(format!(
                    "恢复演练通过！第 {generation} 次保存版本，共 {entries} 条记录（全程内存校验，未写出明文）。"
                ));
            }
            Ok(Outcome::Done(msg)) => {
                if label == "导出密文冷备" {
                    self.meta.last_cold_backup = model::now();
                    let _ = native::save_ui_meta(&self.meta);
                }
                if matches!(
                    label,
                    "等待伴侣窗口配对（请在新弹出的黑色窗口输入主密码）"
                        | "等待伴侣窗口添加备用钥匙（请在新弹出的黑色窗口输入主密码）"
                        | "设为当前解锁盘"
                        | "切换在位自动授权"
                        | "吊销钥匙"
                        | "解绑全部钥匙"
                ) {
                    self.refresh_dongle();
                }
                self.ok(msg);
            }
            Err(e) => {
                if self.view.step == Step::Master && jobs::probe().is_ok_and(|h| h.is_some()) {
                    self.reset();
                }
                self.fail(e);
            }
        }
    }
    fn poll_cleanup(&mut self) {
        if let Some(rx) = &self.lock_rx {
            match rx.try_recv() {
                Ok(warn) => {
                    self.lock_rx = None;
                    if let Some(msg) = warn {
                        self.fail(msg);
                    } else if self.released && self.close == CloseState::Open {
                        self.ok("本次会话已释放。");
                    }
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.lock_rx = None;
                    self.fail("锁库收尾中断，请检查剪贴板和托盘伴侣。");
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }
        if let Some(rx) = &self.stop_proxy_rx {
            match rx.try_recv() {
                Ok(()) | Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.stop_proxy_rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }
    }
    fn tick(&mut self, ctx: &Context) {
        let interrupted = native::interrupted();
        let mut live = true;
        if self.last_check.elapsed() >= Duration::from_millis(350) {
            self.last_check = Instant::now();
            live = self.session.as_ref().is_none_or(|s| s.auth.live())
                && self
                    .view
                    .selected_key
                    .as_ref()
                    .is_none_or(native::Watch::live);
        }
        let idle = if self.pause_idle() {
            Duration::ZERO
        } else {
            self.last_input.elapsed()
        };
        if !self.test && !self.released && model::must_lock(idle, interrupted, live) {
            let why = if !live {
                "钥匙不可用，已锁库。"
            } else if interrupted {
                "系统会话已中断，已锁库。"
            } else {
                "180 秒没有操作，已清空输入并锁库。"
            };
            self.lock(false, why);
            ctx.input_mut(|i| {
                i.events.clear();
                i.raw.events.clear();
            });
        }
        if ctx.input(|i| {
            i.focused
                && (i.events.iter().any(|e| {
                    matches!(
                        e,
                        Event::PointerButton { .. }
                            | Event::Key { .. }
                            | Event::Paste(_)
                            | Event::Text(_)
                            | Event::MouseWheel { .. }
                            | Event::Ime(_)
                    )
                }) || i.pointer.delta() != Vec2::ZERO
                    || !i.raw.dropped_files.is_empty())
        }) {
            self.last_input = Instant::now();
        }
        if self
            .clip
            .as_ref()
            .is_some_and(|c| model::remaining(c.started.elapsed(), CLIP) == 0)
        {
            self.clear_clip();
        }
        if self.notice.is_none() {
            self.notice_at = None;
        }
        if self
            .view
            .reveal
            .is_some_and(|t| model::remaining(t.elapsed(), model::PEEK) == 0)
            || !ctx.input(|i| i.focused)
        {
            self.view.reveal = None;
        }
        if let Some(rx) = &self.dongle_rx {
            match rx.try_recv() {
                Ok((generation, devices, autostart, consent, harness)) => {
                    if generation == self.dongle_gen && !self.released {
                        self.devices = devices;
                        self.autostart = autostart;
                        self.presence_consent = consent;
                        self.harness_status = harness;
                    }
                    self.dongle_rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.dongle_rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }
        if let Some(rx) = &self.usb_rx {
            match rx.try_recv() {
                Ok((drives, key_probe)) => {
                    if !self.released {
                        self.drives = drives;
                        if let Some((p, seen)) = key_probe {
                            if self.view.two && self.view.key_path.is_none() {
                                self.view.key_path = Some(p);
                            }
                            self.key_seen = seen;
                        }
                    }
                    self.usb_rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                    self.usb_rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }
        if let Some(rx) = &self.morning_rx {
            match rx.try_recv() {
                Ok(probe) => {
                    self.morning_probe = Some((Instant::now(), probe));
                    self.morning_rx = None;
                }
                Err(std::sync::mpsc::TryRecvError::Disconnected) => self.morning_rx = None,
                Err(std::sync::mpsc::TryRecvError::Empty) => {}
            }
        }
        self.poll_cleanup();
        self.poll();
        let requested =
            ctx.input(|i| i.viewport().close_requested()) || (self.test && self.frames >= 3);
        if let Some(command) = self.close_command(requested) {
            ctx.send_viewport_cmd(command);
        }
        if !self.test
            && !self.released
            && ctx.input(|i| i.focused)
            && self.last_scan.elapsed() >= Duration::from_secs(8)
            && (self.view.page == Page::Tools || self.session.is_none() && self.view.two)
        {
            self.scan_usb();
        }
        if self.refresh {
            ctx.data_mut(|d| d.clear());
            ctx.clear_animations();
            ctx.memory_mut(|m| {
                m.reset_areas();
                if let Some(id) = m.focused() {
                    m.surrender_focus(id)
                }
            });
            self.refresh = false;
        }
        if self.close != CloseState::Open || self.released {
            return;
        }
        if self.job.is_none() && self.view.confirm.is_none() && self.view.picker.is_none() {
            if ctx.input(|i| i.modifiers.ctrl && i.key_pressed(Key::L)) {
                self.lock(false, "已锁库。")
            } else if ctx.input(|i| i.key_pressed(Key::Escape)) {
                if self.view.draft.take().is_some() {
                    self.view.reveal = None;
                } else {
                    self.view.history = None;
                }
            }
            match ctx.input(|i| match i.raw.dropped_files.as_slice() {
                [] => Ok(None),
                [one] => one.path.clone().map(Some).ok_or("请拖入可读取的本地路径。"),
                _ => Err("一次只能选择一个文件或文件夹。多个文件请先放入同一文件夹。"),
            }) {
                Ok(Some(path)) => self.dropped(path),
                Err(message) => self.fail(message),
                Ok(None) => {}
            }
        }
    }
    fn key_present(&self) -> bool {
        self.session
            .as_ref()
            .is_some_and(|s| s.auth.watch.is_some())
            || self.view.two && self.key_seen
    }
    fn topbar(&mut self, ctx: &Context) {
        let p = palette();
        let panel = TopBottomPanel::top("status")
            .exact_height(44.)
            .frame(
                Frame::new()
                    .fill(p.rail)
                    .inner_margin(Margin::symmetric(16, 0)),
            )
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    ui.spacing_mut().item_spacing.x = 10.;
                    shield(ui, 24.);
                    ui.label(RichText::new("夜盾").size(16.).strong().color(p.ink));
                    ui.add_space(4.);
                    let open = self.session.is_some();
                    badge(
                        ui,
                        if open { p.ok } else { p.dim },
                        if open { "已解锁" } else { "已锁定" },
                    );
                    if self.key_present() {
                        badge(ui, p.ok, "钥匙在位");
                    } else if self.view.two {
                        badge(ui, p.gold, "待插盘");
                    } else {
                        badge(ui, p.dim, "仅主密码");
                    }
                    if theme_toggle(ui, p) {
                        self.toggle_theme(ctx);
                    }
                    if !self.protected {
                        let (r, res) = ui.allocate_exact_size(vec2(18., 18.), Sense::hover());
                        ui.painter()
                            .circle_filled(r.center(), 7., p.gold.gamma_multiply(0.2));
                        ui.painter().text(
                            r.center(),
                            Align2::CENTER_CENTER,
                            "!",
                            FontId::proportional(12.),
                            p.gold,
                        );
                        res.on_hover_text(
                            "部分系统保护不可用，请仅在可信电脑使用，离开时手动锁库。",
                        );
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.spacing_mut().item_spacing.x = 8.;
                        if ui
                            .add(
                                Button::new(RichText::new("释放占用").size(13.).color(p.ink))
                                    .fill(p.elevated)
                                    .stroke(Stroke::new(1_f32, p.edge))
                                    .corner_radius(R_SM),
                            )
                            .on_hover_text("锁库、联动锁定伴侣、清理剪贴板并释放钥匙，便于安全拔盘")
                            .clicked()
                        {
                            self.lock(true, "已锁库，正在释放设备占用。");
                        }
                        if !self.released && open {
                            let left = model::remaining(self.last_input.elapsed(), IDLE);
                            if self.pause_idle() {
                                ui.label(
                                    RichText::new("暂停").size(12.5).monospace().color(p.mint),
                                );
                            } else {
                                ui.label(
                                    RichText::new(format!("{left}s"))
                                        .size(12.5)
                                        .monospace()
                                        .color(if left <= 15 { p.red } else { p.dim }),
                                );
                            }
                        }
                    });
                });
            });
        let r = panel.response.rect;
        ctx.layer_painter(LayerId::new(Order::Middle, Id::new("topbar_edge")))
            .line_segment(
                [r.left_bottom(), r.right_bottom()],
                Stroke::new(1_f32, p.edge),
            );
    }
    fn rail(&mut self, ctx: &Context) {
        let p = palette();
        let vw = ctx.available_rect().width();
        let rail_w = if vw < 1080. { 192. } else { 212. };
        let panel = SidePanel::left("rail")
            .exact_width(rail_w)
            .resizable(false)
            .frame(
                Frame::new()
                    .fill(p.rail)
                    .inner_margin(Margin::symmetric(12, 16)),
            )
            .show(ctx, |ui| {
                ui.spacing_mut().item_spacing.y = 5.;
                // 顶区：黑金盾标 + 夜盾 + 解锁状态点 + 主题切换按钮
                ui.horizontal(|ui| {
                    ui.spacing_mut().item_spacing.x = 9.;
                    shield(ui, 32.);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.;
                        ui.label(RichText::new("夜盾").size(16.5).strong().color(p.ink));
                        ui.horizontal(|ui| {
                            ui.spacing_mut().item_spacing.x = 5.;
                            let (dot, _) = ui.allocate_exact_size(vec2(7., 7.), Sense::hover());
                            ui.painter().circle_filled(dot.center(), 3.2, p.ok);
                            ui.label(RichText::new("已解锁").size(12.5).color(p.ok));
                        });
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if theme_toggle(ui, p) {
                            self.toggle_theme(ctx);
                        }
                    });
                });
                ui.add_space(10.);
                ui.painter().line_segment(
                    [
                        pos2(ui.min_rect().left(), ui.cursor().top()),
                        pos2(ui.min_rect().right(), ui.cursor().top()),
                    ],
                    Stroke::new(1_f32, p.edge.gamma_multiply(0.8)),
                );
                ui.add_space(12.);

                // 中区：分组导航（核心 / 安全工具）
                for (gi, (group_name, items)) in NAV_GROUPS.iter().enumerate() {
                    if gi > 0 {
                        ui.add_space(12.);
                    }
                    ui.label(
                        RichText::new(format!("  {group_name}"))
                            .size(12.5)
                            .strong()
                            .color(p.dim),
                    );
                    ui.add_space(4.);
                    for &(page, text, icon_kind) in *items {
                        let on = self.view.page == page;
                        let (r, res) =
                            ui.allocate_exact_size(vec2(ui.available_width(), 40.), Sense::click());
                        let paint = ui.painter();
                        let engaged = res.hovered() || res.has_focus();
                        let tone = if on {
                            p.mint
                        } else if engaged {
                            p.ink
                        } else {
                            p.dim
                        };
                        if on {
                            paint.rect_filled(r, R_SM, p.active);
                            paint.rect_filled(
                                Rect::from_min_size(r.min + vec2(0., 8.), vec2(3., 24.)),
                                1.5,
                                p.mint,
                            );
                        } else if engaged {
                            paint.rect_filled(r, R_SM, p.elevated);
                        }
                        let icon_rect =
                            Rect::from_center_size(r.left_center() + vec2(22., 0.), Vec2::splat(18.));
                        nav_icon(paint, icon_rect, icon_kind, tone, on);
                        paint.text(
                            r.left_center() + vec2(41., 0.),
                            Align2::LEFT_CENTER,
                            text,
                            FontId::proportional(14.5),
                            if on { p.mint } else { p.ink },
                        );
                        if res.on_hover_cursor(CursorIcon::PointingHand).clicked() {
                            self.view.page = page;
                            self.view.reveal = None;
                            self.clear_notice();
                            match page {
                                Page::Tools => {
                                    self.scan_usb();
                                    self.refresh_dongle();
                                    self.refresh_morning_probe(true);
                                }
                                Page::Privacy => {
                                    self.refresh_dongle();
                                }
                                Page::Audit => {
                                    self.refresh_morning_probe(true);
                                }
                                _ => (),
                            }
                        }
                    }
                }

                // 底区固定：安全状态胶囊 + 锁库 / 安全拔盘
                ui.with_layout(Layout::bottom_up(Align::Min), |ui| {
                    let gap = 6.;
                    let half = ((ui.available_width() - gap) * 0.5).max(58.);
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = gap;
                        if icon_button(
                            ui,
                            UiIcon::Lock,
                            "锁库",
                            vec2(half, 34.),
                            "一键锁库（Ctrl + L）",
                        ) {
                            self.lock(false, "已锁库。");
                        }
                        if icon_button(
                            ui,
                            UiIcon::Eject,
                            "安全拔盘",
                            vec2(half, 34.),
                            "锁库、联动锁定伴侣、清理剪贴板并释放钥匙，便于安全拔盘",
                        ) {
                            self.lock(true, "已锁库，正在释放设备占用。");
                        }
                    });
                    ui.add_space(8.);
                    subcard()
                        .inner_margin(Margin::symmetric(10, 9))
                        .corner_radius(R_MD)
                        .show(ui, |ui| {
                            ui.with_layout(Layout::top_down(Align::Min), |ui| {
                                ui.set_width(ui.available_width());
                                ui.spacing_mut().item_spacing.y = 6.;
                                let has = self.key_present();
                                let (key_color, key_text) = if has {
                                    (p.ok, "钥匙在位")
                                } else if self.view.two {
                                    (p.gold, "待插盘")
                                } else {
                                    (p.dim, "仅主密码")
                                };
                                let left = model::remaining(self.last_input.elapsed(), IDLE);
                                ui.horizontal(|ui| {
                                    ui.spacing_mut().item_spacing.x = 6.;
                                    let (dot, _) = ui.allocate_exact_size(vec2(7., 7.), Sense::hover());
                                    ui.painter().circle_filled(dot.center(), 3.2, key_color);
                                    ui.label(RichText::new(key_text).size(12.5).color(key_color));
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if self.pause_idle() {
                                            ui.label(
                                                RichText::new("暂停")
                                                    .size(12.5)
                                                    .monospace()
                                                    .color(p.ok),
                                            );
                                        } else {
                                            ui.label(
                                                RichText::new(format!("{left}s"))
                                                    .size(12.5)
                                                    .monospace()
                                                    .color(if left <= 15 { p.red } else { p.dim }),
                                            );
                                        }
                                    });
                                });
                                ui.horizontal(|ui| {
                                    let guard_text = if self.guarded {
                                        "防截屏 · 开"
                                    } else {
                                        "防截屏 · 关"
                                    };
                                    let guard_color = if self.guarded { p.ok } else { p.gold };
                                    ui.spacing_mut().item_spacing.x = 5.;
                                    ui_icon(
                                        ui,
                                        if self.guarded {
                                            UiIcon::ShieldCheck
                                        } else {
                                            UiIcon::ShieldOff
                                        },
                                        13.,
                                        guard_color,
                                    );
                                    if ui
                                        .add(
                                            Button::new(
                                                RichText::new(guard_text)
                                                    .size(12.5)
                                                    .color(guard_color),
                                            )
                                            .frame(false),
                                        )
                                        .on_hover_text("切换主窗口捕获保护。关闭前需重输主密码复验。")
                                        .on_hover_cursor(CursorIcon::PointingHand)
                                        .clicked()
                                    {
                                        self.toggle_guard();
                                    }
                                    if !self.protected {
                                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                            ui.spacing_mut().item_spacing.x = 4.;
                                            ui.label(RichText::new("受限").size(11.5).color(p.gold))
                                                .on_hover_text("部分系统保护不可用，请仅在可信电脑使用，离开时手动锁库。");
                                            ui_icon(ui, UiIcon::Alert, 12., p.gold);
                                        });
                                    }
                                });
                            });
                        });
                });
            });
        let r = panel.response.rect;
        ctx.layer_painter(LayerId::new(Order::Middle, Id::new("rail_edge")))
            .line_segment(
                [r.right_top(), r.right_bottom()],
                Stroke::new(1_f32, p.edge),
            );
    }
    fn overlays(&mut self, ctx: &Context) {
        let p = palette();
        let has_clip = self.clip.is_some();
        let shadow = ctx.style().visuals.popup_shadow;
        if let Some(c) = &self.clip {
            let t = c.started.elapsed();
            let rem = model::remaining(t, CLIP);
            let mut clear = false;
            Area::new(Id::new("clip_pill"))
                .order(Order::Foreground)
                .anchor(Align2::RIGHT_BOTTOM, vec2(-20., -18.))
                .movable(false)
                .show(ctx, |ui| {
                    Frame::new()
                        .fill(p.card)
                        .stroke(Stroke::new(1_f32, p.gold))
                        .corner_radius(R_MD)
                        .inner_margin(Margin::symmetric(12, 9))
                        .shadow(shadow)
                        .show(ui, |ui| {
                            ui.set_width(228.);
                            ui.spacing_mut().item_spacing.y = 6.;
                            ui.horizontal(|ui| {
                                ui.spacing_mut().item_spacing.x = 5.;
                                ui.label(RichText::new("剪贴板").size(12.5).color(p.dim));
                                ui.label(
                                    RichText::new(format!("{rem}s"))
                                        .size(13.)
                                        .monospace()
                                        .strong()
                                        .color(p.gold),
                                );
                                ui.label(RichText::new("后自动清空").size(12.5).color(p.dim));
                                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                    if ui
                                        .add(
                                            Button::new(
                                                RichText::new("清空").size(12.).color(p.deep),
                                            )
                                            .fill(p.gold)
                                            .stroke(Stroke::NONE)
                                            .corner_radius(R_SM),
                                        )
                                        .clicked()
                                    {
                                        clear = true;
                                    }
                                });
                            });
                            bar(ui, 1. - t.as_secs_f32() / CLIP as f32, p.gold);
                        });
                });
            if clear {
                self.clear_clip();
            }
        }
        if let Some((ok, msg)) = self.notice.clone() {
            let accent = if ok { p.ok } else { p.gold };
            let offset_y = if has_clip { -86. } else { -18. };
            let mut close = false;
            let resp = Area::new(Id::new("toast_notice"))
                .order(Order::Foreground)
                .anchor(Align2::RIGHT_BOTTOM, vec2(-20., offset_y))
                .movable(false)
                .show(ctx, |ui| {
                    let frame = Frame::new()
                        .fill(p.card)
                        .stroke(Stroke::new(1_f32, p.edge))
                        .corner_radius(R_MD)
                        .inner_margin(Margin {
                            left: 14,
                            right: 10,
                            top: 10,
                            bottom: 10,
                        })
                        .shadow(shadow)
                        .show(ui, |ui| {
                            ui.set_width(280.);
                            ui.horizontal(|ui| {
                                ui.set_width(ui.available_width());
                                ui.scope(|ui| {
                                    ui.set_max_width(250.);
                                    ui.label(RichText::new(msg.as_str()).size(13.5).color(p.ink));
                                });
                                ui.with_layout(Layout::right_to_left(Align::Min), |ui| {
                                    if ui
                                        .add(
                                            Button::new(RichText::new("×").size(15.).color(p.dim))
                                                .frame(false),
                                        )
                                        .on_hover_text("关闭提示")
                                        .on_hover_cursor(CursorIcon::PointingHand)
                                        .clicked()
                                    {
                                        close = true;
                                    }
                                });
                            });
                        });
                    let rect = frame.response.rect;
                    ui.painter().rect_filled(
                        Rect::from_min_size(
                            rect.min + vec2(1., 7.),
                            vec2(3., (rect.height() - 14.).max(10.)),
                        ),
                        1.5,
                        accent,
                    );
                });
            let hovered = ctx.input(|i| {
                i.pointer
                    .hover_pos()
                    .is_some_and(|pos| resp.response.rect.contains(pos))
            });
            if close {
                self.clear_notice();
            } else if ok {
                if hovered {
                    self.notice_at = Some(Instant::now());
                } else if self
                    .notice_at
                    .is_some_and(|t| t.elapsed() >= Duration::from_secs(4))
                {
                    self.clear_notice();
                }
            }
        }
    }
    fn busy(&mut self, ui: &mut Ui) {
        let p = palette();
        let Some(job) = &self.job else { return };
        ui.add_space(70.);
        ui.vertical_centered(|ui| {
            ui.spinner();
            strong(
                ui,
                if job.discard {
                    "已锁库，正在等待后台任务释放文件"
                } else {
                    job.label
                },
            );
            let meter = *job.pipe.meter.lock().unwrap_or_else(|e| e.into_inner());
            if !meter.label.is_empty() {
                caption(
                    ui,
                    format!("{}   {:.0}%", meter.label, 100. * meter.progress),
                );
                bar(ui, meter.progress, p.mint);
            } else {
                caption(ui, "处理中，请勿拔出设备。任务期间最长暂停空闲锁库 10 分钟（等待确认时照常计时）。");
            }
            if job.cancellable && !job.discard && job.pipe.live() && ui.button("取消任务").clicked()
            {
                job.cancel();
            }
        });
        let pending = if job.discard {
            None
        } else {
            let guard = job.pipe.consent.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .as_ref()
                .map(|(names, tx)| (names.clone(), tx.clone()))
        };
        if let Some((names, reply)) = pending {
            let mut done = false;
            let answer = Modal::new(Id::new("migration")).show(ui.ctx(), |ui| {
                ui.set_width(470.);
                strong(
                    ui,
                    if job.label == "导入密码器 CSV" {
                        "确认导入 CSV"
                    } else {
                        "确认迁移"
                    },
                );
                ui.label(format!(
                    "目标分组「{}」  ·  共 {} 项",
                    self.view.group.as_str(),
                    names.len()
                ));
                ScrollArea::vertical().max_height(240.).show(ui, |ui| {
                    for n in &names {
                        ui.label(n.as_str());
                    }
                });
                caption(
                    ui,
                    if job.label == "导入密码器 CSV" {
                        "仅预览条目标题。确认后会保存为新版本，导入不会自动删除明文 CSV 文件，完成后请立即安全删除。"
                    } else {
                        "仅预览变量名。确认后会保存为新版本，在源文件旁新建 .vault-map.toml 和 .env.example，原文件保留。"
                    },
                );
                ui.horizontal(|ui| {
                    if primary(ui, "确认导入") {
                        let _ = reply.send(true);
                        done = true;
                    }
                    if ui.button("取消").clicked() {
                        done = true;
                    }
                });
            });
            if done || answer.should_close() {
                *job.pipe.consent.lock().unwrap_or_else(|e| e.into_inner()) = None;
            }
        }
    }
    fn draw(&mut self, ctx: &Context) {
        let p = palette();
        if self.close != CloseState::Open {
            CentralPanel::default()
                .frame(Frame::new().fill(p.bg))
                .show(ctx, |ui| {
                    ui.centered_and_justified(|ui| {
                        ui.label(RichText::new("正在锁库并退出…").color(p.mint).size(17.));
                    });
                });
            return;
        }
        let home_shell = self.view.step == Step::Home
            && self.job.is_none()
            && self.view.draft.is_none()
            && !self.released
            && !self.blocked;
        if home_shell {
            self.rail(ctx);
        } else {
            self.topbar(ctx);
        }
        let margin = if home_shell && self.view.page == Page::Book {
            Margin::symmetric(16, 14)
        } else {
            Margin::symmetric(23, 19)
        };
        CentralPanel::default()
            .frame(Frame::new().fill(p.bg).inner_margin(margin))
            .show(ctx, |ui| {
                if self.job.is_some() {
                    self.busy(ui);
                    return;
                }
                if self.released || self.blocked {
                    ui.add_space(70.);
                    ui.vertical_centered(|ui| {
                        shield(ui, 58.);
                        if self.blocked {
                            strong(ui, "主库无法读取");
                            caption(ui, "为保护原库，已停止新建。请检查文件与备份。");
                        } else {
                            if self.lock_rx.is_some() || self.stop_proxy_rx.is_some() {
                                strong(ui, "正在释放设备占用…");
                                ui.spinner();
                                return;
                            }
                            strong(ui, "已锁库");
                            caption(ui, "请核对托盘伴侣状态，再通过 Windows 安全弹出设备。若程序也在 U 盘上，请先退出夜盾。");
                        }
                        if primary(ui, "重新检测") {
                            self.clear_notice();
                            self.reset();
                        }
                        if ui.button("退出夜盾").clicked() {
                            ctx.send_viewport_cmd(ViewportCommand::Close);
                        }
                    });
                    return;
                }
                if self.view.step != Step::Home {
                    ScrollArea::vertical()
                        .id_salt(("wizard", self.view.step as usize))
                        .show(ui, |ui| self.wizard(ui));
                    return;
                }
                let Some(s) = self.session.take() else { return };
                if self.view.draft.is_some() {
                    self.editor(ui, &s);
                } else {
                    match self.view.page {
                        Page::Book => self.book(ui, &s),
                        Page::Audit => self.audit(ui, &s),
                        page => {
                            ScrollArea::vertical()
                                .id_salt(("page", page as usize))
                                .auto_shrink([false, true])
                                .show(ui, |ui| {
                                    let max_w = 1040_f32;
                                    let pad = ((ui.available_width() - max_w) * 0.5).max(0.);
                                    let target_w = ui.available_width().min(max_w);
                                    ui.horizontal_top(|ui| {
                                        if pad > 0. {
                                            ui.add_space(pad);
                                        }
                                        ui.allocate_ui_with_layout(
                                            vec2(target_w, 0.),
                                            Layout::top_down(Align::Min),
                                            |ui| match page {
                                                Page::Files => self.files(ui, &s),
                                                Page::Privacy => self.privacy(ui, &s),
                                                _ => self.tools(ui, &s),
                                            },
                                        );
                                    });
                                });
                        }
                    }
                }
                self.session = Some(s);
            });
        self.overlays(ctx);
        self.dialogs(ctx);
    }
}
impl eframe::App for App {
    fn raw_input_hook(&mut self, _: &Context, input: &mut RawInput) {
        if self.test {
            input.events.clear();
            input.dropped_files.clear();
            return;
        }
        if self.view.reveal.is_some() || self.view.draft.is_some() {
            input.events.retain(|e| !matches!(e, Event::Cut));
        }
    }
    fn update(&mut self, ctx: &Context, _: &mut eframe::Frame) {
        if !self.theme_synced {
            apply_theme(ctx, self.meta.light_theme);
            if !self.test {
                native::set_titlebar_theme(self.hwnd, self.meta.light_theme);
            }
            self.theme_synced = true;
        }
        self.tick(ctx);
        self.draw(ctx);
        ctx.output_mut(|o| o.commands.clear());
        ctx.input_mut(|i| {
            for e in i.events.iter_mut().chain(i.raw.events.iter_mut()) {
                if let Event::Paste(s) | Event::Text(s) = e {
                    s.zeroize();
                }
            }
        });
        if self.test {
            self.frames += 1;
            if self.frames == 2 {
                let glyphs = ctx
                    .fonts_mut(|f| f.has_glyphs(&FontId::proportional(16.), "夜盾密钥库中文解锁"));
                if !glyphs {
                    std::process::exit(4)
                }
            }
            ctx.request_repaint();
        } else {
            let selected_has_totp = self
                .session
                .as_ref()
                .zip(self.view.selected)
                .is_some_and(|(s, id)| s.cache.has_totp(id));
            let ok_toast = self.notice.as_ref().is_some_and(|(ok, _)| *ok);
            let ms = if self.close != CloseState::Open {
                40
            } else if self.job.is_some()
                || self.morning_rx.is_some()
                || self.dongle_rx.is_some()
                || self.usb_rx.is_some()
                || self.lock_rx.is_some()
                || self.stop_proxy_rx.is_some()
                || self.clip.is_some()
                || self.view.reveal.is_some()
            {
                100
            } else if self.live_proxy.is_some()
                && self.view.page == Page::Privacy
                && self.view.privacy == 3
            {
                160
            } else if ok_toast || (self.view.page == Page::Book && selected_has_totp) {
                250
            } else {
                1000
            };
            ctx.request_repaint_after(Duration::from_millis(ms));
        }
    }
}

#[cfg(test)]
pub(crate) fn lock_regression(session: Box<Session>) {
    let mut app = App::new(std::ptr::null_mut(), false, false, true);
    let probe = std::sync::Arc::downgrade(&session.auth);
    app.session = Some(session);
    app.view.draft = Some(Draft::load(None));
    app.view.master = usbvault_core::credentials::generate(false, 24).unwrap();
    app.view.paste = field("合成输入");
    app.view.reveal = Some(Instant::now());
    app.task(Job::start("合成任务", true, |pipe| {
        while pipe.live() {
            std::thread::yield_now();
        }
        Ok(Outcome::Done("过期任务".into()))
    }));
    app.lock(true, "已释放");
    assert!(app.released && app.view.master.is_empty() && app.view.draft.is_none());
    assert!(app.view.paste.is_empty() && app.view.reveal.is_none());
    assert!(probe.upgrade().is_none() && app.session.is_none());
    let start = Instant::now();
    while app.job.is_some() {
        app.poll();
        assert!(start.elapsed() < Duration::from_secs(5));
        std::thread::yield_now();
    }
    assert!(app.notice.is_some_and(|(_, msg)| msg == "已释放"));
}

#[cfg(test)]
mod close_tests {
    use super::*;

    fn app() -> App {
        App::new(std::ptr::null_mut(), false, false, true)
    }

    #[test]
    fn viewport_close_echo_sends_exactly_one_terminal_command() {
        let mut app = app();
        let ctx = Context::default();
        let (tx, rx) = std::sync::mpsc::channel();
        app.lock_rx = Some(rx);
        let mut frame = || {
            let mut input = RawInput::default();
            input
                .viewports
                .get_mut(&ViewportId::ROOT)
                .unwrap()
                .events
                .push(ViewportEvent::Close);
            let output = ctx.run(input, |ctx| app.tick(ctx));
            let commands = &output.viewport_output[&ViewportId::ROOT].commands;
            let cancelled = commands
                .iter()
                .filter(|c| matches!(c, ViewportCommand::CancelClose))
                .count();
            let closed = commands
                .iter()
                .filter(|c| matches!(c, ViewportCommand::Close))
                .count();
            (cancelled, closed)
        };
        assert_eq!(frame(), (1, 0));
        assert_eq!(frame(), (1, 0));
        tx.send(None).unwrap();
        assert_eq!(frame(), (0, 1));
        assert_eq!(frame(), (0, 0));
    }

    #[test]
    fn repeated_request_during_and_after_dongle_cleanup() {
        let mut app = app();
        let (tx, rx) = std::sync::mpsc::channel();
        app.lock_rx = Some(rx);
        assert!(matches!(
            app.close_command(true),
            Some(ViewportCommand::CancelClose)
        ));
        let start = app.close;
        assert!(matches!(start, CloseState::Draining(_)) && app.released);
        assert!(app.close_command(false).is_none());
        assert!(matches!(
            app.close_command(true),
            Some(ViewportCommand::CancelClose)
        ));
        assert_eq!(app.close, start);
        tx.send(None).unwrap();
        app.poll_cleanup();
        assert!(matches!(
            app.close_command(true),
            Some(ViewportCommand::Close)
        ));
        assert!(app.close_command(true).is_none());
        assert!(app.close_command(false).is_none());
        assert_eq!(app.close, CloseState::Sent);
    }

    #[test]
    fn repeated_request_cannot_discard_a_draft() {
        let mut app = app();
        app.view.draft = Some(Draft::load(None));
        for _ in 0..3 {
            assert!(matches!(
                app.close_command(true),
                Some(ViewportCommand::CancelClose)
            ));
            assert!(matches!(app.view.confirm, Some(Confirm::DiscardClose)));
            assert!(app.view.draft.is_some() && !app.released);
        }
        app.begin_close(); // Explicit confirmation in the modal.
        assert!(app.view.draft.is_none());
        assert!(matches!(
            app.close_command(false),
            Some(ViewportCommand::Close)
        ));
        assert!(app.close_command(true).is_none());
    }

    #[test]
    fn closing_does_not_join_a_stalled_worker_after_deadline() {
        let mut app = app();
        let (release, hold) = std::sync::mpsc::channel::<()>();
        let (done, wait) = std::sync::mpsc::channel();
        app.task(Job::start("等待合成任务", true, move |pipe| {
            let _ = hold.recv_timeout(Duration::from_secs(3));
            let _ = done.send(!pipe.live());
            Err(jobs::CANCEL)
        }));
        app.begin_close();
        app.close = CloseState::Draining(Instant::now() - App::CLOSE_TIMEOUT);
        assert!(matches!(
            app.close_command(false),
            Some(ViewportCommand::Close)
        ));
        drop(app);
        release.send(()).unwrap();
        assert!(wait.recv_timeout(Duration::from_secs(2)).unwrap());
    }

    #[test]
    fn cleanup_disconnect_and_deadline_both_allow_exit() {
        for disconnect in [true, false] {
            let mut app = app();
            let (tx, rx) = std::sync::mpsc::channel();
            app.stop_proxy_rx = Some(rx);
            app.begin_close();
            assert!(app.close_command(false).is_none());
            if disconnect {
                drop(tx);
                app.poll_cleanup();
            } else {
                app.close = CloseState::Draining(Instant::now() - App::CLOSE_TIMEOUT);
            }
            assert!(matches!(
                app.close_command(false),
                Some(ViewportCommand::Close)
            ));
            assert!(app.close_command(true).is_none());
        }
    }
}

#[cfg(test)]
#[test]
fn dropped_directory_is_not_an_archive_even_with_an_archive_suffix() {
    use std::fs;
    let mut app = App::new(std::ptr::null_mut(), false, false, true);
    app.view.step = Step::Home;
    let base = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("target")
        .join(format!("drop-{:016x}.uvenc", getrandom::u64().unwrap()));
    fs::create_dir(&base).unwrap();
    let file = base.join("sample.UVENC");
    fs::write(&file, []).unwrap();
    let mut trailing = base.clone().into_os_string();
    trailing.push(r"\");
    app.dropped(trailing.into());
    assert!(app.view.page == Page::Files && app.view.mode == Mode::Encrypt);
    assert!(
        app.view
            .source
            .as_ref()
            .is_some_and(|(path, dir)| *dir && path.as_os_str() == base.as_os_str())
    );
    app.dropped(file.clone());
    assert!(app.view.mode == Mode::Verify);
    assert!(app.notice.as_ref().is_some_and(|(ok, _)| *ok));
    app.dropped(base.clone());
    assert!(app.notice.as_ref().is_some_and(|(ok, _)| !ok));
    assert!(
        app.view
            .source
            .as_ref()
            .is_some_and(|(path, dir)| !*dir && path == &file)
    );
    fs::remove_file(file).unwrap();
    fs::remove_dir(base).unwrap();
}

#[cfg(test)]
#[test]
fn unlock_layout_fits_small_and_default_windows() {
    let ctx = Context::default();
    assert!(crate::style::install(&ctx));
    let mut app = App::new(std::ptr::null_mut(), false, false, true);
    app.view.step = Step::Unlock;
    for (size, light) in [(vec2(960., 640.), false), (vec2(1190., 780.), true)] {
        apply_theme(&ctx, light);
        let screen = Rect::from_min_size(Pos2::ZERO, size);
        let mut render = || {
            ctx.run(
                RawInput {
                    screen_rect: Some(screen),
                    ..Default::default()
                },
                |ctx| app.draw(ctx),
            )
        };
        let _ = render();
        let output = render();
        let mut labels = 0;
        for clipped in output.shapes {
            if let Shape::Text(text) = clipped.shape
                && text.galley.text() == "解锁密钥库"
            {
                let bounds = Rect::from_min_size(text.pos, text.galley.size());
                assert!(
                    screen.contains_rect(bounds) && clipped.clip_rect.contains_rect(bounds),
                    "clipped unlock label {bounds:?}"
                );
                labels += 1;
            }
        }
        assert_eq!(labels, 2);
    }
    apply_theme(&ctx, false);
}
