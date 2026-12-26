use super::*;
use crate::picker::{local, local_directory, normalize_local_path};
use std::collections::BTreeSet;

fn format_date(ts: u64) -> String {
    if ts == 0 {
        return "尚未记录".to_owned();
    }
    let days = (ts / 86400) as i64;
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}")
}
fn format_bytes(b: u64) -> String {
    if b < 1024 {
        format!("{b} B")
    } else if b < 1024 * 1024 {
        format!("{:.1} KiB", b as f64 / 1024.0)
    } else if b < 1024 * 1024 * 1024 {
        format!("{:.1} MiB", b as f64 / (1024.0 * 1024.0))
    } else {
        format!("{:.2} GiB", b as f64 / (1024.0 * 1024.0 * 1024.0))
    }
}
fn toml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\r' | '\n' => (),
            _ => out.push(ch),
        }
    }
    out
}
struct ApiPreset {
    name: &'static str,
    route_id: &'static str,
    host: &'static str,
    paths: &'static str,
    header: &'static str,
    prefix: &'static str,
    pass_headers: &'static str,
    allow_stream: bool,
}

const API_PRESETS: [ApiPreset; 6] = [
    ApiPreset {
        name: "OpenAI",
        route_id: "openai-chat",
        host: "api.openai.com",
        paths: "/v1/chat/completions, /v1/responses",
        header: "Authorization",
        prefix: "Bearer ",
        pass_headers: "Accept",
        allow_stream: true,
    },
    ApiPreset {
        name: "Anthropic",
        route_id: "anthropic-msg",
        host: "api.anthropic.com",
        paths: "/v1/messages",
        header: "x-api-key",
        prefix: "",
        pass_headers: "Accept, anthropic-version",
        allow_stream: true,
    },
    ApiPreset {
        name: "DeepSeek",
        route_id: "deepseek-chat",
        host: "api.deepseek.com",
        paths: "/v1/chat/completions",
        header: "Authorization",
        prefix: "Bearer ",
        pass_headers: "Accept",
        allow_stream: true,
    },
    ApiPreset {
        name: "OpenRouter",
        route_id: "openrouter-chat",
        host: "openrouter.ai",
        paths: "/api/v1/chat/completions",
        header: "Authorization",
        prefix: "Bearer ",
        pass_headers: "Accept, HTTP-Referer, X-Title",
        allow_stream: true,
    },
    ApiPreset {
        name: "Gemini 兼容",
        route_id: "gemini-openai",
        host: "generativelanguage.googleapis.com",
        paths: "/v1beta/openai/chat/completions",
        header: "Authorization",
        prefix: "Bearer ",
        pass_headers: "Accept",
        allow_stream: true,
    },
    ApiPreset {
        name: "通用中转站多路径",
        route_id: "relay-multi",
        host: "api.example.com",
        paths: "/v1/chat/completions, /v1/responses, /v1/messages, /v1/models",
        header: "Authorization",
        prefix: "Bearer ",
        pass_headers: "Accept",
        allow_stream: true,
    },
];

fn extract_url_host(url: &str) -> Option<String> {
    let s = url.trim();
    if s.is_empty() {
        return None;
    }
    let after = s
        .strip_prefix("https://")
        .or_else(|| s.strip_prefix("http://"))
        .unwrap_or(s);
    let authority = after.split(['/', '?', '#']).next()?;
    let host = authority.split('@').next_back()?;
    let host = host.split(':').next()?.trim();
    if host.is_empty() || !host.contains('.') || host.contains(char::is_whitespace) {
        return None;
    }
    Some(host.to_ascii_lowercase())
}

fn sanitize_route_id(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_') {
            out.push(ch.to_ascii_lowercase());
        } else if matches!(ch, '.' | ' ' | '/') && !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
        if out.len() >= 48 {
            break;
        }
    }
    out.trim_matches('-').to_owned()
}

fn suggest_route_from_meta(url: &str, title: &str) -> Option<(String, String)> {
    let lower = format!("{url} {title}").to_ascii_lowercase();
    if lower.contains("anthropic") || lower.contains("claude") {
        return Some(("api.anthropic.com".to_owned(), "anthropic-msg".to_owned()));
    }
    if lower.contains("deepseek") {
        return Some(("api.deepseek.com".to_owned(), "deepseek-chat".to_owned()));
    }
    if lower.contains("openrouter") {
        return Some(("openrouter.ai".to_owned(), "openrouter-chat".to_owned()));
    }
    if lower.contains("gemini") || lower.contains("generativelanguage") {
        return Some((
            "generativelanguage.googleapis.com".to_owned(),
            "gemini-openai".to_owned(),
        ));
    }
    if lower.contains("openai") {
        return Some(("api.openai.com".to_owned(), "openai-chat".to_owned()));
    }
    if let Some(host) = extract_url_host(url) {
        let short = host
            .strip_prefix("api.")
            .unwrap_or(&host)
            .split('.')
            .next()
            .unwrap_or("api");
        let rid = sanitize_route_id(&format!("{short}-api"));
        if !rid.is_empty() {
            return Some((host, rid));
        }
    }
    None
}

fn format_route_toml(r: &ProxyRouteDraft) -> Res<String> {
    let route_id = r.id.trim();
    let host = r.host.trim();
    let header = r.header.trim();
    let reference = r.entry_ref.trim();
    if route_id.is_empty() {
        return Err("请填写路由名称（route_id）。");
    }
    if host.is_empty() || host.contains(['/', '\\', ' ', ':']) {
        return Err("请填写纯域名（不含 https:// 或路径）。");
    }
    if header.is_empty() || header.contains([' ', ':', '\r', '\n']) {
        return Err("请填写有效的认证请求头名称。");
    }
    let paths: Vec<String> = r
        .paths
        .split([',', '，'])
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| {
            if s.starts_with('/') {
                s.to_owned()
            } else {
                format!("/{s}")
            }
        })
        .collect();
    if paths.is_empty() {
        return Err("请至少填写一个接口路径（如 /v1/chat/completions）。");
    }
    let valid_ref = reference
        .strip_prefix("uvref://")
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(g, t)| {
            !t.is_empty()
                && ![g, t]
                    .iter()
                    .any(|s| s.contains(['/', '\\', '?', '#']) || s.chars().any(char::is_control))
        });
    if !valid_ref {
        return Err("条目引用格式须为 uvref://分组/标题（可直接从下拉菜单选择）。");
    }
    let paths_toml = paths
        .iter()
        .map(|path| format!("\"{}\"", toml_escape(path)))
        .collect::<Vec<_>>()
        .join(", ");
    let mut seen_headers = BTreeSet::new();
    let mut headers: Vec<String> = r
        .pass_headers
        .split([',', '，'])
        .map(str::trim)
        .filter(|h| !h.is_empty())
        .filter(|h| {
            let lower = h.to_ascii_lowercase();
            !lower.eq_ignore_ascii_case(header)
                && !matches!(lower.as_str(), "authorization" | "cookie" | "set-cookie")
                && seen_headers.insert(lower)
        })
        .take(16)
        .map(|h| format!("\"{}\"", toml_escape(h)))
        .collect();
    if headers.is_empty() {
        headers.push("\"Accept\"".to_owned());
        if r.preset == 1 || header.eq_ignore_ascii_case("x-api-key") {
            headers.push("\"anthropic-version\"".to_owned());
        }
    }
    let pass_headers = format!("[{}]", headers.join(", "));
    Ok(format!(
        "[[routes]]\nroute_id = \"{id}\"\nscheme = \"https\"\nhost = \"{host}\"\nport = 443\npaths = [{paths_toml}]\nheader = \"{header}\"\nprefix = \"{prefix}\"\nreference = \"{reference}\"\nallow_stream = {allow_stream}\npass_headers = {pass_headers}\nmax_requests = 200\nrate_per_min = 60\nmax_tx_bytes = 67108864\nmax_rx_bytes = 67108864\nstream_idle_seconds = 180\n",
        id = toml_escape(route_id),
        host = toml_escape(host),
        header = toml_escape(header),
        prefix = toml_escape(&r.prefix),
        reference = toml_escape(reference),
        allow_stream = r.allow_stream,
    ))
}
fn build_multi_proxy_toml(routes: &[ProxyRouteDraft]) -> Res<String> {
    if routes.is_empty() {
        return Err("请先填写路由信息或加入多路由列表。");
    }
    let mut ids = BTreeSet::new();
    let mut out = String::from("idle_seconds = 300\nlifetime_seconds = 3600\nmax_streams = 4\n");
    for r in routes {
        let id = r.id.trim().to_owned();
        if !ids.insert(id) {
            return Err("多路由列表中存在重复的路由名称（route_id），请调整或移除重复项。");
        }
        out.push('\n');
        out.push_str(&format_route_toml(r)?);
    }
    Ok(out)
}
fn build_proxy_command(key_path: Option<&Path>, exe: &str, args: &str) -> String {
    let proxy = native::home().join(native::PROXY);
    let mut cmd = format!(
        "\"{}\" run --vault \"{}\"",
        proxy.to_string_lossy(),
        r"data\main.vault"
    );
    if let Some(kp) = key_path {
        cmd.push_str(&format!(" --keyfile \"{}\"", kp.to_string_lossy()));
    }
    cmd.push_str(" --routes \"proxy-routes.toml\" -- ");
    let exe = exe.trim();
    if exe.is_empty() {
        cmd.push_str(r#""<子进程绝对路径.exe>""#);
    } else {
        cmd.push_str(&format!("\"{exe}\""));
    }
    let args = args.trim();
    if !args.is_empty() {
        cmd.push(' ');
        cmd.push_str(args);
    }
    cmd
}
fn short_id(id: &str) -> String {
    id.chars().take(8).collect()
}
fn location(ui: &mut Ui, path: Option<&Path>, hint: &str) {
    let p = palette();
    ui.colored_label(
        if path.is_some() { p.ink } else { p.dim },
        path.map_or_else(|| hint.to_owned(), |v| v.to_string_lossy().into_owned()),
    );
}
fn file_chip(ui: &mut Ui, path: &Path, directory: bool) -> bool {
    let p = palette();
    let full = path.to_string_lossy().into_owned();
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| full.clone());
    let mut clear = false;
    Frame::new()
        .fill(p.elevated)
        .stroke(Stroke::new(1.0_f32, p.mint.gamma_multiply(0.55)))
        .corner_radius(16)
        .inner_margin(Margin::symmetric(12, 6))
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 8.;
                let (dot_r, _) = ui.allocate_exact_size(vec2(7., 7.), Sense::hover());
                ui.painter().circle_filled(dot_r.center(), 3.2, p.ok);
                ui.label(
                    RichText::new(if directory { "文件夹" } else { "文件" })
                        .size(12.)
                        .color(p.mint),
                );
                ui.add_sized(
                    vec2((ui.available_width() - 66.).clamp(60., 360.), 24.),
                    Label::new(RichText::new(name).size(13.5).color(p.ink).strong()).truncate(),
                )
                .on_hover_text(full);
                clear = ui
                    .add(
                        Button::new(RichText::new("清除").size(12.5).color(p.dim))
                            .fill(p.card)
                            .stroke(Stroke::new(1.0_f32, p.edge))
                            .corner_radius(10)
                            .min_size(vec2(44., 22.)),
                    )
                    .clicked();
            });
        });
    clear
}
fn step_rail(ui: &mut Ui, current: usize, steps: &[&str]) {
    let p = palette();
    if steps.is_empty() {
        return;
    }
    let width = ui.available_width().max(120.);
    let (rect, _) = ui.allocate_exact_size(vec2(width, 44.), Sense::hover());
    let paint = ui.painter();
    let count = steps.len();
    let pad = (width * 0.14).clamp(36., 96.);
    let span = (width - pad * 2.).max(1.);
    let node_y = rect.top() + 12.;
    let xs: Vec<f32> = (0..count)
        .map(|i| {
            if count == 1 {
                rect.center().x
            } else {
                rect.left() + pad + span * (i as f32 / (count - 1) as f32)
            }
        })
        .collect();
    for i in 0..count - 1 {
        let color = if i < current {
            p.mint.gamma_multiply(0.7)
        } else {
            p.edge
        };
        paint.line_segment(
            [pos2(xs[i] + 9., node_y), pos2(xs[i + 1] - 9., node_y)],
            Stroke::new(2.0_f32, color),
        );
    }
    for (i, label) in steps.iter().enumerate() {
        let c = pos2(xs[i], node_y);
        let done = i < current;
        let active = i == current;
        if active {
            paint.circle_filled(c, 10.5, p.mint.gamma_multiply(0.18));
        }
        let fill = if done || active { p.mint } else { p.rail };
        let stroke_col = if done || active { p.mint } else { p.edge };
        paint.circle(c, 6.5, fill, Stroke::new(1.5_f32, stroke_col));
        if done {
            paint.circle_filled(c, 2.5, p.deep);
        }
        let text_col = if done || active { p.ink } else { p.dim };
        paint.text(
            pos2(c.x, node_y + 20.),
            Align2::CENTER_CENTER,
            *label,
            FontId::proportional(12.5),
            text_col,
        );
    }
}
fn backup_timeline(ui: &mut Ui, backups: Option<&[Option<u64>]>) {
    let p = palette();
    let width = ui.available_width().max(220.);
    let (rect, _) = ui.allocate_exact_size(vec2(width, 64.), Sense::hover());
    let paint = ui.painter();
    let pad = (width * 0.08).clamp(28., 56.);
    let span = (width - pad * 2.).max(1.);
    let cy = rect.top() + 18.;
    let nodes: Vec<(f32, Color32, String, &'static str)> = (0..5)
        .map(|i| {
            let x = rect.left() + pad + span * (i as f32 / 4.0);
            match backups.and_then(|v| v.get(i)) {
                Some(Some(n)) => (x, p.mint, format!("第 {n} 版"), "已认证"),
                Some(None) => (x, p.red, "异常".to_owned(), "无法认证"),
                None if backups.is_some() => (x, p.dim, "空位".to_owned(), "未写入"),
                None => (x, p.dim, format!("槽位 {}", i + 1), "待核验"),
            }
        })
        .collect();
    for i in 0..4 {
        let (_, c1, _, s1) = &nodes[i];
        let (x2, c2, _, s2) = &nodes[i + 1];
        let x1 = nodes[i].0;
        let line_color = if *s1 == "异常" || *s2 == "异常" {
            p.red.gamma_multiply(0.55)
        } else if *s1 == "已认证" && *s2 == "已认证" {
            p.mint.gamma_multiply(0.65)
        } else {
            let _ = (c1, c2);
            p.edge
        };
        paint.line_segment(
            [pos2(x1 + 10., cy), pos2(*x2 - 10., cy)],
            Stroke::new(2.2_f32, line_color),
        );
    }
    for (x, color, label, sub) in &nodes {
        let c = pos2(*x, cy);
        let filled = *sub == "已认证" || *sub == "异常";
        if filled {
            paint.circle_filled(c, 12.0, color.gamma_multiply(0.18));
        }
        paint.circle(
            c,
            7.5,
            if filled { *color } else { p.rail },
            Stroke::new(1.8_f32, if filled { *color } else { p.edge }),
        );
        paint.text(
            pos2(c.x, cy + 22.),
            Align2::CENTER_CENTER,
            label,
            FontId::proportional(13.0),
            if filled { p.ink } else { p.dim },
        );
        paint.text(
            pos2(c.x, cy + 38.),
            Align2::CENTER_CENTER,
            *sub,
            FontId::proportional(11.5),
            *color,
        );
    }
}
fn modal_header(ui: &mut Ui, accent: Color32, tier: &str, heading: &str) {
    let w = ui.available_width();
    let (bar_rect, _) = ui.allocate_exact_size(vec2(w, 3.0), Sense::hover());
    ui.painter().rect_filled(bar_rect, 2.0, accent);
    ui.add_space(10.);
    badge(ui, accent, tier);
    ui.add_space(2.);
    strong(ui, heading);
}

impl App {
    fn choose(&mut self, ui: &mut Ui, kind: Pick, name: &str) {
        if ui.button(name).clicked() {
            self.view.picker = Some(Picker::new(kind));
        }
    }
    fn picked(&mut self, kind: Pick, p: PathBuf) {
        let p = normalize_local_path(p);
        self.notice = None;
        if !local(&p) {
            self.fail("请选择本地磁盘绝对路径。");
            return;
        }
        match kind {
            Pick::Key => {
                if native::Watch::open(p.clone()).is_err() {
                    self.fail("请选择本地的 32 字节普通钥匙文件。");
                } else {
                    self.view.key_path = Some(p);
                    self.key_seen = true;
                }
            }
            Pick::Source | Pick::Archive => self.select_source(p, false),
            Pick::Env => self.view.env = Some(p),
            Pick::Csv => self.csv_path = Some(p),
            Pick::GitRepo => match native::install_git_hook(&p) {
                Ok(hook_path) => self.ok(format!(
                    "已为 Git 仓库安装防泄密 pre-commit 钩子：{}",
                    hook_path.to_string_lossy()
                )),
                Err(e) => self.fail(e),
            },
            Pick::Scan => {
                self.view.report = None;
                self.view.folder = Some(p);
            }
            Pick::Cold => {
                if let Some(s) = &self.session {
                    let cx = s.context();
                    self.task(Job::start("导出密文冷备", false, move |pipe| {
                        cx.cold(p, pipe)
                    }));
                }
            }
            Pick::Drill => {
                if let Some(s) = &self.session {
                    let auth = s.auth.clone();
                    self.task(Job::start("只读恢复演练", false, move |pipe| {
                        jobs::drill_cold_backup(p, auth, pipe)
                    }));
                } else {
                    self.fail("请先解锁密码库后再执行恢复演练。");
                }
            }
        }
    }
    fn select_source(&mut self, path: PathBuf, dropped: bool) {
        let dir = match local_directory(&path) {
            Ok(dir) => dir,
            Err(e) => return self.fail(e),
        };
        if path.parent().is_none() {
            return self.fail("不能加密整个磁盘，请选择盘内的文件或文件夹。");
        }
        let archive = !dir
            && path
                .extension()
                .is_some_and(|s| s.eq_ignore_ascii_case("uvenc"));
        if self.view.mode != Mode::Encrypt && !archive {
            return self.fail("校验或解密只接受 .uvenc 文件。要加密文件夹，请先切换到“加密归档”。");
        }
        self.view.source = Some((path, dir));
        self.clear_notice();
        if dropped && archive && self.view.mode == Mode::Encrypt {
            self.view.mode = Mode::Verify;
            self.ok("已识别密文归档，已切换到完整性校验。");
        }
    }

    pub(super) fn dropped(&mut self, p: PathBuf) {
        if self.view.draft.is_some() {
            return;
        }
        let p = normalize_local_path(p);
        if !local(&p) {
            return self.fail("请拖入本地磁盘上的文件或文件夹。");
        }
        if self.view.step != Step::Home {
            if self.view.two && matches!(self.view.step, Step::Media | Step::Unlock) {
                self.picked(Pick::Key, p);
            }
            return;
        }
        if self.view.page == Page::Privacy {
            let dir = match local_directory(&p) {
                Ok(dir) => dir,
                Err(e) => return self.fail(e),
            };
            if dir {
                self.view.privacy = 0;
                self.picked(Pick::Scan, p);
            } else if p.extension().is_some_and(|s| s.eq_ignore_ascii_case("csv")) {
                self.view.privacy = 2;
                self.import_kind = 1;
                self.picked(Pick::Csv, p);
            } else {
                self.view.privacy = 2;
                self.import_kind = 0;
                self.picked(Pick::Env, p);
            }
            return;
        }
        self.view.page = Page::Files;
        self.select_source(p, true);
    }
    pub(super) fn files(&mut self, ui: &mut Ui, s: &Session) {
        let p = palette();
        title(
            ui,
            "文件与文件夹",
            "直接拖入一个文件或目录。使用当前密码库的主密码、钥匙模式与加密成本。",
        );
        let cur_tab = match self.view.mode {
            Mode::Encrypt => 0,
            Mode::Verify => 1,
            Mode::Extract => 2,
        };
        if let Some(next) = segmented_tabs(
            ui,
            cur_tab,
            &["加密归档", "完整性校验", "解密到新目录"],
            None,
        ) {
            let m = match next {
                0 => Mode::Encrypt,
                1 => Mode::Verify,
                _ => Mode::Extract,
            };
            if (m == Mode::Encrypt) != (self.view.mode == Mode::Encrypt) {
                self.view.source = None;
            }
            self.view.mode = m;
        }
        ui.add_space(4.);
        card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            let mode = self.view.mode;
            let active = ui.input(|i| !i.raw.hovered_files.is_empty());
            let selected_src = self.view.source.clone();
            let mut clear_src = false;
            let drop_resp = Frame::new()
                .inner_margin(24)
                .corner_radius(13)
                .fill(if active { p.active } else { p.rail })
                .stroke(Stroke::NONE)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.vertical_centered(|ui| {
                        ui.add_space(8.);
                        let (r, _) = ui.allocate_exact_size(vec2(48., 44.), Sense::hover());
                        let painter = ui.painter();
                        let c = r.center();
                        let arrow = Stroke::new(2.4_f32, p.mint);
                        painter.line_segment([c - vec2(0., 15.), c + vec2(0., 6.)], arrow);
                        painter.add(Shape::line(
                            vec![c + vec2(-9., -3.), c + vec2(0., 6.), c + vec2(9., -3.)],
                            arrow,
                        ));
                        painter.add(Shape::line(
                            vec![
                                c + vec2(-18., 6.),
                                c + vec2(-18., 15.),
                                c + vec2(18., 15.),
                                c + vec2(18., 6.),
                            ],
                            arrow,
                        ));
                        strong(
                            ui,
                            if active {
                                "松开鼠标即可选择"
                            } else if mode == Mode::Encrypt {
                                "将文件或文件夹拖到这里"
                            } else {
                                "将 .uvenc 归档拖到这里"
                            },
                        );
                        ui.add_space(4.);
                        if let Some((src, dir)) = &selected_src {
                            clear_src = file_chip(ui, src, *dir);
                        } else {
                            caption(ui, "也可以点击下方按钮浏览本地磁盘");
                        }
                        ui.add_space(6.);
                        if mode == Mode::Encrypt {
                            self.choose(ui, Pick::Source, "选择文件或文件夹");
                        } else {
                            self.choose(ui, Pick::Archive, "选择 .uvenc 归档");
                        }
                        ui.add_space(4.);
                    });
                });
            let rect = drop_resp.response.rect;
            if active {
                dashed_rect(
                    ui.painter(),
                    rect.expand(3.0),
                    15.0,
                    Stroke::new(3.0_f32, p.mint.gamma_multiply(0.32)),
                );
                dashed_rect(ui.painter(), rect, 13.0, Stroke::new(1.8_f32, p.mint));
            } else {
                dashed_rect(ui.painter(), rect, 13.0, Stroke::new(1.4_f32, p.edge));
            }
            if clear_src {
                self.view.source = None;
            }
            ui.add_space(6.);
            match mode {
                Mode::Encrypt => caption(
                    ui,
                    "可加密单个文件或整个文件夹。源文件保留，密文保存在程序旁的 encrypted 目录。",
                ),
                Mode::Verify => caption(ui, "逐块认证全部内容，不写出明文。"),
                Mode::Extract => {
                    line(
                        ui,
                        "新文件夹名（不含斜杠）",
                        &mut self.view.out,
                        "填写未使用的名称",
                        false,
                    );
                    ui.colored_label(
                        p.gold,
                        r"会在 out\ 下创建新目录并写入最终明文。已有目录不会被覆盖。",
                    );
                }
            }
            ui.add_space(4.);
            if primary(
                ui,
                match mode {
                    Mode::Encrypt => "开始加密",
                    Mode::Verify => "校验归档",
                    Mode::Extract => "确认解密",
                },
            ) {
                let Some((src, _)) = self.view.source.clone() else {
                    self.fail(if mode == Mode::Encrypt {
                        "请先选择一个本地文件或文件夹。"
                    } else {
                        "请先选择一个 .uvenc 密文归档。"
                    });
                    return;
                };
                let out = self.view.out.clone();
                if mode == Mode::Extract && usbvault_core::archive::component(&out).is_err() {
                    self.fail("请填写有效的单层新目录名。");
                    return;
                }
                let cx = s.context();
                self.task(Job::start("处理归档", true, move |pipe| {
                    cx.archive(src, mode, out, pipe)
                }));
            }
            ui.separator();
            let done_ok = self.notice.as_ref().is_some_and(|(ok, msg)| {
                *ok && (msg.contains("归档")
                    || msg.contains("加密")
                    || msg.contains("校验")
                    || msg.contains("解密")
                    || msg.contains("完成"))
            });
            let step_idx = if self.view.source.is_none() {
                0
            } else if done_ok {
                2
            } else {
                1
            };
            step_rail(ui, step_idx, &["1. 选源", "2. 配参", "3. 完成"]);
        });
    }
    fn scan(&mut self, write: bool) {
        let Some(dir) = self.view.folder.clone() else {
            self.fail("请先选择目录。");
            return;
        };
        self.view.report = None;
        self.task(Job::start(
            if write {
                "正在保存已知忽略清单"
            } else {
                "正在离线扫描"
            },
            false,
            move |pipe| jobs::scan_dir(dir, write, pipe),
        ));
    }
    fn findings(&mut self, ui: &mut Ui) {
        let p = palette();
        strong(ui, "目录防泄密体检");
        caption(
            ui,
            "只显示相对路径、行号与风险类别。自动应用目录中的忽略规则和已有的已知忽略清单。",
        );
        location(
            ui,
            self.view.folder.as_deref(),
            "拖入待检查的目录，或点击选择",
        );
        ui.horizontal_wrapped(|ui| {
            self.choose(ui, Pick::Scan, "选择目录");
            if primary(ui, "扫描目录") {
                self.scan(false);
            }
            if ui.button("为 Git 仓库安装防泄密钩子").clicked() {
                self.view.picker = Some(Picker::new(Pick::GitRepo));
            }
            if self.view.report.is_some() && ui.button("生成或更新已知忽略清单").clicked()
            {
                self.view.confirm = Some(Confirm::Baseline);
            }
        });
        let Some(r) = &self.view.report else {
            ui.add_space(6.);
            if empty_state(
                ui,
                "尚未执行目录扫描",
                "选择本地目录并点击「扫描目录」，离线检测硬编码密钥、私钥与配置风险。",
                Some("选择待扫目录"),
            ) {
                self.view.picker = Some(Picker::new(Pick::Scan));
            }
            return;
        };
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            badge(ui, p.blue, format!("已读 {} 个文件", r.summary.files));
            badge(
                ui,
                if r.summary.findings > 0 {
                    p.gold
                } else {
                    p.mint
                },
                format!("{} 项风险", r.summary.findings),
            );
            badge(
                ui,
                if r.summary.unreadable > 0 {
                    p.red
                } else {
                    p.dim
                },
                format!("{} 项未读", r.summary.unreadable),
            );
        });
        if r.baseline {
            caption(ui, "本次仍显示全部命中，新的已知忽略清单从下次扫描生效。");
        }
        if let Some(name) = &r.previous {
            caption(ui, format!("旧的已知忽略清单已保留为 {name}"));
        }
        if r.hits.len() as u64 != r.summary.findings {
            caption(ui, "仅显示前 20000 项，请缩小范围后复查。");
        }
        if r.summary.unreadable > 0 {
            ui.colored_label(p.gold, "检查不完整，请手工检查不可读项及链接。");
        }
        let w = (ui.available_width() - 28.).max(240.);
        Frame::new()
            .fill(p.rail)
            .corner_radius(6)
            .inner_margin(Margin::symmetric(8, 5))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.add_sized(
                        [w * 0.56, 20.],
                        Label::new(RichText::new("相对路径").color(p.dim).strong().size(13.)),
                    );
                    ui.add_sized(
                        [w * 0.14, 20.],
                        Label::new(RichText::new("行号").color(p.dim).strong().size(13.)),
                    );
                    ui.label(RichText::new("风险类别").color(p.dim).strong().size(13.));
                });
            });
        ScrollArea::vertical()
            .id_salt("scan")
            .max_height(315.)
            .show_rows(ui, 29., r.hits.len(), |ui, range| {
                for i in range {
                    let rec = &r.hits[i];
                    let row_bg = if i % 2 == 0 { p.elevated } else { p.card };
                    let (row_rect, _) =
                        ui.allocate_exact_size(vec2(ui.available_width(), 29.), Sense::hover());
                    ui.painter().rect_filled(row_rect, 4., row_bg);
                    ui.scope_builder(UiBuilder::new().max_rect(row_rect), |ui| {
                        ui.horizontal_centered(|ui| {
                            ui.add_space(8.);
                            ui.add_sized(
                                [w * 0.56, 29.],
                                Label::new(RichText::new(rec.path.as_str()).color(p.ink))
                                    .truncate(),
                            )
                            .on_hover_text(rec.path.as_str());
                            let line_text = rec.line.to_string();
                            ui.add_sized(
                                [w * 0.14, 29.],
                                Label::new(RichText::new(line_text.as_str()).color(p.dim))
                                    .truncate(),
                            )
                            .on_hover_text(line_text);
                            let cat = model::category(rec.kind);
                            ui.add(Label::new(RichText::new(cat).color(p.gold)).truncate())
                                .on_hover_text(cat);
                        });
                    });
                }
            });
    }
    fn scrub(&mut self, ui: &mut Ui) {
        let p = palette();
        strong(ui, "分享给 AI 之前");
        caption(
            ui,
            "只在本机处理。整行替换匹配内容，可能有误报或漏报，发送前请人工复核。",
        );
        ui.add_space(2.);
        if ui
            .add_sized(
                [ui.available_width(), 54.],
                Button::new(
                    RichText::new("脱敏当前剪贴板")
                        .color(p.deep)
                        .size(18.)
                        .strong(),
                )
                .fill(p.mint)
                .corner_radius(10)
                .stroke(Stroke::NONE),
            )
            .clicked()
        {
            match native::redact_clip() {
                Ok(true) => {
                    self.clip = None;
                    self.scrub_stats = Some("已命中并替换剪贴板中的风险行。".to_owned());
                    self.ok("已替换剪贴板中的风险行。请粘贴到安全位置复核。");
                }
                Ok(false) => {
                    self.scrub_stats = Some("未检出敏感行，剪贴板保持不变。".to_owned());
                    self.ok("未检出可替换行，剪贴板保持不变。");
                }
                Err(e) => self.fail(e),
            }
        }
        ui.horizontal_wrapped(|ui| {
            caption(
                ui,
                "命中时会替换原有剪贴板格式。此操作无法撤销过去的历史记录。",
            );
            if let Some(stats) = &self.scrub_stats {
                let tone = if stats.contains("命中") {
                    p.gold
                } else if stats.contains("超过") || stats.contains("无法") {
                    p.red
                } else {
                    p.mint
                };
                badge(ui, tone, stats.as_str());
            }
        });
        ui.separator();
        caption(ui, "原文 / 预览文本框");
        input(
            ui,
            &mut self.view.paste,
            "在这里粘贴需要检查的文本",
            false,
            9,
        );
        ui.horizontal_wrapped(|ui| {
            if primary(ui, "脱敏并复制结果") {
                let mut clip = None;
                let result = model::scrub(&self.view.paste, |safe| {
                    clip = Some(Clip::publish(safe)?);
                    Ok(())
                });
                match result {
                    Ok(t) => {
                        self.view.paste = t;
                        self.clip = clip;
                        self.scrub_stats = Some("已完成脱敏并复制结果，请人工复核。".to_owned());
                        self.ok("已在框内替换并复制，请人工复核。");
                    }
                    Err(e) => self.fail(e),
                }
            }
            if ui.button("从剪贴板拉取预览").clicked() {
                match native::read_clipboard_text() {
                    Ok(txt) => {
                        self.view.paste = field(&txt);
                        match usbvault_platform::scan::redact(&self.view.paste) {
                            Ok(clean) => {
                                let mut hits = self
                                    .view
                                    .paste
                                    .lines()
                                    .zip(clean.lines())
                                    .filter(|(a, b)| a != b)
                                    .count();
                                hits += self
                                    .view
                                    .paste
                                    .lines()
                                    .count()
                                    .abs_diff(clean.lines().count());
                                self.scrub_stats = Some(if hits > 0 {
                                    format!("预计命中 {hits} 行敏感内容（剪贴板未修改）")
                                } else {
                                    "未检出敏感行（剪贴板未修改）".to_owned()
                                });
                                self.ok("已拉取剪贴板文本至预览框，尚未修改剪贴板。");
                            }
                            Err(_) => {
                                self.scrub_stats =
                                    Some("内容超过 8 MiB 或无法扫描，请缩短后重试。".to_owned());
                                self.fail("内容超过 8 MiB 或无法扫描。");
                            }
                        }
                    }
                    Err(e) => self.fail(e),
                }
            }
            if ui.button("清空文本框").clicked() {
                self.view.paste.zeroize();
                self.scrub_stats = None;
            }
        });
    }
    fn current_route_draft(&self) -> ProxyRouteDraft {
        ProxyRouteDraft {
            id: self.proxy_route_id.clone(),
            host: self.proxy_host.clone(),
            paths: self.proxy_path.clone(),
            header: self.proxy_header.clone(),
            prefix: self.proxy_prefix.clone(),
            pass_headers: self.proxy_pass_headers.clone(),
            entry_ref: self.proxy_entry_ref.clone(),
            allow_stream: self.proxy_stream,
            preset: self.proxy_preset,
        }
    }
    fn load_route_into_form(&mut self, r: &ProxyRouteDraft) {
        self.proxy_route_id = r.id.clone();
        self.proxy_host = r.host.clone();
        self.proxy_path = r.paths.clone();
        self.proxy_header = r.header.clone();
        self.proxy_prefix = r.prefix.clone();
        self.proxy_pass_headers = r.pass_headers.clone();
        self.proxy_entry_ref = r.entry_ref.clone();
        self.proxy_stream = r.allow_stream;
        self.proxy_preset = r.preset;
    }
    fn apply_api_preset(&mut self, idx: usize) {
        let Some(preset) = API_PRESETS.get(idx) else {
            return;
        };
        self.proxy_preset = idx;
        self.proxy_route_id = field(preset.route_id);
        self.proxy_host = field(preset.host);
        self.proxy_path = field(preset.paths);
        self.proxy_header = field(preset.header);
        self.proxy_prefix = field(preset.prefix);
        self.proxy_pass_headers = field(preset.pass_headers);
        self.proxy_stream = preset.allow_stream;
    }
    fn route_draft_from_record(rec: &native::ProxyRouteRecord) -> ProxyRouteDraft {
        let preset = API_PRESETS
            .iter()
            .position(|p| {
                p.host.eq_ignore_ascii_case(&rec.host)
                    || p.route_id.eq_ignore_ascii_case(&rec.route_id)
            })
            .unwrap_or(0);
        ProxyRouteDraft {
            id: field(&rec.route_id),
            host: field(&rec.host),
            paths: field(&rec.paths.join(", ")),
            header: field(&rec.header),
            prefix: field(&rec.prefix),
            pass_headers: field(&rec.pass_headers.join(", ")),
            entry_ref: field(&rec.reference),
            allow_stream: rec.allow_stream,
            preset,
        }
    }
    fn refresh_proxy_ui_cache(&mut self) {
        let Some(lp) = &self.live_proxy else {
            if let Some(mut old) = self.proxy_ui_cache.take() {
                old.zeroize_all();
            }
            return;
        };
        let need_poll = self
            .proxy_ui_cache
            .as_ref()
            .and_then(|c| c.last_stats_at)
            .is_none_or(|t| t.elapsed() >= Duration::from_millis(160));
        if !need_poll {
            return;
        }
        let stats = lp.stats();
        let cache = self
            .proxy_ui_cache
            .get_or_insert_with(ProxyUiCache::default);
        let token_changed = cache.addr != stats.addr || cache.token != stats.token;
        cache.stats = stats;
        cache.last_stats_at = Some(Instant::now());
        if token_changed {
            cache.addr = cache.stats.addr.clone();
            cache.token.zeroize();
            cache.token = cache.stats.token.clone();
            cache.masked.clear();
            cache.token_display.clear();
            cache.openai_display.clear();
            cache.openai_cmd.zeroize();
            cache.anthropic_display.clear();
            cache.anthropic_cmd.zeroize();
            cache.both_display.clear();
            cache.both_cmd.zeroize();
            if !cache.token.is_empty() {
                let masked = if cache.token.is_ascii() && cache.token.len() > 10 {
                    format!(
                        "{}••••••{}",
                        &cache.token[..6],
                        &cache.token[cache.token.len() - 4..]
                    )
                } else {
                    "••••••••".to_owned()
                };
                let base_url = format!("http://{}", cache.addr);
                cache.token_display = format!("临时假令牌：{masked}");
                cache.openai_display = format!(
                    "$env:OPENAI_BASE_URL=\"{base_url}\"; $env:OPENAI_API_KEY=\"{masked}\""
                );
                cache.openai_cmd = format!(
                    "$env:OPENAI_BASE_URL=\"{base_url}\"; $env:OPENAI_API_KEY=\"{}\"",
                    cache.token
                );
                cache.anthropic_display = format!(
                    "$env:ANTHROPIC_BASE_URL=\"{base_url}\"; $env:ANTHROPIC_API_KEY=\"{masked}\""
                );
                cache.anthropic_cmd = format!(
                    "$env:ANTHROPIC_BASE_URL=\"{base_url}\"; $env:ANTHROPIC_API_KEY=\"{}\"",
                    cache.token
                );
                cache.both_display =
                    format!("{}; {}", cache.openai_display, cache.anthropic_display);
                cache.both_cmd = format!("{}; {}", cache.openai_cmd, cache.anthropic_cmd);
                cache.masked = masked;
            }
        }
    }
    fn generate_proxy_toml(&self) -> Res<String> {
        if self.proxy_routes.is_empty() {
            let single = self.current_route_draft();
            build_multi_proxy_toml(std::slice::from_ref(&single))
        } else {
            build_multi_proxy_toml(&self.proxy_routes)
        }
    }
    fn proxy_panel(&mut self, ui: &mut Ui, s: &Session) {
        let p = palette();
        strong(ui, "AI 零明文代理");
        caption(
            ui,
            "让本地命令行或开发工具通过本机代理调用接口，API 密钥全程留在内存，不写入环境变量或配置文件。",
        );
        if !native::proxy_available() {
            ui.colored_label(
                p.gold,
                format!(
                    "提示：未在程序目录检测到 {}，如需独立启动子进程代理，请将它放到夜盾同一目录。",
                    native::PROXY
                ),
            );
        }
        ui.add_space(4.);
        subcard().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                let mut next = self.presence_consent;
                if ui
                    .checkbox(
                        &mut next,
                        "U 盘在位即同意（AI Harness 零接触模式）",
                    )
                    .changed()
                {
                    self.task(Job::start("切换在位自动授权", false, move |_| {
                        native::set_presence_consent(next).map(Outcome::Done)
                    }));
                }
                if self.presence_consent {
                    if let Some(hs) = &self.harness_status {
                        if hs.proxy_ready {
                            let addr = hs.proxy_addr.as_deref().unwrap_or("127.0.0.1");
                            badge(ui, p.mint, format!("伴侣自动代理已就绪 · {addr}"));
                        } else if let Some(err) = &hs.proxy_error {
                            badge(ui, p.gold, format!("自动代理提示：{err}"));
                        } else if hs.granted {
                            badge(ui, p.blue, "在位已授权 · 写入 proxy-routes.toml 后自动拉起");
                        } else {
                            badge(ui, p.gold, "在位即同意已开启 · 待插入 U 盘");
                        }
                    } else {
                        badge(ui, p.blue, "在位即同意已开启");
                    }
                }
            });
            caption(
                ui,
                "开启后：插盘自动解锁并托管启动零明文代理，长任务不因空闲断开，拔盘/锁屏/休眠秒撤；真密钥永不落盘或进入日志。",
            );
        });
        ui.add_space(4.);
        // 托管代理控制栏
        ui.horizontal_wrapped(|ui| {
            if self.live_proxy.is_some() {
                if danger(ui, "停止代理") {
                    self.stop_live_proxy_async();
                    self.ok("正在后台停止零明文代理并清理临时假令牌…");
                }
            } else if self.stop_proxy_rx.is_some() {
                ui.add_enabled(false, Button::new("正在停止代理…"));
            } else if primary(ui, "启动零明文代理") {
                match self
                    .generate_proxy_toml()
                    .and_then(|t| native::write_proxy_routes(&t))
                {
                    Ok(routes_path) => {
                        self.refresh_morning_probe(true);
                        self.task(Job::start("启动零明文代理", true, move |pipe| {
                            jobs::start_proxy_via_dongle(routes_path, pipe)
                        }));
                    }
                    Err(e) => self.fail(e),
                }
            }
            if ui.button("生成并写入 proxy-routes.toml").clicked() {
                match self
                    .generate_proxy_toml()
                    .and_then(|t| native::write_proxy_routes(&t))
                {
                    Ok(path) => {
                        self.refresh_morning_probe(true);
                        self.ok(format!("已写入代理配置：{}", path.to_string_lossy()));
                    }
                    Err(e) => self.fail(e),
                }
            }
            if ui.button("从 proxy-routes.toml 载入").clicked() {
                match native::read_proxy_routes() {
                    Ok(records) => {
                        for r in &mut self.proxy_routes {
                            r.zeroize_all();
                        }
                        self.proxy_routes =
                            records.iter().map(Self::route_draft_from_record).collect();
                        self.proxy_editing_idx = None;
                        if let Some(first) = self.proxy_routes.first().cloned() {
                            self.load_route_into_form(&first);
                        }
                        self.refresh_morning_probe(true);
                        self.ok(format!(
                            "已安全载入 {} 条非机密路由配置（零读取密钥）。",
                            self.proxy_routes.len()
                        ));
                    }
                    Err(e) => self.fail(e),
                }
            }
        });
        // 托管代理实时仪表盘（缓存节流刷新，避免每帧克隆 ProxyStats 与构造命令串）
        let mut copy_val: Option<(String, &'static str)> = None;
        self.refresh_proxy_ui_cache();
        if let Some(cache) = &self.proxy_ui_cache {
            let stats = &cache.stats;
            let healthy = stats.running && stats.error.is_none();
            let status_tone = if healthy { p.mint } else { p.red };
            let pulse = if stats.running {
                let t = ui.input(|i| i.time);
                0.35 + 0.45 * ((t * 3.2).sin() as f32).abs()
            } else {
                0.25
            };
            ui.add_space(4.);
            Frame::new()
                .fill(p.rail)
                .corner_radius(12)
                .inner_margin(14)
                .stroke(Stroke::new(1.0_f32, status_tone.gamma_multiply(0.75)))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    // 运行态脉冲灯顶栏
                    ui.horizontal_wrapped(|ui| {
                        let (dot_rect, _) = ui.allocate_exact_size(vec2(18., 18.), Sense::hover());
                        let c = dot_rect.center();
                        ui.painter().circle_filled(
                            c,
                            8.0,
                            status_tone.gamma_multiply(pulse * 0.45),
                        );
                        ui.painter().circle_filled(c, 4.2, status_tone);
                        ui.label(
                            RichText::new(if healthy {
                                "代理运行中"
                            } else {
                                "已停止或异常"
                            })
                            .strong()
                            .size(15.)
                            .color(status_tone),
                        );
                        badge(ui, p.blue, format!("监听 {}", stats.addr));
                        badge(ui, p.dim, format!("路由 {} 条", stats.routes.len()));
                    });
                    if let Some(err) = &stats.error {
                        ui.colored_label(p.red, format!("代理错误：{err}"));
                    }
                    ui.add_space(4.);
                    // 4 列 KPI 卡片
                    ui.columns(4, |cols| {
                        kpi_card(
                            &mut cols[0],
                            "请求数",
                            &stats.requests.to_string(),
                            p.mint,
                            false,
                        );
                        kpi_card(
                            &mut cols[1],
                            "收发流量",
                            &format!(
                                "{} / {}",
                                format_bytes(stats.rx_bytes),
                                format_bytes(stats.tx_bytes)
                            ),
                            p.blue,
                            false,
                        );
                        kpi_card(
                            &mut cols[2],
                            "429 拦截",
                            &stats.blocked_429.to_string(),
                            if stats.blocked_429 > 0 { p.gold } else { p.dim },
                            false,
                        );
                        kpi_card(
                            &mut cols[3],
                            "脱敏次数",
                            &stats.redacted.to_string(),
                            if stats.redacted > 0 { p.gold } else { p.dim },
                            false,
                        );
                    });
                    if !cache.token.is_empty() {
                        ui.add_space(6.);
                        if code_block(ui, &cache.token_display, "复制假令牌") {
                            copy_val = Some((
                                cache.token.clone(),
                                "已复制临时假令牌（15 秒后自动清空）。",
                            ));
                        }
                        ui.horizontal_wrapped(|ui| {
                            if ui.button("复制 OpenAI 变量").clicked() {
                                copy_val = Some((
                                    cache.openai_cmd.clone(),
                                    "已复制 OpenAI PowerShell 环境变量（15 秒后自动清空）。",
                                ));
                            }
                            if ui.button("复制 Anthropic 变量").clicked() {
                                copy_val = Some((
                                    cache.anthropic_cmd.clone(),
                                    "已复制 Anthropic PowerShell 环境变量（15 秒后自动清空）。",
                                ));
                            }
                        });
                        if code_block(ui, &cache.both_display, "复制双平台变量") {
                            copy_val = Some((
                                cache.both_cmd.clone(),
                                "已复制双平台 PowerShell 环境变量命令（15 秒后自动清空）。",
                            ));
                        }
                    }
                });
        }
        if let Some((val, msg)) = copy_val {
            self.copy(&val);
            if self.clip.is_some() {
                self.ok(msg);
            }
        }
        ui.separator();
        caption(
            ui,
            "API 模板库（点击填入零机密预设，自动附带 pass_headers 与 SSE）",
        );
        ui.horizontal_wrapped(|ui| {
            for (idx, preset) in API_PRESETS.iter().enumerate() {
                if tab(ui, self.proxy_preset == idx, preset.name) {
                    self.apply_api_preset(idx);
                }
            }
        });
        line(
            ui,
            "路由名称（route_id）",
            &mut self.proxy_route_id,
            "如 openai-chat",
            false,
        );
        line(
            ui,
            "上游域名（不含 https://）",
            &mut self.proxy_host,
            "如 api.openai.com",
            false,
        );
        line(
            ui,
            "允许路径（多个用逗号分隔）",
            &mut self.proxy_path,
            "如 /v1/chat/completions",
            false,
        );
        line(
            ui,
            "认证请求头",
            &mut self.proxy_header,
            "如 Authorization 或 x-api-key",
            false,
        );
        line(
            ui,
            "密钥前缀（含空格，无前缀留空）",
            &mut self.proxy_prefix,
            "如 Bearer ",
            false,
        );
        line(
            ui,
            "透传非敏感请求头（pass_headers，逗号分隔）",
            &mut self.proxy_pass_headers,
            "如 Accept, anthropic-version",
            false,
        );
        ui.checkbox(&mut self.proxy_stream, "允许流式响应（SSE）");
        ui.separator();
        caption(
            ui,
            "关联密钥库条目（支持搜索过滤，选中后自动建议 host / route_id）",
        );
        if !s.cache.refs.is_empty() {
            line(
                ui,
                "筛选库内条目",
                &mut self.proxy_ref_filter,
                "输入分组或标题关键词过滤",
                false,
            );
            let needle = self.proxy_ref_filter.trim().to_lowercase();
            let filtered_refs: Vec<&String> = s
                .cache
                .refs
                .iter()
                .filter(|r| needle.is_empty() || r.to_lowercase().contains(&needle))
                .collect();
            let current_text = if self.proxy_entry_ref.is_empty() {
                format!("选择库内条目（{} 项）…", filtered_refs.len())
            } else {
                self.proxy_entry_ref.as_str().to_owned()
            };
            let mut selected_meta: Option<(String, String, String)> = None;
            ComboBox::from_id_salt("proxy_entry_ref")
                .width(ui.available_width().min(480.))
                .selected_text(current_text)
                .show_ui(ui, |ui| {
                    if filtered_refs.is_empty() {
                        caption(ui, "没有匹配的条目引用。");
                    }
                    for r in filtered_refs {
                        if ui
                            .selectable_label(self.proxy_entry_ref.as_str() == r.as_str(), r)
                            .clicked()
                        {
                            self.proxy_entry_ref = field(r);
                            if let Some((g, t)) = r
                                .strip_prefix("uvref://")
                                .and_then(|rest| rest.split_once('/'))
                            {
                                let meta_url = s
                                    .cache
                                    .metas
                                    .iter()
                                    .find(|m| m.group == g && m.title == t)
                                    .map(|m| m.url.clone())
                                    .unwrap_or_default();
                                selected_meta = Some((r.clone(), meta_url, t.to_owned()));
                            }
                        }
                    }
                });
            if let Some((_, meta_url, meta_title)) = selected_meta
                && let Some((host, rid)) = suggest_route_from_meta(&meta_url, &meta_title)
            {
                self.proxy_host = field(&host);
                self.proxy_route_id = field(&rid);
                self.ok(format!(
                    "已根据条目自动建议上游域名 {host} 与路由名 {rid}。"
                ));
            }
        } else {
            caption(
                ui,
                "当前库内没有同时填写分组和标题的条目，可先去密钥库补齐分组。",
            );
        }
        line(
            ui,
            "引用地址",
            &mut self.proxy_entry_ref,
            "uvref://分组/标题",
            false,
        );
        ui.horizontal_wrapped(|ui| {
            let add_label = if self.proxy_editing_idx.is_some() {
                "保存路由修改"
            } else {
                "加入多路由列表"
            };
            if ui.button(add_label).clicked() {
                let draft = self.current_route_draft();
                match format_route_toml(&draft) {
                    Ok(_) => {
                        let new_id = draft.id.trim().to_owned();
                        if let Some(edit_idx) = self.proxy_editing_idx
                            && edit_idx < self.proxy_routes.len()
                        {
                            let dup = self
                                .proxy_routes
                                .iter()
                                .enumerate()
                                .any(|(i, r)| i != edit_idx && r.id.trim() == new_id);
                            if dup {
                                self.fail(
                                    "列表中已存在同名路由（route_id），请先修改或删除重复项。",
                                );
                            } else {
                                self.proxy_routes[edit_idx].zeroize_all();
                                self.proxy_routes[edit_idx] = draft;
                                self.proxy_editing_idx = None;
                                self.ok(format!("已更新路由「{new_id}」。"));
                            }
                        } else {
                            let dup = self.proxy_routes.iter().any(|r| r.id.trim() == new_id);
                            if dup {
                                self.fail(
                                    "列表中已存在同名路由（route_id），请先修改或删除旧路由。",
                                );
                            } else {
                                self.proxy_routes.push(draft);
                                self.ok(format!("已加入路由「{new_id}」。"));
                            }
                        }
                    }
                    Err(e) => self.fail(e),
                }
            }
            if self.proxy_editing_idx.is_some() && ui.button("取消编辑").clicked() {
                self.proxy_editing_idx = None;
            }
            if !self.proxy_routes.is_empty() && ui.button("清空路由列表").clicked() {
                for r in &mut self.proxy_routes {
                    r.zeroize_all();
                }
                self.proxy_routes.clear();
                self.proxy_editing_idx = None;
                self.ok("已清空多路由列表。");
            }
        });
        if !self.proxy_routes.is_empty() {
            ui.add_space(4.);
            caption(
                ui,
                format!(
                    "已加入的多路由列表（共 {} 条，生成/启动时将统一写入 [[routes]]）",
                    self.proxy_routes.len()
                ),
            );
            let mut edit_idx: Option<usize> = None;
            let mut remove_idx: Option<usize> = None;
            for (idx, r) in self.proxy_routes.iter().enumerate() {
                let is_editing = self.proxy_editing_idx == Some(idx);
                let stripe_tone = if is_editing {
                    p.gold
                } else if r.allow_stream {
                    p.mint
                } else {
                    p.blue
                };
                let card_resp = subcard().show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        ui.add_space(6.);
                        strong(ui, r.id.as_str());
                        badge(ui, p.blue, r.host.as_str());
                        badge(
                            ui,
                            if r.allow_stream { p.mint } else { p.dim },
                            if r.allow_stream { "SSE" } else { "标准" },
                        );
                        if is_editing {
                            badge(ui, p.gold, "编辑中");
                        }
                        caption(ui, r.paths.as_str());
                        caption(ui, format!("→ {}", r.entry_ref.as_str()));
                        if ui.small_button("编辑").clicked() {
                            edit_idx = Some(idx);
                        }
                        if ui.small_button("删除").clicked() {
                            remove_idx = Some(idx);
                        }
                    });
                });
                let rect = card_resp.response.rect;
                let stripe = Rect::from_min_max(
                    pos2(rect.left() + 1.0, rect.top() + 6.0),
                    pos2(rect.left() + 4.0, rect.bottom() - 6.0),
                );
                ui.painter().rect_filled(stripe, 2.0, stripe_tone);
            }
            if let Some(idx) = edit_idx {
                let selected = self.proxy_routes[idx].clone();
                self.load_route_into_form(&selected);
                self.proxy_editing_idx = Some(idx);
            }
            if let Some(idx) = remove_idx {
                self.proxy_routes[idx].zeroize_all();
                self.proxy_routes.remove(idx);
                if self.proxy_editing_idx == Some(idx) {
                    self.proxy_editing_idx = None;
                } else if let Some(cur) = self.proxy_editing_idx.as_mut()
                    && *cur > idx
                {
                    *cur -= 1;
                }
            }
        }
        ui.separator();
        let mut copy_cmd: Option<String> = None;
        let key_path = self
            .view
            .key_path
            .as_deref()
            .or_else(|| s.auth.watch.as_ref().map(|w| w.path.as_path()));
        let launch_key = if self.view.two { key_path } else { None };
        CollapsingHeader::new(
            RichText::new("独立子进程启动命令预览（可选）")
                .size(14.5)
                .color(p.ink),
        )
        .id_salt("proxy_cli_preview")
        .default_open(false)
        .show(ui, |ui| {
            line(
                ui,
                "要启动的子进程（绝对路径 .exe）",
                &mut self.proxy_exe,
                r"如 C:\Program Files\nodejs\node.exe",
                false,
            );
            line(
                ui,
                "公开参数（可选）",
                &mut self.proxy_cmd,
                "如 app.js",
                false,
            );
            let cmd_preview = build_proxy_command(launch_key, &self.proxy_exe, &self.proxy_cmd);
            if code_block(ui, &cmd_preview, "复制启动命令") {
                copy_cmd = Some(cmd_preview);
            }
        });
        if let Some(cmd) = copy_cmd {
            self.copy(&cmd);
            if self.clip.is_some() {
                self.ok("已复制启动命令（15 秒后自动清空）。");
            }
        }
    }
    pub(super) fn privacy(&mut self, ui: &mut Ui, s: &Session) {
        let p = palette();
        title(
            ui,
            "AI 安全驾驶舱",
            "检查本地目录、处理分享文本、迁移旧配置，或运行零明文 AI 代理。",
        );
        let dot_index = self
            .live_proxy
            .as_ref()
            .and_then(|lp| lp.is_running().then_some(3));
        if let Some(next) = segmented_tabs(
            ui,
            self.view.privacy,
            &["目录扫描", "AI 脱敏", "导入迁移", "AI 零明文代理"],
            dot_index,
        ) {
            self.view.privacy = next;
            if next == 3 {
                self.refresh_dongle();
                self.refresh_morning_probe(true);
            }
        }
        ui.add_space(4.);
        card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            match self.view.privacy {
                0 => self.findings(ui),
                1 => self.scrub(ui),
                2 => {
                    strong(ui, "选择迁移来源格式");
                    ui.add_space(2.);
                    ui.columns(2, |cols| {
                        let env_on = self.import_kind == 0;
                        let env_resp = Frame::new()
                            .fill(if env_on {
                                p.active.gamma_multiply(0.55)
                            } else {
                                p.rail
                            })
                            .stroke(Stroke::new(
                                if env_on { 1.6_f32 } else { 1.0_f32 },
                                if env_on { p.mint } else { p.edge },
                            ))
                            .corner_radius(12)
                            .inner_margin(14)
                            .show(&mut cols[0], |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    strong(ui, "旧 .env 文件");
                                    if env_on {
                                        badge(ui, p.mint, "已选");
                                    }
                                });
                                caption(
                                    ui,
                                    "支持 UTF-8 单行格式，最多 4 MiB、64 项。不会执行文件或展开变量。",
                                );
                            })
                            .response
                            .interact(Sense::click())
                            .on_hover_cursor(CursorIcon::PointingHand);
                        if env_resp.clicked() {
                            self.import_kind = 0;
                        }

                        let csv_on = self.import_kind == 1;
                        let csv_resp = Frame::new()
                            .fill(if csv_on {
                                p.active.gamma_multiply(0.55)
                            } else {
                                p.rail
                            })
                            .stroke(Stroke::new(
                                if csv_on { 1.6_f32 } else { 1.0_f32 },
                                if csv_on { p.mint } else { p.edge },
                            ))
                            .corner_radius(12)
                            .inner_margin(14)
                            .show(&mut cols[1], |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    strong(ui, "主流密码器 CSV");
                                    if csv_on {
                                        badge(ui, p.mint, "已选");
                                    }
                                });
                                caption(ui, "自动识别 Chrome / Bitwarden / KeePass / 1Password 导出格式，全程本地解析。");
                                ui.colored_label(
                                    p.gold,
                                    "⚠ 明文警示：导入完成后请立即安全销毁原 CSV 文件。",
                                );
                            })
                            .response
                            .interact(Sense::click())
                            .on_hover_cursor(CursorIcon::PointingHand);
                        if csv_resp.clicked() {
                            self.import_kind = 1;
                        }
                    });
                    ui.add_space(6.);
                    if self.import_kind == 0 {
                        location(ui, self.view.env.as_deref(), "选择或拖入本地 .env 文件");
                        self.choose(ui, Pick::Env, "选择 .env 文件");
                    } else {
                        location(
                            ui,
                            self.csv_path.as_deref(),
                            "选择或拖入本地导出的 .csv 文件",
                        );
                        self.choose(ui, Pick::Csv, "选择 CSV 文件");
                    }
                    line(
                        ui,
                        "目标分组",
                        &mut self.view.group,
                        "字母、数字、下划线或短横线",
                        false,
                    );
                    let groups = &s.cache.groups;
                    if !groups.is_empty() {
                        ui.horizontal_wrapped(|ui| {
                            caption(ui, "已有分组：");
                            for g in groups {
                                if ui.small_button(g.as_str()).clicked() {
                                    self.view.group = field(g);
                                }
                            }
                        });
                    }
                    if self.import_kind == 0 {
                        caption(
                            ui,
                            "仅预览变量名，组内重名或已有输出文件时停止。导入不会删除源文件。",
                        );
                        if primary(ui, "预览导入") {
                            let Some(path) = self.view.env.clone() else {
                                self.fail("请先选择文件。");
                                return;
                            };
                            let group = self.view.group.clone();
                            if group.is_empty()
                                || group.len() > 128
                                || !group
                                    .chars()
                                    .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
                            {
                                self.fail("请核对分组名称，长度上限为 128 字节。");
                                return;
                            }
                            let cx = s.context();
                            self.task(Job::start("迁移旧环境文件", false, move |pipe| {
                                cx.import(path, group, pipe)
                            }));
                        }
                    } else {
                        caption(
                            ui,
                            "仅预览条目标题；确认后会原子保存为新版本。导入不会自动删除原 CSV 文件。",
                        );
                        if primary(ui, "预览并导入") {
                            let Some(path) = self.csv_path.clone() else {
                                self.fail("请先选择 CSV 文件。");
                                return;
                            };
                            let group = self.view.group.clone();
                            if group.is_empty()
                                || group.len() > 128
                                || !group
                                    .chars()
                                    .all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
                            {
                                self.fail("请核对分组名称，长度上限为 128 字节。");
                                return;
                            }
                            let cx = s.context();
                            self.task(Job::start("导入密码器 CSV", false, move |pipe| {
                                cx.import_csv(path, group, pipe)
                            }));
                        }
                    }
                }
                _ => self.proxy_panel(ui, s),
            }
        });
    }
    pub(super) fn dongle_controls(&mut self, ui: &mut Ui) {
        self.dongle_controls_inner(ui, true);
    }
    fn dongle_controls_inner(&mut self, ui: &mut Ui, include_danger: bool) {
        if !native::ordinary(&native::home().join(native::DONGLE)) {
            caption(
                ui,
                "如需托盘授权，请将可信的 usbvault-dongle.exe 放到夜盾同一目录。",
            );
            return;
        }
        ui.horizontal_wrapped(|ui| {
            if self.view.two && ui.button("首次配对").clicked() {
                if native::has_binding() {
                    self.fail("已完成配对，可点击「添加为备用钥匙」或「启动托盘伴侣」。");
                } else {
                    self.view.confirm = Some(Confirm::Bind {
                        tpm: native::tpm_ready(),
                        dpapi: false,
                    });
                }
            }
            if ui.button("启动托盘伴侣").clicked() {
                match native::launch(native::DONGLE, "daemon", None) {
                    Ok(()) => self.ok("已请求启动，请查看托盘状态并重新插入钥匙。"),
                    Err(e) => self.fail(e),
                }
            }
            if ui.button("查看授权状态").clicked() {
                self.task(Job::start("查询托盘授权", false, |_| {
                    native::status().map(|s| Outcome::Done(s.into()))
                }));
            }
            if ui.button("刷新钥匙串").clicked() {
                self.scan_usb();
                self.refresh_dongle();
                self.ok("已刷新 U 盘列表与已绑定钥匙串。");
            }
            if include_danger
                && (native::has_binding() || !self.devices.is_empty())
                && danger(ui, "全部解绑重配")
            {
                self.view.confirm = Some(Confirm::UnbindAll);
            }
        });
        if ui
            .checkbox(
                &mut self.autostart,
                "开机自动启动托盘伴侣（启动时保持锁定，需插盘或点解锁）",
            )
            .changed()
        {
            if let Err(e) = native::set_autostart(self.autostart) {
                self.autostart = !self.autostart;
                self.fail(e);
            } else {
                self.ok(if self.autostart {
                    "已开启托盘伴侣开机自启（启动时保持锁定）。"
                } else {
                    "已关闭托盘伴侣开机自启。"
                });
            }
        }
        let mut next_consent = self.presence_consent;
        if ui
            .checkbox(
                &mut next_consent,
                "U 盘在位即同意（AI Harness 零接触：插盘自动解锁+自动起代理）",
            )
            .changed()
        {
            self.task(Job::start("切换在位自动授权", false, move |_| {
                native::set_presence_consent(next_consent).map(Outcome::Done)
            }));
        }
        caption(ui, "锁库或释放占用时会自动联动通知托盘伴侣锁定。");
    }
    pub(super) fn morning_health_card(&mut self, ui: &mut Ui, show_jump: bool) {
        self.refresh_morning_probe(false);
        let p = palette();
        let Some((_, probe)) = self.morning_probe.as_ref() else {
            caption(ui, "正在检查伴侣、硬件和代理配置…");
            return;
        };
        let now = model::now();
        let (consent_tone, consent_val, consent_sub) = if probe.presence_consent {
            if self.harness_status.as_ref().is_some_and(|h| h.granted) {
                (p.mint, "已开启 · 在位", "插盘即授权就绪")
            } else {
                (p.blue, "已开启 · 待盘", "已启用零接触标记")
            }
        } else {
            (p.dim, "手动模式", "默认需显式解锁")
        };
        let (bind_tone, bind_val, bind_sub) = if !probe.has_binding {
            if self.view.two {
                (p.gold, "未配对", "建议首次配对伴侣")
            } else {
                (p.dim, "仅主密码", "未启用 U 盘绑定")
            }
        } else if probe.tpm_ready {
            (p.mint, "TPM 2.0", "硬件密封绑定已就绪")
        } else {
            (p.gold, "DPAPI 降级", "无可用 TPM 2.0 芯片")
        };
        let (proxy_tone, proxy_val, proxy_sub) = if probe.routes_plaintext_suspect {
            (p.red, "疑似明文", "请检查 proxy-routes.toml")
        } else if probe.routes_error.is_some() {
            (p.gold, "配置异常", "proxy-routes.toml 不可读")
        } else if self.live_proxy.as_ref().is_some_and(|lp| lp.is_running())
            || self.harness_status.as_ref().is_some_and(|h| h.proxy_ready)
        {
            (p.mint, "运行中 · 零明文", "密钥仅驻留内存")
        } else if probe.routes_exists {
            (p.mint, "零明文就绪", "已配置引用路由")
        } else {
            (p.dim, "尚未配置", "未发现 proxy-routes.toml")
        };
        let cold_age = if self.meta.last_cold_backup > 0 {
            Some(now.saturating_sub(self.meta.last_cold_backup) / 86400)
        } else {
            None
        };
        let drill_age = if self.meta.last_drill > 0 {
            Some(now.saturating_sub(self.meta.last_drill) / 86400)
        } else {
            None
        };
        let (backup_tone, backup_val, backup_sub) = match (cold_age, drill_age) {
            (None, None) => (p.red, "待冷备", "尚未导出冷备或演练".to_owned()),
            (Some(c), Some(d)) if c <= 30 && d <= 180 => {
                (p.mint, "新鲜", format!("冷备 {c}d / 演练 {d}d"))
            }
            (Some(c), None) if c <= 30 => (p.gold, "待演练", format!("冷备 {c}d · 未演练")),
            (Some(c), _) => (p.gold, "建议更新", format!("距上次冷备 {c} 天")),
            (None, Some(d)) => (p.gold, "缺冷备", format!("已演练 {d}d 前")),
        };
        let mut jump_to_tools = false;
        let mut jump_to_proxy = false;
        let mut refresh_now = false;
        card().inner_margin(12).show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                strong(ui, "起床 30 秒体检卡");
                badge(ui, p.dim, "只读四灯");
                if ui.small_button("刷新探针").clicked() {
                    refresh_now = true;
                }
                if show_jump && ui.small_button("去代理台").clicked() {
                    jump_to_proxy = true;
                }
                if !show_jump && ui.small_button("去灾备钥匙串").clicked() {
                    jump_to_tools = true;
                }
            });
            ui.add_space(4.);
            ui.columns(4, |cols| {
                for (i, (label, tone, val, sub)) in [
                    ("物理在位授权", consent_tone, consent_val, consent_sub),
                    ("绑定强度", bind_tone, bind_val, bind_sub),
                    ("零明文代理", proxy_tone, proxy_val, proxy_sub),
                    ("冷备与演练", backup_tone, backup_val, backup_sub.as_str()),
                ]
                .into_iter()
                .enumerate()
                {
                    subcard()
                        .inner_margin(Margin::symmetric(10, 8))
                        .show(&mut cols[i], |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.horizontal_wrapped(|ui| {
                                let (dr, _) =
                                    ui.allocate_exact_size(vec2(10., 10.), Sense::hover());
                                ui.painter().circle_filled(
                                    dr.center(),
                                    4.5,
                                    tone.gamma_multiply(0.22),
                                );
                                ui.painter().circle_filled(dr.center(), 3.0, tone);
                                ui.label(RichText::new(label).size(12.).color(p.dim));
                            });
                            ui.add(
                                Label::new(RichText::new(val).size(14.).strong().color(tone))
                                    .truncate(),
                            )
                            .on_hover_text(val);
                            ui.add(
                                Label::new(RichText::new(sub).size(11.5).color(p.dim)).truncate(),
                            )
                            .on_hover_text(sub);
                        });
                }
            });
        });
        if refresh_now {
            self.refresh_morning_probe(true);
            self.refresh_dongle();
        }
        if jump_to_tools {
            self.view.page = Page::Tools;
            self.scan_usb();
            self.refresh_dongle();
            self.refresh_morning_probe(true);
        }
        if jump_to_proxy {
            self.view.page = Page::Privacy;
            self.view.privacy = 3;
            self.refresh_dongle();
            self.refresh_morning_probe(true);
        }
    }
    fn health_strip(&mut self, ui: &mut Ui) {
        let p = palette();
        let now = model::now();
        let mut open_paper = false;
        let mut save_meta = false;
        let mut do_refresh = false;
        let mut open_cold = false;
        card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.columns(3, |cols| {
                // 1. 防忘密
                let paper_ok = self.meta.paper_confirmed;
                let paper_tone = if paper_ok { p.mint } else { p.gold };
                subcard().show(&mut cols[0], |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        let (dot_r, _) = ui.allocate_exact_size(vec2(12., 12.), Sense::hover());
                        ui.painter().circle_filled(
                            dot_r.center(),
                            5.5,
                            paper_tone.gamma_multiply(0.22),
                        );
                        ui.painter().circle_filled(dot_r.center(), 3.6, paper_tone);
                        strong(ui, "防忘密");
                        badge(ui, paper_tone, if paper_ok { "已就绪" } else { "待确认" });
                    });
                    ui.horizontal_wrapped(|ui| {
                        if ui.small_button("打开纸卡").clicked() {
                            open_paper = true;
                        }
                        if ui
                            .checkbox(&mut self.meta.paper_confirmed, "已分开保存")
                            .changed()
                        {
                            save_meta = true;
                        }
                    });
                });
                // 2. 防丢盘
                let (keys_tone, keys_label, keys_sub) = if !self.view.two {
                    (p.mint, "仅主密模式", "无需 U 盘钥匙")
                } else if self.devices.len() >= 2 {
                    (p.mint, "已就绪", "双盘以上冗余")
                } else if self.devices.len() == 1 {
                    (p.gold, "建议备盘", "当前仅 1 把钥匙")
                } else {
                    (p.red, "未绑钥匙", "尚未绑定设备")
                };
                subcard().show(&mut cols[1], |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        let (dot_r, _) = ui.allocate_exact_size(vec2(12., 12.), Sense::hover());
                        ui.painter().circle_filled(
                            dot_r.center(),
                            5.5,
                            keys_tone.gamma_multiply(0.22),
                        );
                        ui.painter().circle_filled(dot_r.center(), 3.6, keys_tone);
                        strong(ui, "防丢盘");
                        badge(ui, keys_tone, keys_label);
                    });
                    ui.horizontal_wrapped(|ui| {
                        caption(ui, keys_sub);
                        if ui.small_button("刷新钥匙串").clicked() {
                            do_refresh = true;
                        }
                    });
                });
                // 3. 防坏机
                let cold_ts = self.meta.last_cold_backup;
                let cold_age = if cold_ts > 0 {
                    now.saturating_sub(cold_ts) / 86400
                } else {
                    u64::MAX
                };
                let (cold_tone, cold_label, cold_sub) = if cold_ts == 0 {
                    (p.red, "待导出", "尚未导出冷备".to_owned())
                } else if cold_age <= 30 {
                    (p.mint, "已就绪", format!("{cold_age} 天前冷备"))
                } else {
                    (
                        p.gold,
                        "已超 30 天",
                        format!("上次 {}", format_date(cold_ts)),
                    )
                };
                subcard().show(&mut cols[2], |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal_wrapped(|ui| {
                        let (dot_r, _) = ui.allocate_exact_size(vec2(12., 12.), Sense::hover());
                        ui.painter().circle_filled(
                            dot_r.center(),
                            5.5,
                            cold_tone.gamma_multiply(0.22),
                        );
                        ui.painter().circle_filled(dot_r.center(), 3.6, cold_tone);
                        strong(ui, "防坏机");
                        badge(ui, cold_tone, cold_label);
                    });
                    ui.horizontal_wrapped(|ui| {
                        caption(ui, cold_sub);
                        if ui.small_button("导出冷备").clicked() {
                            open_cold = true;
                        }
                    });
                });
            });
        });
        if open_paper {
            match native::open_emergency_card() {
                Ok(()) => self.ok("已打开内置空白应急卡，请用浏览器打印（A4 纸）。"),
                Err(e) => self.fail(e),
            }
        }
        if save_meta && let Err(e) = native::save_ui_meta(&self.meta) {
            self.fail(e);
        }
        if do_refresh {
            self.scan_usb();
            self.refresh_dongle();
            self.ok("已刷新 U 盘列表与已绑定钥匙串。");
        }
        if open_cold {
            self.view.picker = Some(Picker::new(Pick::Cold));
        }
    }
    pub(super) fn tools(&mut self, ui: &mut Ui, s: &Session) {
        let p = palette();
        title(
            ui,
            "灾备与钥匙串",
            "三绿灯健康检查、滚动密文备份与多把 U 盘钥匙管理。",
        );
        self.morning_health_card(ui, true);
        self.health_strip(ui);
        // 滚动备份卡片（含 5 节点连线时间线）
        card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal_wrapped(|ui| {
                strong(ui, "滚动密文备份");
                badge(
                    ui,
                    p.mint,
                    format!("第 {} 次保存版本", s.revision.generation()),
                );
                badge(
                    ui,
                    p.dim,
                    if s.revision.cost() == Cost::High {
                        "极高防护"
                    } else {
                        "日常推荐"
                    },
                );
            });
            caption(
                ui,
                "默认保留最近 5 个历史版本。导出只包含主库密文，钥匙请分开备份。",
            );
            ui.horizontal_wrapped(|ui| {
                if primary(ui, "导出密文冷备") {
                    self.view.picker = Some(Picker::new(Pick::Cold));
                }
                if ui.button("核验滚动备份").clicked() {
                    let cx = s.context();
                    self.task(Job::start("逐份认证备份", false, move |pipe| {
                        cx.backups(pipe)
                    }));
                }
            });
            ui.add_space(4.);
            backup_timeline(ui, self.view.backups.as_deref());
            if self.view.backups.as_ref().is_some_and(|v| v.len() > 5) {
                ui.colored_label(p.gold, "超过五份备份，请检查是否发生轮转异常。");
            }
        });
        // 我的钥匙串（2 列实体感卡片网格）
        card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            ui.horizontal(|ui| {
                strong(ui, "我的钥匙串");
                if ui.small_button("重新检测").clicked() {
                    self.scan_usb();
                    self.refresh_dongle();
                }
            });
            if self.devices.is_empty() {
                empty_state(
                    ui,
                    "暂无已绑定钥匙记录",
                    "完成首次配对或点击「重新检测」同步已绑定的 U 盘钥匙。",
                    Some("刷新钥匙串"),
                )
                .then(|| {
                    self.scan_usb();
                    self.refresh_dongle();
                });
            } else {
                let key_drives: Vec<&Drive> = self.drives.iter().filter(|d| d.has_key).collect();
                let mut start_alias: Option<(String, String)> = None;
                let mut save_alias: Option<(String, String)> = None;
                let mut cancel_alias = false;
                let mut unlock_id: Option<String> = None;
                let mut revoke_id: Option<String> = None;
                let total = self.devices.len();
                let rows = total.div_ceil(2);
                for row in 0..rows {
                    ui.columns(2, |cols| {
                        for (col, slot_ui) in cols.iter_mut().enumerate().take(2) {
                            let idx = row * 2 + col;
                            let Some(dev) = self.devices.get(idx) else {
                                continue;
                            };
                            let alias = self.meta.aliases.get(&dev.id).cloned().unwrap_or_default();
                            let is_editing = self
                                .alias_edit
                                .as_ref()
                                .is_some_and(|(id, _)| id == &dev.id);
                            let matched_drive = key_drives
                                .iter()
                                .copied()
                                .find(|d| {
                                    !d.serial.is_empty() && d.serial.eq_ignore_ascii_case(&dev.id)
                                })
                                .or_else(|| {
                                    if total == 1 && key_drives.len() == 1 {
                                        Some(key_drives[0])
                                    } else {
                                        None
                                    }
                                });
                            let is_tpm = dev.mode.to_ascii_lowercase().contains("tpm");
                            subcard().show(slot_ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.horizontal_wrapped(|ui| {
                                    let online_col = if matched_drive.is_some() {
                                        p.mint
                                    } else {
                                        p.dim
                                    };
                                    let (dr, dot_resp) =
                                        ui.allocate_exact_size(vec2(10., 10.), Sense::hover());
                                    ui.painter().circle_filled(dr.center(), 4.0, online_col);
                                    dot_resp.on_hover_text(if let Some(d) = matched_drive {
                                        format!("已在线：{}:", d.letter)
                                    } else if key_drives.is_empty() {
                                        "离线".to_owned()
                                    } else {
                                        "检测到在线钥匙盘（多盘时请按短 ID 区分）".to_owned()
                                    });
                                    strong(
                                        ui,
                                        if alias.is_empty() {
                                            "未命名钥匙"
                                        } else {
                                            alias.as_str()
                                        },
                                    );
                                    badge(
                                        ui,
                                        if idx == 0 { p.mint } else { p.blue },
                                        if idx == 0 { "主" } else { "备" },
                                    );
                                    badge(
                                        ui,
                                        if is_tpm { p.mint } else { p.gold },
                                        if is_tpm { "TPM" } else { "DPAPI" },
                                    );
                                });
                                ui.label(
                                    RichText::new(format!("ID: {}", short_id(&dev.id)))
                                        .monospace()
                                        .size(12.5)
                                        .color(p.dim),
                                )
                                .on_hover_text(format!("完整 ID：{}\n模式：{}", dev.id, dev.mode));
                                if is_editing {
                                    if let Some((_, buf)) = self.alias_edit.as_mut() {
                                        let edit_w = (ui.available_width() - 108.).clamp(90., 220.);
                                        ui.horizontal_wrapped(|ui| {
                                            ui.add_sized(
                                                [edit_w, 30.],
                                                TextEdit::singleline(&mut **buf)
                                                    .hint_text("如：主力白盘"),
                                            );
                                            if ui.small_button("保存").clicked() {
                                                save_alias =
                                                    Some((dev.id.clone(), buf.trim().to_owned()));
                                            }
                                            if ui.small_button("取消").clicked() {
                                                cancel_alias = true;
                                            }
                                        });
                                    }
                                } else {
                                    ui.horizontal_wrapped(|ui| {
                                        if primary(ui, "设为当前") {
                                            unlock_id = Some(dev.id.clone());
                                        }
                                        if ui.button("改名").clicked() {
                                            start_alias = Some((dev.id.clone(), alias));
                                        }
                                        if danger(ui, "吊销") {
                                            revoke_id = Some(dev.id.clone());
                                        }
                                    });
                                }
                            });
                        }
                    });
                }
                if let Some((id, current)) = start_alias {
                    self.alias_edit = Some((id, field(&current)));
                }
                if let Some((id, new_name)) = save_alias {
                    if new_name.is_empty() {
                        self.meta.aliases.remove(&id);
                    } else {
                        self.meta.aliases.insert(id, new_name);
                    }
                    self.alias_edit = None;
                    if let Err(e) = native::save_ui_meta(&self.meta) {
                        self.fail(e);
                    } else {
                        self.ok("已保存钥匙别名。");
                    }
                }
                if cancel_alias {
                    self.alias_edit = None;
                }
                if let Some(id) = unlock_id {
                    let msg = format!("已将 {} 设为当前解锁盘。", short_id(&id));
                    self.task(Job::start("设为当前解锁盘", false, move |_| {
                        native::dongle_unlock_id(&id).map(|()| Outcome::Done(msg))
                    }));
                }
                if let Some(id) = revoke_id {
                    self.view.confirm = Some(Confirm::RevokeDevice(id));
                }
            }
            ui.separator();
            caption(ui, "已插入的 U 盘与可扩展介质");
            if self.drives.is_empty() {
                if empty_state(
                    ui,
                    "未检测到 USB 存储设备",
                    "插入 U 盘后会自动刷新，也可以点击下方按钮重新检测。",
                    Some("重新检测"),
                ) {
                    self.scan_usb();
                }
            } else {
                let active_key = self
                    .view
                    .key_path
                    .clone()
                    .or_else(|| s.auth.watch.as_ref().map(|w| w.path.clone()));
                let has_bind = native::has_binding();
                let mut clone_to: Option<(PathBuf, Drive)> = None;
                let mut add_dev: Option<PathBuf> = None;
                let d_rows = self.drives.len().div_ceil(2);
                for row in 0..d_rows {
                    ui.columns(2, |cols| {
                        for (col, slot_ui) in cols.iter_mut().enumerate().take(2) {
                            let Some(d) = self.drives.get(row * 2 + col) else {
                                continue;
                            };
                            subcard().show(slot_ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                ui.horizontal_wrapped(|ui| {
                                    strong(ui, d.title());
                                    caption(ui, format!("{:.1} GiB", d.bytes as f64 / 1073741824.));
                                    if d.has_key {
                                        badge(ui, p.mint, "含钥匙");
                                    } else if !d.usb {
                                        badge(ui, p.gold, "非直连 USB");
                                    }
                                    if d.preferred() {
                                        badge(ui, p.mint, "推荐");
                                    }
                                });
                                let model_txt = if d.model.is_empty() {
                                    "未知型号"
                                } else {
                                    d.model.as_str()
                                };
                                caption(ui, format!("型号 {model_txt}"));
                                if !d.has_key && d.usb {
                                    if let Some(src) = &active_key
                                        && ui.button("克隆主力钥匙到此盘").clicked()
                                    {
                                        clone_to = Some((src.clone(), d.clone()));
                                    }
                                } else if d.has_key
                                    && has_bind
                                    && ui.button("添加为备用钥匙").clicked()
                                {
                                    add_dev = Some(d.key_path());
                                }
                            });
                        }
                    });
                }
                if let Some((source, target)) = clone_to {
                    self.view.confirm = Some(Confirm::CloneKey { source, target });
                }
                if let Some(path) = add_dev {
                    self.view.confirm = Some(Confirm::AddDevice {
                        path,
                        tpm: native::tpm_ready(),
                        dpapi: false,
                    });
                }
            }
        });
        // 伴侣控制区前置为主卡
        card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            strong(ui, "伴侣守护与自动授权");
            ui.add_space(4.);
            self.dongle_controls_inner(ui, false);
        });
        // 修改主密码卡片（原地重加密，保持 FORMAT v1 与原 U 盘钥匙不变）
        card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            CollapsingHeader::new(
                RichText::new("修改主密码")
                    .size(15.5)
                    .strong()
                    .color(p.ink),
            )
            .id_salt("rekey_master_password")
            .default_open(self.rekey_hint_rebind)
            .show(ui, |ui| {
                ui.add_space(4.);
                caption(
                    ui,
                    "原地重加密当前主库（格式 v1 与三端恢复器完全兼容）。双因子库修改主密码不会更换 U 盘 vault.key；已导出的历史冷备仍使用旧主密码。",
                );
                if self.rekey_hint_rebind {
                    ui.add_space(4.);
                    badge(ui, p.gold, "请重新配对 U 盘伴侣以刷新本地 binding.dat");
                }
                ui.add_space(6.);
                line(ui, "当前主密码", &mut self.rekey_old, "输入正在使用的主密码", true);
                ui.add_space(4.);
                line(ui, "新主密码", &mut self.rekey_new, "建议至少 16 个字符或多个随机词", true);
                let strength = model::strength(&self.rekey_new).min(3);
                let lit = [0usize, 1, 2, 4][strength];
                let tone = [p.dim, p.red, p.gold, p.ok][strength];
                ui.horizontal(|ui| {
                    let gap = 6.;
                    let seg_w = ((ui.available_width() - gap * 3.) / 4.).max(24.);
                    ui.spacing_mut().item_spacing.x = gap;
                    for i in 0..4 {
                        let (r, _) = ui.allocate_exact_size(vec2(seg_w, 5.), Sense::hover());
                        ui.painter()
                            .rect_filled(r, 2.5, if i < lit { tone } else { p.edge });
                    }
                });
                ui.add_space(4.);
                line(ui, "确认新主密码", &mut self.rekey_again, "再次输入新主密码", true);
                ui.add_space(8.);
                if primary(ui, "保存新主密码") {
                    if self.rekey_old.is_empty() {
                        self.fail("请先输入当前主密码。");
                    } else if let Err(e) = model::master(&self.rekey_new, Some(&self.rekey_again)) {
                        self.fail(e);
                    } else if self.rekey_new.as_str() == self.rekey_old.as_str() {
                        self.fail("新主密码不能与当前主密码相同。");
                    } else {
                        let cx = s.context();
                        let raw_copy =
                            usbvault_platform::security::LockedSecret::bytes(usbvault_core::crypto::Secret::new(
                                s.raw.as_slice().to_vec(),
                            ));
                        let old_p = std::mem::take(&mut self.rekey_old);
                        let new_p = std::mem::take(&mut self.rekey_new);
                        let again_p = std::mem::take(&mut self.rekey_again);
                        self.task(Job::start("修改主密码", false, move |pipe| {
                            cx.rekey(raw_copy, old_p, new_p, again_p, pipe)
                        }));
                    }
                }
            });
        });
        // 折叠区 ①：冷备进阶与纸卡工具
        card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            CollapsingHeader::new(
                RichText::new("冷备进阶与纸卡工具")
                    .size(15.5)
                    .strong()
                    .color(p.ink),
            )
            .id_salt("cold_paper_tools")
            .default_open(false)
            .show(ui, |ui| {
                ui.add_space(4.);
                ui.horizontal_wrapped(|ui| {
                    if ui.button("只读恢复演练").clicked() {
                        self.view.picker = Some(Picker::new(Pick::Drill));
                    }
                    if ui.button("打开内置空白应急卡").clicked() {
                        match native::open_emergency_card() {
                            Ok(()) => self.ok("请在浏览器中使用打印功能，选择 A4 纸。"),
                            Err(e) => self.fail(e),
                        }
                    }
                    if native::ordinary(&native::home().join(native::PAPER))
                        && ui.button("启动纸卡工具").clicked()
                    {
                        self.view.confirm = Some(Confirm::Paper);
                    }
                });
                if self.meta.last_drill > 0 {
                    caption(
                        ui,
                        format!("上次恢复演练：{}", format_date(self.meta.last_drill)),
                    );
                }
                if !native::ordinary(&native::home().join(native::PAPER)) {
                    caption(
                        ui,
                        "如需制作带二维码的纸卡，请将可信的 uv-paper.exe 放到夜盾同一目录。",
                    );
                }
                caption(
                    ui,
                    "避坑提示：若使用朗科等硬件加密 U 盘，建议将 vault.key 放在普通区，避免虚拟卷号变化导致识别失败；更改主密码后请逐盘重签。",
                );
            });
        });
        // 折叠区 ②：危险操作区（仅保留全部解绑重配）
        if native::has_binding() || !self.devices.is_empty() {
            card().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                CollapsingHeader::new(RichText::new("危险操作区").size(15.5).strong().color(p.red))
                    .id_salt("dongle_danger_zone")
                    .default_open(false)
                    .show(ui, |ui| {
                        ui.add_space(4.);
                        Frame::new()
                            .fill(p.red.gamma_multiply(0.06))
                            .stroke(Stroke::new(1.0_f32, p.red.gamma_multiply(0.55)))
                            .corner_radius(10)
                            .inner_margin(12)
                            .show(ui, |ui| {
                                ui.set_min_width(ui.available_width());
                                caption(
                                    ui,
                                    "解除全部已配对钥匙后，托盘伴侣将无法自动解锁，需要重新配对。",
                                );
                                if danger(ui, "全部解绑重配") {
                                    self.view.confirm = Some(Confirm::UnbindAll);
                                }
                            });
                    });
            });
        }
    }
    pub(super) fn dialogs(&mut self, ctx: &Context) {
        if self.job.is_some() {
            return;
        }
        if let Some(picker) = &mut self.view.picker {
            let kind = picker.kind;
            if let Some(p) = picker.show(ctx) {
                self.view.picker = None;
                self.picked(kind, p);
            } else if picker.close {
                self.view.picker = None;
            }
            return;
        }
        let Some(action) = self.view.confirm.as_mut() else {
            return;
        };
        let p = palette();
        let reauth = &mut self.reauth_pass;
        let mut go = false;
        let mut close = false;
        let mut can_go = true;
        let answer = Modal::new(Id::new("confirm")).show(ctx, |ui| {
            ui.set_width(435.);
            let is_add = matches!(action, Confirm::AddDevice { .. });
            match action {
                Confirm::Bind { tpm, dpapi } | Confirm::AddDevice { tpm, dpapi, .. } => {
                    let (accent, tier) = if *tpm {
                        (p.mint, "普通确认 · TPM")
                    } else {
                        (p.gold, "高危警告 · 无 TPM")
                    };
                    let heading = match (is_add, *tpm) {
                        (false, true) => "选择首次配对方式",
                        (false, false) => "未检测到 TPM 2.0 芯片",
                        (true, true) => "添加备用钥匙",
                        (true, false) => "添加备用钥匙（未检测到 TPM 2.0）",
                    };
                    modal_header(ui, accent, tier, heading);
                    if *tpm {
                        ui.label("伴侣将在独立控制台请求主密码。配对后允许所有分组的快搜及复制，不授予程序启动权限。仅在可信本机继续。");
                        ui.radio_value(dpapi, false, "TPM 2.0 硬件密封（推荐）");
                        ui.radio_value(dpapi, true, "DPAPI + U 盘熵（显式降级）");
                    } else {
                        ui.colored_label(
                            p.gold,
                            "未检测到可用的 TPM 2.0 芯片。安全策略禁止静默降级；如需在本机使用插盘自动授权，请勾选下方显式降级确认：",
                        );
                        ui.checkbox(
                            dpapi,
                            "我已知晓无 TPM 芯片，显式降级为 Windows DPAPI + U 盘物理熵",
                        );
                        caption(
                            ui,
                            "伴侣将在独立控制台请求主密码。配对后允许所有分组的快搜及复制，不授予程序启动权限。",
                        );
                        can_go = *dpapi;
                    }
                    ui.add_space(6.);
                    ui.horizontal(|ui| {
                        close = ui.button("取消").clicked();
                        let label = if *tpm && !*dpapi {
                            if is_add { "开始添加" } else { "开始配对" }
                        } else if is_add {
                            "确认降级并添加"
                        } else {
                            "确认降级并配对"
                        };
                        go = ui
                            .add_enabled(
                                can_go,
                                Button::new(RichText::new(label).color(p.deep).strong())
                                    .fill(if *tpm { p.mint } else { p.gold })
                                    .corner_radius(9)
                                    .stroke(Stroke::NONE),
                            )
                            .clicked();
                    });
                }
                Confirm::DisableGuard | Confirm::UnbindAll | Confirm::ProxyStart => {
                    let (heading, body, button, is_danger) = match action {
                        Confirm::DisableGuard => (
                            "关闭防截屏保护？",
                            "关闭后截图工具或远程桌面可捕获主窗口内容。请重输当前主密码复验：",
                            "确认关闭",
                            true,
                        ),
                        Confirm::UnbindAll => (
                            "确认解绑全部钥匙？",
                            "将移除本机所有已配对的 U 盘记录，之后需重新配对才能使用托盘伴侣。请重输当前主密码复验：",
                            "确认解绑",
                            true,
                        ),
                        Confirm::ProxyStart => (
                            "输入主密码启动零明文代理",
                            "当前无可用托盘伴侣授权，请重输当前主密码以在内存中瞬时解锁代理（用后立即擦除）：",
                            "验证并启动",
                            false,
                        ),
                        _ => unreachable!(),
                    };
                    let (accent, tier) = if is_danger {
                        (p.red, "主密码复验 · 高危")
                    } else {
                        (p.mint, "主密码复验")
                    };
                    modal_header(ui, accent, tier, heading);
                    ui.label(body);
                    ui.add_space(4.);
                    subcard().show(ui, |ui| {
                        ui.set_min_width(ui.available_width());
                        line(ui, "当前主密码", reauth, "输入主密码", true);
                    });
                    can_go = !reauth.is_empty();
                    ui.add_space(6.);
                    ui.horizontal(|ui| {
                        close = ui.button("取消").clicked();
                        go = ui
                            .add_enabled(
                                can_go,
                                if is_danger {
                                    Button::new(RichText::new(button).color(p.red).strong())
                                        .fill(p.red.gamma_multiply(0.18))
                                        .corner_radius(9)
                                        .stroke(Stroke::new(1.0_f32, p.red.gamma_multiply(0.45)))
                                } else {
                                    Button::new(RichText::new(button).strong().color(p.deep))
                                        .fill(p.mint)
                                        .corner_radius(9)
                                        .stroke(Stroke::NONE)
                                },
                            )
                            .clicked();
                    });
                }
                Confirm::CloneKey { source, target } => {
                    modal_header(
                        ui,
                        p.mint,
                        "普通确认",
                        &format!("确认克隆主力钥匙到 {}: 盘？", target.letter),
                    );
                    ui.label(format!(
                        "源钥匙：{}\n目标盘：{}\n克隆后请将两把 U 盘分开物理存放，并按需点击「添加为备用钥匙」。",
                        source.to_string_lossy(),
                        target.title()
                    ));
                    ui.add_space(6.);
                    ui.horizontal(|ui| {
                        close = ui.button("取消").clicked();
                        go = primary(ui, "确认克隆");
                    });
                }
                _ => {
                    let (accent, tier, heading, body, button, is_danger) = match action {
                        Confirm::Delete(_) => (
                            p.red,
                            "高危警告",
                            "确认删除这条记录？",
                            "当前条目及库内历史将一同移除。已存在的滚动密文备份仍可能包含旧版本。",
                            "确认删除",
                            true,
                        ),
                        Confirm::Restore(..) => (
                            p.blue,
                            "普通确认",
                            "恢复选中的历史版本？",
                            "会恢复全部字段和动态码配置。当前版本将进入历史，外部服务保持原状。",
                            "确认恢复",
                            false,
                        ),
                        Confirm::Baseline => (
                            p.blue,
                            "普通确认",
                            "将本次风险加入已知忽略清单？",
                            "将重新扫描并记录相对路径和脱敏指纹。新清单会隐藏后续匹配项，请先确认没有真实凭据。原清单会保留为 .previous 文件。",
                            "确认生成",
                            false,
                        ),
                        Confirm::Paper => (
                            p.blue,
                            "普通确认",
                            "打开纸卡工具？",
                            "工具将在独立窗口请求词串或扫码输入，并在程序旁写入最终敏感 SVG 纸卡。请在可信离线介质操作，避免屏幕录制和云打印。",
                            "启动工具",
                            false,
                        ),
                        Confirm::RevokeDevice(_) => (
                            p.red,
                            "高危警告",
                            "确认吊销这把钥匙？",
                            "吊销后该 U 盘将不能再用于本机托盘自动解锁（U 盘上的原钥匙文件不会被删除）。",
                            "确认吊销",
                            true,
                        ),
                        Confirm::DiscardClose => (
                            p.gold,
                            "高危警告",
                            "放弃未保存的修改并退出？",
                            "当前编辑窗口还有未保存的草稿。确认退出将丢弃草稿并锁库联动锁定伴侣。",
                            "丢弃并关闭",
                            true,
                        ),
                        Confirm::Bind { .. }
                        | Confirm::AddDevice { .. }
                        | Confirm::DisableGuard
                        | Confirm::UnbindAll
                        | Confirm::ProxyStart
                        | Confirm::CloneKey { .. } => unreachable!(),
                    };
                    modal_header(ui, accent, tier, heading);
                    ui.label(body);
                    ui.add_space(6.);
                    ui.horizontal(|ui| {
                        close = ui
                            .button(if matches!(action, Confirm::DiscardClose) {
                                "继续编辑"
                            } else {
                                "取消"
                            })
                            .clicked();
                        go = if is_danger {
                            danger(ui, button)
                        } else {
                            primary(ui, button)
                        };
                    });
                }
            }
        });
        if go && can_go {
            let action = self.view.confirm.take().unwrap();
            match action {
                Confirm::Baseline => self.scan(true),
                Confirm::DisableGuard => {
                    let verified = self
                        .session
                        .as_ref()
                        .is_some_and(|s| s.auth.verify_master(&self.reauth_pass));
                    self.reauth_pass.zeroize();
                    if !verified {
                        self.fail("主密码验证未通过，防截屏保护保持开启。");
                    } else if native::affinity(self.hwnd, false) {
                        self.guarded = false;
                        self.ok("已关闭防截屏保护，使用完毕建议及时重新开启。");
                    } else {
                        self.fail("系统未能确认防截屏设置，请核对显示驱动。");
                    }
                }
                Confirm::CloneKey { source, target } => {
                    match native::clone_keyfile(&source, &target) {
                        Ok(()) => {
                            self.scan_usb();
                            self.ok(format!(
                                "已安全克隆钥匙到 {}:，并建议随后点击「添加为备用钥匙」。",
                                target.letter
                            ));
                        }
                        Err(e) => self.fail(e),
                    }
                }
                Confirm::ProxyStart => {
                    let verified = self
                        .session
                        .as_ref()
                        .is_some_and(|s| s.auth.verify_master(&self.reauth_pass));
                    if !verified {
                        self.reauth_pass.zeroize();
                        self.fail("主密码验证未通过，未启动零明文代理。");
                    } else {
                        let routes_path = native::home().join("proxy-routes.toml");
                        let key_path = if self.view.two {
                            self.view.key_path.clone().or_else(|| {
                                self.session
                                    .as_ref()
                                    .and_then(|s| s.auth.watch.as_ref().map(|w| w.path.clone()))
                            })
                        } else {
                            None
                        };
                        let master = std::mem::take(&mut self.reauth_pass);
                        self.task(Job::start("启动零明文代理", true, move |pipe| {
                            jobs::start_proxy_with_password(routes_path, key_path, master, pipe)
                        }));
                    }
                }
                Confirm::Bind { dpapi, .. } => {
                    let key = self.view.key_path.clone().or_else(|| {
                        self.session
                            .as_ref()
                            .and_then(|s| s.auth.watch.as_ref().map(|w| w.path.clone()))
                    });
                    let Some(key) = key else {
                        self.fail("双因子库且钥匙在位时才能配对。");
                        return;
                    };
                    let backend = if dpapi { "dpapi" } else { "tpm" };
                    self.task(Job::start(
                        "等待伴侣窗口配对（请在新弹出的黑色窗口输入主密码）",
                        false,
                        move |pipe| {
                            native::bind_dongle(&key, backend, || pipe.live()).map(Outcome::Done)
                        },
                    ));
                }
                Confirm::AddDevice { path, dpapi, .. } => {
                    let backend = if dpapi { "dpapi" } else { "tpm" };
                    self.task(Job::start(
                        "等待伴侣窗口添加备用钥匙（请在新弹出的黑色窗口输入主密码）",
                        false,
                        move |pipe| {
                            native::add_dongle_device(&path, backend, || pipe.live())
                                .map(Outcome::Done)
                        },
                    ));
                }
                Confirm::RevokeDevice(id) => {
                    self.task(Job::start("吊销钥匙", false, move |_| {
                        native::dongle_revoke_device(&id).map(Outcome::Done)
                    }));
                }
                Confirm::UnbindAll => {
                    let verified = self
                        .session
                        .as_ref()
                        .is_some_and(|s| s.auth.verify_master(&self.reauth_pass));
                    self.reauth_pass.zeroize();
                    if !verified {
                        self.fail("主密码验证未通过，未解绑任何钥匙。");
                    } else {
                        self.task(Job::start("解绑全部钥匙", false, |_| {
                            native::dongle_unbind().map(Outcome::Done)
                        }));
                    }
                }
                Confirm::DiscardClose => {
                    self.begin_close();
                }
                Confirm::Paper => match native::launch(native::PAPER, "", None) {
                    Ok(()) => self.ok("已请求打开独立窗口，请按工具提示完成并核实结果。"),
                    Err(e) => self.fail(e),
                },
                Confirm::Delete(id) | Confirm::Restore(id, _) => {
                    let Some(s) = &self.session else { return };
                    let index = if let Confirm::Restore(_, n) = action {
                        Some(n)
                    } else {
                        None
                    };
                    let result = model::change(&s.raw, id, index);
                    match result {
                        Ok(raw) => {
                            let cx = s.context();
                            self.task(Job::start("保存密码库", false, move |pipe| {
                                cx.save(raw, index.map(|_| id), pipe)
                            }));
                        }
                        Err(e) => self.fail(e),
                    }
                }
            }
        } else if close || answer.should_close() {
            self.reauth_pass.zeroize();
            self.view.confirm = None;
        }
    }
}
