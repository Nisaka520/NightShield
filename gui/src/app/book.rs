use super::*;
use eframe::egui::text::{LayoutJob, TextWrapping};
use std::collections::BTreeMap;
use usbvault_core::{
    credentials,
    vault::{Entry, Totp},
};

fn otp_eq(a: Option<Totp<'_>>, b: Option<Totp<'_>>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(x), Some(y)) => {
            x.seed == y.seed
                && x.algorithm == y.algorithm
                && x.digits == y.digits
                && x.period == y.period
        }
        _ => false,
    }
}
fn format_totp(code: &str) -> String {
    if code.is_ascii() {
        match code.len() {
            6 => return format!("{} {}", &code[..3], &code[3..]),
            8 => return format!("{} {}", &code[..4], &code[4..]),
            _ => {}
        }
    }
    code.to_owned()
}
fn relative_time(age_secs: u64) -> String {
    if age_secs < 60 {
        "刚刚".to_owned()
    } else if age_secs < 3600 {
        format!("{} 分钟前", age_secs / 60)
    } else if age_secs < 86400 {
        format!("{} 小时前", age_secs / 3600)
    } else {
        format!("{} 天前", age_secs / 86400)
    }
}
fn pct_decode(input: &str) -> Option<String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let hi = (bytes.get(i + 1).copied()? as char).to_digit(16)?;
            let lo = (bytes.get(i + 2).copied()? as char).to_digit(16)?;
            out.push(((hi << 4) | lo) as u8);
            i += 3;
        } else {
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}
pub(crate) fn parse_otpauth(uri: &str) -> Option<(String, u8, u8, u32)> {
    let s = uri.trim();
    let rest = s
        .get(..15)
        .filter(|p| p.eq_ignore_ascii_case("otpauth://totp/"))
        .map(|_| &s[15..])?;
    let without_frag = rest.split('#').next().unwrap_or(rest);
    let (_, query) = without_frag.split_once('?')?;
    let mut secret: Option<String> = None;
    let mut algorithm: u8 = 1;
    let mut digits: u8 = 6;
    let mut period: u32 = 30;
    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
        if k.eq_ignore_ascii_case("secret") {
            let decoded = pct_decode(v)?;
            let trimmed = decoded.trim();
            if !trimmed.is_empty() {
                secret = Some(trimmed.to_owned());
            }
        } else if k.eq_ignore_ascii_case("algorithm") {
            let alg = pct_decode(v)?;
            algorithm = match alg.trim().to_ascii_uppercase().as_str() {
                "SHA1" | "SHA-1" => 1,
                "SHA256" | "SHA-256" => 2,
                "SHA512" | "SHA-512" => 3,
                _ => return None,
            };
        } else if k.eq_ignore_ascii_case("digits") {
            let d = pct_decode(v)?;
            digits = match d.trim() {
                "6" => 6,
                "8" => 8,
                _ => return None,
            };
        } else if k.eq_ignore_ascii_case("period") {
            let p = pct_decode(v)?;
            period = match p.trim() {
                "30" => 30,
                "60" => 60,
                _ => return None,
            };
        }
    }
    Some((secret?, algorithm, digits, period))
}

fn group_color(group: &str, p: Palette) -> Color32 {
    if group.is_empty() {
        return p.dim;
    }
    let mut hash: u32 = 2166136261;
    for b in group.bytes() {
        hash ^= b as u32;
        hash = hash.wrapping_mul(16777619);
    }
    match hash % 4 {
        0 => p.mint,
        1 => p.blue,
        2 => p.gold,
        _ => group_fourth_accent(p),
    }
}

fn first_glyph(title: &str) -> String {
    title
        .trim()
        .chars()
        .next()
        .map(|c| c.to_uppercase().collect::<String>())
        .unwrap_or_else(|| "?".to_owned())
}

fn diff_summary(
    old: &usbvault_core::vault::Snapshot<'_>,
    cur: &usbvault_core::vault::Snapshot<'_>,
) -> String {
    let mut changed = Vec::new();
    if old.title != cur.title {
        changed.push("名称");
    }
    if old.username != cur.username {
        changed.push("用户名");
    }
    if old.password != cur.password {
        changed.push("密码");
    }
    if old.group != cur.group {
        changed.push("分组");
    }
    if old.url != cur.url {
        changed.push("网址");
    }
    if old.notes != cur.notes {
        changed.push("备注");
    }
    if !otp_eq(old.totp, cur.totp) {
        changed.push("动态码");
    }
    if old.tags != cur.tags {
        changed.push("标签");
    }
    if changed.is_empty() {
        "与当前内容一致".to_owned()
    } else {
        format!("与当前差异：{}", changed.join("、"))
    }
}

fn audit_score(rows: &[Finding]) -> u32 {
    if rows.is_empty() {
        return 100;
    }
    let penalty: u32 = rows
        .iter()
        .map(|f| {
            let mut w = 0u32;
            if f.weak {
                w += 30;
            }
            if f.cluster > 0 {
                w += 25;
            }
            if f.age > 365 {
                w += 20;
            } else if f.age > 180 {
                w += 12;
            }
            if f.missing {
                w += 10;
            }
            w.min(85)
        })
        .sum();
    let avg = (penalty as f32) / (rows.len() as f32);
    (100. - avg).round().clamp(0., 100.) as u32
}

fn filter_row(ui: &mut Ui, label: &str, count: usize, on: bool, p: Palette) -> bool {
    let h = 30.;
    let (rect, res) = ui.allocate_exact_size(vec2(ui.available_width(), h), Sense::click());
    let paint = ui.painter_at(rect);
    let fill = if on {
        p.active
    } else if res.hovered() {
        p.elevated
    } else {
        Color32::TRANSPARENT
    };
    paint.rect_filled(rect, R_SM, fill);
    if on {
        paint.rect_filled(
            Rect::from_min_size(rect.min + vec2(0., 6.), vec2(3., h - 12.)),
            2.,
            p.mint,
        );
    }
    let count_text = count.to_string();
    let count_galley = paint.layout_no_wrap(
        count_text,
        FontId::proportional(11.5),
        if on { p.mint } else { p.dim },
    );
    let pill_w = (count_galley.size().x + 12.).max(22.);
    let pill_rect = Rect::from_center_size(
        pos2(rect.right() - 8. - pill_w * 0.5, rect.center().y),
        vec2(pill_w, 18.),
    );
    paint.rect_filled(
        pill_rect,
        9.,
        if on {
            p.mint.gamma_multiply(0.18)
        } else {
            p.edge.gamma_multiply(0.5)
        },
    );
    paint.galley(
        pill_rect.center() - count_galley.size() * 0.5,
        count_galley,
        if on { p.mint } else { p.dim },
    );

    let text_x = rect.left() + 10.;
    let text_max_w = (pill_rect.left() - text_x - 6.).max(24.);
    let mut job = LayoutJob::single_section(
        label.to_owned(),
        TextFormat::simple(FontId::proportional(13.5), if on { p.mint } else { p.ink }),
    );
    job.wrap = TextWrapping {
        max_width: text_max_w,
        max_rows: 1,
        break_anywhere: true,
        overflow_character: Some('…'),
    };
    let label_galley = paint.layout_job(job);
    paint.galley(
        pos2(text_x, rect.center().y - label_galley.size().y * 0.5),
        label_galley,
        if on { p.mint } else { p.ink },
    );

    res.on_hover_cursor(CursorIcon::PointingHand).clicked()
}

fn filters(
    ui: &mut Ui,
    heading: &str,
    total: usize,
    counts: &BTreeMap<String, usize>,
    current: &mut Option<Text>,
    p: Palette,
) {
    ui.label(RichText::new(heading).size(12.5).strong().color(p.dim));
    ui.add_space(2.);
    if filter_row(ui, "全部", total, current.is_none(), p) {
        *current = None;
    }
    for (name, &cnt) in counts {
        let on = current.as_ref().map(|t| t.as_str()) == Some(name.as_str());
        let label = if name.is_empty() {
            "未分组"
        } else {
            name.as_str()
        };
        if filter_row(ui, label, cnt, on, p) {
            *current = Some(field(name));
        }
    }
}

fn show_field(ui: &mut Ui, heading: &str, value: &str) {
    if !value.is_empty() {
        caption(ui, heading);
        ui.add(Label::new(value).wrap().selectable(false));
    }
}

fn generate(ui: &mut Ui, d: &mut Draft) -> Option<&'static str> {
    let mut err = None;
    for (name, phrase, n) in [("生成强密码", false, 24), ("生成 8 词短语", true, 8)] {
        if ui.button(name).clicked() {
            match credentials::generate(phrase, n) {
                Ok(t) => d.pass = t,
                Err(_) => err = Some("系统随机源不可用。"),
            }
        }
    }
    err
}

impl App {
    pub(super) fn book(&mut self, ui: &mut Ui, s: &Session) {
        let p = palette();
        let cache = &s.cache;
        let shortcuts_ok = self.view.draft.is_none()
            && self.view.confirm.is_none()
            && self.view.picker.is_none()
            && !ui.ctx().wants_keyboard_input();
        if shortcuts_ok && ui.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::N)) {
            self.view.edit_return_page = None;
            self.view.draft = Some(Draft::load(None));
            self.view.reveal = None;
            return;
        }
        ui.horizontal(|ui| {
            ui.heading("密钥库");
            badge(ui, p.dim, format!("{} 条记录", cache.metas.len()));
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let (rect, res) = ui.allocate_exact_size(vec2(114., 36.), Sense::click());
                let fill = p.mint;
                let paint = ui.painter();
                paint.rect_filled(rect, 8, fill);
                if res.hovered() {
                    paint.rect_filled(
                        rect,
                        8,
                        if p.light {
                            Color32::BLACK.gamma_multiply(0.08)
                        } else {
                            Color32::WHITE.gamma_multiply(0.10)
                        },
                    );
                }
                let galley = paint.layout_no_wrap(
                    "新增条目".to_owned(),
                    FontId::proportional(14.).clone(),
                    p.deep,
                );
                let total_w = 14. + 6. + galley.size().x;
                let sx = rect.center().x - total_w * 0.5;
                paint_ui_icon(
                    paint,
                    Rect::from_center_size(pos2(sx + 7., rect.center().y), Vec2::splat(14.)),
                    UiIcon::Plus,
                    p.deep,
                );
                paint.galley(
                    pos2(sx + 20., rect.center().y - galley.size().y * 0.5),
                    galley,
                    p.deep,
                );
                if res.on_hover_cursor(CursorIcon::PointingHand).clicked() {
                    self.view.edit_return_page = None;
                    self.view.draft = Some(Draft::load(None));
                }
            });
        });
        ui.add_space(3.);
        let search_id = Id::new("book_search");
        if self.view.draft.is_none()
            && self.view.confirm.is_none()
            && self.view.picker.is_none()
            && ui.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::F))
        {
            ui.memory_mut(|m| m.request_focus(search_id));
        }
        let query_non_empty = !self.view.filter.query.is_empty();
        ui.horizontal(|ui| {
            let reserve = if query_non_empty { 62. } else { 0. };
            let box_w = (ui.available_width() - reserve).max(120.);
            Frame::new()
                .fill(p.elevated)
                .stroke(Stroke::new(
                    1_f32,
                    if ui.memory(|m| m.has_focus(search_id)) {
                        p.mint
                    } else {
                        p.edge
                    },
                ))
                .corner_radius(8)
                .inner_margin(Margin::symmetric(10, 0))
                .show(ui, |ui| {
                    ui.set_width((box_w - 22.).max(100.));
                    ui.horizontal(|ui| {
                        ui.spacing_mut().item_spacing.x = 6.;
                        ui_icon(ui, UiIcon::Search, 14., p.dim);
                        let mut response = TextEdit::singleline(&mut *self.view.filter.query)
                            .id(search_id)
                            .frame(false)
                            .hint_text(
                                RichText::new(
                                    "搜索名称、用户名、网址、分组或标签   ·   Ctrl+F 聚焦 · Ctrl+N 新建",
                                )
                                .color(p.dim),
                            )
                            .margin(Margin::symmetric(2, 9))
                            .desired_width(ui.available_width())
                            .show(ui);
                        response.state.clear_undoer();
                        response.state.store(ui.ctx(), response.response.id);
                    });
                });
            if query_non_empty && ui.small_button("清空").clicked() {
                self.view.filter.query = Text::default();
            }
        });
        ui.add_space(6.);
        if cache.metas.is_empty() {
            card().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    ui.add_space(24.);
                    if empty_state(
                        ui,
                        "从第一条记录开始",
                        "填写名称、用户名和密码，也可以让夜盾帮你生成强密码。",
                        Some("新增第一条记录"),
                    ) {
                        self.view.edit_return_page = None;
                        self.view.draft = Some(Draft::load(None));
                    }
                    if ui.button("从旧环境文件迁移").clicked() {
                        self.view.page = Page::Privacy;
                        self.view.privacy = 2;
                    }
                    ui.add_space(24.);
                });
            });
            return;
        }

        let group_filter = self.view.filter.group.as_ref().map(|t| t.as_str());
        let tag_filter = self.view.filter.tag.as_ref().map(|t| t.as_str());
        let items: Vec<_> = cache
            .metas
            .iter()
            .filter(|m| m.matches_filter(self.view.filter.query.as_str(), group_filter, tag_filter))
            .collect();
        if !items.iter().any(|m| Some(m.id) == self.view.selected) {
            self.view.select(items.first().map(|m| m.id));
        }
        if !items.is_empty() && shortcuts_ok {
            let delta = if ui.input(|i| i.key_pressed(Key::ArrowDown)) {
                1isize
            } else if ui.input(|i| i.key_pressed(Key::ArrowUp)) {
                -1isize
            } else {
                0
            };
            if delta != 0 {
                let cur_idx = items
                    .iter()
                    .position(|m| Some(m.id) == self.view.selected)
                    .unwrap_or(0) as isize;
                let next_idx = (cur_idx + delta).clamp(0, items.len() as isize - 1) as usize;
                self.view.select(Some(items[next_idx].id));
            }
        }

        let w = ui.available_width();
        let h = (ui.available_height() - 2.).max(160.);
        let gap = ui.spacing().item_spacing.x;
        let filter_w = (w * 0.16).clamp(140., 200.);
        let list_w = (w * 0.31).clamp(210., 350.);
        let detail_w = (w - filter_w - list_w - 2. * gap).max(240.);
        let has_filter = !self.view.filter.query.is_empty()
            || self.view.filter.group.is_some()
            || self.view.filter.tag.is_some();

        ui.horizontal_top(|ui| {
            // 左栏：轻量 rail 面板（取消 card 套娃）
            ui.allocate_ui_with_layout(vec2(filter_w, h), Layout::top_down(Align::Min), |ui| {
                Frame::new()
                    .fill(p.rail)
                    .corner_radius(R_MD)
                    .inner_margin(12)
                    .show(ui, |ui| {
                        ui.set_width((filter_w - 24.).max(80.));
                        ui.set_height((h - 24.).max(80.));
                        ScrollArea::vertical().id_salt("filters").show(ui, |ui| {
                            filters(
                                ui,
                                "分组",
                                cache.metas.len(),
                                &cache.group_counts,
                                &mut self.view.filter.group,
                                p,
                            );
                            if !cache.tag_counts.is_empty() {
                                ui.add_space(10.);
                                ui.separator();
                                ui.add_space(4.);
                                filters(
                                    ui,
                                    "标签",
                                    cache.metas.len(),
                                    &cache.tag_counts,
                                    &mut self.view.filter.tag,
                                    p,
                                );
                            }
                            if has_filter {
                                ui.add_space(10.);
                                ui.separator();
                                ui.add_space(4.);
                                if ui.small_button("清除筛选").clicked() {
                                    self.view.filter = Filter::default();
                                }
                            }
                        });
                    });
            });

            // 同一行高用于虚拟滚动和实际绘制。
            ui.allocate_ui_with_layout(vec2(list_w, h), Layout::top_down(Align::Min), |ui| {
                Frame::new()
                    .fill(Color32::TRANSPARENT)
                    .inner_margin(Margin::symmetric(6, 4))
                    .show(ui, |ui| {
                        let inner_w = (list_w - 12.).max(120.);
                        ui.set_width(inner_w);
                        ui.set_height((h - 8.).max(80.));
                        ui.spacing_mut().item_spacing.y = 3.;
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(if has_filter {
                                    "筛选结果"
                                } else {
                                    "全部条目"
                                })
                                .size(13.5)
                                .strong()
                                .color(p.ink),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                ui.label(
                                    RichText::new(format!("{} 条", items.len()))
                                        .size(12.5)
                                        .color(p.dim),
                                );
                            });
                        });
                        ui.add_space(5.);
                        let row_h = if h < 570. { 54. } else { 60. };
                        if items.is_empty() {
                            ui.add_space(24.);
                            if empty_state(
                                ui,
                                "没有匹配的记录",
                                "换个关键词试试，或清除当前筛选。",
                                Some("清除筛选"),
                            ) {
                                self.view.filter = Filter::default();
                            }
                        } else {
                            ScrollArea::vertical().id_salt("entries").show_rows(
                                ui,
                                row_h,
                                items.len(),
                                |ui, range| {
                                    for i in range {
                                        let m = items[i];
                                        let on = Some(m.id) == self.view.selected;
                                        let (outer, r) = ui.allocate_exact_size(
                                            vec2(ui.available_width(), row_h),
                                            Sense::click(),
                                        );
                                        let rect = outer.shrink2(vec2(1., 1.));
                                        let paint = ui.painter_at(outer);
                                        let fill = if on {
                                            p.active
                                        } else if r.hovered() {
                                            p.elevated
                                        } else {
                                            Color32::TRANSPARENT
                                        };
                                        paint.rect_filled(rect, R_SM, fill);
                                        if on {
                                            paint.rect_stroke(
                                                rect,
                                                R_SM,
                                                Stroke::new(1.5_f32, p.mint.gamma_multiply(0.42)),
                                                StrokeKind::Inside,
                                            );
                                            paint.rect_filled(
                                                Rect::from_min_size(
                                                    rect.min + vec2(0., 10.),
                                                    vec2(3., rect.height() - 20.),
                                                ),
                                                2.,
                                                p.mint,
                                            );
                                        } else if !r.hovered() {
                                            paint.line_segment(
                                                [
                                                    pos2(rect.left() + 48., outer.bottom() - 0.5),
                                                    pos2(rect.right() - 6., outer.bottom() - 0.5),
                                                ],
                                                Stroke::new(1_f32, p.edge.gamma_multiply(0.35)),
                                            );
                                        }

                                        // 左侧头像徽章
                                        let avatar_rect = Rect::from_center_size(
                                            pos2(rect.left() + 26., rect.center().y),
                                            vec2(32., 32.),
                                        );
                                        let glyph = first_glyph(&m.title);
                                        let tone = group_color(&m.group, p);
                                        ui.scope_builder(
                                            UiBuilder::new().max_rect(avatar_rect),
                                            |ui| {
                                                avatar_badge(ui, &glyph, 32., tone);
                                            },
                                        );

                                        // 右侧 2FA 微徽章
                                        let mut right_reserve = 10.;
                                        if m.has_totp {
                                            let badge_rect = Rect::from_center_size(
                                                pos2(rect.right() - 25., rect.center().y),
                                                vec2(34., 18.),
                                            );
                                            paint.rect_filled(
                                                badge_rect,
                                                9.,
                                                p.mint.gamma_multiply(0.14),
                                            );
                                            paint.rect_stroke(
                                                badge_rect,
                                                9.,
                                                Stroke::new(1_f32, p.mint.gamma_multiply(0.35)),
                                                StrokeKind::Inside,
                                            );
                                            paint.text(
                                                badge_rect.center(),
                                                Align2::CENTER_CENTER,
                                                "2FA",
                                                FontId::proportional(11.5),
                                                p.mint,
                                            );
                                            right_reserve = 48.;
                                        }

                                        // 标题 + 副标
                                        let text_x = rect.left() + 50.;
                                        let text_w =
                                            (rect.right() - right_reserve - text_x).max(40.);
                                        let title_str = m.title.lines().next().unwrap_or("");
                                        let sub_str = if m.username.is_empty() {
                                            "未填用户名"
                                        } else {
                                            m.username.lines().next().unwrap_or("")
                                        };

                                        let mut tjob = LayoutJob::single_section(
                                            title_str.to_owned(),
                                            TextFormat::simple(
                                                FontId::proportional(14.5),
                                                if on { p.mint } else { p.ink },
                                            ),
                                        );
                                        tjob.wrap = TextWrapping {
                                            max_width: text_w,
                                            max_rows: 1,
                                            break_anywhere: true,
                                            overflow_character: Some('…'),
                                        };
                                        let tgalley = paint.layout_job(tjob);
                                        paint.galley(
                                            pos2(text_x, rect.center().y - 20.),
                                            tgalley,
                                            if on { p.mint } else { p.ink },
                                        );

                                        let mut sjob = LayoutJob::single_section(
                                            sub_str.to_owned(),
                                            TextFormat::simple(FontId::proportional(12.5), p.dim),
                                        );
                                        sjob.wrap = TextWrapping {
                                            max_width: text_w,
                                            max_rows: 1,
                                            break_anywhere: true,
                                            overflow_character: Some('…'),
                                        };
                                        let sgalley = paint.layout_job(sjob);
                                        paint.galley(
                                            pos2(text_x, rect.center().y + 2.),
                                            sgalley,
                                            p.dim,
                                        );

                                        if r.on_hover_cursor(CursorIcon::PointingHand).clicked() {
                                            self.view.select(Some(m.id));
                                        }
                                    }
                                },
                            );
                        }
                    });
            });

            // 右栏：独享实体 card()，仅在需要详情时按需解析 Vault
            ui.allocate_ui_with_layout(vec2(detail_w, h), Layout::top_down(Align::Min), |ui| {
                card().inner_margin(20).show(ui, |ui| {
                    ui.set_width((detail_w - 42.).max(140.));
                    ui.set_height((h - 42.).max(80.));
                    ScrollArea::vertical()
                        .id_salt(("detail", self.view.selected))
                        .show(ui, |ui| {
                            if let Some(sel_id) = self.view.selected {
                                match s.try_data() {
                                    Ok(db) => {
                                        if let Some(e) = db.entries.iter().find(|e| e.id == sel_id)
                                        {
                                            if shortcuts_ok {
                                                self.handle_entry_shortcuts(ui, e);
                                            }
                                            self.detail(ui, e);
                                        } else if empty_state(
                                            ui,
                                            "没有匹配的记录",
                                            "换个关键词试试，或清除当前筛选。",
                                            Some("清除筛选"),
                                        ) {
                                            self.view.filter = Filter::default();
                                        }
                                    }
                                    Err(err) => {
                                        ui.colored_label(p.red, err);
                                    }
                                }
                            } else if empty_state(
                                ui,
                                "没有匹配的记录",
                                "换个关键词试试，或清除当前筛选。",
                                Some("清除筛选"),
                            ) {
                                self.view.filter = Filter::default();
                            }
                        });
                });
            });
        });
    }

    fn handle_entry_shortcuts(&mut self, ui: &mut Ui, e: &Entry<'_>) {
        let s = &e.current;
        if ui.input_mut(|i| {
            i.consume_key(Modifiers::NONE, Key::Enter) || i.consume_key(Modifiers::COMMAND, Key::C)
        }) {
            if !s.password.is_empty() {
                self.copy(s.password);
                if self.clip.is_some() {
                    self.ok("已复制密码（15 秒后自动清空）。");
                }
            }
        } else if ui.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::T)) {
            if let Some(t) = s.totp
                && let Ok(code) = credentials::code(t, model::now())
            {
                self.copy(&code);
                if self.clip.is_some() {
                    self.ok("已复制动态验证码（15 秒后自动清空）。");
                }
            }
        } else if ui.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::U)) {
            if !s.username.is_empty() {
                self.copy(s.username);
                if self.clip.is_some() {
                    self.ok("已复制用户名（15 秒后自动清空）。");
                }
            }
        } else if ui.input_mut(|i| i.consume_key(Modifiers::COMMAND | Modifiers::SHIFT, Key::R)) {
            if !s.group.is_empty() && !s.title.is_empty() {
                self.copy(&format!("uvref://{}/{}", s.group, s.title));
                if self.clip.is_some() {
                    self.ok("已复制代理引用（15 秒后自动清空）。");
                }
            }
        } else if ui.input_mut(|i| i.consume_key(Modifiers::COMMAND, Key::E)) {
            self.view.edit_return_page = None;
            self.view.draft = Some(Draft::load(Some(e)));
            self.view.reveal = None;
        }
    }

    fn detail(&mut self, ui: &mut Ui, e: &Entry<'_>) {
        let p = palette();
        let s = &e.current;
        let now = model::now();

        // Hero 区：头像徽章 + 20pt 大字标题 + 分组/标签徽章
        ui.horizontal(|ui| {
            let tone = group_color(s.group, p);
            avatar_badge(ui, &first_glyph(s.title), 40., tone);
            ui.add_space(6.);
            ui.vertical(|ui| {
                ui.spacing_mut().item_spacing.y = 4.;
                ui.add(
                    Label::new(RichText::new(s.title).size(20.).strong().color(p.ink))
                        .wrap()
                        .selectable(false),
                );
                ui.horizontal_wrapped(|ui| {
                    if !s.group.is_empty() {
                        badge(ui, tone, s.group);
                    }
                    for t in &s.tags {
                        badge(ui, p.dim, *t);
                    }
                    if s.totp.is_some() {
                        badge(ui, p.mint, "已启 2FA");
                    }
                });
            });
        });

        ui.add_space(10.);

        // 主按钮 + 快捷操作同排聚合
        ui.horizontal_wrapped(|ui| {
            if s.password.is_empty() {
                let btn = Button::new(RichText::new("复制密码").strong().color(p.dim))
                    .fill(p.elevated)
                    .stroke(Stroke::new(1_f32, p.edge))
                    .corner_radius(R_SM)
                    .min_size(vec2(96., 36.));
                ui.add_enabled(false, btn);
            } else if primary(ui, "复制密码") {
                self.copy(s.password);
            }
            if !s.username.is_empty() && ui.button("复制用户名").clicked() {
                self.copy(s.username);
            }
            if !s.group.is_empty() && !s.title.is_empty() && ui.button("复制代理引用").clicked()
            {
                self.copy(&format!("uvref://{}/{}", s.group, s.title));
                if self.clip.is_some() {
                    self.ok("已复制代理引用（15 秒后自动清空）。");
                }
            }
            if ui.button("编辑条目").clicked() {
                self.view.edit_return_page = None;
                self.view.draft = Some(Draft::load(Some(e)));
                self.view.reveal = None;
            }
        });

        ui.add_space(8.);
        ui.separator();
        ui.add_space(6.);

        // 用户名字段
        if !s.username.is_empty() {
            subcard().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                caption(ui, "用户名");
                ui.add(
                    Label::new(RichText::new(s.username).size(15.).color(p.ink))
                        .wrap()
                        .selectable(false),
                );
            });
            ui.add_space(6.);
        }

        // 密码区域：subcard() 胶囊遮罩 + 底边 3px p.gold 倒计时条
        let pw_revealed = self.view.reveal;
        let pw_inner = subcard()
            .inner_margin(Margin::symmetric(14, 12))
            .show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.horizontal(|ui| {
                    caption(ui, "密码");
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if !s.password.is_empty() {
                            let on = pw_revealed.is_some();
                            if eye(ui, on) {
                                self.view.reveal = if on { None } else { Some(Instant::now()) };
                            }
                        }
                    });
                });
                ui.add_space(2.);
                if s.password.is_empty() {
                    ui.colored_label(p.dim, "未填写");
                } else if pw_revealed.is_some() {
                    ui.add(
                        Label::new(
                            RichText::new(s.password)
                                .font(FontId::monospace(15.5))
                                .color(p.ink),
                        )
                        .wrap()
                        .selectable(false),
                    );
                } else {
                    ui.label(
                        RichText::new("● ● ● ● ● ● ● ● ● ●")
                            .font(FontId::monospace(15.))
                            .color(p.dim),
                    );
                }
            });
        if let Some(t) = pw_revealed
            && !s.password.is_empty()
        {
            let ratio = (1. - t.elapsed().as_secs_f32() / model::PEEK as f32).clamp(0., 1.);
            let r = pw_inner.response.rect;
            let strip = Rect::from_min_max(
                pos2(r.left() + 6., r.bottom() - 3.),
                pos2(r.right() - 6., r.bottom()),
            );
            let paint = ui.painter();
            paint.rect_filled(strip, 2., p.edge.gamma_multiply(0.6));
            if ratio > 0. {
                let active =
                    Rect::from_min_size(strip.min, vec2(strip.width() * ratio, strip.height()));
                paint.rect_filled(active, 2., p.gold);
            }
        }

        // TOTP 独立子卡
        if let Some(t) = s.totp {
            ui.add_space(8.);
            let period = (t.period as u64).max(1);
            let left = period - now % period;
            let urgent = left < 6;
            let tone = if urgent { p.gold } else { p.mint };
            subcard()
                .inner_margin(Margin::symmetric(14, 12))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        caption(ui, "动态验证码（TOTP）");
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            ui.label(
                                RichText::new(format!("{left} 秒后刷新"))
                                    .size(12.5)
                                    .color(tone),
                            );
                        });
                    });
                    ui.add_space(2.);
                    if let Ok(code) = credentials::code(t, now) {
                        ui.horizontal(|ui| {
                            ui.label(
                                RichText::new(format_totp(code.as_str()))
                                    .font(FontId::monospace(24.))
                                    .strong()
                                    .color(tone),
                            );
                            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                if ui.button("复制验证码").clicked() {
                                    self.copy(&code);
                                }
                            });
                        });
                        ui.add_space(4.);
                        bar(ui, left as f32 / period as f32, tone);
                    } else {
                        ui.colored_label(p.gold, "请核对验证码配置");
                    }
                });
        }

        // 网址、备注与密码使用天数
        if !s.url.is_empty() || !s.notes.is_empty() {
            ui.add_space(10.);
            ui.separator();
            ui.add_space(4.);
            show_field(ui, "网址", s.url);
            if !s.url.is_empty() && !s.notes.is_empty() {
                ui.add_space(6.);
            }
            show_field(ui, "备注", s.notes);
        }

        ui.add_space(10.);
        ui.separator();
        ui.add_space(4.);

        // 折叠历史时间轴（最多 5 版）
        if !e.history.is_empty() {
            let max_len = e.history.len().min(5);
            CollapsingHeader::new(
                RichText::new(format!("历史版本（{} 版）", max_len))
                    .size(14.)
                    .strong()
                    .color(p.ink),
            )
            .id_salt(("history", e.id))
            .default_open(false)
            .show(ui, |ui| {
                ui.add_space(4.);
                for (i, old) in e.history.iter().take(5).enumerate() {
                    let age = relative_time(now.saturating_sub(old.modified));
                    let summary = diff_summary(old, s);
                    subcard()
                        .inner_margin(Margin::symmetric(12, 10))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.horizontal(|ui| {
                                let (dot_rect, _) =
                                    ui.allocate_exact_size(vec2(10., 16.), Sense::hover());
                                ui.painter().circle_filled(
                                    dot_rect.center(),
                                    3.8,
                                    if i == 0 { p.mint } else { p.blue },
                                );
                                ui.label(
                                    RichText::new(format!("前 {} 版", i + 1))
                                        .size(13.5)
                                        .strong()
                                        .color(p.ink),
                                );
                                caption(ui, format!("·  {age}"));
                            });
                            ui.add_space(2.);
                            ui.label(RichText::new(summary).size(12.5).color(p.dim));
                            ui.add_space(4.);
                            ui.horizontal_wrapped(|ui| {
                                if ui
                                    .add_enabled(
                                        !old.password.is_empty(),
                                        Button::new("复制旧密码"),
                                    )
                                    .clicked()
                                {
                                    self.copy(old.password);
                                }
                                if ui.button("恢复此版本").clicked() {
                                    self.view.confirm = Some(Confirm::Restore(e.id, i));
                                }
                            });
                        });
                    if i + 1 < max_len {
                        ui.add_space(4.);
                    }
                }
            });
            ui.add_space(6.);
        }

        // 底栏：左侧使用天数提示，右侧弱化删除按钮
        ui.horizontal(|ui| {
            caption(
                ui,
                format!("当前密码已使用至少 {} 天", model::age_days(e, now)),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                let del_btn = Button::new(
                    RichText::new("删除条目")
                        .size(13.)
                        .color(p.red.gamma_multiply(0.85)),
                )
                .fill(Color32::TRANSPARENT)
                .stroke(Stroke::new(1_f32, p.red.gamma_multiply(0.28)))
                .corner_radius(R_SM);
                if ui.add(del_btn).clicked() {
                    self.view.confirm = Some(Confirm::Delete(e.id));
                }
            });
        });
    }

    pub(super) fn editor(&mut self, ui: &mut Ui, s: &Session) {
        let p = palette();
        let existing_groups = &s.cache.groups;
        let d = self.view.draft.as_mut().unwrap();
        let mut save = false;
        let mut cancel = false;
        let mut err = None;
        let mut info_msg = None;
        ui.horizontal(|ui| {
            ui.heading(if d.id.is_some() {
                "编辑条目"
            } else {
                "新增条目"
            });
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                save = primary(ui, "保存到密码库");
                cancel = ui.button("取消").clicked();
            });
        });
        caption(ui, "修改只对本地库生效。轮换密码时也请在对应服务完成修改。");
        ui.add_space(6.);
        ScrollArea::vertical()
            .id_salt("edit")
            .auto_shrink([false, true])
            .show(ui, |ui| {
                ui.columns(2, |cols| {
                    // 左卡：登录凭据
                    card().show(&mut cols[0], |ui| {
                        ui.set_min_width(ui.available_width());
                        strong(ui, "登录凭据");
                        ui.add_space(4.);
                        line(
                            ui,
                            "条目名称  ·  必填",
                            &mut d.title,
                            "便于识别的名称",
                            false,
                        );
                        line(ui, "用户名", &mut d.user, "可选", false);
                        caption(ui, "密码");
                        ui.horizontal(|ui| {
                            let revealed = self.view.reveal.is_some();
                            let field_w = (ui.available_width() - 42.).max(100.);
                            let mut pw_res = TextEdit::singleline(&mut *d.pass)
                                .password(!revealed)
                                .font(FontId::monospace(15.))
                                .hint_text(RichText::new("手动输入或使用下方生成器").color(p.dim))
                                .margin(Margin::symmetric(12, 9))
                                .desired_width(field_w)
                                .show(ui);
                            pw_res.state.clear_undoer();
                            pw_res.state.store(ui.ctx(), pw_res.response.id);
                            if eye(ui, revealed) {
                                self.view.reveal = if revealed {
                                    None
                                } else {
                                    Some(Instant::now())
                                };
                            }
                        });
                        if let Some(t) = self.view.reveal {
                            bar(
                                ui,
                                1. - t.elapsed().as_secs_f32() / model::PEEK as f32,
                                p.gold,
                            );
                        }
                        // 单行生成器
                        ui.horizontal(|ui| {
                            if let Some(e) = generate(ui, d) {
                                err = Some(e);
                            }
                            if ui.button("复制当前密码").clicked() {
                                match Clip::publish(&d.pass) {
                                    Ok(c) => self.clip = Some(c),
                                    Err(e) => err = Some(e),
                                }
                            }
                        });
                        ui.add_space(4.);
                        line(ui, "网址", &mut d.url, "可选", false);
                        caption(ui, "备注");
                        input(ui, &mut d.notes, "可选，支持多行", false, 4);
                    });

                    // 右卡：分类与动态码
                    card().show(&mut cols[1], |ui| {
                        ui.set_min_width(ui.available_width());
                        strong(ui, "分类与动态码");
                        ui.add_space(4.);
                        line(ui, "分组", &mut d.group, "可选", false);
                        if !existing_groups.is_empty() {
                            ui.horizontal_wrapped(|ui| {
                                for g in existing_groups {
                                    let active = d.group.as_str() == g.as_str();
                                    if ui
                                        .add(
                                            Button::new(
                                                RichText::new(g.as_str())
                                                    .size(12.5)
                                                    .color(if active { p.mint } else { p.dim }),
                                            )
                                            .fill(if active { p.active } else { p.elevated })
                                            .stroke(Stroke::new(1_f32,
                                                if active {
                                                    p.mint.gamma_multiply(0.38)
                                                } else {
                                                    p.edge
                                                },
                                            ))
                                            .corner_radius(R_SM),
                                        )
                                        .clicked()
                                    {
                                        d.group = field(g);
                                    }
                                }
                            });
                        }
                        line(ui, "标签", &mut d.tags, "多个标签用逗号隔开", false);
                        ui.add_space(4.);
                        ui.separator();
                        ui.add_space(2.);
                        ui.checkbox(&mut d.use_otp, "启用动态验证码（TOTP）");
                        if d.use_otp {
                            let seed_res = line(
                                ui,
                                "Base32 种子",
                                &mut d.seed,
                                if d.had_otp {
                                    "留空保留已有种子（也可粘贴 otpauth:// 链接自动解析）"
                                } else {
                                    "输入 Base32 种子或粘贴 otpauth:// 链接自动解析"
                                },
                                true,
                            );
                            if seed_res.changed()
                                && d.seed
                                    .trim()
                                    .get(..10)
                                    .is_some_and(|pref| pref.eq_ignore_ascii_case("otpauth://"))
                            {
                                if let Some((sec, alg, digits, period)) = parse_otpauth(&d.seed) {
                                    d.seed = field(&sec);
                                    d.alg = alg;
                                    d.digits = digits;
                                    d.period = period as u16;
                                    info_msg = Some("已从 otpauth:// 链接自动填入种子和参数。");
                                } else if err.is_none() {
                                    err = Some(
                                        "无法解析此 otpauth:// 链接，仅支持 TOTP、SHA1/256/512、6/8 位和 30/60 秒。",
                                    );
                                }
                            }
                            ui.add_space(6.);
                            Grid::new("totp_grid")
                                .num_columns(2)
                                .spacing([16., 8.])
                                .show(ui, |ui| {
                                    caption(ui, "算法");
                                    ui.horizontal(|ui| {
                                        for (n, label) in [(1, "SHA1"), (2, "SHA256"), (3, "SHA512")] {
                                            ui.radio_value(&mut d.alg, n, label);
                                        }
                                    });
                                    ui.end_row();

                                    caption(ui, "位数");
                                    ui.horizontal(|ui| {
                                        ui.radio_value(&mut d.digits, 6, "6 位");
                                        ui.radio_value(&mut d.digits, 8, "8 位");
                                    });
                                    ui.end_row();

                                    caption(ui, "周期");
                                    ui.horizontal(|ui| {
                                        ui.radio_value(&mut d.period, 30, "30 秒");
                                        ui.radio_value(&mut d.period, 60, "60 秒");
                                    });
                                    ui.end_row();
                                });
                            ui.add_space(4.);
                            caption(ui, "算法、位数、周期须与服务端一致，请校准电脑时间。");
                        } else if d.had_otp {
                            ui.colored_label(p.gold, "保存后会移除本条记录的动态码配置。");
                        }
                        ui.add_space(6.);
                        ui.separator();
                        caption(
                            ui,
                            "保存前会保留最近 5 个历史版本。锁库或超时会丢弃未保存内容。",
                        );
                    });
                });
            });
        if let Some(msg) = err {
            self.fail(msg);
        } else if let Some(msg) = info_msg {
            self.ok(msg);
        }
        if cancel {
            self.view.draft = None;
            self.view.reveal = None;
            if let Some(ret) = self.view.edit_return_page.take() {
                self.view.page = ret;
            }
            self.notice = None;
        } else if save {
            match self.view.draft.as_ref().unwrap().save(&s.raw) {
                Ok((raw, id)) => {
                    let cx = s.context();
                    if self.view.edit_return_page.is_none() {
                        self.view.page = Page::Book;
                    }
                    self.task(Job::start("保存密码库", false, move |pipe| {
                        cx.save(raw, Some(id), pipe)
                    }));
                }
                Err(e) => self.fail(e),
            }
        }
    }

    pub(super) fn audit(&mut self, ui: &mut Ui, s: &Session) {
        let p = palette();
        ui.horizontal(|ui| {
            ui.vertical(|ui| {
                title(
                    ui,
                    "离线安全体检",
                    "只检查当前条目。未记录动态码不代表网站没有启用其他验证方式。",
                );
            });
            ui.with_layout(Layout::right_to_left(Align::TOP), |ui| {
                if ui.button("重新体检").clicked() {
                    self.view.audit = None;
                    self.refresh_morning_probe(true);
                }
            });
        });

        self.morning_health_card(ui, false);
        ui.add_space(6.);

        let v = match s.try_data() {
            Ok(v) => v,
            Err(e) => {
                self.fail(e);
                return;
            }
        };
        if self.view.audit.is_none() {
            match model::audit(&v, model::now()) {
                Ok(rows) => self.view.audit = Some(rows),
                Err(e) => {
                    self.fail(e);
                    return;
                }
            }
        }

        let mut fix_id: Option<EntryId> = None;
        let mut locate_id: Option<EntryId> = None;
        let mut open_new_entry = false;

        let rows = self.view.audit.as_ref().unwrap();
        let score = audit_score(rows);
        let counts = [
            rows.iter().filter(|f| f.weak).count(),
            rows.iter().filter(|f| f.cluster != 0).count(),
            rows.iter().filter(|f| f.age > 180).count(),
            rows.iter().filter(|f| f.missing).count(),
        ];
        let any_issue = rows.iter().any(|f| f.flags().contains(&true));

        // 顶置双栏总览卡片：左侧环形评分 + 右侧 2×2 可点击筛选 kpi_card
        card().show(ui, |ui| {
            ui.set_min_width(ui.available_width());
            let total_w = ui.available_width();
            let left_w = (total_w * 0.28).clamp(160., 220.);
            let right_w = (total_w - left_w - 3. * ui.spacing().item_spacing.x - 8.).max(200.);
            ui.horizontal(|ui| {
                ui.allocate_ui_with_layout(
                    vec2(left_w, 152.),
                    Layout::top_down(Align::Center),
                    |ui| {
                        ring_gauge(ui, 118., score, "安全评分");
                        ui.add_space(4.);
                        let status_text = if v.entries.is_empty() {
                            "暂无可检测条目".to_owned()
                        } else if !any_issue {
                            "全部条目状态良好".to_owned()
                        } else {
                            let issue_entries =
                                rows.iter().filter(|f| f.flags().contains(&true)).count();
                            format!("共 {} 条记录存在提醒", issue_entries)
                        };
                        caption(ui, status_text);
                    },
                );

                // 轻量竖分隔
                let (sep_rect, _) = ui.allocate_exact_size(vec2(1., 136.), Sense::hover());
                ui.painter().line_segment(
                    [sep_rect.center_top(), sep_rect.center_bottom()],
                    Stroke::new(1_f32, p.edge),
                );
                ui.add_space(6.);

                ui.allocate_ui_with_layout(
                    vec2(right_w, 152.),
                    Layout::top_down(Align::Min),
                    |ui| {
                        let kpi_meta = [
                            (
                                0usize,
                                "弱密码",
                                if counts[0] == 0 { p.mint } else { p.red },
                            ),
                            (
                                1usize,
                                "重复密码",
                                if counts[1] == 0 { p.mint } else { p.red },
                            ),
                            (
                                2usize,
                                "超过 180 天",
                                if counts[2] == 0 { p.mint } else { p.gold },
                            ),
                            (
                                3usize,
                                "缺少 2FA",
                                if counts[3] == 0 { p.mint } else { p.blue },
                            ),
                        ];
                        for row_idx in 0..2 {
                            ui.columns(2, |cols| {
                                for col_idx in 0..2 {
                                    let (i, label, tone) = kpi_meta[row_idx * 2 + col_idx];
                                    let on = self.view.kind == Some(i);
                                    let val = counts[i].to_string();
                                    if kpi_card(&mut cols[col_idx], label, &val, tone, on) {
                                        self.view.kind = (!on).then_some(i);
                                    }
                                }
                            });
                            if row_idx == 0 {
                                ui.add_space(4.);
                            }
                        }
                    },
                );
            });
        });

        ui.add_space(8.);

        if v.entries.is_empty() {
            card().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                if empty_state(
                    ui,
                    "密钥库暂无记录",
                    "添加第一条凭据后，即可在这里查看离线安全体检报告。",
                    Some("新增条目"),
                ) {
                    open_new_entry = true;
                }
            });
        } else if !any_issue {
            card().show(ui, |ui| {
                ui.set_min_width(ui.available_width());
                ui.vertical_centered(|ui| {
                    ui.add_space(10.);
                    badge(ui, p.mint, "安全状态优秀");
                    ui.add_space(4.);
                    empty_state(
                        ui,
                        "未发现安全风险",
                        "所有条目均未使用弱密码或重复密码，密码未超期且已记录 2FA。",
                        None,
                    );
                    ui.add_space(10.);
                });
            });
        } else {
            ui.horizontal_wrapped(|ui| {
                if tab(ui, self.view.kind.is_none(), "所有提醒") {
                    self.view.kind = None;
                }
                caption(
                    ui,
                    "点击上方指标卡筛选，再点一次取消筛选。重复组编号仅在本次体检有效。",
                );
            });
            ui.add_space(4.);
            let filtered_indices: Vec<usize> = rows
                .iter()
                .enumerate()
                .filter_map(|(i, f)| {
                    self.view
                        .kind
                        .map_or_else(|| f.flags().contains(&true), |k| f.flags()[k])
                        .then_some(i)
                })
                .collect();
            if filtered_indices.is_empty() {
                if empty_state(
                    ui,
                    "当前分类暂无提醒",
                    "切换其他指标卡或查看全部提醒。",
                    Some("显示所有提醒"),
                ) {
                    self.view.kind = None;
                }
            } else {
                const ROW_H: f32 = 58.;
                ScrollArea::vertical().id_salt("findings").show_rows(
                    ui,
                    ROW_H,
                    filtered_indices.len(),
                    |ui, range| {
                        for pos in range {
                            let idx = filtered_indices[pos];
                            let e = &v.entries[idx];
                            let f = &rows[idx];
                            let severe = f.weak || f.cluster > 0 || f.age > 365;
                            let dot_color = if severe { p.red } else { p.gold };
                            let (outer, _) = ui.allocate_exact_size(
                                vec2(ui.available_width(), ROW_H),
                                Sense::hover(),
                            );
                            let inner_rect = outer.shrink2(vec2(0., 3.));
                            ui.scope_builder(UiBuilder::new().max_rect(inner_rect), |ui| {
                                Frame::new()
                                    .fill(p.card)
                                    .stroke(Stroke::new(1_f32, p.edge))
                                    .corner_radius(R_MD)
                                    .inner_margin(Margin::symmetric(14, 8))
                                    .show(ui, |ui| {
                                        ui.set_min_width(ui.available_width());
                                        ui.set_min_height((inner_rect.height() - 18.).max(32.));
                                        ui.horizontal_centered(|ui| {
                                            let (dot_r, _) = ui.allocate_exact_size(
                                                vec2(10., 18.),
                                                Sense::hover(),
                                            );
                                            ui.painter().circle_filled(
                                                dot_r.center(),
                                                4.2,
                                                dot_color,
                                            );
                                            let btn_reserve = 178.;
                                            let title_max =
                                                (ui.available_width() - btn_reserve).max(80.);
                                            ui.allocate_ui_with_layout(
                                                vec2(title_max, inner_rect.height() - 18.),
                                                Layout::left_to_right(Align::Center),
                                                |ui| {
                                                    ui.add(
                                                        Label::new(
                                                            RichText::new(e.current.title)
                                                                .size(15.)
                                                                .strong()
                                                                .color(p.ink),
                                                        )
                                                        .truncate(),
                                                    )
                                                    .on_hover_text(e.current.title);
                                                    if f.weak {
                                                        badge(ui, p.red, "弱密码");
                                                    }
                                                    if f.cluster > 0 {
                                                        badge(
                                                            ui,
                                                            p.red,
                                                            format!("重复组 {}", f.cluster),
                                                        );
                                                    }
                                                    if f.age > 180 {
                                                        badge(
                                                            ui,
                                                            if f.age > 365 {
                                                                p.red
                                                            } else {
                                                                p.gold
                                                            },
                                                            format!("已用 {} 天", f.age),
                                                        );
                                                    }
                                                    if f.missing {
                                                        badge(ui, p.blue, "缺少 2FA");
                                                    }
                                                },
                                            );
                                            ui.with_layout(
                                                Layout::right_to_left(Align::Center),
                                                |ui| {
                                                    if ui.button("库内定位").clicked() {
                                                        locate_id = Some(e.id);
                                                    }
                                                    if ui
                                                        .add(
                                                            Button::new(
                                                                RichText::new("立即修复")
                                                                    .strong()
                                                                    .color(p.mint),
                                                            )
                                                            .fill(p.active)
                                                            .stroke(Stroke::new(
                                                                1_f32,
                                                                p.mint.gamma_multiply(0.38),
                                                            ))
                                                            .corner_radius(R_SM),
                                                        )
                                                        .clicked()
                                                    {
                                                        fix_id = Some(e.id);
                                                    }
                                                },
                                            );
                                        });
                                    });
                            });
                        }
                    },
                );
            }
        }

        if open_new_entry {
            self.view.page = Page::Book;
            self.view.edit_return_page = None;
            self.view.draft = Some(Draft::load(None));
            self.view.reveal = None;
        } else if let Some(id) = fix_id {
            if let Some(e) = v.entries.iter().find(|e| e.id == id) {
                self.view.edit_return_page = Some(Page::Audit);
                self.view.draft = Some(Draft::load(Some(e)));
                self.view.reveal = None;
            }
        } else if let Some(id) = locate_id {
            self.view.page = Page::Book;
            self.view.select(Some(id));
        }
    }
}
