use super::*;

fn stepper(ui: &mut Ui, width: f32, step: Step, p: Palette) {
    let steps = [
        (Step::Media, "选择保护方式"),
        (Step::Master, "设置主密码"),
        (Step::Finish, "完成与备份"),
    ];
    let cur_idx = steps.iter().position(|(s, _)| *s == step).unwrap_or(0);
    let line_w = ((width - 3. * 134.) * 0.5).max(18.);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 8.;
        for (n, (_, label)) in steps.iter().enumerate() {
            if n > 0 {
                let (lr, _) = ui.allocate_exact_size(vec2(line_w, 22.), Sense::hover());
                let line_color = if n <= cur_idx { p.mint } else { p.edge };
                ui.painter().rect_filled(
                    Rect::from_center_size(lr.center(), vec2(line_w, 2.)),
                    1.,
                    line_color,
                );
            }
            let (cr, _) = ui.allocate_exact_size(vec2(22., 22.), Sense::hover());
            let paint = ui.painter();
            if n < cur_idx {
                paint.circle_filled(cr.center(), 10.5, p.mint);
                let c = cr.center();
                paint.add(Shape::line(
                    vec![
                        c + vec2(-4.2, 0.2),
                        c + vec2(-1.2, 3.2),
                        c + vec2(4.6, -3.4),
                    ],
                    Stroke::new(1.8_f32, p.deep),
                ));
                ui.label(RichText::new(*label).size(13.5).color(p.mint));
            } else if n == cur_idx {
                paint.circle_filled(cr.center(), 10.5, p.active);
                paint.circle_stroke(cr.center(), 10.5, Stroke::new(1.6_f32, p.mint));
                paint.text(
                    cr.center(),
                    Align2::CENTER_CENTER,
                    (n + 1).to_string(),
                    FontId::monospace(11.5),
                    p.mint,
                );
                ui.label(RichText::new(*label).size(13.5).strong().color(p.ink));
            } else {
                paint.circle_filled(cr.center(), 10.5, p.rail);
                paint.circle_stroke(cr.center(), 10.5, Stroke::new(1.2_f32, p.edge));
                paint.text(
                    cr.center(),
                    Align2::CENTER_CENTER,
                    (n + 1).to_string(),
                    FontId::monospace(11.5),
                    p.dim,
                );
                ui.label(RichText::new(*label).size(13.5).color(p.dim));
            }
        }
    });
}

fn strength_pills(ui: &mut Ui, strength: usize, p: Palette) {
    let idx = strength.min(3);
    let lit = [0usize, 1, 2, 4][idx];
    let tone = [p.dim, p.red, p.gold, p.mint][idx];
    let label = [
        "等待输入",
        "强度较弱，请增加长度与变化",
        "强度适中",
        "强度较高",
    ][idx];
    ui.horizontal(|ui| {
        let gap = 6.;
        let seg_w = ((ui.available_width() - gap * 3.) / 4.).max(24.);
        ui.spacing_mut().item_spacing.x = gap;
        for i in 0..4 {
            let (r, _) = ui.allocate_exact_size(vec2(seg_w, 6.), Sense::hover());
            ui.painter()
                .rect_filled(r, 3., if i < lit { tone } else { p.edge });
        }
    });
    ui.label(RichText::new(label).size(12.5).color(tone));
}

impl App {
    pub(super) fn wizard(&mut self, ui: &mut Ui) {
        let p = palette();
        let step = self.view.step;
        let width = if step == Step::Media { 700. } else { 540. };
        let gap = ((ui.available_width() - width) * 0.5).max(0.);
        let top = if step == Step::Unlock {
            ((ui.ctx().content_rect().height() - 640.) * 0.16).clamp(4., 44.)
        } else {
            14.
        };
        ui.add_space(top);
        ui.horizontal_top(|ui| {
            ui.add_space(gap);
            ui.allocate_ui_with_layout(vec2(width, 0.), Layout::top_down(Align::Min), |ui| {
                if step != Step::Unlock {
                    stepper(ui, width, step, p);
                    ui.add_space(14.);
                }
                card().inner_margin(26).show(ui, |ui| {
                    ui.set_width(width - 54.);
                    match step {
                        Step::Media => {
                            title(ui, "欢迎使用夜盾", "选一种开库方式。主库保存在程序所在目录。");
                            ui.horizontal(|ui| {
                                if tab(ui, self.view.two, "主密码 + U 盘专属钥匙  ·  推荐") {
                                    self.view.two = true;
                                    self.scan_usb();
                                }
                                if tab(ui, !self.view.two, "仅主密码") {
                                    self.view.two = false;
                                    self.view.key_path = None;
                                    self.key_seen = false;
                                }
                            });
                            ui.add_space(6.);
                            if self.view.two {
                                self.media(ui, true);
                                caption(ui, "请核对盘符和序列号。每次解锁需要原钥匙，建议与密码库分盘存放。");
                            } else {
                                subcard()
                                    .inner_margin(Margin::symmetric(16, 14))
                                    .show(ui, |ui| {
                                        ui.set_min_width(ui.available_width());
                                        strong(ui, "仅使用你记住的主密码");
                                        caption(ui, "无需插入 U 盘。请使用独立的长口令，遗忘后无法重置。");
                                    });
                            }
                            ui.add_space(4.);
                            ui.separator();
                            if primary(ui, "下一步   ·   设置主密码") {
                                self.view.selected_key = self
                                    .view
                                    .key_path
                                    .as_ref()
                                    .and_then(|kp| native::Watch::open(kp.clone()).ok().map(|(w, _)| w));
                                let ready = self.view.selected_key.is_some();
                                match step.next(self.view.two, ready) {
                                    Ok(next) => {
                                        self.view.step = next;
                                        self.clear_notice();
                                    }
                                    Err(e) => self.fail(e),
                                }
                            }
                        }
                        Step::Master | Step::Unlock => self.password(ui, step == Step::Master),
                        Step::Finish => {
                            ui.horizontal(|ui| {
                                shield(ui, 44.);
                                strong(ui, "建库已完成");
                            });
                            ui.add_space(6.);
                            ui.label("第 1 步 · 建库已完成");
                            caption(
                                ui,
                                r"主库已保存至 data\main.vault 并通过回读校验。进入后可在「灾备钥匙串」核对灾备三绿灯并导出密文冷备。",
                            );
                            if self.view.two {
                                ui.add_space(4.);
                                ui.colored_label(
                                    p.gold,
                                    "请将 vault.key 另存到备用盘或纸质应急卡，分开密封保存。",
                                );
                                ui.add_space(6.);
                                ui.label("第 2 步 · 配对插盘自动解锁（可选）");
                                ui.checkbox(&mut self.view.pair, "展开配对与伴侣设置");
                                if self.view.pair {
                                    caption(
                                        ui,
                                        "优先使用本机 TPM 2.0 硬件保护，无 TPM 时可显式确认使用 DPAPI。配对时将在独立窗口输入主密码。",
                                    );
                                    ui.add_space(2.);
                                    ui.label("第 3 步 · 启动托盘伴侣");
                                    caption(
                                        ui,
                                        "配对完成后启动托盘伴侣，重新插盘即可快速解锁；也可开启开机自启（启动时保持锁定）。",
                                    );
                                    self.dongle_controls(ui);
                                } else {
                                    caption(
                                        ui,
                                        "第 3 步 · 启动托盘伴侣（完成配对后可在「灾备钥匙串」中随时启动）。",
                                    );
                                }
                            } else {
                                ui.add_space(4.);
                                ui.label("第 2 步 · 准备应急记录");
                                caption(
                                    ui,
                                    "主密码遗忘后无法重置，建议在「灾备钥匙串」打印空白应急卡并分开保存。",
                                );
                                ui.add_space(4.);
                                ui.label("第 3 步 · 定期导出密文冷备");
                                caption(ui, "在「灾备钥匙串」导出密文副本，并定期做只读恢复演练。");
                            }
                            ui.separator();
                            if primary(ui, "进入密钥库") {
                                self.view.step = Step::Home;
                            }
                        }
                        _ => (),
                    }
                });
                ui.add_space(10.);
                ui.horizontal(|ui| {
                    badge(ui, p.dim, "全程离线");
                    caption(ui, "夜盾不会上传你的密码，也没有在线找回功能。");
                });
            });
        });
    }
    pub(super) fn media(&mut self, ui: &mut Ui, setup: bool) {
        let p = palette();
        ui.horizontal(|ui| {
            strong(ui, "U 盘与可移动介质");
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui.small_button("重新检测").clicked() {
                    self.scan_usb();
                }
            });
        });
        if self.drives.is_empty() {
            subcard()
                .inner_margin(Margin::symmetric(16, 18))
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    empty_state(
                        ui,
                        "尚未检测到 USB 存储设备",
                        "插入设备后会自动更新，也可以手动选择已有的钥匙文件。",
                        None,
                    );
                });
        }
        let mut create = None;
        for d in &self.drives {
            let key_path = d.key_path();
            let selected = self.view.key_path.as_ref() == Some(&key_path);
            let preferred = d.preferred();
            let stroke = if selected {
                Stroke::new(1.5_f32, p.mint)
            } else if preferred {
                Stroke::new(1_f32, p.mint.gamma_multiply(0.55))
            } else {
                Stroke::new(1_f32, p.edge)
            };
            let fill = if selected {
                p.active
            } else if preferred {
                p.elevated
            } else {
                p.rail
            };
            let dot_color = if d.has_key {
                p.ok
            } else if !d.usb {
                p.gold
            } else {
                p.blue
            };
            Frame::new()
                .fill(fill)
                .corner_radius(R_MD)
                .inner_margin(Margin::symmetric(14, 12))
                .stroke(stroke)
                .show(ui, |ui| {
                    ui.set_min_width(ui.available_width());
                    ui.horizontal(|ui| {
                        // 左侧 USB 状态圆点徽标
                        let (badge_rect, _) =
                            ui.allocate_exact_size(vec2(38., 38.), Sense::hover());
                        let paint = ui.painter();
                        paint.rect_filled(badge_rect, R_SM, dot_color.gamma_multiply(0.14));
                        paint.circle_filled(badge_rect.center() + vec2(0., -5.), 3.6, dot_color);
                        paint.text(
                            badge_rect.center() + vec2(0., 8.),
                            Align2::CENTER_CENTER,
                            if d.usb { "USB" } else { "EXT" },
                            FontId::monospace(9.5),
                            dot_color,
                        );
                        ui.add_space(4.);
                        // 中部粗体盘符与容量 + 状态角标
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 4.;
                            ui.horizontal_wrapped(|ui| {
                                ui.label(RichText::new(d.title()).size(16.).strong().color(p.ink));
                                ui.label(
                                    RichText::new(format!(
                                        "{:.1} GiB",
                                        d.bytes as f64 / 1073741824.
                                    ))
                                    .size(12.5)
                                    .monospace()
                                    .color(p.dim),
                                );
                                if selected {
                                    badge(ui, p.mint, "已选中");
                                } else if preferred {
                                    badge(ui, p.mint, "推荐盘");
                                }
                                if d.has_key {
                                    badge(ui, p.ok, "已检测到钥匙");
                                } else if !d.usb {
                                    badge(ui, p.gold, "非直连 U 盘");
                                }
                            });
                            // 操作按钮
                            if setup && d.has_key {
                                if tab(
                                    ui,
                                    selected,
                                    if selected {
                                        "已选此钥匙"
                                    } else {
                                        "使用此钥匙"
                                    },
                                ) {
                                    self.view.key_path = Some(key_path);
                                    self.key_seen = true;
                                }
                            } else if setup
                                && self.view.step == Step::Media
                                && d.usb
                                && ui.button("在所选 U 盘生成钥匙").clicked()
                            {
                                create = Some(d.clone());
                            }
                        });
                    });
                    // 底栏等宽铭牌：型号与序列号
                    let desc = |s: &String| {
                        if s.is_empty() {
                            "N/A".to_owned()
                        } else {
                            s.clone()
                        }
                    };
                    ui.add_space(6.);
                    Frame::new()
                        .fill(p.bg.gamma_multiply(0.55))
                        .corner_radius(R_SM)
                        .inner_margin(Margin::symmetric(10, 5))
                        .show(ui, |ui| {
                            ui.set_min_width(ui.available_width());
                            ui.label(
                                RichText::new(format!(
                                    "MODEL {}   ·   SN {}",
                                    desc(&d.model),
                                    desc(&d.serial)
                                ))
                                .size(11.5)
                                .monospace()
                                .color(p.dim),
                            );
                        });
                });
        }
        if let Some(d) = create {
            match native::generate(&d) {
                Ok(()) => {
                    self.view.key_path = Some(d.key_path());
                    self.scan_usb();
                    self.ok(r"已创建并回读 Private\vault.key，请独立备份。");
                }
                Err(e) => self.fail(e),
            }
        }
        if setup {
            ui.horizontal_wrapped(|ui| {
                if ui.button("选择已有钥匙").clicked() {
                    self.view.picker = Some(Picker::new(Pick::Key));
                }
                if let Some(kp) = &self.view.key_path {
                    ui.label(
                        RichText::new(kp.to_string_lossy())
                            .size(12.)
                            .monospace()
                            .color(p.dim),
                    );
                }
            });
        }
    }
    fn password(&mut self, ui: &mut Ui, new: bool) {
        let p = palette();
        let has_hero = !new && self.view.two && !self.test && native::has_binding();
        if new {
            title(
                ui,
                "设置主密码",
                "建议至少 16 个字符或多个随机词。首尾空格会保留。",
            );
        } else {
            if self.auto_dongle && has_hero && self.job.is_none() {
                self.auto_dongle = false;
                self.task(Job::start(
                    "正在通过 U 盘伴侣自动解锁",
                    false,
                    move |pipe| jobs::open_via_dongle(true, pipe),
                ));
                return;
            }
            ui.horizontal(|ui| {
                shield(ui, 52.);
                ui.add_space(4.);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 3.;
                    ui.label(RichText::new("解锁密钥库").size(22.).strong().color(p.ink));
                    caption(
                        ui,
                        if self.view.two {
                            "请使用建库时的 U 盘钥匙和主密码"
                        } else {
                            "请输入建库时设置的主密码"
                        },
                    );
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    badge(ui, p.ok, "本地离线");
                });
            });
            ui.add_space(4.);
            ui.separator();
            if has_hero {
                ui.add_space(4.);
                if ui
                    .add(
                        Button::new(
                            RichText::new("使用 U 盘伴侣解锁")
                                .size(15.5)
                                .strong()
                                .color(p.deep),
                        )
                        .fill(p.mint)
                        .stroke(Stroke::NONE)
                        .corner_radius(R_MD)
                        .min_size(vec2(ui.available_width(), 44.)),
                    )
                    .clicked()
                {
                    self.task(Job::start(
                        "正在通过 U 盘伴侣解锁",
                        false,
                        move |pipe| jobs::open_via_dongle(false, pipe),
                    ));
                }
                ui.add_space(10.);
                ui.horizontal(|ui| {
                    let text = "或输入主密码手动解锁";
                    let side_w = ((ui.available_width() - 148.) * 0.5).max(16.);
                    let (lr, _) = ui.allocate_exact_size(vec2(side_w, 16.), Sense::hover());
                    ui.painter().rect_filled(
                        Rect::from_center_size(lr.center(), vec2(side_w, 1.)),
                        0.,
                        p.edge,
                    );
                    ui.label(RichText::new(text).size(12.5).color(p.dim));
                    let (rr, _) = ui.allocate_exact_size(vec2(side_w, 16.), Sense::hover());
                    ui.painter().rect_filled(
                        Rect::from_center_size(rr.center(), vec2(side_w, 1.)),
                        0.,
                        p.edge,
                    );
                });
                ui.add_space(8.);
            }
            if self.view.two {
                self.media(ui, true);
            }
        }
        let first = line(ui, "主密码", &mut self.view.master, "输入主密码", true);
        let mut enter = first.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
        if new {
            let strength = model::strength(&self.view.master);
            strength_pills(ui, strength, p);
            let confirm = line(
                ui,
                "确认主密码",
                &mut self.view.again,
                "再次输入，确保完全一致",
                true,
            );
            if enter {
                confirm.request_focus();
            }
            enter = confirm.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter));
            caption(ui, "防破解强度");
            ui.horizontal(|ui| {
                ui.radio_value(&mut self.view.cost, Cost::Standard, "日常推荐（开库快）");
                ui.radio_value(&mut self.view.cost, Cost::High, "极高防护（多等 1~2 秒）");
            });
            caption(ui, "极高防护会占用更多内存和等待时间，现有库按原参数打开。");
        }
        ui.add_space(6.);
        ui.horizontal(|ui| {
            if new && ui.button("上一步").clicked() {
                self.view.step = Step::Media;
                self.view.selected_key = None;
                self.view.master.zeroize();
                self.view.again.zeroize();
            }
            let submit = if has_hero {
                ui.add(
                    Button::new(RichText::new("解锁密码库").strong().color(p.ink))
                        .fill(p.elevated)
                        .stroke(Stroke::new(1_f32, p.edge))
                        .corner_radius(R_SM)
                        .min_size(vec2(108., 37.)),
                )
                .clicked()
            } else if new {
                primary(ui, "创建密码库")
            } else {
                ui.add(
                    Button::new(RichText::new("解锁密钥库").size(15.).strong().color(p.deep))
                        .fill(p.mint)
                        .stroke(Stroke::NONE)
                        .corner_radius(R_SM)
                        .min_size(vec2(ui.available_width(), 42.)),
                )
                .clicked()
            };
            if submit || enter {
                if let Err(e) =
                    model::master(&self.view.master, new.then_some(self.view.again.as_str()))
                {
                    self.fail(e);
                    return;
                }
                if self.view.two && self.view.key_path.is_none() {
                    self.fail("请选择创建时使用的钥匙。");
                    return;
                }
                let path = if self.view.two {
                    self.view.key_path.clone()
                } else {
                    None
                };
                if new
                    && self.view.two
                    && !self
                        .view
                        .selected_key
                        .as_ref()
                        .is_some_and(native::Watch::live)
                {
                    self.fail("钥匙已移除或改变，请返回上一步重新选择。");
                    return;
                }
                let cost = new.then_some(self.view.cost);
                let raw = std::mem::take(&mut self.view.master);
                self.view.again.zeroize();
                self.task(Job::start(
                    if new {
                        "正在初始化密码库"
                    } else {
                        "正在认证密码库"
                    },
                    false,
                    move |pipe| jobs::open(raw, path, cost, pipe),
                ));
            }
        });
    }
}
