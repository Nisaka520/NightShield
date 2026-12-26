use eframe::egui::text::{LayoutJob, TextWrapping};
use eframe::egui::*;
use std::f32::consts::{FRAC_PI_2, TAU};
use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};
use usbvault_core::credentials::Text;

pub const R_SM: f32 = 6.;
pub const R_MD: f32 = 12.;
pub const R_LG: f32 = 16.;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Palette {
    pub bg: Color32,
    pub rail: Color32,
    pub card: Color32,
    pub elevated: Color32,
    pub edge: Color32,
    pub ink: Color32,
    pub dim: Color32,
    pub mint: Color32, // 品牌主色：香槟金 / 深古铜金
    pub ok: Color32,   // 语义状态色：安全 / 在位 / 就绪翡翠绿
    pub blue: Color32,
    pub gold: Color32, // 语义警告色：暖琥珀
    pub red: Color32,
    pub deep: Color32,
    pub active: Color32,
    pub light: bool,
}

const DARK: Palette = Palette {
    bg: Color32::from_rgb(10, 12, 16),       // #0A0C10
    rail: Color32::from_rgb(17, 20, 27),     // #11141B
    card: Color32::from_rgb(22, 26, 35),     // #161A23
    elevated: Color32::from_rgb(30, 36, 48), // #1E2430
    edge: Color32::from_rgb(43, 49, 64),     // #2B3140
    ink: Color32::from_rgb(242, 238, 231),   // #F2EEE7
    dim: Color32::from_rgb(147, 153, 168),   // #9399A8
    mint: Color32::from_rgb(223, 180, 104),  // #DFB468 香槟金
    ok: Color32::from_rgb(63, 209, 156),     // #3FD19C 翡翠绿
    blue: Color32::from_rgb(106, 168, 255),  // #6AA8FF
    gold: Color32::from_rgb(242, 159, 61),   // #F29F3D 警告琥珀
    red: Color32::from_rgb(240, 106, 120),   // #F06A78
    deep: Color32::from_rgb(26, 20, 10),     // #1A140A
    active: Color32::from_rgb(42, 35, 22),   // #2A2316
    light: false,
};

const LIGHT: Palette = Palette {
    bg: Color32::from_rgb(246, 244, 239),       // #F6F4EF
    rail: Color32::from_rgb(236, 232, 223),     // #ECE8DF
    card: Color32::from_rgb(255, 255, 255),     // #FFFFFF
    elevated: Color32::from_rgb(249, 247, 243), // #F9F7F3
    edge: Color32::from_rgb(221, 214, 199),     // #DDD6C7
    ink: Color32::from_rgb(24, 26, 32),         // #181A20
    dim: Color32::from_rgb(99, 104, 117),       // #636875
    mint: Color32::from_rgb(138, 95, 20),       // #8A5F14 深古铜香槟金 (contrast >= 5.5:1 on white)
    ok: Color32::from_rgb(15, 118, 110),        // #0F766E 深翡翠绿 (contrast >= 5.4:1 on white)
    blue: Color32::from_rgb(37, 99, 235),       // #2563EB
    gold: Color32::from_rgb(180, 83, 9),        // #B45309
    red: Color32::from_rgb(220, 38, 38),        // #DC2626
    deep: Color32::from_rgb(255, 255, 255),     // #FFFFFF
    active: Color32::from_rgb(245, 236, 215),   // #F5ECD7
    light: true,
};

static LIGHT_MODE: AtomicBool = AtomicBool::new(false);

pub fn palette() -> Palette {
    if is_light() { LIGHT } else { DARK }
}

pub fn is_light() -> bool {
    LIGHT_MODE.load(Ordering::Relaxed)
}

pub fn group_fourth_accent(p: Palette) -> Color32 {
    if p.light {
        Color32::from_rgb(109, 40, 217) // #6D28D9
    } else {
        Color32::from_rgb(168, 148, 255) // #A894FF
    }
}

#[cfg(test)]
pub(crate) fn light_palette() -> Palette {
    LIGHT
}

pub fn apply_theme(ctx: &Context, light: bool) {
    LIGHT_MODE.store(light, Ordering::Relaxed);
    let p = palette();
    ctx.set_theme(if light { Theme::Light } else { Theme::Dark });
    ctx.style_mut(|s| {
        s.text_styles
            .insert(TextStyle::Body, FontId::proportional(14.));
        s.text_styles
            .insert(TextStyle::Button, FontId::proportional(14.));
        s.text_styles
            .insert(TextStyle::Small, FontId::proportional(13.));
        s.text_styles
            .insert(TextStyle::Heading, FontId::proportional(22.));
        s.text_styles
            .insert(TextStyle::Monospace, FontId::monospace(13.5));
        s.spacing.item_spacing = vec2(8., 8.);
        s.spacing.button_padding = vec2(12., 8.);
        s.spacing.interact_size.y = 32.;
        s.interaction.selectable_labels = false;
        s.animation_time = 0.11;
        let v = &mut s.visuals;
        v.dark_mode = !light;
        v.panel_fill = p.bg;
        v.window_fill = p.card;
        v.faint_bg_color = p.rail;
        v.extreme_bg_color = p.bg;
        v.override_text_color = Some(p.ink);
        v.selection.bg_fill = p.active;
        v.selection.stroke = Stroke::new(1_f32, p.mint);
        v.widgets.noninteractive.weak_bg_fill = p.rail;
        v.widgets.noninteractive.bg_fill = p.rail;
        v.widgets.noninteractive.bg_stroke = Stroke::new(1_f32, p.edge);
        v.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, p.dim);
        v.widgets.noninteractive.corner_radius = (R_SM as u8).into();
        for (widget, fill, border) in [
            (&mut v.widgets.inactive, p.elevated, p.edge),
            (
                &mut v.widgets.hovered,
                p.elevated,
                p.mint.gamma_multiply(0.65),
            ),
            (&mut v.widgets.active, p.active, p.mint),
            (&mut v.widgets.open, p.active, p.mint),
        ] {
            widget.weak_bg_fill = fill;
            widget.bg_fill = fill;
            widget.bg_stroke = Stroke::new(1_f32, border);
            widget.corner_radius = 8.into();
            widget.fg_stroke = Stroke::new(1.5_f32, p.ink);
        }
        v.window_corner_radius = (R_LG as u8).into();
    });
}

pub fn icon() -> IconData {
    let rgba = crate::icon::shield_pixels(128);
    IconData {
        rgba,
        width: 128,
        height: 128,
    }
}

pub fn install(ctx: &Context) -> bool {
    let mut fonts = FontDefinitions::default();
    let windir = std::env::var_os("WINDIR")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| std::path::PathBuf::from(r"C:\Windows"));
    let fonts_dir = windir.join("Fonts");
    let read_font = |names: &[&str]| {
        names.iter().find_map(|name| {
            std::fs::read(fonts_dir.join(name))
                .ok()
                .filter(|b| b.len() > 1024)
        })
    };
    let Some(bytes) = read_font(&["msyh.ttc", "msyh.ttf", "simhei.ttf", "simsun.ttc"]) else {
        return false;
    };
    fonts
        .font_data
        .insert("cn".into(), Arc::new(FontData::from_owned(bytes)));
    fonts
        .families
        .entry(FontFamily::Proportional)
        .or_default()
        .insert(0, "cn".into());
    let mono_bytes = read_font(&["CascadiaMono.ttf", "consola.ttf", "lucon.ttf"]);
    if let Some(mono_bytes) = mono_bytes {
        fonts
            .font_data
            .insert("mono".into(), Arc::new(FontData::from_owned(mono_bytes)));
        let mono_family = fonts.families.entry(FontFamily::Monospace).or_default();
        mono_family.insert(0, "cn".into());
        mono_family.insert(0, "mono".into());
    } else {
        fonts
            .families
            .entry(FontFamily::Monospace)
            .or_default()
            .insert(0, "cn".into());
    }
    ctx.set_fonts(fonts);
    apply_theme(ctx, false);
    true
}

pub fn card() -> Frame {
    let p = palette();
    Frame::new()
        .fill(p.card)
        .stroke(Stroke::new(1_f32, p.edge))
        .corner_radius(R_MD as u8)
        .inner_margin(16)
}

pub fn subcard() -> Frame {
    let p = palette();
    Frame::new()
        .fill(p.elevated)
        .stroke(Stroke::new(1_f32, p.edge))
        .corner_radius(R_SM as u8)
        .inner_margin(12)
}

pub fn caption(ui: &mut Ui, text: impl Into<String>) {
    let p = palette();
    ui.label(RichText::new(text).size(13.).color(p.dim));
}

pub fn title(ui: &mut Ui, h: &str, sub: &str) {
    let p = palette();
    ui.label(RichText::new(h).size(22.).strong().color(p.ink));
    caption(ui, sub);
    ui.add_space(8.);
}

pub fn strong(ui: &mut Ui, t: impl Into<String>) {
    let p = palette();
    ui.label(RichText::new(t).strong().size(16.).color(p.ink));
}

pub fn primary(ui: &mut Ui, t: &str) -> bool {
    let p = palette();
    let base_fill = p.mint;
    let res = ui.add(
        Button::new(RichText::new(t).strong().color(p.deep))
            .fill(base_fill)
            .stroke(Stroke::new(
                1_f32,
                if p.light {
                    p.mint
                } else {
                    Color32::from_rgb(247, 220, 154).gamma_multiply(0.55)
                },
            ))
            .corner_radius(8)
            .min_size(vec2(100., 36.)),
    );
    if res.hovered() {
        let sheen = if p.light {
            Color32::BLACK.gamma_multiply(0.08)
        } else {
            Color32::WHITE.gamma_multiply(0.10)
        };
        ui.painter().rect_filled(res.rect, 8, sheen);
    }
    res.on_hover_cursor(CursorIcon::PointingHand).clicked()
}

pub fn danger(ui: &mut Ui, t: &str) -> bool {
    let p = palette();
    ui.add(
        Button::new(RichText::new(t).color(p.red))
            .fill(p.red.gamma_multiply(if p.light { 0.12 } else { 0.16 }))
            .stroke(Stroke::new(1_f32, p.red.gamma_multiply(0.32)))
            .corner_radius(8),
    )
    .clicked()
}

pub fn badge(ui: &mut Ui, color: Color32, text: impl Into<String>) {
    Frame::new()
        .fill(color.gamma_multiply(0.12))
        .inner_margin(Margin::symmetric(9, 5))
        .corner_radius(R_MD as u8)
        .show(ui, |ui| {
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = 6.;
                ui.spacing_mut().interact_size.y = 18.;
                let (r, _) = ui.allocate_exact_size(vec2(7., 7.), Sense::hover());
                ui.painter().circle_filled(r.center(), 3.3, color);
                ui.label(RichText::new(text).size(13.).color(color));
            });
        });
}

pub fn tab(ui: &mut Ui, on: bool, name: &str) -> bool {
    let p = palette();
    ui.add(
        Button::new(RichText::new(name).color(if on { p.mint } else { p.dim }))
            .fill(if on { p.active } else { p.rail })
            .stroke(if on {
                Stroke::new(1_f32, p.mint.gamma_multiply(0.55))
            } else {
                Stroke::NONE
            })
            .corner_radius(8),
    )
    .clicked()
}

pub fn input(ui: &mut Ui, t: &mut Text, hint: &str, hidden: bool, rows: usize) -> Response {
    let p = palette();
    let widget = if rows == 1 {
        TextEdit::singleline(&mut **t)
    } else {
        TextEdit::multiline(&mut **t).desired_rows(rows)
    };
    let mut response = widget
        .password(hidden)
        .hint_text(RichText::new(hint).color(p.dim))
        .margin(Margin::symmetric(12, 9))
        .desired_width(f32::INFINITY)
        .show(ui);
    response.state.clear_undoer();
    response.state.store(ui.ctx(), response.response.id);
    response.response
}

pub fn line(ui: &mut Ui, name: &str, t: &mut Text, hint: &str, hidden: bool) -> Response {
    caption(ui, name);
    input(ui, t, hint, hidden, 1)
}

pub fn bar(ui: &mut Ui, x: f32, color: Color32) {
    let p = palette();
    let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 6.), Sense::hover());
    ui.painter().rect_filled(r, 3., p.edge);
    let clamped = x.clamp(0., 1.);
    if clamped > 0. {
        ui.painter().rect_filled(
            Rect::from_min_size(r.min, vec2(r.width() * clamped, 6.)),
            3.,
            color,
        );
    }
}

/// 双面折面黑金矢量盾徽（与桌面主图标同源）。
pub fn shield(ui: &mut Ui, size: f32) {
    let p = palette();
    let (r, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let at = |x: f32, y: f32| r.min + vec2(x * size, y * size);
    let points = vec![
        at(0.50, 0.06),
        at(0.64, 0.09),
        at(0.77, 0.13),
        at(0.87, 0.19),
        at(0.88, 0.39),
        at(0.85, 0.57),
        at(0.76, 0.74),
        at(0.63, 0.87),
        at(0.50, 0.94),
        at(0.37, 0.87),
        at(0.24, 0.74),
        at(0.15, 0.57),
        at(0.12, 0.39),
        at(0.13, 0.19),
        at(0.23, 0.13),
        at(0.36, 0.09),
    ];
    let left_face = vec![
        at(0.50, 0.06),
        at(0.50, 0.94),
        at(0.37, 0.87),
        at(0.24, 0.74),
        at(0.15, 0.57),
        at(0.12, 0.39),
        at(0.13, 0.19),
        at(0.23, 0.13),
        at(0.36, 0.09),
    ];
    let right_face = vec![
        at(0.50, 0.06),
        at(0.64, 0.09),
        at(0.77, 0.13),
        at(0.87, 0.19),
        at(0.88, 0.39),
        at(0.85, 0.57),
        at(0.76, 0.74),
        at(0.63, 0.87),
        at(0.50, 0.94),
    ];
    let painter = ui.painter();
    let base_l = if p.light {
        Color32::from_rgb(20, 24, 34)
    } else {
        Color32::from_rgb(16, 20, 29)
    };
    let base_r = if p.light {
        Color32::from_rgb(38, 44, 58)
    } else {
        Color32::from_rgb(31, 37, 50)
    };
    let gold_hi = Color32::from_rgb(245, 214, 144);
    let gold_main = Color32::from_rgb(223, 180, 104);
    painter.add(Shape::convex_polygon(left_face, base_l, Stroke::NONE));
    painter.add(Shape::convex_polygon(right_face, base_r, Stroke::NONE));
    painter.add(Shape::closed_line(
        points,
        Stroke::new((size * 0.06).max(1.3), gold_main),
    ));
    // 中轴暖金暗棱
    painter.line_segment(
        [at(0.50, 0.11), at(0.50, 0.89)],
        Stroke::new((size * 0.018).max(0.8), gold_hi.gamma_multiply(0.24)),
    );
    // 顶部柔光弧
    let highlight = vec![
        at(0.22, 0.23),
        at(0.32, 0.18),
        at(0.41, 0.14),
        at(0.50, 0.125),
        at(0.59, 0.14),
        at(0.68, 0.18),
        at(0.78, 0.23),
    ];
    painter.add(Shape::line(
        highlight,
        Stroke::new((size * 0.03).max(1.0), gold_hi.gamma_multiply(0.42)),
    ));
    // 居中凹槽钥匙孔
    let dark_recess = Color32::from_rgb(8, 10, 15);
    painter.circle_filled(at(0.50, 0.43), size * 0.105, dark_recess);
    painter.circle_filled(at(0.50, 0.43), size * 0.088, gold_main);
    let trap = vec![
        at(0.452, 0.48),
        at(0.548, 0.48),
        at(0.578, 0.69),
        at(0.422, 0.69),
    ];
    painter.add(Shape::convex_polygon(trap, gold_main, Stroke::NONE));
}

pub fn eye(ui: &mut Ui, on: bool) -> bool {
    let p = palette();
    let (r, res) = ui.allocate_exact_size(vec2(34., 32.), Sense::click());
    let c = r.center();
    let stroke = Stroke::new(1.6_f32, if on || res.hovered() { p.mint } else { p.dim });
    let painter = ui.painter();
    for sign in [-1., 1.] {
        painter.add(Shape::line(
            (-10..=10)
                .map(|i| {
                    let x = i as f32;
                    c + vec2(x, sign * 6. * (1. - x * x / 100.))
                })
                .collect(),
            stroke,
        ));
    }
    painter.circle_stroke(c, 2.9, stroke);
    if on {
        painter.line_segment([c - vec2(10., 9.), c + vec2(10., 9.)], stroke);
    }
    res.on_hover_text(if on { "立即隐藏" } else { "短显 10 秒" })
        .on_hover_cursor(CursorIcon::PointingHand)
        .clicked()
}

/// 双色线性矢量导航图标：0=钥匙、1=体检盾、2=文件锁、3=AI 驾驶舱、4=U 盘灾备、5=深浅主题日月。
pub fn nav_icon(ui: &mut Ui, kind: u8, size: f32, color: Color32, active: bool) {
    if !size.is_finite() || size <= 0.5 {
        return;
    }
    let (r, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let at = |x: f32, y: f32| r.min + vec2(x * size, y * size);
    let stroke = Stroke::new((size * 0.095).clamp(1.3, 2.2), color);
    let tint = color.gamma_multiply(0.18);
    let painter = ui.painter();

    match kind {
        // 0: 钥匙
        0 => {
            if active {
                painter.circle_filled(at(0.32, 0.34), size * 0.17, tint);
            }
            painter.circle_stroke(at(0.32, 0.34), size * 0.17, stroke);
            painter.line_segment([at(0.45, 0.46), at(0.84, 0.84)], stroke);
            painter.line_segment([at(0.68, 0.68), at(0.79, 0.57)], stroke);
            painter.line_segment([at(0.78, 0.78), at(0.88, 0.68)], stroke);
        }
        // 1: 体检盾
        1 => {
            let shield_pts = vec![
                at(0.50, 0.10),
                at(0.84, 0.22),
                at(0.81, 0.55),
                at(0.67, 0.77),
                at(0.50, 0.90),
                at(0.33, 0.77),
                at(0.19, 0.55),
                at(0.16, 0.22),
            ];
            if active {
                painter.add(Shape::convex_polygon(
                    shield_pts.clone(),
                    tint,
                    Stroke::NONE,
                ));
            }
            painter.add(Shape::closed_line(shield_pts, stroke));
            painter.add(Shape::line(
                vec![at(0.34, 0.50), at(0.45, 0.62), at(0.68, 0.38)],
                stroke,
            ));
        }
        // 2: 文件锁
        2 => {
            let body = Rect::from_min_max(at(0.20, 0.46), at(0.80, 0.88));
            if active {
                painter.rect_filled(body, (size * 0.11).clamp(2., 5.), tint);
            }
            painter.rect_stroke(
                body,
                (size * 0.11).clamp(2., 5.),
                stroke,
                StrokeKind::Inside,
            );
            let shackle: Vec<Pos2> = (0..=10)
                .map(|i| {
                    let t = i as f32 / 10.0;
                    let ang = std::f32::consts::PI * (1.0 - t);
                    at(0.50 + 0.17 * ang.cos(), 0.34 - 0.19 * ang.sin())
                })
                .collect();
            let mut full = Vec::with_capacity(shackle.len() + 2);
            full.push(at(0.33, 0.46));
            full.extend(shackle);
            full.push(at(0.67, 0.46));
            painter.add(Shape::line(full, stroke));
            painter.circle_filled(at(0.50, 0.67), (size * 0.068).max(1.2), color);
        }
        // 3: AI 驾驶舱（四芒星 + 右上信号点）
        3 => {
            let star = vec![
                at(0.46, 0.12),
                at(0.56, 0.39),
                at(0.84, 0.50),
                at(0.56, 0.61),
                at(0.46, 0.88),
                at(0.36, 0.61),
                at(0.08, 0.50),
                at(0.36, 0.39),
            ];
            if active {
                painter.add(Shape::convex_polygon(
                    vec![
                        at(0.46, 0.12),
                        at(0.56, 0.39),
                        at(0.46, 0.50),
                        at(0.36, 0.39),
                    ],
                    tint,
                    Stroke::NONE,
                ));
                painter.add(Shape::convex_polygon(
                    vec![
                        at(0.46, 0.50),
                        at(0.56, 0.61),
                        at(0.46, 0.88),
                        at(0.36, 0.61),
                    ],
                    tint,
                    Stroke::NONE,
                ));
                painter.add(Shape::convex_polygon(
                    vec![
                        at(0.56, 0.39),
                        at(0.84, 0.50),
                        at(0.56, 0.61),
                        at(0.46, 0.50),
                    ],
                    tint,
                    Stroke::NONE,
                ));
                painter.add(Shape::convex_polygon(
                    vec![
                        at(0.08, 0.50),
                        at(0.36, 0.39),
                        at(0.46, 0.50),
                        at(0.36, 0.61),
                    ],
                    tint,
                    Stroke::NONE,
                ));
            }
            painter.add(Shape::closed_line(star, stroke));
            painter.circle_filled(at(0.79, 0.22), (size * 0.068).max(1.2), color);
        }
        // 4: U 盘灾备
        4 => {
            let cap = Rect::from_min_max(at(0.34, 0.12), at(0.66, 0.34));
            painter.rect_stroke(cap, 1.5, stroke, StrokeKind::Inside);
            painter.line_segment([at(0.44, 0.21), at(0.44, 0.27)], stroke);
            painter.line_segment([at(0.56, 0.21), at(0.56, 0.27)], stroke);
            let body = Rect::from_min_max(at(0.24, 0.34), at(0.76, 0.88));
            if active {
                painter.rect_filled(body, (size * 0.14).clamp(2., 6.), tint);
            }
            painter.rect_stroke(
                body,
                (size * 0.14).clamp(2., 6.),
                stroke,
                StrokeKind::Inside,
            );
            painter.line_segment([at(0.42, 0.60), at(0.58, 0.60)], stroke);
            painter.circle_filled(at(0.50, 0.74), (size * 0.055).max(1.1), color);
        }
        // 5: 深浅主题日月
        5 => {
            let c = r.center();
            if is_light() {
                let outer_r = size * 0.34;
                let inner_r = size * 0.27;
                let offset = vec2(size * 0.16, -size * 0.10);
                let inner_c = c + offset;
                let d = offset.length();
                let base = offset.y.atan2(offset.x);
                let x0 = (outer_r * outer_r - inner_r * inner_r + d * d) / (2.0 * d);
                let alpha = (x0 / outer_r).clamp(-1.0, 1.0).acos();
                let beta = ((d - x0) / inner_r).clamp(-1.0, 1.0).acos();
                let mut crescent = Vec::with_capacity(28);
                for i in 0..=15 {
                    let t = i as f32 / 15.0;
                    let a = base + alpha + t * (TAU - 2.0 * alpha);
                    crescent.push(c + vec2(a.cos(), a.sin()) * outer_r);
                }
                let inner_base = base + std::f32::consts::PI;
                for i in 1..11 {
                    let t = i as f32 / 11.0;
                    let a = inner_base + beta - t * (2.0 * beta);
                    crescent.push(inner_c + vec2(a.cos(), a.sin()) * inner_r);
                }
                painter.add(Shape::closed_line(crescent, stroke));
            } else {
                painter.circle_stroke(c, size * 0.18, stroke);
                for i in 0..8 {
                    let a = i as f32 * (TAU / 8.0);
                    let dir = vec2(a.cos(), a.sin());
                    painter
                        .line_segment([c + dir * (size * 0.28), c + dir * (size * 0.39)], stroke);
                }
            }
        }
        _ => {
            painter.circle_stroke(r.center(), size * 0.24, stroke);
        }
    }
}

/// 界面常用精致微图标。
#[derive(Clone, Copy)]
pub enum UiIcon {
    Search,
    Lock,
    Eject,
    ShieldCheck,
    ShieldOff,
    #[allow(dead_code)]
    Key,
    #[allow(dead_code)]
    Refresh,
    Plus,
    Alert,
}

/// 在已分配矩形内绘制微图标（纯几何矢量，零字体缺字风险）。
pub fn paint_ui_icon(painter: &Painter, rect: Rect, icon: UiIcon, color: Color32) {
    let size = rect.width().min(rect.height());
    let at = |x: f32, y: f32| rect.min + vec2(x * rect.width(), y * rect.height());
    let stroke = Stroke::new((size * 0.115).clamp(1.25, 2.0), color);
    match icon {
        UiIcon::Search => {
            painter.circle_stroke(at(0.43, 0.43), size * 0.26, stroke);
            painter.line_segment([at(0.62, 0.62), at(0.86, 0.86)], stroke);
        }
        UiIcon::Lock => {
            let body = Rect::from_min_max(at(0.20, 0.46), at(0.80, 0.88));
            painter.rect_stroke(body, 2.0, stroke, StrokeKind::Inside);
            let arc: Vec<Pos2> = (0..=8)
                .map(|i| {
                    let ang = std::f32::consts::PI * (1.0 - i as f32 / 8.0);
                    at(0.50 + 0.17 * ang.cos(), 0.34 - 0.18 * ang.sin())
                })
                .collect();
            let mut full = Vec::with_capacity(11);
            full.push(at(0.33, 0.46));
            full.extend(arc);
            full.push(at(0.67, 0.46));
            painter.add(Shape::line(full, stroke));
        }
        UiIcon::Eject => {
            let tri = vec![at(0.50, 0.18), at(0.82, 0.58), at(0.18, 0.58)];
            painter.add(Shape::convex_polygon(tri, color, Stroke::NONE));
            painter.rect_filled(
                Rect::from_min_max(at(0.18, 0.70), at(0.82, 0.83)),
                1.0,
                color,
            );
        }
        UiIcon::ShieldCheck => {
            let pts = vec![
                at(0.50, 0.10),
                at(0.84, 0.22),
                at(0.80, 0.56),
                at(0.66, 0.78),
                at(0.50, 0.90),
                at(0.34, 0.78),
                at(0.20, 0.56),
                at(0.16, 0.22),
            ];
            painter.add(Shape::closed_line(pts, stroke));
            painter.add(Shape::line(
                vec![at(0.34, 0.50), at(0.45, 0.62), at(0.68, 0.38)],
                stroke,
            ));
        }
        UiIcon::ShieldOff => {
            let pts = vec![
                at(0.50, 0.10),
                at(0.84, 0.22),
                at(0.80, 0.56),
                at(0.66, 0.78),
                at(0.50, 0.90),
                at(0.34, 0.78),
                at(0.20, 0.56),
                at(0.16, 0.22),
            ];
            painter.add(Shape::closed_line(pts, stroke));
            painter.line_segment([at(0.20, 0.20), at(0.82, 0.82)], stroke);
        }
        UiIcon::Key => {
            painter.circle_stroke(at(0.32, 0.35), size * 0.18, stroke);
            painter.line_segment([at(0.46, 0.48), at(0.84, 0.85)], stroke);
            painter.line_segment([at(0.68, 0.69), at(0.79, 0.58)], stroke);
        }
        UiIcon::Refresh => {
            let arc: Vec<Pos2> = (0..=10)
                .map(|i| {
                    let a = -0.3 + i as f32 * (TAU * 0.72 / 10.0);
                    at(0.50 + 0.31 * a.cos(), 0.50 + 0.31 * a.sin())
                })
                .collect();
            painter.add(Shape::line(arc, stroke));
            painter.add(Shape::line(
                vec![at(0.69, 0.16), at(0.81, 0.31), at(0.62, 0.34)],
                stroke,
            ));
        }
        UiIcon::Plus => {
            painter.line_segment([at(0.50, 0.18), at(0.50, 0.82)], stroke);
            painter.line_segment([at(0.18, 0.50), at(0.82, 0.50)], stroke);
        }
        UiIcon::Alert => {
            let tri = vec![at(0.50, 0.14), at(0.86, 0.84), at(0.14, 0.84)];
            painter.add(Shape::closed_line(tri, stroke));
            painter.line_segment([at(0.50, 0.38), at(0.50, 0.60)], stroke);
            painter.circle_filled(at(0.50, 0.72), (size * 0.065).max(1.0), color);
        }
    }
}

pub fn ui_icon(ui: &mut Ui, icon: UiIcon, size: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    paint_ui_icon(ui.painter(), rect, icon, color);
}

/// 带矢量微图标的精致圆角按钮。
pub fn icon_button(ui: &mut Ui, icon: UiIcon, text: &str, min_size: Vec2, tip: &str) -> bool {
    let p = palette();
    let (rect, res) = ui.allocate_exact_size(min_size, Sense::click());
    let fill = if res.hovered() { p.active } else { p.elevated };
    let border = if res.hovered() {
        Stroke::new(1_f32, p.mint.gamma_multiply(0.65))
    } else {
        Stroke::new(1_f32, p.edge)
    };
    let fg = if res.hovered() { p.mint } else { p.ink };
    let paint = ui.painter();
    paint.rect_filled(rect, R_SM, fill);
    paint.rect_stroke(rect, R_SM, border, StrokeKind::Inside);

    let galley = paint.layout_no_wrap(text.to_owned(), FontId::proportional(12.5), fg);
    let icon_sz = 13.0;
    let gap = 5.0;
    let total_w = icon_sz + gap + galley.size().x;
    let start_x = rect.center().x - total_w * 0.5;
    let icon_rect = Rect::from_center_size(
        pos2(start_x + icon_sz * 0.5, rect.center().y),
        Vec2::splat(icon_sz),
    );
    paint_ui_icon(paint, icon_rect, icon, fg);
    paint.galley(
        pos2(
            start_x + icon_sz + gap,
            rect.center().y - galley.size().y * 0.5,
        ),
        galley,
        fg,
    );
    let res = if tip.is_empty() {
        res
    } else {
        res.on_hover_text(tip)
    };
    res.on_hover_cursor(CursorIcon::PointingHand).clicked()
}

/// 胶囊槽分段标签：选中态 `active` 底 + `mint` 边，`dot_index` 项右上绘制小绿点。
pub fn segmented_tabs(
    ui: &mut Ui,
    current: usize,
    labels: &[&str],
    dot_index: Option<usize>,
) -> Option<usize> {
    if labels.is_empty() {
        return None;
    }
    let p = palette();
    let mut clicked = None;
    Frame::new()
        .fill(p.rail)
        .stroke(Stroke::new(1_f32, p.edge))
        .corner_radius(R_MD as u8)
        .inner_margin(Margin::same(3))
        .show(ui, |ui| {
            let gap = 4.0;
            let n = labels.len() as f32;
            let seg_w = ((ui.available_width() - gap * (n - 1.0)) / n).max(36.0);
            let seg_h = 32.0;
            ui.horizontal(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                for (i, label) in labels.iter().enumerate() {
                    let active = i == current;
                    let (rect, res) = ui.allocate_exact_size(vec2(seg_w, seg_h), Sense::click());
                    let painter = ui.painter_at(rect);
                    let (fill, stroke, text_color) = if active {
                        (p.active, Stroke::new(1_f32, p.mint), p.mint)
                    } else if res.hovered() {
                        (
                            p.elevated,
                            Stroke::new(1_f32, p.mint.gamma_multiply(0.45)),
                            p.ink,
                        )
                    } else {
                        (Color32::TRANSPARENT, Stroke::NONE, p.dim)
                    };
                    if fill != Color32::TRANSPARENT {
                        painter.rect_filled(rect, 9_u8, fill);
                    }
                    if stroke != Stroke::NONE {
                        painter.rect_stroke(rect, 9_u8, stroke, StrokeKind::Inside);
                    }
                    let dot_reserve = if dot_index == Some(i) { 14.0 } else { 0.0 };
                    let text_max_w = (rect.width() - 12.0 - dot_reserve).max(16.0);
                    let mut font_size = 13.5_f32;
                    let mut galley = painter.layout_no_wrap(
                        (*label).to_owned(),
                        FontId::proportional(font_size),
                        text_color,
                    );
                    if galley.size().x > text_max_w {
                        font_size = 12.0;
                        let mut job = LayoutJob::single_section(
                            (*label).to_owned(),
                            TextFormat::simple(FontId::proportional(font_size), text_color),
                        );
                        job.wrap = TextWrapping {
                            max_width: text_max_w,
                            max_rows: 1,
                            break_anywhere: true,
                            overflow_character: Some('…'),
                        };
                        galley = painter.layout_job(job);
                    }
                    let text_w = galley.size().x;
                    let text_pos = rect.center()
                        - galley.size() * 0.5
                        - vec2(if dot_index == Some(i) { 4.0 } else { 0.0 }, 0.0);
                    let truncated = text_w >= text_max_w - 1.0;
                    painter.galley(text_pos, galley, text_color);
                    if dot_index == Some(i) {
                        let dot_x = (text_pos.x + text_w + 6.0).min(rect.right() - 8.0);
                        painter.circle_filled(pos2(dot_x, rect.center().y - 5.0), 3.0, p.mint);
                    }
                    let res = if truncated {
                        res.on_hover_text(*label)
                    } else {
                        res
                    };
                    if res.on_hover_cursor(CursorIcon::PointingHand).clicked() && !active {
                        clicked = Some(i);
                    }
                }
            });
        });
    clicked
}

/// 根据卡片可用宽度与文本长度自适配 KPI 数值字号，防止长文本溢出边界。
pub(crate) fn kpi_font_size(value: &str, max_width: f32) -> f32 {
    if !max_width.is_finite() || max_width <= 24.0 {
        return 12.0;
    }
    let chars = value.chars().count().max(1) as f32;
    let est = (max_width / (chars * 0.62)).clamp(12.0, 21.0);
    est.floor()
}

/// 指标卡片：左侧 3px 语义色条、等宽大号数值、小号标签、选中高亮边。
pub fn kpi_card(ui: &mut Ui, label: &str, value: &str, tone: Color32, selected: bool) -> bool {
    let p = palette();
    let width = ui.available_width().max(110.);
    let (rect, res) = ui.allocate_exact_size(vec2(width, 68.), Sense::click());
    let painter = ui.painter_at(rect);
    let fill = if selected {
        tone.gamma_multiply(if p.light { 0.10 } else { 0.12 })
    } else if res.hovered() {
        p.elevated
    } else {
        p.card
    };
    let border = if selected {
        Stroke::new(1.5_f32, tone)
    } else if res.hovered() {
        Stroke::new(1_f32, p.mint.gamma_multiply(0.55))
    } else {
        Stroke::new(1_f32, p.edge)
    };
    painter.rect_filled(rect, R_MD, fill);
    painter.rect_stroke(rect, R_MD, border, StrokeKind::Inside);

    // 左侧 3px 语义色条（略微内缩以贴合圆角）
    let accent = Rect::from_min_max(
        pos2(rect.left() + 1., rect.top() + 10.),
        pos2(rect.left() + 4., rect.bottom() - 10.),
    );
    painter.rect_filled(accent, 1.5, tone);

    let text_max_w = (rect.width() - 26.).max(40.);
    let val_color = if selected { tone } else { p.ink };
    let mut font_size = kpi_font_size(value, text_max_w);
    let mut val_galley =
        painter.layout_no_wrap(value.to_owned(), FontId::monospace(font_size), val_color);
    while val_galley.size().x > text_max_w && font_size > 11.0 {
        font_size -= 1.0;
        val_galley =
            painter.layout_no_wrap(value.to_owned(), FontId::monospace(font_size), val_color);
    }
    let val_y = rect.top() + 14. + (21. - font_size) * 0.4;
    let overflow = val_galley.size().x > text_max_w;
    painter.galley(pos2(rect.left() + 16., val_y), val_galley, val_color);
    painter.text(
        pos2(rect.left() + 16., rect.bottom() - 13.),
        Align2::LEFT_BOTTOM,
        label,
        FontId::proportional(12.5),
        p.dim,
    );
    let res = if overflow {
        res.on_hover_text(value)
    } else {
        res
    };
    res.on_hover_cursor(CursorIcon::PointingHand).clicked()
}

/// 64 段平滑圆环仪表盘：按分数着色（>=80 mint / >=50 gold / <50 red）。
pub fn ring_gauge(ui: &mut Ui, size: f32, score: u32, label: &str) {
    let p = palette();
    let clamped = score.min(100);
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let center = rect.center();
    let stroke_w = (size * 0.088).clamp(5., 14.);
    let radius = (size * 0.5 - stroke_w * 0.5 - 2.).max(8.);
    let painter = ui.painter();

    // 64 段底环
    let segments = 64usize;
    let track: Vec<Pos2> = (0..=segments)
        .map(|i| {
            let a = -FRAC_PI_2 + TAU * (i as f32 / segments as f32);
            center + vec2(a.cos(), a.sin()) * radius
        })
        .collect();
    painter.add(Shape::line(track, Stroke::new(stroke_w, p.edge)));

    let tone = if clamped >= 80 {
        p.ok
    } else if clamped >= 50 {
        p.gold
    } else {
        p.red
    };
    if clamped > 0 {
        let ratio = clamped as f32 / 100.0;
        let steps = ((segments as f32 * ratio).ceil() as usize).max(2);
        let arc: Vec<Pos2> = (0..=steps)
            .map(|i| {
                let a = -FRAC_PI_2 + TAU * ratio * (i as f32 / steps as f32);
                center + vec2(a.cos(), a.sin()) * radius
            })
            .collect();
        let cap_r = stroke_w * 0.5;
        painter.circle_filled(arc[0], cap_r, tone);
        painter.circle_filled(arc[arc.len() - 1], cap_r, tone);
        painter.add(Shape::line(arc, Stroke::new(stroke_w, tone)));
    }

    painter.text(
        center + vec2(0., -size * 0.06),
        Align2::CENTER_CENTER,
        clamped.to_string(),
        FontId::monospace((size * 0.25).clamp(16., 34.)),
        tone,
    );
    painter.text(
        center + vec2(0., size * 0.16),
        Align2::CENTER_CENTER,
        label,
        FontId::proportional((size * 0.105).clamp(10., 13.)),
        p.dim,
    );
}

/// 代码/命令块：`bg` 底 + `edge` 细边 + 等宽换行/滚动 + 行尾小号复制按钮。
pub fn code_block(ui: &mut Ui, text: &str, copy_label: &str) -> bool {
    let p = palette();
    let mut copied = false;
    Frame::new()
        .fill(p.bg)
        .stroke(Stroke::new(1_f32, p.edge))
        .corner_radius(R_SM as u8)
        .inner_margin(Margin::symmetric(12, 10))
        .show(ui, |ui| {
            let btn_galley = ui.painter().layout_no_wrap(
                copy_label.to_owned(),
                FontId::proportional(12.5),
                p.mint,
            );
            let btn_w = (btn_galley.size().x + 20.).max(52.);
            let gap = 8.;
            let text_w = (ui.available_width() - btn_w - gap).max(40.);
            let scroll_id = ui.next_auto_id();
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = gap;
                ui.allocate_ui_with_layout(vec2(text_w, 0.), Layout::top_down(Align::Min), |ui| {
                    ui.set_width(text_w);
                    ScrollArea::vertical()
                        .id_salt(("code_block", scroll_id))
                        .max_height(160.)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            ui.add(
                                Label::new(
                                    RichText::new(text)
                                        .font(FontId::monospace(13.))
                                        .color(p.ink),
                                )
                                .wrap()
                                .selectable(true),
                            );
                        });
                });
                copied = ui
                    .add(
                        Button::new(RichText::new(copy_label).size(12.5).color(p.mint))
                            .fill(p.elevated)
                            .stroke(Stroke::new(1_f32, p.edge))
                            .corner_radius(R_SM as u8)
                            .min_size(vec2(btn_w, 28.)),
                    )
                    .clicked();
            });
        });
    copied
}

/// 居中空状态占位：盾牌图标 + 标题 + 说明 + 可选主按钮（点击返回 `true`）。
pub fn empty_state(ui: &mut Ui, heading: &str, desc: &str, cta: Option<&str>) -> bool {
    let p = palette();
    let mut clicked = false;
    ui.vertical_centered(|ui| {
        ui.add_space(24.);
        shield(ui, 44.);
        ui.add_space(10.);
        ui.label(RichText::new(heading).size(18.).strong().color(p.ink));
        ui.add_space(4.);
        ui.add(Label::new(RichText::new(desc).size(13.5).color(p.dim)).wrap());
        if let Some(label) = cta {
            ui.add_space(12.);
            clicked = primary(ui, label);
        }
        ui.add_space(24.);
    });
    clicked
}

/// 计算圆角矩形四周的虚线段，严格保证有限步进与数值安全。
pub(crate) fn dashed_segments(rect: Rect, rounding: f32, stroke_w: f32) -> Vec<[Pos2; 2]> {
    if !rect.min.x.is_finite()
        || !rect.min.y.is_finite()
        || !rect.max.x.is_finite()
        || !rect.max.y.is_finite()
        || !rounding.is_finite()
        || !stroke_w.is_finite()
        || rect.width() <= 1.0
        || rect.height() <= 1.0
        || stroke_w <= 0.0
    {
        return Vec::new();
    }
    let r = rounding.clamp(0.0, rect.width().min(rect.height()) * 0.5);
    let corner_steps = 6usize;
    let mut ring = Vec::with_capacity(4 * (corner_steps + 1) + 1);
    let corners = [
        (pos2(rect.right() - r, rect.top() + r), -FRAC_PI_2),
        (pos2(rect.right() - r, rect.bottom() - r), 0.0),
        (pos2(rect.left() + r, rect.bottom() - r), FRAC_PI_2),
        (pos2(rect.left() + r, rect.top() + r), std::f32::consts::PI),
    ];
    for (center, start) in corners {
        for i in 0..=corner_steps {
            let a = start + FRAC_PI_2 * (i as f32 / corner_steps as f32);
            ring.push(center + vec2(a.cos(), a.sin()) * r);
        }
    }
    if let Some(&first) = ring.first() {
        ring.push(first);
    }

    let dash_len = (stroke_w * 4.5).max(6.0);
    let gap_len = (stroke_w * 3.5).max(5.0);
    let cycle = dash_len + gap_len;
    let mut traveled = 0.0_f32;
    let mut segments = Vec::new();
    const MAX_STEPS_PER_EDGE: usize = 1024;

    for pair in ring.windows(2) {
        let a = pair[0];
        let b = pair[1];
        let seg_len = a.distance(b);
        if !seg_len.is_finite() || seg_len <= 1e-3 {
            continue;
        }
        let mut s = 0.0_f32;
        let mut steps = 0usize;
        while s < seg_len && steps < MAX_STEPS_PER_EDGE {
            let mut phase = (traveled + s).rem_euclid(cycle);
            if !phase.is_finite() || phase >= cycle {
                phase = 0.0;
            }
            let remaining_in_seg = seg_len - s;
            let (draw, raw_step) = if phase < dash_len {
                (true, (dash_len - phase).min(remaining_in_seg))
            } else {
                (false, (cycle - phase).min(remaining_in_seg))
            };
            let step = raw_step.max(0.5_f32).min(remaining_in_seg);
            let next_s = s + step;
            if next_s <= s + 1e-3 {
                break;
            }
            if draw {
                let t0 = (s / seg_len).clamp(0.0, 1.0);
                let t1 = (next_s / seg_len).clamp(0.0, 1.0);
                let p0 = a + (b - a) * t0;
                let p1 = a + (b - a) * t1;
                if p0.x.is_finite() && p0.y.is_finite() && p1.x.is_finite() && p1.y.is_finite() {
                    segments.push([p0, p1]);
                }
            }
            s = next_s;
            steps += 1;
        }
        traveled = (traveled + seg_len).rem_euclid(cycle);
        if !traveled.is_finite() {
            traveled = 0.0;
        }
    }
    segments
}

/// 沿矩形四周绘制均匀圆角虚线边框。
pub fn dashed_rect(painter: &Painter, rect: Rect, rounding: f32, stroke: Stroke) {
    for seg in dashed_segments(rect, rounding, stroke.width) {
        painter.line_segment(seg, stroke);
    }
}

/// 分组首字圆形徽章（供密钥库列表使用）。
pub fn avatar_badge(ui: &mut Ui, ch: &str, size: f32, color: Color32) {
    let (rect, _) = ui.allocate_exact_size(Vec2::splat(size), Sense::hover());
    let center = rect.center();
    let radius = size * 0.5;
    let painter = ui.painter();
    painter.circle_filled(center, radius, color.gamma_multiply(0.16));
    painter.circle_stroke(
        center,
        (radius - 0.5).max(1.),
        Stroke::new(1_f32, color.gamma_multiply(0.45)),
    );
    let glyph = ch
        .chars()
        .next()
        .map(|c| c.to_uppercase().to_string())
        .unwrap_or_else(|| "·".to_owned());
    painter.text(
        center,
        Align2::CENTER_CENTER,
        glyph,
        FontId::proportional((size * 0.44).clamp(11., 18.)),
        color,
    );
}
