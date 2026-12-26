//! 应用内选择器，避免系统“最近使用”记录和阻塞计时器的外部对话框。
use crate::{
    model::{Res, field},
    native,
    style::*,
};
use eframe::egui::*;
use std::{
    fs,
    os::windows::fs::MetadataExt,
    path::{Path, PathBuf},
};
use usbvault_core::credentials::Text;
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Pick {
    Key,
    File,
    Folder,
    Archive,
    Scan,
    Env,
    Csv,
    GitRepo,
    Cold,
    Drill,
}
impl Pick {
    pub fn title(self) -> &'static str {
        match self {
            Self::Key => "选择现有钥匙",
            Self::File => "选择要加密的文件",
            Self::Folder => "选择要加密的文件夹",
            Self::Archive => "选择密文归档",
            Self::Scan => "选择扫描目录",
            Self::Env => "选择旧环境文件",
            Self::Csv => "选择密码管理器导出的 CSV 文件",
            Self::GitRepo => "选择要安装防泄密钩子的 Git 项目目录",
            Self::Cold => "选择冷备存放目录",
            Self::Drill => "选择要演练验证的 .vault 冷备文件",
        }
    }
    pub fn directory(self) -> bool {
        matches!(self, Self::Folder | Self::Scan | Self::Cold | Self::GitRepo)
    }
}
pub fn local(path: &Path) -> bool {
    use std::path::Component::*;
    let mut parts = path.components();
    matches!(parts.next(),Some(Prefix(p)) if matches!(p.kind(),std::path::Prefix::Disk(_)))
        && matches!(parts.next(), Some(RootDir))
        && parts.all(|p| matches!(p, Normal(_)))
}

/// Normalize a user-entered or dragged local path at the UI boundary.
/// Windows accepts a trailing separator for directories, while the secure
/// file walker intentionally rejects it as an ambiguous leaf path.
pub fn normalize_local_path(path: PathBuf) -> PathBuf {
    let mut text = path.to_string_lossy().into_owned();
    while text.len() > 3 && matches!(text.chars().last(), Some('\\' | '/')) {
        text.pop();
    }
    PathBuf::from(text)
}

fn input_path(text: &str) -> Option<PathBuf> {
    let text = text.trim().trim_matches('"');
    if text.is_empty() {
        return None;
    }
    Some(normalize_local_path(PathBuf::from(text)))
}
fn user_dir(sub: &str) -> Option<PathBuf> {
    let profile = std::env::var_os("USERPROFILE")?;
    let path = PathBuf::from(profile).join(sub);
    (local(&path) && path.is_dir()).then_some(path)
}
fn rows(dir: &Path) -> Res<Vec<(bool, PathBuf)>> {
    if !local(dir) {
        return Err("请选择本地磁盘上的绝对路径。");
    }
    let _pins = native::pin_tree(dir)?;
    let mut list = Vec::new();
    for item in fs::read_dir(dir)
        .map_err(|_| "无权访问此文件夹。")?
        .flatten()
    {
        if let Ok(meta) = item.metadata()
            && meta.file_attributes() & 0x400 == 0
        {
            list.push((meta.is_dir(), item.path()));
        }
    }
    list.sort_unstable_by(|(d, x), (e, y)| {
        e.cmp(d).then_with(|| {
            let lx = x
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_lowercase();
            let ly = y
                .file_name()
                .unwrap_or_default()
                .to_string_lossy()
                .to_lowercase();
            lx.cmp(&ly).then_with(|| x.cmp(y))
        })
    });
    Ok(list)
}
pub struct Picker {
    pub kind: Pick,
    here: PathBuf,
    path: Text,
    list: Vec<(bool, PathBuf)>,
    selected: Option<PathBuf>,
    error: Option<&'static str>,
    drives: Vec<(char, String)>,
    shortcuts: Vec<(&'static str, PathBuf)>,
    pub close: bool,
}
impl Picker {
    pub fn new(kind: Pick) -> Self {
        let drives: Vec<(char, String)> = native::local_drives()
            .into_iter()
            .map(|d| (d, native::drive_label(d)))
            .collect();
        let shortcuts: Vec<(&'static str, PathBuf)> = [
            ("桌面", "Desktop"),
            ("下载", "Downloads"),
            ("文档", "Documents"),
        ]
        .into_iter()
        .filter_map(|(label, sub)| user_dir(sub).map(|path| (label, path)))
        .collect();
        let desktop = shortcuts
            .iter()
            .find(|(label, _)| *label == "桌面")
            .map(|(_, path)| path.clone());
        let first_drive = drives
            .first()
            .map(|(d, _)| PathBuf::from(format!("{d}:\\")));
        let initial = match kind {
            Pick::Archive => {
                let dir = native::home().join("encrypted");
                (local(&dir) && dir.is_dir()).then_some(dir)
            }
            Pick::Drill => {
                let dir = native::home().join("data").join("backups");
                (local(&dir) && dir.is_dir()).then_some(dir)
            }
            _ => None,
        }
        .or(desktop)
        .or(first_drive);
        let mut picker = Self {
            kind,
            here: PathBuf::new(),
            path: Text::default(),
            list: vec![],
            selected: None,
            error: None,
            drives,
            shortcuts,
            close: false,
        };
        if let Some(dir) = initial {
            picker.enter(dir);
        }
        picker
    }
    fn enter(&mut self, path: PathBuf) {
        self.error = None;
        self.selected = None;
        let path = normalize_local_path(path);
        self.path = field(&path.to_string_lossy());
        if !local(&path) {
            self.error = Some("请输入本地磁盘上的绝对路径。");
            return;
        }
        if !path.is_dir() {
            self.error = Some("此路径不是文件夹，请选择文件夹后再浏览。");
            return;
        }
        match rows(&path) {
            Ok(list) => {
                self.here = path;
                self.list = list;
            }
            Err(e) => self.error = Some(e),
        }
    }
    pub fn show(&mut self, ctx: &Context) -> Option<PathBuf> {
        let pal = palette();
        let mut go = None;
        let mut select = None;
        let modal = Modal::new(Id::new("pick")).show(ctx, |ui| {
            ui.set_width(720.);
            strong(ui, self.kind.title());
            caption(
                ui,
                match self.kind {
                    Pick::File => "这里只确认文件。目录请双击进入，或返回选择“选择文件夹”。",
                    Pick::Folder => "这里只确认文件夹。单击目录后点击“选择此目录”即可。",
                    _ => "单击选中，双击进入目录或确认文件。",
                },
            );
            ui.add_space(4.);
            ui.horizontal_top(|ui| {
                ui.spacing_mut().item_spacing.x = 12.;
                // 左侧 172px 快捷侧栏
                Frame::new()
                    .fill(pal.rail)
                    .stroke(Stroke::new(1_f32, pal.edge))
                    .corner_radius(R_MD)
                    .inner_margin(Margin::symmetric(10, 12))
                    .show(ui, |ui| {
                        ui.set_width(150.);
                        ui.set_min_height(340.);
                        ui.vertical(|ui| {
                            ui.spacing_mut().item_spacing.y = 4.;
                            ui.label(RichText::new("常用").size(11.5).color(pal.dim));
                            for (name, dir) in &self.shortcuts {
                                let is_here = self.here == *dir;
                                ui.horizontal(|ui| {
                                    if tab(ui, is_here, name) {
                                        go = Some(dir.clone());
                                    }
                                });
                            }
                            ui.add_space(10.);
                            ui.label(RichText::new("本地磁盘").size(11.5).color(pal.dim));
                            for (d, label) in &self.drives {
                                let root = PathBuf::from(format!("{d}:\\"));
                                let is_here = self.here == root;
                                let text = if label.is_empty() {
                                    format!("{d}:")
                                } else {
                                    format!("{d}: {label}")
                                };
                                ui.horizontal(|ui| {
                                    if tab(ui, is_here, &text) {
                                        go = Some(root);
                                    }
                                });
                            }
                        });
                    });

                // 右侧主区
                ui.allocate_ui_with_layout(
                    vec2(ui.available_width(), 0.),
                    Layout::top_down(Align::Min),
                    |ui| {
                        ui.spacing_mut().item_spacing.y = 8.;
                        ui.horizontal(|ui| {
                            if ui
                                .add_enabled(self.here.parent().is_some(), Button::new("上一级"))
                                .clicked()
                            {
                                go = self.here.parent().map(Path::to_owned);
                            }
                            let r = input(
                                ui,
                                &mut self.path,
                                "点击左侧快捷目录，或粘贴本地绝对路径后按回车",
                                false,
                                1,
                            );
                            if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                                let Some(target) = input_path(self.path.as_str()) else {
                                    self.error = Some("请输入本地磁盘上的绝对路径。");
                                    return;
                                };
                                if !local(&target) {
                                    self.error = Some("仅支持本地磁盘上的绝对路径。");
                                } else if self.kind.directory() {
                                    if target.is_dir() {
                                        go = Some(target);
                                    } else {
                                        self.error = Some("此选择器需要文件夹路径。");
                                    }
                                } else if target.is_file() && native::ordinary(&target) {
                                    select = Some(target);
                                } else if target.is_dir() {
                                    go = Some(target);
                                } else {
                                    self.error = Some("找不到可读取的普通文件，请检查路径。");
                                }
                            }
                        });
                        if let Some(e) = self.error {
                            ui.colored_label(pal.red, e);
                        }
                        Frame::new()
                            .fill(pal.elevated)
                            .stroke(Stroke::new(1_f32, pal.edge))
                            .corner_radius(R_SM)
                            .inner_margin(Margin::symmetric(6, 6))
                            .show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                if self.list.is_empty() {
                                    ui.allocate_ui_with_layout(
                                        vec2(ui.available_width(), 256.),
                                        Layout::top_down(Align::Center),
                                        |ui| {
                                            ui.add_space(64.);
                                            empty_state(
                                                ui,
                                                "此目录为空",
                                                "可从左侧切换常用目录或磁盘，或在上方输入路径。",
                                                None,
                                            );
                                        },
                                    );
                                } else {
                                    ScrollArea::vertical()
                                        .id_salt("files")
                                        .min_scrolled_height(256.)
                                        .max_height(300.)
                                        .show_rows(ui, 31., self.list.len(), |ui, range| {
                                            for i in range {
                                                let (is_dir, item_path) = &self.list[i];
                                                let name = item_path
                                                    .file_name()
                                                    .unwrap_or_default()
                                                    .to_string_lossy();
                                                let allowed = *is_dir || !self.kind.directory();
                                                let is_selected = self.selected.as_deref()
                                                    == Some(item_path.as_path());
                                                let (rect, raw_r) = ui.allocate_exact_size(
                                                    vec2(ui.available_width(), 28.),
                                                    if allowed {
                                                        Sense::click()
                                                    } else {
                                                        Sense::hover()
                                                    },
                                                );
                                                let fill = if is_selected {
                                                    pal.active
                                                } else if allowed && raw_r.hovered() {
                                                    pal.card
                                                } else {
                                                    Color32::TRANSPARENT
                                                };
                                                let painter = ui.painter_at(rect);
                                                painter.rect_filled(rect, R_SM, fill);
                                                if is_selected {
                                                    painter.rect_filled(
                                                        Rect::from_min_size(
                                                            rect.min + vec2(0., 5.),
                                                            vec2(3., 18.),
                                                        ),
                                                        1.5,
                                                        pal.mint,
                                                    );
                                                }
                                                let (tag_label, tag_color) = if *is_dir {
                                                    (
                                                        "目录",
                                                        if allowed {
                                                            pal.blue
                                                        } else {
                                                            pal.dim.gamma_multiply(0.6)
                                                        },
                                                    )
                                                } else {
                                                    (
                                                        "文件",
                                                        if allowed {
                                                            pal.dim
                                                        } else {
                                                            pal.dim.gamma_multiply(0.6)
                                                        },
                                                    )
                                                };
                                                let tag_rect = Rect::from_min_size(
                                                    rect.min + vec2(10., 5.),
                                                    vec2(36., 18.),
                                                );
                                                painter.rect_filled(
                                                    tag_rect,
                                                    4.,
                                                    tag_color.gamma_multiply(0.14),
                                                );
                                                painter.text(
                                                    tag_rect.center(),
                                                    Align2::CENTER_CENTER,
                                                    tag_label,
                                                    FontId::proportional(11.5),
                                                    tag_color,
                                                );
                                                let text_color = if is_selected {
                                                    pal.mint
                                                } else if !allowed {
                                                    pal.dim.gamma_multiply(0.6)
                                                } else {
                                                    pal.ink
                                                };
                                                painter.text(
                                                    rect.min + vec2(54., rect.height() * 0.5),
                                                    Align2::LEFT_CENTER,
                                                    name,
                                                    FontId::proportional(14.),
                                                    text_color,
                                                );
                                                let row_r = raw_r.on_hover_text(
                                                    item_path.to_string_lossy().into_owned(),
                                                );
                                                let row_r = if allowed {
                                                    row_r.on_hover_cursor(CursorIcon::PointingHand)
                                                } else {
                                                    row_r
                                                };
                                                if allowed {
                                                    if row_r.double_clicked() {
                                                        if *is_dir {
                                                            go = Some(item_path.clone());
                                                        } else if !self.kind.directory() {
                                                            select = Some(item_path.clone());
                                                        }
                                                    } else if row_r.clicked() {
                                                        self.selected = Some(item_path.clone());
                                                    }
                                                }
                                            }
                                        });
                                }
                            });
                    },
                );
            });
            ui.add_space(4.);
            ui.separator();
            ui.horizontal(|ui| {
                if ui.button("取消").clicked() {
                    self.close = true;
                }
                let (confirm_label, confirm_target) = if self.kind.directory() {
                    let target = self
                        .selected
                        .as_ref()
                        .filter(|p| local(p) && p.is_dir())
                        .cloned()
                        .or_else(|| {
                            input_path(self.path.as_str()).filter(|dir| local(dir) && dir.is_dir())
                        });
                    ("选择此目录", target)
                } else {
                    let target = self
                        .selected
                        .as_ref()
                        .filter(|p| local(p) && p.is_file())
                        .cloned();
                    ("确认选择", target)
                };
                let can_confirm = confirm_target.is_some();
                let btn =
                    Button::new(RichText::new(confirm_label).strong().color(if can_confirm {
                        pal.deep
                    } else {
                        pal.dim
                    }))
                    .fill(if can_confirm { pal.mint } else { pal.edge })
                    .stroke(Stroke::NONE)
                    .corner_radius(R_SM)
                    .min_size(vec2(96., 36.));
                if ui.add_enabled(can_confirm, btn).clicked() {
                    select = confirm_target;
                }
                if self.kind == Pick::File && self.selected.as_ref().is_some_and(|p| p.is_dir()) {
                    ui.colored_label(
                        pal.gold,
                        "当前选中的是文件夹。请双击进入目录，或改用“选择文件夹”。",
                    );
                } else {
                    caption(ui, "单击选中，双击进入目录或确认文件。");
                }
            });
            ui.label(
                RichText::new("已跳过 OneDrive 等云端占位项目；可拖动本地文件到主窗口直接选取。")
                    .size(12.)
                    .color(pal.dim),
            );
        });
        if modal.should_close() {
            self.close = true;
        }
        if let Some(target) = go {
            self.enter(target);
        }
        select
    }
}

#[cfg(test)]
mod tests {
    use super::{input_path, normalize_local_path};
    use std::path::PathBuf;

    #[test]
    fn trims_trailing_separators_but_keeps_drive_root() {
        assert_eq!(
            normalize_local_path(PathBuf::from("C:\\vault\\")),
            PathBuf::from("C:\\vault")
        );
        assert_eq!(
            normalize_local_path(PathBuf::from("C:\\")),
            PathBuf::from("C:\\")
        );
    }

    #[test]
    fn parses_quoted_path_at_the_ui_boundary() {
        assert_eq!(
            input_path("  \"C:\\vault\\\"  "),
            Some(PathBuf::from("C:\\vault"))
        );
        assert!(input_path("   ").is_none());
    }
}
