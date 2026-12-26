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
    Source,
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
            Self::Source => "选择要加密的文件或文件夹",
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
        matches!(self, Self::Scan | Self::Cold | Self::GitRepo)
    }
}
pub fn local(path: &Path) -> bool {
    use std::path::Component::*;
    let Some(text) = path.to_str() else {
        return false;
    };
    if text.split(['\\', '/']).any(|s| matches!(s, "." | "..")) {
        return false;
    }
    let mut parts = path.components();
    matches!(parts.next(),Some(Prefix(p)) if matches!(p.kind(),std::path::Prefix::Disk(_)))
        && matches!(parts.next(), Some(RootDir))
        && parts.all(|p| matches!(p, Normal(_)))
}

/// Normalize a user-entered or dragged local path at the UI boundary.
/// Windows accepts a trailing separator for directories, while the secure
/// file walker intentionally rejects it as an ambiguous leaf path.
pub fn normalize_local_path(path: PathBuf) -> PathBuf {
    let Some(text) = path.to_str() else {
        return path;
    };
    let trimmed = text.trim_end_matches(['\\', '/']);
    if trimmed.len() == text.len() || !path.is_absolute() {
        return path;
    }
    if path.parent().is_none() {
        return path.components().collect();
    }
    PathBuf::from(trimmed)
}

pub fn local_directory(path: &Path) -> Res<bool> {
    if !local(path) {
        return Err("请使用本地磁盘的完整路径，不能含有 . 或 .. 路径段。");
    }
    let metadata =
        fs::symlink_metadata(path).map_err(|_| "路径不存在或无法读取，请检查位置和访问权限。")?;
    if metadata.file_attributes() & 0x400 != 0 {
        return Err("不能选择链接或云端占位项目，请改选本地文件或文件夹。");
    }
    if !metadata.is_dir() && !metadata.is_file() {
        return Err("请选择普通文件或文件夹。");
    }
    Ok(metadata.is_dir())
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
type Entries = Vec<(bool, PathBuf)>;

pub struct Picker {
    pub kind: Pick,
    here: PathBuf,
    path: Text,
    list: Entries,
    loading: Option<std::sync::mpsc::Receiver<Res<Entries>>>,
    selected: Option<(bool, PathBuf)>,
    edited: bool,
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
            loading: None,
            edited: false,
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
        self.edited = false;
        let path = normalize_local_path(path);
        if !local(&path) {
            self.error = Some("请输入本地磁盘上的绝对路径。");
            return;
        }
        self.path = field(&path.to_string_lossy());
        self.here = path.clone();
        self.list.clear();
        let (tx, rx) = std::sync::mpsc::channel();
        // Switching directories drops the old receiver. A late listing
        // cannot overwrite the user's new location or selection.
        self.loading = Some(rx);
        std::thread::spawn(move || {
            let _ = tx.send(rows(&path));
        });
    }

    fn candidate(&self) -> (&'static str, Option<PathBuf>) {
        if self.edited {
            return ("选择输入路径", input_path(self.path.as_str()));
        }
        if let Some((dir, path)) = &self.selected {
            if *dir && self.kind != Pick::Source && !self.kind.directory() {
                return ("请选择文件", None);
            }
            return (
                if *dir {
                    "选择此文件夹"
                } else {
                    "选择此文件"
                },
                Some(path.clone()),
            );
        }
        if (self.kind.directory() || self.kind == Pick::Source)
            && self.loading.is_none()
            && self.error.is_none()
            && !self.here.as_os_str().is_empty()
            && (self.kind != Pick::Source || self.here.parent().is_some())
        {
            return ("选择当前文件夹", Some(self.here.clone()));
        }
        ("确认选择", None)
    }

    pub fn show(&mut self, ctx: &Context) -> Option<PathBuf> {
        if let Some(rx) = &self.loading {
            use std::sync::mpsc::TryRecvError;
            match rx.try_recv() {
                Ok(result) => {
                    self.loading = None;
                    match result {
                        Ok(list) => self.list = list,
                        Err(error) => self.error = Some(error),
                    }
                }
                Err(TryRecvError::Empty) => {
                    ctx.request_repaint_after(std::time::Duration::from_millis(50))
                }
                Err(TryRecvError::Disconnected) => {
                    self.loading = None;
                    self.error = Some("读取目录中断，请重新选择。");
                }
            }
        }
        let pal = palette();
        let mut go = None;
        let mut select = None;
        let modal = Modal::new(Id::new("pick")).show(ctx, |ui| {
            ui.set_width(720.);
            strong(ui, self.kind.title());
            caption(
                ui,
                match self.kind {
                    Pick::Source => "单击选中要加密的文件或文件夹。双击文件夹可进入浏览。",
                    kind if kind.directory() => {
                        "单击选中文件夹，双击进入。也可以直接选择当前文件夹。"
                    }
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
                            if r.changed() {
                                self.selected = None;
                                self.edited = true;
                                self.error = None;
                            }
                            if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
                                let Some(target) = input_path(self.path.as_str()) else {
                                    self.error = Some("请输入本地磁盘上的绝对路径。");
                                    return;
                                };
                                match local_directory(&target) {
                                    Ok(true) => go = Some(target),
                                    Ok(false) if !self.kind.directory() => select = Some(target),
                                    Ok(false) => {
                                        self.error = Some("此操作需要文件夹，请改选文件夹。")
                                    }
                                    Err(e) => self.error = Some(e),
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
                                            if self.loading.is_some() {
                                                ui.spinner();
                                                caption(ui, "正在读取文件夹…");
                                            } else if self.error.is_none() {
                                                empty_state(
                                                    ui,
                                                    "此目录为空",
                                                    "可切换磁盘或在上方输入路径。",
                                                    None,
                                                );
                                            }
                                        },
                                    );
                                } else {
                                    ScrollArea::vertical()
                                        .id_salt("files")
                                        .min_scrolled_height(256.)
                                        .max_height(300.)
                                        .show_rows(ui, 28., self.list.len(), |ui, range| {
                                            for i in range {
                                                let (is_dir, item_path) = &self.list[i];
                                                let name = item_path
                                                    .file_name()
                                                    .unwrap_or_default()
                                                    .to_string_lossy();
                                                let allowed = *is_dir || !self.kind.directory();
                                                let is_selected = self
                                                    .selected
                                                    .as_ref()
                                                    .is_some_and(|(_, path)| path == item_path);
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
                                                        self.selected =
                                                            Some((*is_dir, item_path.clone()));
                                                        self.edited = false;
                                                        self.error = None;
                                                        self.path =
                                                            field(&self.here.to_string_lossy());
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
                let (confirm_label, confirm_target) = self.candidate();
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
                if let Some((_, path)) = &self.selected {
                    ui.add(
                        Label::new(
                            RichText::new(path.file_name().unwrap_or_default().to_string_lossy())
                                .color(pal.mint),
                        )
                        .truncate(),
                    )
                    .on_hover_text(path.to_string_lossy());
                } else {
                    caption(ui, "粘贴路径后可直接选择，按回车可进入文件夹。");
                }
            });
            ui.label(
                RichText::new("链接和云端占位项目不会显示。可将一个本地文件或文件夹拖到主窗口。")
                    .size(12.)
                    .color(pal.dim),
            );
        });
        if modal.should_close() || self.close {
            self.close = true;
            return None;
        }
        if let Some(target) = go {
            self.enter(target);
            return None;
        }
        let target = select?;
        match local_directory(&target) {
            Ok(true) if self.kind == Pick::Source && target.parent().is_none() => {
                self.error = Some("不能直接加密整个磁盘，请选择盘内的文件夹。")
            }
            Ok(_) if self.kind == Pick::Source => return Some(target),
            Ok(dir) if dir == self.kind.directory() => return Some(target),
            Ok(true) => self.error = Some("此操作需要文件，双击文件夹可进入浏览。"),
            Ok(false) => self.error = Some("此操作需要文件夹。"),
            Err(e) => self.error = Some(e),
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::{input_path, local, normalize_local_path};
    use std::path::PathBuf;

    #[test]
    fn trims_trailing_separators_but_keeps_drive_root() {
        for (input, expected) in [
            (r"C:\vault\", r"C:\vault"),
            (r"D:\资料\\//", r"D:\资料"),
            (r"C:\", r"C:\"),
            (r"C:\\\", r"C:\"),
        ] {
            assert_eq!(
                normalize_local_path(PathBuf::from(input)).as_os_str(),
                expected
            );
        }
        for bad in [
            r"..\x",
            r"C:\a\.\b",
            r"C:\a\..\b",
            r"\\host\share\x",
            r"\\?\C:\x",
        ] {
            assert!(!local(&PathBuf::from(bad)));
        }
    }

    #[test]
    fn source_picker_uses_selection_or_edited_path_without_touching_disk() {
        use super::{Pick, Picker, field};
        let selected = PathBuf::from(r"C:\synthetic\folder");
        let mut picker = Picker {
            kind: Pick::Source,
            here: PathBuf::from(r"C:\synthetic"),
            path: field(r"C:\synthetic"),
            selected: Some((true, selected.clone())),
            list: vec![],
            loading: None,
            edited: false,
            error: None,
            drives: vec![],
            shortcuts: vec![],
            close: false,
        };
        assert_eq!(picker.candidate(), ("选择此文件夹", Some(selected)));
        picker.kind = Pick::Archive;
        assert!(picker.candidate().1.is_none());
        picker.kind = Pick::Source;
        picker.edited = true;
        picker.path = field(r#""C:\synthetic\other\""#);
        assert_eq!(
            picker.candidate().1.unwrap().as_os_str(),
            r"C:\synthetic\other"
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
