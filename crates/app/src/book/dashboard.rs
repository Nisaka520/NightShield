use super::{now, optional};
#[cfg(test)]
mod tests;
use crate::{R, Ui, audit};
use crossterm::{
    cursor::{Hide, MoveTo, Show},
    event::KeyCode,
    execute, queue,
    style::{Color as Ink, ResetColor, SetForegroundColor},
    terminal,
};
use ratatui::{
    buffer::Buffer,
    layout::Rect,
    style::{Color, Style},
    widgets::{Block, Borders, Widget},
};
use std::io::{self, Write};
use unicode_width::UnicodeWidthChar;
use usbvault_core::{
    credentials::{self, Text},
    vault::{Snapshot, Vault},
};
use usbvault_platform::{session::show_escaped, storage::Store};
use zeroize::{Zeroize, Zeroizing};

const TEAL: Color = Color::Cyan;
const MUTED: Color = Color::DarkGray;
const GOLD: Color = Color::Yellow;

fn fuzzy(s: &Snapshot<'_>, q: &str) -> bool {
    q.split_whitespace().all(|part| {
        [s.title, s.group, s.username, s.url]
            .into_iter()
            .chain(s.tags.iter().copied())
            .any(|text| {
                let mut it = text.chars().flat_map(char::to_lowercase);
                part.chars()
                    .flat_map(char::to_lowercase)
                    .all(|c| it.any(|v| v == c))
            })
    })
}

fn changes(new: &Snapshot<'_>, old: &Snapshot<'_>) -> String {
    let different = match (new.totp, old.totp) {
        (None, None) => false,
        (Some(a), Some(b)) => {
            a.seed != b.seed
                || a.period != b.period
                || a.digits != b.digits
                || a.algorithm != b.algorithm
        }
        _ => true,
    };
    let mut names = String::new();
    for (diff, name) in [
        (new.title != old.title, "标题"),
        (new.group != old.group, "分组"),
        (new.username != old.username, "用户"),
        (new.password != old.password, "密码"),
        (new.url != old.url, "网址"),
        (new.notes != old.notes, "备注"),
        (new.tags != old.tags, "标签"),
        (different, "TOTP"),
    ] {
        if diff {
            names.push_str(name);
            names.push(' ');
        }
    }
    if names.is_empty() {
        names.push_str("字段相同");
    }
    names
}

#[derive(Default)]
pub struct Board {
    at: usize,
    hits: Zeroizing<Vec<usize>>,
    query: Text,
    group: Text,
    tag: Text,
    typing: bool,
    history: Option<usize>,
    audit: Option<audit::Audit>,
    pub notice: &'static str,
}

pub enum Action {
    Lock,
    Add,
    Generate,
    Filter,
    Entry(char, usize),
    Restore(usize, usize),
}

impl Board {
    fn filter(&mut self, v: &Vault<'_>) {
        self.hits.zeroize();
        self.hits
            .extend(v.entries.iter().enumerate().filter_map(|(i, e)| {
                let s = &e.current;
                (fuzzy(s, &self.query)
                    && ((self.group.is_empty() && self.tag.is_empty())
                        || credentials::matches(s, "", optional(&self.group), optional(&self.tag))))
                .then_some(i)
            }));
        if let Some(a) = &self.audit {
            self.hits
                .sort_unstable_by_key(|&i| (!a[i].flagged(), a[i].group == 0, a[i].group, i));
        }
        self.at = self.at.min(self.hits.len().saturating_sub(1));
    }
    pub fn advanced(&mut self, ui: &mut Ui) -> R<()> {
        self.query = ui.ask("模糊关键词")?;
        self.group = ui.ask("精确分组（空为全部）")?;
        self.tag = ui.ask("标签（空为全部）")?;
        self.at = 0;
        Ok(())
    }
    pub fn saved(&mut self, warning: bool) {
        self.audit = None;
        self.history = None;
        self.notice = if warning {
            "已保存，备份轮转异常，请检查备份"
        } else {
            "已保存"
        };
    }
    fn selected(&self) -> Option<usize> {
        self.hits.get(self.at).copied()
    }
    fn command(&mut self, v: &Vault<'_>, k: KeyCode, page: usize) -> R<Option<Action>> {
        use KeyCode::*;
        self.notice = "";
        if self.typing {
            match k {
                Enter => self.typing = false,
                Esc => {
                    self.typing = false;
                    self.query.zeroize();
                }
                Backspace => {
                    if let Some((n, _)) = self.query.char_indices().next_back() {
                        self.query[n..].zeroize();
                        self.query.truncate(n);
                    }
                }
                Char(c)
                    if !c.is_control()
                        && self.query.len() + c.len_utf8() <= self.query.capacity() =>
                {
                    self.query.push(c)
                }
                _ => return Ok(None),
            }
            self.at = 0;
            self.filter(v);
            return Ok(None);
        }
        if let (Some(j), Some(i)) = (self.history, self.selected()) {
            let len = v.entries[i].history.len().min(5);
            match k {
                Up | Char('k') => self.history = Some(j.saturating_sub(1)),
                Down | Char('j') => self.history = Some((j + 1).min(len.saturating_sub(1))),
                Char('r') | Enter if j < len => return Ok(Some(Action::Restore(i, j))),
                Esc | Char('h') | Tab => self.history = None,
                Char('q') => return Ok(Some(Action::Lock)),
                _ => (),
            }
            return Ok(None);
        }
        match k {
            Esc | Char('q') => return Ok(Some(Action::Lock)),
            Up | Char('k') => self.at = self.at.saturating_sub(1),
            Down | Char('j') => self.at += 1,
            Home => self.at = 0,
            End => self.at = self.hits.len().saturating_sub(1),
            PageDown => self.at += page,
            PageUp => self.at = self.at.saturating_sub(page),
            Char('a') => return Ok(Some(Action::Add)),
            Char('g') => return Ok(Some(Action::Generate)),
            Char('f') => return Ok(Some(Action::Filter)),
            Char('/') | Char('l') => {
                self.query = Text::new(String::with_capacity(256));
                self.group.zeroize();
                self.tag.zeroize();
                self.at = 0;
                self.typing = k == Char('/');
                self.filter(v);
            }
            Tab => {
                let old = self.selected();
                self.audit = if self.audit.is_some() {
                    None
                } else {
                    Some(audit::scan(v, now()?)?)
                };
                self.filter(v);
                self.at = old
                    .and_then(|id| self.hits.iter().position(|&i| i == id))
                    .unwrap_or(0);
            }
            Char('h' | 'r') if self.selected().is_some() => self.history = Some(0),
            Char(c @ ('u' | 'c' | 't' | 's' | 'v' | 'e' | 'd')) => {
                if let Some(id) = self.selected() {
                    return Ok(Some(Action::Entry(c, id)));
                }
            }
            _ => (),
        }
        self.at = self.at.min(self.hits.len().saturating_sub(1));
        Ok(None)
    }

    pub fn run(&mut self, ui: &mut Ui, store: &Store, v: &Vault<'_>) -> R<Action> {
        self.filter(v);
        execute!(io::stdout(), Hide).map_err(|_| ())?;
        let mut previous = None;
        let mut dirty = true;
        loop {
            ui.check()?;
            let (w, h) = terminal::size().map_err(|_| ())?;
            let (w, h) = (w.saturating_sub(1).min(160), h.min(55));
            let time = now()?;
            let current = (w, h, time, ui.remaining());
            if dirty || previous != Some(current) {
                store.check_live().map_err(|_| ())?;
                let resized = previous.is_none_or(|(x, y, _, _)| (w, h) != (x, y));
                if resized {
                    ui.clear()?;
                }
                if w >= 62 && h >= 19 {
                    let screen = self.frame(v, current);
                    screen.write(dirty || resized)?;
                } else if resized {
                    print!("请放大终端至 63 x 19，q 锁定");
                }
                previous = Some(current);
                dirty = false;
            }
            if let Some(k) = ui.navigate()? {
                if w < 62 || h < 19 {
                    if matches!(k, KeyCode::Esc | KeyCode::Char('q')) {
                        return Ok(Action::Lock);
                    }
                    continue;
                }
                if let Some(action) = self.command(v, k, (h - 8) as usize)? {
                    ui.clear()?;
                    execute!(io::stdout(), Show, ResetColor).map_err(|_| ())?;
                    return Ok(action);
                }
                dirty = true;
            }
        }
    }

    fn frame<'a>(
        &'a self,
        v: &'a Vault<'_>,
        (w, h, time, idle): (u16, u16, u64, u64),
    ) -> Screen<'a> {
        let mut f = Screen {
            buf: Buffer::empty(Rect::new(0, 0, w, h)),
            values: Vec::new(),
        };
        let split = (w * 43 / 100).max(25);
        let x = split + 2;
        let width = w - x - 2;
        let mode = if self.history.is_some() {
            "版本对比"
        } else if self.audit.is_some() {
            "离线体检"
        } else {
            "条目详情"
        };
        f.label(
            1,
            0,
            w - 18,
            &format!(
                "USBVault   /   第 {} 代    {} / {} 条",
                v.generation,
                self.hits.len(),
                v.entries.len()
            ),
            TEAL,
        );
        f.label(
            w - 16,
            0,
            16,
            &format!("锁定  {idle:>3}s"),
            if idle <= 15 { GOLD } else { MUTED },
        );
        f.label(
            1,
            1,
            10,
            if self.typing {
                "检索中 /"
            } else {
                "检索   /"
            },
            GOLD,
        );
        if !self.query.is_empty() {
            f.value(12, 1, w - 14, &self.query);
        } else {
            f.label(
                12,
                1,
                w - 13,
                if self.typing {
                    "输入关键词，回车定位，Esc 清空"
                } else if !self.group.is_empty() || !self.tag.is_empty() {
                    "已筛选分组或标签 · l 清除"
                } else {
                    "按 / 输入关键词"
                },
                MUTED,
            );
        }
        let title = if self.audit.is_some() {
            " 体检结果 "
        } else {
            " 条目 "
        };
        for (area, title) in [
            (Rect::new(0, 3, split, h - 6), title),
            (Rect::new(split, 3, w - split, h - 6), mode),
        ] {
            Block::default()
                .borders(Borders::ALL)
                .border_style(Style::default().fg(TEAL))
                .title(title)
                .render(area, &mut f.buf);
        }
        let page = (h - 8) as usize;
        let first = self.at / page * page;
        for (pos, &id) in self.hits.iter().enumerate().skip(first).take(page) {
            let y = 4 + (pos - first) as u16;
            if pos == self.at {
                f.label(1, y, 2, "▶", TEAL);
            }
            let mut start = 3;
            if let Some(a) = &self.audit {
                let l = &a[id];
                let mark = if l.group > 0 {
                    format!("#{}", l.group)
                } else if l.flagged() {
                    "!".into()
                } else {
                    "OK".into()
                };
                f.label(start, y, 6, &mark, if l.flagged() { GOLD } else { TEAL });
                start += 6;
            }
            f.value(start, y, split - start - 1, v.entries[id].current.title);
        }
        if let Some(id) = self.selected() {
            let entry = &v.entries[id];
            let s = &entry.current;
            if let Some(j) = self.history {
                f.label(x, 4, width, "与当前版本相比 · 最新在前", TEAL);
                if entry.history.is_empty() {
                    f.label(x, 6, width, "暂无历史版本", MUTED);
                }
                for (n, old) in entry.history.iter().take(5).enumerate() {
                    let y = 5 + 2 * n as u16;
                    let mark = if n == j { ">" } else { " " };
                    f.label(
                        x,
                        y,
                        width,
                        &format!("{mark} -{}   Unix {}", n + 1, old.modified),
                        if n == j { GOLD } else { MUTED },
                    );
                    f.label(x + 2, y + 1, width - 2, &changes(s, old), Color::White);
                }
            } else {
                for (i, (name, text)) in
                    [("标题", s.title), ("分组", s.group), ("用户", s.username)]
                        .into_iter()
                        .enumerate()
                {
                    let y = 4 + i as u16;
                    f.label(x, y, 6, name, MUTED);
                    f.value(x + 6, y, width - 6, text);
                }
                if let Some(a) = &self.audit {
                    let item = &a[id];
                    let reused = if item.group != 0 {
                        format!("重复密码   #{}", item.group)
                    } else {
                        "未发现重复".into()
                    };
                    let age = if item.age != 0 {
                        format!("已超过 {} 天未轮换", item.age)
                    } else {
                        "未发现超期".into()
                    };
                    for (n, (line, warn)) in [
                        (
                            if item.weak {
                                "弱密码或空密码"
                            } else {
                                "通过基本强度筛查"
                            },
                            item.weak,
                        ),
                        (reused.as_str(), item.group != 0),
                        (age.as_str(), item.age != 0),
                        (
                            if item.missing {
                                "缺少 2FA 记录"
                            } else {
                                "已配置 TOTP"
                            },
                            item.missing,
                        ),
                    ]
                    .into_iter()
                    .enumerate()
                    {
                        f.label(x, 8 + n as u16, width, line, if warn { GOLD } else { TEAL });
                    }
                    f.label(
                        x,
                        13,
                        width,
                        &format!("全库 {} 条需检查", a.iter().filter(|i| i.flagged()).count()),
                        MUTED,
                    );
                } else {
                    f.label(
                        x,
                        8,
                        width,
                        &format!("标签 {}    历史 {} / 5", s.tags.len(), entry.history.len()),
                        MUTED,
                    );
                    f.label(x, 9, width, &format!("更新   Unix {}", s.modified), MUTED);
                    f.label(x, 10, width, "密码   ••••••••", Color::White);
                    if let Some(t) = s.totp {
                        let period = u64::from(t.period).max(1);
                        let left = period - time % period;
                        let len = (width - 13).min(30) as usize;
                        let fill = (left * len as u64).div_ceil(period) as usize;
                        let gauge = format!(
                            "TOTP {:>3}s  {}{}",
                            left,
                            "━".repeat(fill),
                            "·".repeat(len - fill)
                        );
                        f.label(x, 12, width, &gauge, if left <= 5 { GOLD } else { TEAL });
                    } else {
                        f.label(x, 12, width, "未配置 TOTP", MUTED);
                    }
                }
            }
        } else {
            f.label(2, 5, split - 4, "无匹配条目", MUTED);
            f.label(x, 5, width, "a 新增条目    l 清除筛选", TEAL);
        }
        if let Some(old) = self.history
            && let Some(i) = self.selected()
            && let Some(prior) = v.entries[i].history.get(old)
        {
            let fields = changes(&v.entries[i].current, prior);
            f.label(1, h - 3, w - 2, &format!("变化  {fields}"), GOLD);
        } else {
            f.label(1, h - 3, w - 2, self.notice, GOLD);
        }
        let (a, b) = if self.history.is_some() {
            (
                "↑↓ 选择版本   r / Enter 确认还原   h 返回",
                "只列出变更字段，恢复前需输入 YES",
            )
        } else if self.typing {
            ("空格分词   支持跨字段模糊检索", "Enter 定位   Esc 清空")
        } else {
            (
                "↑↓ 选择  u 用户名  c 密码  t 动态码  s 显示  h 历史  Tab 体检",
                "a 新增  e 编辑  d 删除  v 查看  g 生成  f 筛选  l 全部  q 锁定",
            )
        };
        f.label(1, h - 2, w - 1, a, TEAL);
        f.label(1, h - 1, w - 1, b, Color::White);
        f
    }
}

// Ratatui stores only layout, labels and aggregate indicators. Borrowed values
// bypass its cell strings and go through the platform's escaped, wiped writer.
struct Screen<'a> {
    buf: Buffer,
    values: Vec<(u16, u16, &'a str)>,
}
impl<'a> Screen<'a> {
    fn label(&mut self, x: u16, y: u16, width: u16, text: &str, color: Color) {
        self.buf
            .set_stringn(x, y, text, width as usize, Style::default().fg(color));
    }
    fn value(&mut self, x: u16, y: u16, width: u16, text: &'a str) {
        let mut remaining = width.saturating_sub(2) as usize;
        let mut end = 0;
        for c in text.chars() {
            let count = c
                .escape_debug()
                .map(|c| c.width().unwrap_or(1))
                .sum::<usize>()
                .max(1);
            if count > remaining {
                break;
            }
            remaining -= count;
            end += c.len_utf8();
        }
        if !text.is_empty() {
            self.values.push((x, y, &text[..end]));
        }
    }
    fn write(&self, full: bool) -> R<()> {
        let mut out = io::stdout().lock();
        let mut last = Color::Reset;
        for y in 0..self.buf.area.height {
            if !full && y != 0 && y != 12 {
                continue;
            }
            queue!(out, MoveTo(0, y)).map_err(|_| ())?;
            let mut x = 0;
            while x < self.buf.area.width {
                let cell = &self.buf[(x, y)];
                if last != cell.fg {
                    last = cell.fg;
                    let color = match last {
                        TEAL => Ink::Cyan,
                        GOLD => Ink::Yellow,
                        MUTED => Ink::DarkGrey,
                        Color::White => Ink::White,
                        _ => Ink::Reset,
                    };
                    queue!(out, SetForegroundColor(color)).map_err(|_| ())?;
                }
                let text = cell.symbol();
                out.write_all(text.as_bytes()).map_err(|_| ())?;
                x += text
                    .chars()
                    .next()
                    .and_then(UnicodeWidthChar::width)
                    .unwrap_or(1)
                    .max(1) as u16;
            }
        }
        queue!(out, ResetColor).map_err(|_| ())?;
        for &(x, y, value) in &self.values {
            if full || y == 12 {
                execute!(out, MoveTo(x, y)).map_err(|_| ())?;
                show_escaped(value).map_err(|_| ())?;
            }
        }
        out.flush().map_err(|_| ())
    }
}
