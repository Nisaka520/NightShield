use crossterm::{
    cursor::{MoveTo, Show},
    event::{self, Event, KeyCode, KeyEventKind, KeyModifiers},
    execute,
    style::ResetColor,
    terminal::*,
};
use std::{
    io::{self, IsTerminal, Write},
    time::{Duration, Instant},
};
use usbvault_core::credentials::Text;
use usbvault_platform::session::{Clipboard, Monitor};

use super::{Failure, R};
use zeroize::Zeroize;

pub struct Ui {
    monitor: Monitor,
    last: Instant,
    warned: bool,
    written: bool,
    focus: Focus,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Focus {
    Foreground,
    Masked,
}

impl Focus {
    fn transition(&mut self, lost: bool, copying: bool) -> R<()> {
        *self = if lost { Self::Masked } else { Self::Foreground };
        if lost && !copying { Err(()) } else { Ok(()) }
    }
}
fn render(s: &str) -> impl Iterator<Item = char> + '_ {
    s.chars().flat_map(char::escape_debug)
}
struct Raw;
impl Drop for Raw {
    fn drop(&mut self) {
        let _ = execute!(
            io::stdout(),
            Show,
            ResetColor,
            Clear(ClearType::All),
            event::DisableFocusChange,
            LeaveAlternateScreen
        );
        let _ = disable_raw_mode();
    }
}
pub fn durability_notice() {
    #[cfg(windows)]
    eprintln!("文件已同步。Windows 目录元数据的断电持久性有限，请安全弹出并保留异盘备份。");
}
pub fn session<T>(job: impl FnOnce(&mut Ui) -> Result<T, Failure>) -> Result<T, Failure> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        return Err(Failure::General);
    }
    enable_raw_mode().map_err(|_| ())?;
    let _guard = Raw;
    execute!(io::stdout(), EnterAlternateScreen, event::EnableFocusChange).map_err(|_| ())?;
    let mut ui = Ui {
        monitor: Monitor::new().map_err(|_| ())?,
        last: Instant::now(),
        warned: false,
        written: false,
        focus: Focus::Foreground,
    };
    ui.clear()?;
    let result = job(&mut ui);
    drop(_guard);
    if ui.written {
        durability_notice();
    }
    result
}
fn expired(d: Duration) -> bool {
    d >= Duration::from_secs(180)
}
fn erase_tail(s: &mut str) -> usize {
    let n = s.char_indices().next_back().map_or(0, |(n, _)| n);
    s[n..].zeroize();
    n
}
fn cancelled(code: KeyCode, modifiers: KeyModifiers) -> bool {
    code == KeyCode::Esc || modifiers.contains(KeyModifiers::CONTROL)
}
impl Ui {
    pub fn written(&mut self) {
        self.written = true;
    }
    pub fn clear(&self) -> R<()> {
        execute!(io::stdout(), Clear(ClearType::All), MoveTo(0, 0)).map_err(|_| ())
    }
    pub fn check(&self) -> R<()> {
        if expired(self.last.elapsed()) {
            return Err(());
        }
        self.monitor.check().map_err(|_| ())
    }
    fn key(&mut self) -> R<Option<KeyCode>> {
        self.poll_key(false, false, Duration::from_millis(150))
    }
    pub fn navigate(&mut self) -> R<Option<KeyCode>> {
        self.poll_key(false, true, Duration::from_millis(125))
    }
    pub fn remaining(&self) -> u64 {
        180u64.saturating_sub(self.last.elapsed().as_secs())
    }
    fn poll_key(&mut self, copying: bool, navigating: bool, delay: Duration) -> R<Option<KeyCode>> {
        self.check()?;
        if !navigating && !self.warned && self.last.elapsed() >= Duration::from_secs(165) {
            print!("\r\n即将锁定，未提交的编辑会丢弃。\r\n");
            self.warned = true;
        }
        io::stdout().flush().map_err(|_| ())?;
        if event::poll(delay).map_err(|_| ())? {
            let e = event::read().map_err(|_| ())?;
            self.check()?;
            match e {
                Event::FocusLost => {
                    self.clear()?;
                    print!("已遮罩\r\n");
                    io::stdout().flush().map_err(|_| ())?;
                    self.focus.transition(true, copying)?;
                }
                Event::FocusGained => self.focus.transition(false, copying)?,
                _ if self.focus == Focus::Masked => (),
                Event::Key(k) if k.kind == KeyEventKind::Press => {
                    if cancelled(k.code, k.modifiers) && !(navigating && k.code == KeyCode::Esc) {
                        return Err(());
                    }
                    self.last = Instant::now();
                    self.warned = false;
                    return Ok(Some(k.code));
                }
                _ => (),
            }
        }
        Ok(None)
    }
    pub fn input(&mut self, label: &str, hidden: bool) -> R<Text> {
        self.locked_input(label, hidden).map(|v| v.release())
    }
    pub fn locked_input(
        &mut self,
        label: &str,
        hidden: bool,
    ) -> R<usbvault_platform::security::LockedSecret<Text>> {
        print!("{label} > ");
        let mut s = usbvault_platform::security::LockedSecret::input(65536);
        loop {
            match self.key()? {
                Some(KeyCode::Enter) => {
                    print!("\r\n");
                    return Ok(s);
                }
                Some(KeyCode::Char(c)) if !c.is_control() => {
                    if s.len() + c.len_utf8() > s.capacity() {
                        return Err(());
                    }
                    s.push_bounded(c).ok_or(())?;
                    if !hidden {
                        print!("{}", c.escape_debug())
                    }
                }
                Some(KeyCode::Backspace) if !s.is_empty() => {
                    let n = erase_tail(s.text_mut());
                    s.truncate(n);
                    if !hidden {
                        print!("\r\x1b[2K{label} > ");
                        for c in render(&s) {
                            print!("{c}")
                        }
                    }
                }
                _ => (),
            }
        }
    }
    pub fn ask(&mut self, label: &str) -> R<Text> {
        self.input(label, false)
    }
    pub fn confirm(&mut self) -> R<()> {
        if *self.ask("输入 YES 确认")? == "YES" {
            Ok(())
        } else {
            Err(())
        }
    }
    pub fn copy(&mut self, s: &str) -> R<()> {
        self.check()?;
        let cleared = {
            let mut clip = Clipboard::copy(s).map_err(|_| ())?;
            let until = Instant::now() + Duration::from_secs(15);
            loop {
                let left = until.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                if self.focus == Focus::Foreground {
                    print!(
                        "\r剪贴板倒计时 {:2} 秒，回车提前清除",
                        left.as_millis().div_ceil(1000)
                    );
                }
                if self.poll_key(true, false, left.min(Duration::from_millis(150)))?
                    == Some(KeyCode::Enter)
                {
                    break;
                }
            }
            clip.clear().map_err(|_| ())?
        };
        // Do not let the caller redraw vault metadata while focus is elsewhere.
        while self.focus == Focus::Masked {
            self.poll_key(true, false, Duration::from_millis(150))?;
        }
        print!(
            "\r\n{}\r\n",
            if cleared {
                "已清空"
            } else {
                "剪贴板已更改，保留新内容"
            }
        );
        Ok(())
    }
    pub fn show(&mut self, s: &str) -> R<()> {
        self.check()?;
        self.clear()?;
        io::stdout().flush().map_err(|_| ())?;
        usbvault_platform::session::show_escaped(s).map_err(|_| ())?;
        print!("\r\n10 秒后隐藏，回车提前返回");
        let start = Instant::now();
        while start.elapsed() < Duration::from_secs(10) {
            if self.key()? == Some(KeyCode::Enter) {
                break;
            }
        }
        self.clear()
    }
    pub fn progress(
        &mut self,
        stage: usbvault_core::archive::Stage,
        n: u64,
        total: u64,
    ) -> usbvault_core::archive::Result<()> {
        print!("\r{stage:?} {n}/{total}    ");
        self.check()
            .map_err(|_| usbvault_core::archive::Error::Cancelled)?;
        if event::poll(Duration::ZERO).unwrap_or(true) {
            self.key()
                .map_err(|_| usbvault_core::archive::Error::Cancelled)?;
        }
        Ok(())
    }
}
#[test]
fn idle_limit() {
    assert!(!expired(Duration::from_secs(179)));
    assert!(expired(Duration::from_secs(180)))
}
#[test]
fn erased_utf8_bytes_are_zero_before_truncation() {
    let mut s = Text::new("ab测试🙂".to_owned());
    for expected in ["ab测试", "ab测", "ab", "a", ""] {
        let n = erase_tail(&mut s);
        assert!(s.as_bytes()[n..].iter().all(|b| *b == 0));
        s.truncate(n);
        assert!(s.as_str() == expected);
    }
}
#[test]
fn cancellation_keys_are_never_input() {
    assert!(cancelled(KeyCode::Esc, KeyModifiers::NONE));
    assert!(cancelled(KeyCode::Char('c'), KeyModifiers::CONTROL));
    assert!(!cancelled(KeyCode::Char('c'), KeyModifiers::NONE));
}

#[test]
fn focus_loss_masks_and_only_copy_can_resume() {
    for copying in [true, false] {
        let mut focus = Focus::Foreground;
        assert_eq!(focus.transition(true, copying).is_ok(), copying);
        assert!(focus == Focus::Masked);
        if copying {
            focus.transition(true, true).unwrap();
            focus.transition(false, true).unwrap();
            assert!(focus == Focus::Foreground);
        }
    }
}
#[test]
fn redraw_uses_the_same_escape_map_as_typing() {
    let out = render("中文🙂\u{202e}\x1b").collect::<String>();
    assert!(out.starts_with("中文🙂") && out.ends_with("\\u{202e}\\u{1b}"));
}
