#![windows_subsystem = "windows"]
mod app;
mod icon;
mod jobs;
mod model;
mod native;
mod picker;
mod style;

use eframe::egui;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};

const WINDOW_TITLE: &str = "夜盾  ·  NightShield";

struct SingleInstance(windows_sys::Win32::Foundation::HANDLE);

impl Drop for SingleInstance {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

fn acquire_single_instance(title: &str) -> Option<SingleInstance> {
    use std::ptr::null;
    use windows_sys::Win32::{
        Foundation::{ERROR_ALREADY_EXISTS, GetLastError},
        System::Threading::CreateMutexW,
        UI::WindowsAndMessaging::{FindWindowW, SW_RESTORE, SetForegroundWindow, ShowWindow},
    };
    let name: Vec<u16> = r"Local\NightShieldGuiSingleInstanceV1"
        .encode_utf16()
        .chain([0])
        .collect();
    // SAFETY: name 为以 NUL 结尾的 UTF-16 字符串，句柄由 SingleInstance 持有并在退出时关闭。
    let handle = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
    let last_err = unsafe { GetLastError() };
    let guard = SingleInstance(handle);
    if !handle.is_null() && last_err == ERROR_ALREADY_EXISTS {
        let title_wide: Vec<u16> = title.encode_utf16().chain([0]).collect();
        unsafe {
            let hwnd = FindWindowW(null(), title_wide.as_ptr());
            if !hwnd.is_null() {
                ShowWindow(hwnd, SW_RESTORE);
                SetForegroundWindow(hwnd);
            }
        }
        return None;
    }
    Some(guard)
}

fn main() -> std::process::ExitCode {
    let test = match std::env::args_os().nth(1) {
        None => false,
        Some(arg) if arg == "--self-test" => true,
        Some(arg) if arg == "--help" => return std::process::ExitCode::SUCCESS,
        _ => return std::process::ExitCode::from(2),
    };
    let _single_instance = if !test {
        match acquire_single_instance(WINDOW_TITLE) {
            Some(guard) => Some(guard),
            None => return std::process::ExitCode::SUCCESS,
        }
    } else {
        None
    };
    let wer = native::protect();
    let options = eframe::NativeOptions {
        renderer: eframe::Renderer::Glow,
        persist_window: false,
        viewport: egui::ViewportBuilder::default()
            .with_title(WINDOW_TITLE)
            .with_icon(style::icon())
            .with_inner_size([1190., 780.])
            .with_min_inner_size([960., 640.])
            .with_drag_and_drop(true)
            .with_visible(!test),
        ..Default::default()
    };
    let result = eframe::run_native(
        "夜盾",
        options,
        Box::new(move |cc| {
            let hwnd = match cc.window_handle()?.as_raw() {
                RawWindowHandle::Win32(raw) => raw.hwnd.get() as *mut _,
                _ => return Err("窗口初始化失败".into()),
            };
            let guarded = native::affinity(hwnd, true);
            let watch = native::monitor(hwnd);
            native::set_titlebar_theme(hwnd, false);
            if !style::install(&cc.egui_ctx) {
                return Err("未找到可用的中文字体".into());
            }
            Ok(Box::new(app::App::new(hwnd, guarded, wer && watch, test)))
        }),
    );
    if result.is_err() {
        if !test {
            native::message(
                "图形界面启动失败。请启用支持 OpenGL 的显示驱动，并确认已安装简体中文字体。",
            )
        }
        return std::process::ExitCode::from(3);
    }
    std::process::ExitCode::SUCCESS
}

#[cfg(test)]
mod tests;
