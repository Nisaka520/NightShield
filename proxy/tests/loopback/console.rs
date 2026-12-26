//! Validate Windows console behavior in a separate invisible console with no other clients.
use crate::platform;
use std::{
    env,
    fs::OpenOptions,
    os::windows::{io::AsRawHandle, process::CommandExt},
    process::Command,
    thread,
    time::{Duration, Instant},
};
use tokio::time::timeout;
use windows_sys::Win32::System::Console::*;

fn private_console() -> bool {
    let mut ids = [0u32; 2];
    // SAFETY: the length matches the supplied PID buffer. Never target a shared console.
    unsafe { GetConsoleProcessList(ids.as_mut_ptr(), 2) == 1 && ids[0] == std::process::id() }
}

fn mode() -> u32 {
    let mut flags = 0;
    // SAFETY: the owning test holds CONIN$ open for this whole call.
    assert_ne!(
        unsafe { GetConsoleMode(GetStdHandle(STD_INPUT_HANDLE), &mut flags) },
        0
    );
    flags
}

fn send_input() {
    let start = Instant::now();
    while mode() & ENABLE_ECHO_INPUT != 0 {
        assert!(start.elapsed() < Duration::from_secs(2));
        thread::sleep(Duration::from_millis(5));
    }
    assert!(private_console());
    let events: Vec<_> = "DEMO\r"
        .encode_utf16()
        .map(|ch| INPUT_RECORD {
            EventType: KEY_EVENT as u16,
            Event: INPUT_RECORD_0 {
                KeyEvent: KEY_EVENT_RECORD {
                    bKeyDown: 1,
                    wRepeatCount: 1,
                    wVirtualKeyCode: ch,
                    wVirtualScanCode: 0,
                    uChar: KEY_EVENT_RECORD_0 { UnicodeChar: ch },
                    dwControlKeyState: 0,
                },
            },
        })
        .collect();
    let mut written = 0;
    // SAFETY: only this synthetic console receives the fixed input records.
    let ok = unsafe {
        WriteConsoleInputW(
            GetStdHandle(STD_INPUT_HANDLE),
            events.as_ptr(),
            events.len() as u32,
            &mut written,
        )
    };
    assert!(ok != 0 && written == events.len() as u32);
}

#[tokio::test]
async fn private_console_hides_input_restores_echo_and_observes_interrupt() {
    if env::var_os("UVPX_ISOLATED_TEST").is_none() {
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        let mut worker = Command::new(env::current_exe().unwrap())
            .creation_flags(CREATE_NO_WINDOW)
            .env_clear().env("SystemRoot", platform::system_root().unwrap())
            .env("UVPX_ISOLATED_TEST", "1")
            .args(["--exact", "loopback::console::private_console_hides_input_restores_echo_and_observes_interrupt", "--nocapture"])
            .spawn().unwrap();
        let start = Instant::now();
        loop {
            if let Some(status) = worker.try_wait().unwrap() {
                assert!(status.success());
                return;
            }
            if start.elapsed() > Duration::from_secs(8) {
                let _ = worker.kill();
                let _ = worker.wait();
                panic!("isolated console timed out");
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
    assert!(private_console());
    let input = OpenOptions::new()
        .read(true)
        .write(true)
        .open("CONIN$")
        .unwrap();
    // SAFETY: this test owns its console and keeps the input device open through the test.
    unsafe {
        assert_ne!(SetStdHandle(STD_INPUT_HANDLE, input.as_raw_handle()), 0);
        assert_ne!(
            SetConsoleMode(
                input.as_raw_handle(),
                mode() | ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT
            ),
            0
        );
        assert_ne!(SetConsoleCtrlHandler(None, 0), 0);
    }
    let before = mode();
    let stop = platform::guard_while(Vec::new(), || true).unwrap();
    let send = thread::spawn(send_input);
    let submitted = platform::prompt().unwrap();
    send.join().unwrap();
    assert!(submitted.as_slice() == b"DEMO" && mode() == before);
    assert!(private_console());
    // SAFETY: the sole attached process is this dedicated CREATE_NO_WINDOW test worker.
    assert_ne!(unsafe { GenerateConsoleCtrlEvent(CTRL_C_EVENT, 0) }, 0);
    timeout(Duration::from_secs(2), stop).await.unwrap();
}
