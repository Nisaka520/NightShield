use std::{fs, path::PathBuf, process::Command};

struct Client(PathBuf);
impl Client {
    fn new() -> Self {
        let parent = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target");
        let dir = parent.join(format!("cli-{:016x}", getrandom::u64().unwrap()));
        fs::create_dir(&dir).unwrap();
        fs::copy(
            env!("CARGO_BIN_EXE_usbvault-dongle"),
            dir.join("usbvault-dongle.exe"),
        )
        .unwrap();
        Self(dir)
    }
    fn call(&self, args: &[&str]) -> bool {
        Command::new(self.0.join("usbvault-dongle.exe"))
            .args(args)
            .current_dir(&self.0)
            .output()
            .unwrap()
            .status
            .success()
    }
}
impl Drop for Client {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join("binding.dat"));
        let _ = fs::remove_file(self.0.join("usbvault-dongle.exe"));
        let _ = fs::remove_dir(&self.0);
    }
}

#[test]
fn isolated_cli_fails_closed_and_removes_corrupt_binding() {
    let client = Client::new();
    assert!(client.call(&["--help"]));
    assert!(client.call(&["status"]));
    assert!(!client.call(&["daemon"]));
    assert!(!client.call(&["daemon", "--hotkey", "Ctrl+V"]));
    assert!(!client.call(&["unlock"]));
    assert!(!client.call(&["export"]));
    assert!(!client.call(&["devices"]));
    assert!(!client.call(&["revoke-device", "invalid"]));
    assert!(!client.call(&["bind", "--vault", "relative", "--keyfile", "other"]));
    assert!(!client.call(&["extract", "in.uvenc", r"..\escape"]));
    let record = client.0.join("binding.dat");
    assert!(!record.exists());
    fs::write(&record, b"invalid fixture").unwrap();
    assert!(!client.call(&["daemon"]));
    assert!(client.call(&["unbind"]));
    assert!(!record.exists());
    assert!(client.call(&["unbind"]));
}
