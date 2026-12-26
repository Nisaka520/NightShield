use std::process::{Command, Stdio};

const LAB: &str = env!("CARGO_BIN_EXE_cipher-lab");
const READER: &str = env!("CARGO_BIN_EXE_lab-read");

#[test]
fn reject_unknown_flags_names_and_trailing_arguments() {
    for args in [
        vec!["eval"],
        vec!["analyze", "--cipher", "unknown"],
        vec!["analyze", "--extra"],
        vec!["--profile", "--unexpected"],
        vec!["eval", "--cipher", "unknown"],
        vec!["bench", "--extra"],
        vec!["cascade-test", "--unexpected", "demo"],
    ] {
        let output = Command::new(LAB).args(args).output().unwrap();
        assert_eq!(output.status.code(), Some(2));
        assert!(output.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&output.stderr).contains("demo"));
    }
}

#[test]
fn both_binaries_report_the_pinned_profile() {
    let lock = include_str!("../profile.lock");
    for binary in [LAB, READER] {
        let out = Command::new(binary).arg("--profile").output().unwrap();
        assert!(out.status.success());
        let line = String::from_utf8(out.stdout).unwrap();
        assert!(lock.lines().any(|entry| entry == line.trim_end()));
    }
    let bad = Command::new(READER)
        .args(["--profile", "extra"])
        .output()
        .unwrap();
    assert_eq!(bad.status.code(), Some(2));
    assert!(bad.stdout.is_empty());
}

#[test]
fn analyze_reports_only_the_requested_public_checks() {
    for (args, totals) in [
        (vec!["analyze"], ["16", "504", "2016"]),
        (
            vec!["analyze", "--cipher", "my_custom"],
            ["4", "126", "504"],
        ),
    ] {
        let out = Command::new(LAB).args(&args).output().unwrap();
        assert!(out.status.success());
        let report = String::from_utf8(out.stdout).unwrap();
        assert!(
            report.contains(
                "统计检验仅用于发现低阶缺陷，不构成密码学安全评级，严禁替代生产标准 AEAD"
            )
        );
        let summary: Vec<_> = report.lines().last().unwrap().split_whitespace().collect();
        assert_eq!(&summary[1..4], &totals);
        assert_eq!(summary[4], "PASS");
        if args.len() > 1 {
            assert!(report.contains("my_custom") && !report.contains("arx"));
        }
    }
}

#[test]
fn reader_uses_a_binary_pipe_without_plaintext_output() {
    let mut child = Command::new(LAB)
        .args(["cascade-test", "--emit-demo"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let out = Command::new(READER)
        .stdin(child.stdout.take().unwrap())
        .output()
        .unwrap();
    assert!(child.wait().unwrap().success());
    assert!(out.status.success());
    assert_eq!(
        String::from_utf8(out.stdout).unwrap().trim(),
        "USBLAB02 | recovered 16 bytes | PASS"
    );
    let empty = Command::new(READER).stdin(Stdio::null()).output().unwrap();
    assert!(!empty.status.success());
    assert!(empty.stdout.is_empty());
}

#[test]
fn keyed_analysis_cli_commands_and_bounds() {
    const NOTICE: &str = "统计检验仅用于发现低阶缺陷，不构成密码学安全评级，严禁替代生产标准 AEAD";
    for args in [
        vec!["study", "--cipher", "spn"],
        vec!["study", "--cipher", "my_custom", "--rounds", "4"],
        vec!["degrade", "--cipher", "feistel"],
        vec!["timing", "--cipher", "arx"],
    ] {
        let out = Command::new(LAB).args(&args).output().unwrap();
        assert!(out.status.success(), "args={args:?} failed");
        let text = String::from_utf8(out.stdout).unwrap();
        assert!(text.contains(NOTICE));
    }

    for bad in [
        vec!["study", "--cipher", "arx", "--rounds", "0"],
        vec!["study", "--cipher", "arx", "--rounds", "999"],
        vec!["study", "--cipher", "unknown"],
        vec!["degrade", "--cipher", "unknown"],
        vec!["timing", "--cipher", "unknown"],
    ] {
        let out = Command::new(LAB).args(&bad).output().unwrap();
        assert_eq!(out.status.code(), Some(2), "args={bad:?}");
    }
}
