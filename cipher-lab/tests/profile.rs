#[path = "../build_support/profile.rs"]
mod profile;

const SOURCE: &str = include_str!("../profile.toml");
const LOCK: &str = include_str!("../profile.lock");

#[test]
fn profile_matches_pin_with_either_line_ending() {
    let lf = SOURCE.replace("\r\n", "\n");
    let generated = profile::compile(&lf, LOCK).unwrap();
    assert!(generated.contains("PROFILE_FINGERPRINT"));
    assert!(generated == profile::compile(&lf.replace('\n', "\r\n"), LOCK).unwrap());
}

#[test]
fn valid_but_unreviewed_changes_fail_the_pin() {
    let changed = SOURCE.replace("custom_shift = 3", "custom_shift = 5");
    assert!(matches!(
        profile::compile(&changed, LOCK),
        Err("PROFILE_FINGERPRINT mismatch or unregistered profile ID")
    ));
    assert!(profile::compile(SOURCE, "").is_err());
    let entry = LOCK.trim_end();
    assert!(matches!(
        profile::compile(SOURCE, &format!("{entry}\n{entry}")),
        Err("invalid or duplicate entry in profile.lock")
    ));
    assert!(profile::compile(SOURCE, &LOCK.replace("LAB00001", "LAB00002")).is_err());
}

#[test]
fn invalid_settings_are_rejected_before_pin_lookup() {
    for (from, to) in [
        ("LAB00001", "bad"),
        ("arx_rot = 7", "arx_rot = 32"),
        ("feistel_rot = 11", "feistel_rot = 0"),
        ("[0, 1, 2, 3]", "[0, 1, 2, 32]"),
        ("[0, 1, 2, 3]", "[0, 1]"),
        ("custom_shift = 3", "custom_shift = 16"),
        ("cipher-lab/eval", "cipher-lab/bench"),
        ("cipher-lab/eval", ""),
        ("cipher-lab/eval", "invalid label"),
        ("arx_add", "unknown"),
        ("arx_xor", "arx_add"),
        ("nonce_domain", "extra"),
    ] {
        let err = profile::compile(&SOURCE.replace(from, to), LOCK)
            .err()
            .unwrap();
        assert!(err.starts_with("profile.toml:"));
    }
}
