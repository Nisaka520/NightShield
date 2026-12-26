#![forbid(unsafe_code)]
pub mod archive;
pub mod credentials;
pub mod crypto;
pub mod vault;

/// The Windows interop driver supplies the expected synthetic VDB1 bytes in memory.
/// No passphrase, database dump or test switch is added to the production CLI.
#[cfg(test)]
#[test]
#[ignore = "requires the private fixture from scripts/four-way.ps1"]
fn four_way_payload() {
    use std::io::Read as _;
    let mut expected = zeroize::Zeroizing::new(Vec::new());
    std::io::stdin()
        .take(4097)
        .read_to_end(&mut expected)
        .unwrap();
    assert!((32..=4096).contains(&expected.len()) && expected.starts_with(b"VDB1"));
    let phrase = zeroize::Zeroizing::new(" example-only 演练e\u{301} ".as_bytes().to_vec());
    let factor = crypto::read_keyfile(std::fs::File::open("test.key").unwrap()).unwrap();
    let factors = crypto::Factors::new(phrase, Some(factor)).unwrap();
    let blob = std::fs::read("data/main.vault").unwrap();
    let (_, data) = crypto::open_vault(&blob, &factors).unwrap();
    let parsed = vault::Vault::parse(&data).unwrap();
    assert!(parsed.encode().unwrap() == expected);
    assert!(data == expected);
}
