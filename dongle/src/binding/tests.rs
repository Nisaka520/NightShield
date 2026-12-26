use super::*;
use crate::command::Policy;
use std::cell::RefCell;
use usbvault_core::crypto::Cost;

struct Mock {
    random: Digest,
    wrapped: RefCell<Option<(u128, Digest)>>,
    touch: bool,
    uv: bool,
}
impl Hardware for Mock {
    fn wrap(&self, id: u128, input: &Digest) -> Result<Vec<u8>> {
        *self.wrapped.borrow_mut() = Some((id, input.clone()));
        Ok(vec![9; 256])
    }
    fn unwrap(&self, id: u128, blob: &[u8]) -> Result<Digest> {
        let stored = self.wrapped.borrow();
        let (i, v) = stored.as_ref().ok_or(ERR)?;
        ensure(id == *i && blob == [9; 256])?;
        Ok(v.clone())
    }
    fn register(&self, uv: bool) -> Result<Vec<u8>> {
        ensure(self.touch && (!uv || self.uv))?;
        Ok(vec![4; 24])
    }
    fn assertion(&self, uv: bool, credential: &[u8], salt: &[u8]) -> Result<Digest> {
        ensure(self.touch && (!uv || self.uv) && credential == [4; 24] && salt.len() == 32)?;
        protection::digest(b"test-only", &[&self.random[..], credential, salt])
    }
}

#[test]
fn enroll_roundtrip_no_fallback_multikey_revoke_and_tamper() {
    let root = home()
        .unwrap()
        .join(format!("multi-{}", getrandom::u64().unwrap()));
    fs::create_dir(&root).unwrap();
    let file = root.join("sample.vault");
    let mut hw = Mock {
        random: crypto::new_keyfile().unwrap(),
        wrapped: RefCell::new(None),
        touch: true,
        uv: true,
    };
    let raw = crypto::new_keyfile().unwrap();
    let phrase = || Ok(Secret::new(b"test-only".to_vec()));
    let f = Factors::new(phrase().unwrap(), Some(raw.clone())).unwrap();
    let v = Vault {
        id: [3; 16],
        generation: 7,
        entries: vec![],
    };
    fs::write(
        &file,
        crypto::seal_vault(v.encode().unwrap(), Cost::Standard, &f, None).unwrap(),
    )
    .unwrap();
    let enroll = |mode, volume, provider: &dyn Hardware| {
        let pair = Pair {
            policy: Policy::default(),
            file: r"Q:\mock.key".into(),
            vault: file.to_str().unwrap().into(),
        };
        let id = Id {
            device: [1; 32],
            volume,
            path: "mock.key".into(),
            fingerprint: protection::fingerprint(&raw[..]).unwrap(),
        };
        Binding::enroll(pair, id, raw.clone(), phrase, Some(mode), provider).unwrap()
    };
    let mut records = Catalog::empty(root.clone());
    let mut ids = vec![];
    for (i, mode) in [Mode::Tpm, Mode::Fido, Mode::FidoUv, Mode::Dpapi]
        .into_iter()
        .enumerate()
    {
        let (b, g) = enroll(mode, i as u32, &hw);
        ids.push(b.number());
        records.append(b, g, i != 0).unwrap();
    }
    let path = root.join(NAME);
    let read = || Catalog::decode(&fs::read(&path).unwrap(), Some(root.clone())).unwrap();
    let mut bytes = fs::read(&path).unwrap();
    assert!(bytes.starts_with(b"UVBIND02") && !bytes.windows(32).any(|v| v == &raw[..]));
    bytes[30] ^= 1;
    assert!(Catalog::decode(&bytes, None).is_err());
    let mut records = read();
    for b in &records.entries {
        assert!(b.authenticate_with(raw.clone(), &hw).is_ok())
    }
    hw.uv = false;
    assert!(
        records.entries[2]
            .authenticate_with(raw.clone(), &hw)
            .is_err()
    );
    hw.touch = false;
    assert!(
        records.entries[1]
            .authenticate_with(raw.clone(), &hw)
            .is_err()
    );
    hw.wrapped.borrow_mut().take();
    assert!(
        records.entries[0]
            .authenticate_with(raw.clone(), &hw)
            .is_err()
    );
    records.observe(10).unwrap();
    assert!(records.revoke(0).is_err());
    records.revoke(ids[1]).unwrap();
    let records = read();
    assert!(records.entries.len() == 3 && !records.entries.iter().any(|b| b.number() == ids[1]));
    assert_eq!(records.observe(9), Err(ROLLBACK));
    assert!(records.entries[2].authenticate(raw).is_ok());
    fs::remove_file(path).unwrap();
    fs::remove_file(file).unwrap();
    fs::remove_dir(root).unwrap();
}
