//! Only findings and session-local cluster numbers survive the scan.
use crate::R;
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use usbvault_core::vault::{Snapshot, Vault};
use zeroize::{Zeroize, Zeroizing};

const DAY: u64 = 86400;
#[derive(Default)]
pub struct Finding {
    pub weak: bool,
    pub group: usize,
    pub age: u16,
    pub missing: bool,
}
impl Finding {
    pub fn flagged(&self) -> bool {
        self.weak || self.group != 0 || self.age != 0 || self.missing
    }
}
impl Zeroize for Finding {
    fn zeroize(&mut self) {
        self.weak.zeroize();
        self.group.zeroize();
        self.age.zeroize();
        self.missing.zeroize();
    }
}
pub type Audit = Zeroizing<Vec<Finding>>;

fn weak(s: &Snapshot<'_>) -> bool {
    let p = s.password;
    if p.chars().count() < 12
        || p.eq_ignore_ascii_case(s.username)
        || p.eq_ignore_ascii_case(s.title)
    {
        return true;
    }
    let bytes = p.as_bytes();
    if (1..=6).any(|n| bytes[n..] == bytes[..bytes.len() - n]) {
        return true;
    }
    let mut classes = 0u8;
    for c in p.chars() {
        classes |= if c.is_lowercase() {
            1
        } else if c.is_uppercase() {
            2
        } else if c.is_numeric() {
            4
        } else {
            8
        };
    }
    classes.count_ones() == 1 && p.chars().count() < 20
}

// Follow consecutive unchanged versions. v1 stores modification time only,
// so the oldest observable use is a lower bound on the age of the password.
pub fn since(s: &Snapshot<'_>, history: &[Snapshot<'_>]) -> u64 {
    let mut since = s.modified;
    for old in history.iter().take(5) {
        if old.password != s.password {
            break;
        }
        since = since.min(old.modified);
    }
    since
}
fn age(s: &Snapshot<'_>, history: &[Snapshot<'_>], now: u64) -> u16 {
    let elapsed = now.saturating_sub(since(s, history));
    if elapsed > 365 * DAY {
        365
    } else if elapsed > 180 * DAY {
        180
    } else {
        0
    }
}

pub fn scan(v: &Vault<'_>, now: u64) -> R<Audit> {
    let mut salt = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut *salt).map_err(|_| ())?;
    let n = v.entries.len();
    let mut tags = Zeroizing::new(vec![[0u8; 32]; n]);
    let mut order = Zeroizing::new(Vec::with_capacity(n));
    let mut findings = Zeroizing::new(Vec::with_capacity(n));
    for (i, e) in v.entries.iter().enumerate() {
        let s = &e.current;
        findings.push(Finding {
            weak: weak(s),
            group: 0,
            age: age(s, &e.history, now),
            missing: s.totp.is_none(),
        });
        if !s.password.is_empty() {
            let mut mac = Hmac::<Sha256>::new_from_slice(&salt[..]).map_err(|_| ())?;
            mac.update(s.password.as_bytes());
            let mut bytes = mac.finalize().into_bytes();
            tags[i].copy_from_slice(&bytes);
            bytes.as_mut_slice().zeroize();
            order.push(i);
        }
    }
    // Sort indices, never relocate or stringify digests. Empty fields aren't a cluster.
    order.sort_unstable_by(|&a, &b| tags[a].cmp(&tags[b]));
    let mut group = 0;
    for ids in order.chunk_by(|&a, &b| tags[a] == tags[b]) {
        if ids.len() > 1 {
            group += 1;
            for &i in ids {
                findings[i].group = group;
            }
        }
    }
    Ok(findings)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn history_order() {
        let mut v = Vault {
            id: [1; 16],
            generation: 1,
            entries: Vec::new(),
        };
        v.add(Snapshot {
            title: "example",
            modified: 1,
            ..Default::default()
        })
        .unwrap();
        for modified in 2..=7 {
            v.entries[0].replace(Snapshot {
                title: "example",
                modified,
                ..Default::default()
            });
        }
        assert_eq!(
            v.entries[0]
                .history
                .iter()
                .map(|s| s.modified)
                .collect::<Vec<_>>(),
            [6, 5, 4, 3, 2]
        );
    }
    #[test]
    fn cluster_scope_and_rotation_boundaries() {
        let mut v = Vault {
            id: [1; 16],
            generation: 1,
            entries: Vec::new(),
        };
        let sample = ["Synthetic", "-42-", "Example"].concat();
        for (i, title) in ["one", "two", "three", "four", "five"]
            .into_iter()
            .enumerate()
        {
            let value = match i {
                0 | 1 => sample.as_str(),
                2 => "short",
                _ => "",
            };
            v.add(Snapshot {
                title,
                password: value,
                modified: 1,
                ..Default::default()
            })
            .unwrap();
        }
        v.entries.sort_by_key(|e| {
            ["one", "two", "three", "four", "five"]
                .iter()
                .position(|&t| e.current.title == t)
        });
        let mut updated = v.entries[0].current.clone();
        updated.modified = 364 * DAY;
        v.entries[0].replace(updated);
        let results = scan(&v, 366 * DAY).unwrap();
        assert!(results[0].group != 0 && results[0].group == results[1].group);
        assert!(results[2..].iter().all(|f| f.group == 0 && f.weak));
        assert!(results[0].age == 365 && !results[0].weak && results[0].missing);
        let old = &v.entries[1].current;
        assert_eq!(age(old, &[], 180 * DAY + 1), 0);
        assert_eq!(age(old, &[], 180 * DAY + 2), 180);
        assert_eq!(age(old, &[], 365 * DAY + 1), 180);
        assert_eq!(age(old, &[], 365 * DAY + 2), 365);
        let other = Snapshot {
            title: "new",
            modified: 365 * DAY,
            ..Default::default()
        };
        assert_eq!(age(&other, std::slice::from_ref(old), 366 * DAY), 0);
    }
}
