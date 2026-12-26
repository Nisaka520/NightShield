//! 只保留一份可解析的 v1 明文。界面只按需借用字段。
use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use usbvault_core::{
    credentials::{self, Text},
    crypto::Secret,
    vault::{Entry, Id, Snapshot, Totp, Vault},
};
use usbvault_platform::scan;
use zeroize::{Zeroize, Zeroizing};

pub type Res<T> = Result<T, &'static str>;
pub const IDLE: u64 = 180;
pub const CLIP: u64 = 15;
pub const PEEK: u64 = 10;
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
pub fn remaining(elapsed: Duration, limit: u64) -> u64 {
    limit.saturating_sub(elapsed.as_secs())
}
pub fn must_lock(elapsed: Duration, interrupted: bool, media_ok: bool) -> bool {
    interrupted || !media_ok || remaining(elapsed, IDLE) == 0
}
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub enum Step {
    #[default]
    Media,
    Master,
    Finish,
    Unlock,
    Home,
}
impl Step {
    pub fn start(exists: bool) -> Self {
        if exists { Self::Unlock } else { Self::Media }
    }
    pub fn next(self, two: bool, ready: bool) -> Res<Self> {
        match self {
            Self::Media if two && !ready => Err("请先生成钥匙，或选择已有的 32 字节钥匙文件。"),
            Self::Media => Ok(Self::Master),
            Self::Master => Ok(Self::Finish),
            Self::Unlock | Self::Finish => Ok(Self::Home),
            _ => Err("请重新打开密码库。"),
        }
    }
}
pub fn master(first: &str, check: Option<&str>) -> Res<()> {
    if first.is_empty() || first.len() > 1024 || first.contains(['\0', '\r', '\n']) {
        return Err("请输入 1 至 1024 字节的单行主密码。");
    }
    if check.is_some_and(|v| v != first) {
        return Err("两次输入不一致，请核对大小写和空格。");
    }
    Ok(())
}
pub fn strength(p: &str) -> usize {
    let n = p.chars().count();
    if n == 0 {
        return 0;
    }
    let mut classes = 0u8;
    for c in p.chars() {
        classes |= if c.is_uppercase() {
            1
        } else if c.is_lowercase() {
            2
        } else if c.is_numeric() {
            4
        } else {
            8
        };
    }
    let b = p.as_bytes();
    if n < 12 || (1..=6).any(|i| b[i..] == b[..b.len() - i]) || n < 20 && classes.count_ones() < 2 {
        1
    } else if n >= 20 || n >= 16 && classes.count_ones() >= 3 {
        3
    } else {
        2
    }
}
pub fn usb_candidate(kind: u32, bus: Option<u32>) -> bool {
    matches!(kind, 2 | 3) && (bus == Some(7) || kind == 2 && bus.is_none())
}
pub fn usb_priority(label: &str, has_key: bool) -> u8 {
    u8::from(!has_key) * 2 + u8::from(!label.eq_ignore_ascii_case("UVKEY"))
}

#[derive(Default)]
pub struct Filter {
    pub query: Text,
    pub group: Option<Text>,
    pub tag: Option<Text>,
}
impl Filter {
    #[cfg(test)]
    pub fn found(&self, s: &Snapshot<'_>) -> bool {
        let group = self.group.as_ref().map(|t| t.as_str());
        let tag = self.tag.as_ref().map(|t| t.as_str());
        credentials::matches(s, "", group, tag)
            && self
                .query
                .split_whitespace()
                .all(|word| credentials::matches(s, word, None, None))
    }
}
#[derive(Default)]
pub struct Draft {
    pub id: Option<Id>,
    pub title: Text,
    pub user: Text,
    pub pass: Text,
    pub url: Text,
    pub group: Text,
    pub tags: Text,
    pub notes: Text,
    pub seed: Text,
    pub use_otp: bool,
    pub had_otp: bool,
    pub alg: u8,
    pub digits: u8,
    pub period: u16,
    original_tags: Text,
}
pub fn field(value: &str) -> Text {
    Text::new(value.to_owned())
}
impl Draft {
    pub fn load(entry: Option<&Entry<'_>>) -> Self {
        let empty = Snapshot::default();
        let s = entry.map(|e| &e.current).unwrap_or(&empty);
        let tags = Text::new(s.tags.join(", "));
        Self {
            id: entry.map(|e| e.id),
            title: field(s.title),
            user: field(s.username),
            pass: field(s.password),
            url: field(s.url),
            group: field(s.group),
            original_tags: tags.clone(),
            tags,
            notes: field(s.notes),
            seed: Text::default(),
            use_otp: s.totp.is_some(),
            had_otp: s.totp.is_some(),
            alg: s.totp.map_or(1, |v| v.algorithm),
            digits: s.totp.map_or(6, |v| v.digits),
            period: s.totp.map_or(30, |v| v.period),
        }
    }
    pub fn save(&self, raw: &[u8]) -> Res<(Secret, Id)> {
        if self.title.trim().is_empty() {
            return Err("请填写条目名称。");
        }
        let mut v = Vault::parse(raw).map_err(|_| "无法读取当前库。")?;
        let old = v
            .entries
            .iter()
            .find(|e| Some(e.id) == self.id)
            .map(|e| &e.current);
        let decoded = if self.use_otp && !self.seed.trim().is_empty() {
            Some(
                credentials::seed(self.seed.trim())
                    .map_err(|_| "动态码种子无效，请核对 Base32 格式和长度。")?,
            )
        } else {
            None
        };
        let totp = if self.use_otp {
            let seed = decoded
                .as_ref()
                .map(|x| x.as_slice())
                .or_else(|| old.and_then(|s| s.totp.map(|t| t.seed)))
                .ok_or("请填写动态码种子。")?;
            Some(Totp {
                algorithm: self.alg,
                digits: self.digits,
                period: self.period,
                seed,
            })
        } else {
            None
        };
        let mut tags: Vec<_> = if self.tags == self.original_tags {
            old.map(|s| s.tags.clone()).unwrap_or_default()
        } else {
            self.tags
                .split([',', '，'])
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .collect()
        };
        tags.sort_unstable();
        tags.dedup();
        let s = Snapshot {
            modified: now(),
            title: &self.title,
            username: &self.user,
            password: &self.pass,
            url: &self.url,
            group: &self.group,
            notes: &self.notes,
            tags,
            totp,
        };
        let id = if let Some(id) = self.id {
            v.entries
                .iter_mut()
                .find(|e| e.id == id)
                .ok_or("找不到原条目。")?
                .replace(s);
            id
        } else {
            v.add(s).map_err(|_| "无法新增，请检查条目数量。")?
        };
        Ok((
            v.encode()
                .map_err(|_| "字段过长、标签过多或库已满，请缩短内容。")?,
            id,
        ))
    }
}
pub fn change(raw: &[u8], id: Id, restore: Option<usize>) -> Res<Secret> {
    let mut v = Vault::parse(raw).map_err(|_| "库格式无效。")?;
    let i = v
        .entries
        .iter()
        .position(|e| e.id == id)
        .ok_or("找不到原条目。")?;
    if let Some(k) = restore {
        v.entries[i]
            .restore(k, now())
            .map_err(|_| "历史版本无效。")?
    } else {
        v.entries.remove(i);
    }
    v.encode().map_err(|_| "无法保存此版本。")
}

pub fn age_days(e: &Entry<'_>, at: u64) -> u64 {
    let s = &e.current;
    let start = e
        .history
        .iter()
        .take(5)
        .take_while(|prev| prev.password == s.password)
        .fold(s.modified, |t, h| t.min(h.modified));
    at.saturating_sub(start) / 86400
}
#[derive(Default, Clone)]
pub struct Finding {
    pub weak: bool,
    pub cluster: usize,
    pub age: u64,
    pub missing: bool,
}
impl Finding {
    pub fn flags(&self) -> [bool; 4] {
        [self.weak, self.cluster != 0, self.age > 180, self.missing]
    }
}
pub fn audit(v: &Vault<'_>, at: u64) -> Res<Vec<Finding>> {
    let mut salt = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut salt[..]).map_err(|_| "无法获取本次体检所需随机数。")?;
    let mut hashes = Zeroizing::new(vec![[0u8; 32]; v.entries.len()]);
    let mut order = Zeroizing::new(Vec::with_capacity(v.entries.len()));
    let mut rows = Vec::with_capacity(v.entries.len());
    for (i, e) in v.entries.iter().enumerate() {
        let s = &e.current;
        let weak = strength(s.password) < 2
            || s.password.eq_ignore_ascii_case(s.username)
            || s.password.eq_ignore_ascii_case(s.title);
        rows.push(Finding {
            weak,
            cluster: 0,
            age: age_days(e, at),
            missing: s.totp.is_none(),
        });
        if !s.password.is_empty() {
            let mut h =
                Hmac::<Sha256>::new_from_slice(&salt[..]).map_err(|_| "体检初始化失败。")?;
            h.update(s.password.as_bytes());
            let mut digest = h.finalize().into_bytes();
            hashes[i].copy_from_slice(&digest);
            digest.as_mut_slice().zeroize();
            order.push(i);
        }
    }
    order.sort_unstable_by_key(|&i| &hashes[i]);
    let mut group = 0;
    for same in order.chunk_by(|&a, &b| hashes[a] == hashes[b]) {
        if same.len() > 1 {
            group += 1;
            for &i in same {
                rows[i].cluster = group;
            }
        }
    }
    Ok(rows)
}
pub fn scrub(input: &str, mut publish: impl FnMut(&str) -> Res<()>) -> Res<Text> {
    if input.trim().is_empty() {
        return Err("请先粘贴需要脱敏的文本。");
    }
    let clean = scan::redact(input).map_err(|_| "请使用不超过 8 MiB 的有效文本。")?;
    if clean.as_str() == input {
        return Err("未检出可替换的行，剪贴板未修改。请人工复核。");
    }
    publish(&clean)?;
    Ok(clean)
}
pub fn category(kind: scan::Category) -> &'static str {
    use scan::Category::*;
    match kind {
        Api => "接口凭据",
        PrivateKey => "私钥内容",
        Assignment => "敏感赋值",
        Environment => "敏感文件名",
        Jwt => "身份令牌",
        CredentialUri => "含凭据的网址",
        Entropy => "高随机性",
        HighEntropy => "极高随机性",
    }
}
