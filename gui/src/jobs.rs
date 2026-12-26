use crate::{
    model::{Res, field, now},
    native::{self, Watch},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{Read, Seek},
    os::windows::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::Duration,
};
use usbvault_core::{
    archive::{self, Stage},
    credentials::Text,
    crypto::{self, Cost, Factors, Header, Secret},
    vault::{Id, Vault},
};
use usbvault_platform::{
    csv_import,
    files::Files,
    migration, scan,
    security::LockedSecret,
    storage::{self, Origin, Revision, Store},
};

pub const CANCEL: &str = "已取消。若中断了解密，请检查输出目录。";
const STALE: &str = "主库已改变或写入未确认。请锁库后重新打开，核对最新一代。";
fn error(e: storage::Error) -> &'static str {
    match e {
        storage::Error::Conflict => {
            "发现同名记录、已有主库或版本冲突。请先锁库并重新打开，核对最新条目后再保存。"
        }
        storage::Error::Unconfirmed => STALE,
        storage::Error::Crypto(crypto::Error::Authentication) => {
            "主密码或 U 盘钥匙与当前主库不匹配，或文件已损坏。请核对大小写、输入法及所选钥匙文件。"
        }
        storage::Error::Crypto(crypto::Error::Memory) => {
            "可用内存不足，无法完成安全解密。请关闭占用内存较大的程序后重试。"
        }
        storage::Error::InvalidSnapshot => {
            "文件格式不受支持或已损坏。请确认选择的是夜盾主库或有效的迁移文件。"
        }
        _ => "读写失败：请检查目录权限、磁盘剩余空间，并避开临时目录、网络共享盘和符号链接。",
    }
}
fn archive_error(e: archive::Error) -> &'static str {
    use archive::Error::*;
    match e {
        Cancelled => CANCEL,
        Cleanup => "中断后的临时文件未能完全清理，请手动检查 out 或 encrypted 目录。",
        Space => "目标磁盘空间不足，或文件系统不支持该文件大小（如 FAT32 单文件 4GB 限制）。",
        Path => {
            "所选路径不安全（可能包含程序目录、钥匙文件、链接），或目标文件名已存在，请换个位置或新名称。"
        }
        Crypto(_) | Format => {
            "归档验证失败：文件可能不完整，或当前主库的主密码/钥匙与加密该归档时不一致。"
        }
        Changed => "处理过程中源文件被修改或设备断开，请重新选择后重试。",
        _ => "无法访问文件或目录（可能被其他程序占用、无权限或目标已存在），请检查后重试。",
    }
}
fn make_pass_verifier(master: &[u8]) -> Res<([u8; 16], [u8; 32])> {
    use hmac::{Hmac, KeyInit, Mac};
    use sha2::Sha256;
    use zeroize::Zeroize;
    let mut salt = [0u8; 16];
    getrandom::fill(&mut salt).map_err(|_| "随机源不可用。")?;
    let mut mac = Hmac::<Sha256>::new_from_slice(&salt).map_err(|_| "主密码校验初始化失败。")?;
    mac.update(master);
    let mut digest = mac.finalize().into_bytes();
    let mut tag = [0u8; 32];
    tag.copy_from_slice(&digest);
    digest.as_mut_slice().zeroize();
    Ok((salt, tag))
}
pub struct Auth {
    pub factors: LockedSecret<Factors>,
    pub watch: Option<Watch>,
    pass_salt: [u8; 16],
    pass_tag: [u8; 32],
}
impl Drop for Auth {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.pass_salt.zeroize();
        self.pass_tag.zeroize();
    }
}
impl Auth {
    pub fn live(&self) -> bool {
        self.watch.as_ref().is_none_or(Watch::live)
    }
    pub fn verify_master(&self, candidate: &str) -> bool {
        use hmac::{Hmac, KeyInit, Mac};
        use sha2::Sha256;
        let Ok(mut mac) = Hmac::<Sha256>::new_from_slice(&self.pass_salt) else {
            return false;
        };
        mac.update(candidate.as_bytes());
        mac.verify_slice(&self.pass_tag).is_ok()
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryMeta {
    pub id: Id,
    pub group: String,
    pub title: String,
    pub username: String,
    pub url: String,
    pub tags: Vec<String>,
    pub has_totp: bool,
}
impl EntryMeta {
    pub fn matches_filter(&self, query: &str, group: Option<&str>, tag: Option<&str>) -> bool {
        if let Some(g) = group
            && self.group != g
        {
            return false;
        }
        if let Some(t) = tag
            && !self.tags.iter().any(|item| item == t)
        {
            return false;
        }
        let q = query.trim();
        if q.is_empty() {
            return true;
        }
        q.split_whitespace().all(|word| {
            let needle = word.to_lowercase();
            self.title.to_lowercase().contains(&needle)
                || self.username.to_lowercase().contains(&needle)
                || self.url.to_lowercase().contains(&needle)
                || self.group.to_lowercase().contains(&needle)
                || self.tags.iter().any(|t| t.to_lowercase().contains(&needle))
        })
    }
}
#[derive(Clone, Debug, Default)]
pub struct SessionCache {
    pub metas: Vec<EntryMeta>,
    pub group_counts: BTreeMap<String, usize>,
    pub tag_counts: BTreeMap<String, usize>,
    pub refs: Vec<String>,
    pub groups: Vec<String>,
}
impl SessionCache {
    pub fn build(raw: &[u8]) -> Res<Self> {
        let vault = Vault::parse(raw).map_err(|_| "主库内部数据格式异常，无法解析。")?;
        let mut metas = Vec::with_capacity(vault.entries.len());
        let mut group_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut tag_counts: BTreeMap<String, usize> = BTreeMap::new();
        let mut refs: Vec<String> = Vec::new();
        let mut group_set: BTreeSet<String> = BTreeSet::new();
        for e in &vault.entries {
            let s = &e.current;
            *group_counts.entry(s.group.to_owned()).or_insert(0) += 1;
            if !s.group.is_empty() {
                group_set.insert(s.group.to_owned());
                if !s.title.is_empty() {
                    refs.push(format!("uvref://{}/{}", s.group, s.title));
                }
            }
            for &t in &s.tags {
                *tag_counts.entry(t.to_owned()).or_insert(0) += 1;
            }
            metas.push(EntryMeta {
                id: e.id,
                group: s.group.to_owned(),
                title: s.title.to_owned(),
                username: s.username.to_owned(),
                url: s.url.to_owned(),
                tags: s.tags.iter().map(|t| (*t).to_owned()).collect(),
                has_totp: s.totp.is_some(),
            });
        }
        metas.sort_unstable_by(|a, b| a.title.cmp(&b.title));
        refs.sort();
        refs.dedup();
        Ok(Self {
            metas,
            group_counts,
            tag_counts,
            refs,
            groups: group_set.into_iter().collect(),
        })
    }
    pub fn has_totp(&self, id: Id) -> bool {
        self.metas.iter().any(|m| m.id == id && m.has_totp)
    }
}
pub struct Session {
    pub auth: Arc<Auth>,
    pub raw: LockedSecret<Secret>,
    pub header: Header,
    pub revision: Revision,
    pub cache: SessionCache,
}
impl Session {
    pub fn try_data(&self) -> Res<Vault<'_>> {
        Vault::parse(&self.raw).map_err(|_| "主库内部数据格式异常，无法解析。")
    }
    #[cfg(test)]
    pub fn data(&self) -> Vault<'_> {
        self.try_data().expect("已核验的库")
    }
    pub fn context(&self) -> Context {
        Context {
            auth: self.auth.clone(),
            header: self.header.clone(),
            rev: self.revision.clone(),
        }
    }
}
pub struct Context {
    auth: Arc<Auth>,
    header: Header,
    rev: Revision,
}
pub struct Hit {
    pub path: Text,
    pub line: u64,
    pub kind: scan::Category,
}
pub struct Report {
    pub hits: Vec<Hit>,
    pub summary: scan::Summary,
    pub baseline: bool,
    pub previous: Option<String>,
}
pub enum Outcome {
    Opened(Box<Session>, bool, Option<Id>),
    DongleUnavailable,
    RekeyNeedsUnlock(&'static str),
    ProxyStarted(Box<native::LiveProxy>, String),
    ProxyNeedsPassword,
    RecoveryDrill { generation: u64, entries: usize },
    Report(Report),
    Backups(Vec<Option<u64>>),
    Done(String),
}
#[derive(Clone, Copy, Default)]
pub struct Meter {
    pub label: &'static str,
    pub progress: f32,
}
#[derive(Default)]
pub struct Pipe {
    pub meter: Mutex<Meter>,
    cancel: AtomicBool,
    pub consent: Mutex<Option<(Vec<Text>, mpsc::Sender<bool>)>>,
}
impl Pipe {
    pub fn live(&self) -> bool {
        !self.cancel.load(Ordering::Acquire)
    }
    pub fn check(&self) -> Res<()> {
        if self.live() { Ok(()) } else { Err(CANCEL) }
    }
    fn live_with(&self, a: &Auth) -> bool {
        self.live() && a.live()
    }
    fn ask(&self, names: &[&str]) -> bool {
        let (tx, rx) = mpsc::channel();
        *self.consent.lock().unwrap_or_else(|e| e.into_inner()) =
            Some((names.iter().map(|s| field(s)).collect(), tx));
        while self.live() {
            match rx.recv_timeout(Duration::from_millis(100)) {
                Ok(ok) => return ok,
                Err(mpsc::RecvTimeoutError::Disconnected) => return false,
                _ => (),
            }
        }
        false
    }
}
pub struct Job {
    pub pipe: Arc<Pipe>,
    pub label: &'static str,
    pub cancellable: bool,
    pub discard: bool,
    handle: Option<JoinHandle<Res<Outcome>>>,
}
impl Job {
    pub fn start(
        label: &'static str,
        cancellable: bool,
        job: impl FnOnce(&Pipe) -> Res<Outcome> + Send + 'static,
    ) -> Self {
        let pipe = Arc::new(Pipe::default());
        let other = pipe.clone();
        let handle = thread::spawn(move || job(&other));
        Self {
            label,
            pipe,
            discard: false,
            cancellable,
            handle: Some(handle),
        }
    }
    pub fn cancel(&self) {
        self.pipe.cancel.store(true, Ordering::Release);
    }
    pub fn finished(&self) -> bool {
        self.handle.as_ref().is_none_or(JoinHandle::is_finished)
    }
    pub fn finish(mut self) -> Res<Outcome> {
        self.handle
            .take()
            .unwrap()
            .join()
            .map_err(|_| "任务异常结束，请核查目标文件。")?
    }
}
impl Drop for Job {
    fn drop(&mut self) {
        self.cancel();
        // poll() joins completed jobs. After the shutdown deadline, dropping
        // the handle must not reintroduce an unlimited wait on the UI thread.
        if let Some(h) = self.handle.take().filter(JoinHandle::is_finished) {
            let _ = h.join();
        }
    }
}
pub fn probe() -> Res<Option<Header>> {
    match fs::symlink_metadata(native::home().join("data/main.vault")) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err("主库路径无法访问，请检查权限。"),
        Ok(_) => Store::read_only()
            .and_then(|s| s.header())
            .map(Some)
            .map_err(error),
    }
}
fn writable() -> Res<Store> {
    if native::home()
        .join("data/main.vault")
        .metadata()
        .is_ok_and(|m| m.permissions().readonly())
    {
        return Err("当前是只读库，不能执行写入。");
    }
    Store::portable().map_err(error)
}
fn reopen(
    store: &Store,
    auth: Arc<Auth>,
    saved: Option<storage::Saved>,
    id: Option<Id>,
    pipe: &Pipe,
) -> Res<Outcome> {
    pipe.check()?;
    let header = store.header().map_err(error)?;
    let (revision, data) = store.read_checked(&header, &auth.factors).map_err(error)?;
    if saved.as_ref().is_some_and(|v| v.revision != revision) {
        return Err(STALE);
    }
    if !pipe.live_with(&auth) {
        return Err(CANCEL);
    }
    let warning = saved.is_some_and(|v| v.rotation_warning);
    let cache = SessionCache::build(&data)?;
    let raw = LockedSecret::bytes(data);
    Ok(Outcome::Opened(
        Box::new(Session {
            auth,
            raw,
            header,
            revision,
            cache,
        }),
        warning,
        id,
    ))
}
pub fn open(master: Text, path: Option<PathBuf>, new: Option<Cost>, pipe: &Pipe) -> Res<Outcome> {
    let (watch, raw) = if let Some(path) = path {
        let (w, k) = Watch::open(path)?;
        (Some(w), Some(k))
    } else {
        (None, None)
    };
    let (pass_salt, pass_tag) = make_pass_verifier(master.as_bytes())?;
    let secret = Secret::new(master.as_bytes().to_vec());
    drop(master);
    let factors = LockedSecret::factors(secret, raw).map_err(|_| "主密码格式无效。")?;
    let auth = Arc::new(Auth {
        factors,
        watch,
        pass_salt,
        pass_tag,
    });
    pipe.check()?;
    let (store, init) = if let Some(cost) = new {
        let store = writable()?;
        let saved = store.create(&auth.factors, cost).map_err(error)?;
        (store, Some(saved))
    } else {
        (Store::read_only().map_err(error)?, None)
    };
    reopen(&store, auth, init, None, pipe)
}
pub fn open_via_dongle(silent: bool, pipe: &Pipe) -> Res<Outcome> {
    pipe.check()?;
    if let Err(e) = native::ensure_dongle_ready(!silent, || pipe.live()) {
        pipe.check()?;
        return if silent {
            Ok(Outcome::DongleUnavailable)
        } else {
            Err(e)
        };
    }
    pipe.check()?;
    let (key_path, secret) = match native::dongle_unlock() {
        Ok(pair) => pair,
        Err(_) if silent => return Ok(Outcome::DongleUnavailable),
        Err(_) => {
            return Err("托盘伴侣未运行或尚未授权。请先启动伴侣并插盘授权，或输入主密码解锁。");
        }
    };
    pipe.check()?;
    let (watch, raw) = match Watch::open(key_path) {
        Ok(pair) => pair,
        Err(_) if silent => return Ok(Outcome::DongleUnavailable),
        Err(e) => return Err(e),
    };
    let (pass_salt, pass_tag) = make_pass_verifier(secret.as_slice())?;
    let factors = LockedSecret::factors(secret, Some(raw)).map_err(|_| "主密码格式无效。")?;
    let auth = Arc::new(Auth {
        factors,
        watch: Some(watch),
        pass_salt,
        pass_tag,
    });
    pipe.check()?;
    let store = Store::read_only().map_err(error)?;
    reopen(&store, auth, None, None, pipe)
}
pub fn drill_cold_backup(path: PathBuf, auth: Arc<Auth>, pipe: &Pipe) -> Res<Outcome> {
    pipe.check()?;
    let mut file = Files::portable()
        .and_then(|v| v.input(&path))
        .map_err(|_| "无法安全打开冷备文件，请确认选择的是本地普通文件且未断开设备。")?;
    let len = file
        .metadata()
        .map_err(|_| "无法读取冷备文件大小，请检查磁盘连接。")?
        .len();
    if len < crypto::HEADER as u64 || len > crypto::MAX_LIBRARY + 96 {
        return Err("冷备文件大小超出有效范围，请确认选择的是夜盾 .vault 副本。");
    }
    let mut raw = [0u8; crypto::HEADER];
    file.read_exact(&mut raw)
        .map_err(|_| "无法读取冷备文件头，文件可能不完整。")?;
    let header =
        Header::parse(raw, len).map_err(|_| "冷备文件头无效或文件已损坏，无法作为主库演练。")?;
    if header.kind() != crypto::Kind::Vault {
        return Err("所选文件不是主库冷备副本（.vault）。");
    }
    if !pipe.live_with(&auth) {
        return Err(CANCEL);
    }
    let mut data = vec![0u8; len as usize];
    data[..raw.len()].copy_from_slice(&raw);
    file.read_exact(&mut data[raw.len()..])
        .map_err(|_| "冷备文件读取中断，请检查存储介质是否稳定。")?;
    drop(file);
    if !pipe.live_with(&auth) {
        return Err(CANCEL);
    }
    let (_, plain) = crypto::open_vault(&data, &auth.factors).map_err(|e| match e {
        crypto::Error::Authentication => {
            "冷备解密失败：当前主密码或 U 盘钥匙与该副本不匹配，或密文已被改动。"
        }
        crypto::Error::Memory => "可用内存不足，无法执行冷备演练。请关闭其他程序后重试。",
        _ => "冷备文件格式异常，无法通过校验。",
    })?;
    let plain = LockedSecret::bytes(plain);
    if !pipe.live_with(&auth) {
        return Err(CANCEL);
    }
    let parsed = Vault::parse(&plain)
        .map_err(|_| "冷备密文已解开，但内部数据结构损坏，请改用其他历史副本。")?;
    Ok(Outcome::RecoveryDrill {
        generation: parsed.generation,
        entries: parsed.entries.len(),
    })
}
impl Context {
    pub fn save(self, raw: Secret, id: Option<Id>, pipe: &Pipe) -> Res<Outcome> {
        let store = writable()?;
        let saved = store
            .save_checked(&self.rev, raw, &self.auth.factors, || {
                pipe.live_with(&self.auth)
            })
            .map_err(error)?;
        let out = reopen(&store, self.auth, Some(saved), id, pipe);
        if matches!(out, Ok(Outcome::Opened(..))) {
            let _ = native::dongle_sync();
        }
        out
    }
    pub fn rekey(
        self,
        raw: LockedSecret<Secret>,
        old_pass: Text,
        new_pass: Text,
        again: Text,
        pipe: &Pipe,
    ) -> Res<Outcome> {
        use zeroize::Zeroize;
        pipe.check()?;
        let mut old_pass = old_pass;
        let mut new_pass = new_pass;
        let mut again = again;
        if !self.auth.verify_master(&old_pass) {
            old_pass.zeroize();
            new_pass.zeroize();
            again.zeroize();
            return Err("当前主密码不正确。");
        }
        if let Err(e) = crate::model::master(&new_pass, Some(&again)) {
            old_pass.zeroize();
            new_pass.zeroize();
            again.zeroize();
            return Err(e);
        }
        if new_pass.as_str() == old_pass.as_str() {
            old_pass.zeroize();
            new_pass.zeroize();
            again.zeroize();
            return Err("新主密码不能与当前主密码相同。");
        }
        old_pass.zeroize();
        again.zeroize();
        let (watch, raw_key) = if self.header.requires_keyfile() {
            let Some(prev_watch) = self.auth.watch.as_ref() else {
                new_pass.zeroize();
                return Err("双因子库修改主密码需要插回原 U 盘钥匙。");
            };
            if !prev_watch.live() {
                new_pass.zeroize();
                return Err("原 U 盘钥匙已移除，请插回后再修改主密码。");
            }
            let (w, k) = Watch::open(prev_watch.path.clone())?;
            (Some(w), Some(k))
        } else {
            (None, None)
        };
        let (pass_salt, pass_tag) = make_pass_verifier(new_pass.as_bytes())?;
        let new_secret = Secret::new(new_pass.as_bytes().to_vec());
        new_pass.zeroize();
        let new_factors =
            LockedSecret::factors(new_secret, raw_key).map_err(|_| "新主密码格式无效。")?;
        let new_auth = Arc::new(Auth {
            factors: new_factors,
            watch,
            pass_salt,
            pass_tag,
        });
        if !new_auth.factors.is_password_change_from(&self.auth.factors) {
            return Err("钥匙已变化，请插回原钥匙并重新解锁。");
        }
        pipe.check()?;
        let store = writable()?;
        let saved = match store.rekey_checked(
            &self.rev,
            raw.release(),
            &self.auth.factors,
            &new_auth.factors,
            || pipe.live_with(&new_auth) && self.auth.live(),
        ) {
            Ok(saved) => saved,
            Err(storage::Error::Unconfirmed) => {
                return Ok(Outcome::RekeyNeedsUnlock(
                    "改密提交状态未确认，已锁库。请先用新主密码重新打开并核对版本。",
                ));
            }
            Err(e) => return Err(error(e)),
        };
        // Publication succeeded. Never return to the old writable session.
        Ok(
            reopen(&store, new_auth, Some(saved), None, pipe).unwrap_or(Outcome::RekeyNeedsUnlock(
                "新主密码已保存，但未能重新打开。请用新主密码解锁并核对版本。",
            )),
        )
    }
    pub fn import(self, path: PathBuf, group: Text, pipe: &Pipe) -> Res<Outcome> {
        let store = writable()?;
        let mut declined = false;
        let result = migration::import(
            &store,
            &self.header,
            &self.auth.factors,
            &path,
            &group,
            |names| {
                if !pipe.live_with(&self.auth) {
                    return false;
                }
                if let Some(list) = names {
                    declined = !pipe.ask(list);
                }
                !declined && pipe.live_with(&self.auth)
            },
        );
        if declined || !pipe.live() {
            return Err("已取消迁移，请核对原文件与主库。");
        }
        let saved = result.map_err(|e| match e {
            storage::Error::Io(_) => "请检查源文件和写入权限，已有映射或示例文件不会被覆盖。",
            other => error(other),
        })?;
        let out = reopen(&store, self.auth, Some(saved), None, pipe);
        if matches!(out, Ok(Outcome::Opened(..))) {
            let _ = native::dongle_sync();
        }
        out
    }
    pub fn import_csv(self, path: PathBuf, group: Text, pipe: &Pipe) -> Res<Outcome> {
        let store = writable()?;
        let mut declined = false;
        let result = csv_import::import_csv(
            &store,
            &self.header,
            &self.auth.factors,
            &path,
            group.as_str(),
            |preview| {
                if !pipe.live_with(&self.auth) {
                    return false;
                }
                let mut summary = Vec::with_capacity(preview.titles.len().min(200) + 2);
                summary.push(format!(
                    "格式：{}｜待导入 {} 条（跳过 {} 条）",
                    preview.format, preview.total, preview.skipped
                ));
                for title in preview.titles.iter().take(200) {
                    summary.push(title.clone());
                }
                if preview.titles.len() > 200 {
                    summary.push(format!(
                        "（其余 {} 条未全部展开）",
                        preview.titles.len() - 200
                    ));
                }
                let refs: Vec<&str> = summary.iter().map(String::as_str).collect();
                declined = !pipe.ask(&refs);
                !declined && pipe.live_with(&self.auth)
            },
        );
        if declined || !pipe.live() {
            return Err("已取消 CSV 导入，主库未修改。");
        }
        let saved = result.map_err(|e| match e {
            storage::Error::InvalidSnapshot => {
                "CSV 格式无效或不受支持（支持 Chrome/Edge、Bitwarden、KeePass、1Password）。"
            }
            storage::Error::Io(_) => "请检查 CSV 文件路径、权限或确认文件大小不超过 4 MiB。",
            other => error(other),
        })?;
        let out = reopen(&store, self.auth, Some(saved), None, pipe);
        if matches!(out, Ok(Outcome::Opened(..))) {
            let _ = native::dongle_sync();
        }
        out
    }
    pub fn backups(self, pipe: &Pipe) -> Res<Outcome> {
        let store = Store::read_only().map_err(error)?;
        let candidates = store.candidates(&self.auth.factors).map_err(error)?;
        pipe.check()?;
        let mut rows = Vec::new();
        for item in candidates.iter().filter(|c| c.origin == Origin::Backup) {
            rows.push(
                item.revision()
                    .filter(|r| {
                        r.vault_id() == self.rev.vault_id()
                            && r.generation() < self.rev.generation()
                    })
                    .map(Revision::generation),
            );
        }
        Ok(Outcome::Backups(rows))
    }
    pub fn cold(self, dir: PathBuf, pipe: &Pipe) -> Res<Outcome> {
        let _anchor = native::pin_tree(&dir)?;
        let mut source = Files::portable()
            .and_then(|f| f.input(Path::new("data/main.vault")))
            .map_err(archive_error)?;
        let (rev, _) = Store::read_only()
            .and_then(|s| s.read_checked(&self.header, &self.auth.factors))
            .map_err(error)?;
        if rev != self.rev {
            return Err(STALE);
        }
        pipe.check()?;
        let name = format!("NightShield-{}-{}.vault", rev.generation(), now());
        let mut dst = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .share_mode(0)
            .open(dir.join(&name))
            .map_err(|_| "冷备目录不可写或同名文件已存在。")?;
        let check = || "冷备未能完整回读，请勿使用该副本。";
        std::io::copy(&mut source, &mut dst)
            .and_then(|_| dst.sync_all())
            .and_then(|_| dst.rewind())
            .and_then(|_| source.rewind())
            .map_err(|_| check())?;
        let (mut a, mut b) = ([0u8; 16384], [0u8; 16384]);
        loop {
            let n = source.read(&mut a).map_err(|_| check())?;
            if n == 0 {
                break;
            }
            dst.read_exact(&mut b[..n]).map_err(|_| check())?;
            if a[..n] != b[..n] {
                return Err(check());
            }
        }
        if dst.read(&mut b).map_err(|_| check())? != 0 {
            return Err(check());
        }
        let mut meta = native::load_ui_meta();
        meta.last_cold_backup = now();
        let _ = native::save_ui_meta(&meta);
        Ok(Outcome::Done(format!("密文副本已逐字节核对：{name}")))
    }
    pub fn archive(self, path: PathBuf, mode: Mode, name: Text, pipe: &Pipe) -> Res<Outcome> {
        let files = Files::portable().map_err(archive_error)?;
        let factors = &self.auth.factors;
        let mut progress = |stage: Stage, n: u64, total: u64| {
            if !pipe.live_with(&self.auth) {
                return Err(archive::Error::Cancelled);
            }
            let label = match stage {
                Stage::Enumerate => "清点文件",
                Stage::Encrypt => "分块加密",
                Stage::Verify => "完整性校验",
                Stage::Extract => "解密到新目录",
                Stage::Sync => "同步到磁盘",
            };
            *pipe.meter.lock().unwrap_or_else(|e| e.into_inner()) = Meter {
                label,
                progress: (n as f32 / total.max(1) as f32).min(1.),
            };
            Ok(())
        };
        pipe.check()?;
        let msg = match mode {
            Mode::Encrypt => {
                let key = self
                    .auth
                    .watch
                    .as_ref()
                    .map(|w| files.key_source(&w.path))
                    .transpose()
                    .map_err(archive_error)?;
                let out = files
                    .encrypt(&path, factors, self.rev.cost(), key.as_ref(), &mut progress)
                    .map_err(archive_error)?;
                format!(r"加密和回读校验完成，已保存到 encrypted\{out}")
            }
            Mode::Verify | Mode::Extract => {
                let mut file = files.archive(&path).map_err(archive_error)?;
                if mode == Mode::Verify {
                    let v = file.verify(factors, &mut progress).map_err(archive_error)?;
                    format!("认证通过，共 {} 项。未写出明文。", v.records().len())
                } else {
                    files
                        .extract(&mut file, factors, &name, &mut progress)
                        .map_err(archive_error)?;
                    format!(r"解密完成，明文位于 out\{}", name.as_str())
                }
            }
        };
        Ok(Outcome::Done(msg))
    }
}
#[derive(PartialEq, Eq, Clone, Copy, Default)]
pub enum Mode {
    #[default]
    Encrypt,
    Verify,
    Extract,
}

const BASE: &str = ".vault-scan-baseline.json";
fn rename_new(from: &Path, to: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    let wide = |p: &Path| p.as_os_str().encode_wide().chain([0]).collect::<Vec<_>>();
    // MoveFileW 在目标已存在时失败。两个文件始终属于同一已打开的本地目录。
    unsafe {
        windows_sys::Win32::Storage::FileSystem::MoveFileW(wide(from).as_ptr(), wide(to).as_ptr())
            != 0
    }
}
pub fn scan_dir(dir: PathBuf, write: bool, pipe: &Pipe) -> Res<Outcome> {
    let _anchor = native::pin_tree(&dir)?;
    let path = dir.join(BASE);
    pipe.check()?;
    let mut previous = None;
    if write && path.try_exists().map_err(|_| "无法检查旧基线。")? {
        // 确保旧文件能由平台按普通本地单链接文件打开。保留可回退的同目录副本。
        let f = Files::portable()
            .and_then(|v| v.input(&path))
            .map_err(|_| "无法安全打开旧基线。")?;
        drop(f);
        let old = format!(
            ".nightshield-{}-{:08x}.previous",
            now(),
            getrandom::u32().map_err(|_| "随机源不可用。")?
        );
        if !rename_new(&path, &dir.join(&old)) {
            return Err("无法保留旧基线，请检查目录权限。");
        }
        previous = Some(old);
    }
    let mut hits = Vec::new();
    let result = scan::scan_with(&dir, write, &mut |name, line, kind| {
        if pipe.live() && hits.len() < 20000 {
            hits.push(Hit {
                path: field(name),
                line,
                kind,
            });
        }
    });
    if write && !result.as_ref().is_ok_and(|s| s.unreadable == 0) {
        if let Some(old) = &previous
            && !rename_new(&dir.join(old), &path)
        {
            return Err("无法回退，请手动检查目录内的 .previous 文件及现有基线。");
        }
        return Err("有文件不可读或保存失败，未完成基线更新。");
    }
    let summary = result.map_err(|_| "目录不可读，或忽略规则、基线格式无效。")?;
    Ok(Outcome::Report(Report {
        hits,
        summary,
        baseline: write,
        previous,
    }))
}

pub fn start_proxy_via_dongle(routes: PathBuf, pipe: &Pipe) -> Res<Outcome> {
    use zeroize::Zeroize;
    pipe.check()?;
    if !native::has_binding() {
        return Ok(Outcome::ProxyNeedsPassword);
    }
    let (key_path, mut secret) = match native::dongle_unlock() {
        Ok(v) => v,
        Err(_) => return Ok(Outcome::ProxyNeedsPassword),
    };
    if !pipe.live() {
        secret.zeroize();
        return Err(CANCEL);
    }
    let res = native::LiveProxy::start(&routes, Some(&key_path), secret.as_slice());
    secret.zeroize();
    pipe.check()?;
    res.map(|lp| {
        Outcome::ProxyStarted(
            Box::new(lp),
            "已通过托盘伴侣瞬时取密并启动零明文代理。".into(),
        )
    })
}

pub fn start_proxy_with_password(
    routes: PathBuf,
    key: Option<PathBuf>,
    mut master: Text,
    pipe: &Pipe,
) -> Res<Outcome> {
    use zeroize::Zeroize;
    pipe.check()?;
    let res = native::LiveProxy::start(&routes, key.as_deref(), master.as_bytes());
    master.zeroize();
    pipe.check()?;
    res.map(|lp| {
        Outcome::ProxyStarted(
            Box::new(lp),
            "零明文代理已启动（主密码缓冲已立即擦除）。".into(),
        )
    })
}
