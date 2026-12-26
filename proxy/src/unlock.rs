use crate::{Result, routes::Routes};
use std::{fs::File, io::Read, path::Path};
use usbvault_core::{
    crypto::{self, Factors, Secret},
    vault::Vault,
};
use zeroize::Zeroizing;

pub fn read_limited(path: &Path, max: u64) -> Result<Vec<u8>> {
    let file = File::open(path).map_err(|_| "无法只读打开输入文件")?;
    let mut data = Vec::new();
    file.take(max + 1)
        .read_to_end(&mut data)
        .map_err(|_| "读取文件失败")?;
    if data.len() as u64 > max {
        return Err("输入文件过大");
    }
    Ok(data)
}

pub fn load(
    routes: &Routes,
    vault: &Path,
    second: Option<&Path>,
    prompt: impl FnOnce() -> Result<Secret>,
) -> Result<Vec<Secret>> {
    let blob = read_limited(vault, crypto::MAX_LIBRARY + 96)?;
    let head = crypto::vault_header(&blob).map_err(|_| "密码库格式无效")?;
    if head.requires_keyfile() != second.is_some() {
        return Err("钥匙文件模式不匹配");
    }
    let factor = second
        .map(|p| {
            let file = File::open(p).map_err(|_| "无法打开钥匙文件")?;
            crypto::read_keyfile(file).map_err(|_| "钥匙文件格式无效")
        })
        .transpose()?;
    let input = Factors::new(prompt()?, factor).map_err(|_| "输入无效")?;
    extract(routes, &blob, input)
}

pub(crate) fn extract(routes: &Routes, blob: &[u8], input: Factors) -> Result<Vec<Secret>> {
    let (_, plain) = crypto::open_vault(blob, &input).map_err(|_| "解锁失败或数据损坏")?;
    drop(input);
    let db = Vault::parse(&plain).map_err(|_| "库快照无效")?;
    routes
        .items
        .iter()
        .map(|r| {
            let (group, title) = r.parts().ok_or("引用无效")?;
            let mut entries = db
                .entries
                .iter()
                .map(|e| &e.current)
                .filter(|s| s.group == group && s.title == title);
            let current = entries.next().ok_or("路由引用未找到")?;
            let raw = current.password.as_bytes();
            if entries.next().is_some()
                || !(1..=8192).contains(&raw.len())
                || !raw.iter().all(u8::is_ascii_graphic)
            {
                return Err("路由引用不唯一或条目值不适合作为请求头");
            }
            Ok(Zeroizing::new(raw.to_vec()))
        })
        .collect()
}
