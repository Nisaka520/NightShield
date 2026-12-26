use std::fmt;

#[derive(Debug, PartialEq, Eq)]
pub enum LabError {
    Entropy,
    Crypto,
    InvalidInput,
    Rejected,
    Check(&'static str),
    Usage,
}

pub type LabResult<T> = Result<T, LabError>;

impl fmt::Display for LabError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Entropy => "系统随机数不可用，已终止",
            Self::Crypto => "加密或派生失败",
            Self::InvalidInput => "输入超出实验格式范围",
            Self::Rejected => "解锁失败或数据损坏",
            Self::Check(reason) => reason,
            Self::Usage => "参数无效，请使用 cipher-lab --help",
        })
    }
}

pub fn fill(data: &mut [u8]) -> LabResult<()> {
    getrandom::fill(data).map_err(|_| LabError::Entropy)
}

pub fn require(ok: bool, what: &'static str) -> LabResult<()> {
    if ok {
        Ok(())
    } else {
        Err(LabError::Check(what))
    }
}
