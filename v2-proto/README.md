# USBVault v2 洁净室原型

独立 Rust 库，用于验证容器格式、授权变更和只读恢复。**仅用于合成数据，未审计，不用于真实密码库。** 从本目录运行。`Cargo.toml` 自成工作区，单独维护 `Cargo.lock` 和 `target/`，不链接生产 v1，不执行迁移。

[字节规范、失败条件、KAT 与 v3 附录](FORMAT_V2.md) · [对外接口](src/lib.rs) · [独立恢复器](src/recovery.rs) · [测试](tests/containers.rs)

## 在 Windows 上验证

在新的 PowerShell 会话中运行以下命令。依赖缓存和构建临时目录都在本目录内。首次缺少依赖时需要访问公开的 crates.io，已填充缓存后可以离线复验。

```powershell
# 在 v2-proto 目录执行
$env:CARGO_HOME = Join-Path $PWD '.cargo-home'
$env:CARGO_TARGET_DIR = Join-Path $PWD 'target'
$env:TEMP = Join-Path $PWD 'target\tmp'
$env:TMP = $env:TEMP
$env:TMPDIR = $env:TEMP
New-Item -ItemType Directory -Force -Path $env:TEMP | Out-Null
cargo fetch --locked --target x86_64-pc-windows-msvc
$env:CARGO_NET_OFFLINE = 'true'
cargo fmt --check
cargo clippy -- -D warnings
cargo clippy --locked --all-targets -- -D warnings
cargo test
```

已缓存时可跳过 `cargo fetch`。本机验证使用 x86_64-pc-windows-msvc 和 Rust 1.101.0。测试保留真实的 Argon2id 成本，每次调用需要 64 MiB 工作区。内存紧张时可用 `cargo test --locked --offline -- --test-threads=1`。所有文件保存测试只在 `target/tmp` 的新建随机合成子目录中执行。没有命令行口令、环境变量凭据、明文暂存或外部数据目录扫描。

## 接口与操作

|目标|入口|要点|
|---|---|---|
|整库或小对象|`seal(kind, bytes, slots)`、`open(bytes, expected, slot)`|给出 `Kind::Vault` 或 `Kind::File`。解密返回 `Zeroizing<Vec<u8>>`|
|文件流|`seal_stream`、`open_stream`|写入需给出真实输入长度，检查短读和尾巴。读取要求稳定可定位的密文源，先完整预检再重读，帧宽 1 MiB|
|加槽|`rewrite` 或 `rewrite_stream` 配合 `Change::Add`|一把当前槽证明和一个空闲 id 即可。复制现有包裹记录，重封全部载荷|
|吊销|`Change::Revoke { id, keep }`|keep 必须列出所有幸存槽，无需丢失的设备。自动生成新 VMK|
|轮换|`Change::Rekey`|提供全部当前槽材料，逐一核对，轮换 VMK 和全部包裹材料，保留原始载荷|
|只读恢复|`recovery::recover(src, magic, id, phrase, dst)`|仅指定的 kind 3 可用。独立解析和验证，不依赖主读写模块，不改源文件|
|便携库落盘|`store::save_vault`、`store::change_slots`|用于可信、单写者的可执行文件目录。内容保存须提供全套现有槽。授权变更使用单独入口|

`Slot` 的 id 在 1 至 8 之间。`Factor::Password` 只用口令，`Keyfile` 和 `Device` 分别还需要 32 字节的文件原文或稳定设备秘密。`Emergency` 为独立的纯软件应急口令。硬件适配和注册不在本原型内。调用方必须管理和清零借入的口令、因子及输出缓冲区。

示例验证入口如下，均使用合成数据。

```powershell
cargo test --test containers eight_independent_slots_and_recovery_is_restricted
cargo test --test stream_errors revoke_requires_all_survivors_but_no_lost_factor
cargo test --test vectors
cargo test --lib
```

## 交付和恢复边界

- 格式层接收不透明快照或文件字节，不解析业务条目或归档路径。`open` 为已在内存中的小对象分配完整结果，大文件使用流接口。
- 流接口不管理目标事务。输入和输出必须分离，输出使用全新目标。第二遍若源改变或输出发生 I/O 故障，不能撤回已经交给调用方的字节。仅成功返回后才可发布结果，失败必须丢弃，禁止将明文写入临时文件。请勿直接把活动库句柄交给底层流式写入接口。
- 专用保存入口将 `usbvault-v2-proto.pending` 写入同目录、同步后原子替换 `usbvault-v2-proto.vault`。`.bak1` 到 `.bak5` 是旧版密文。若存在待提交文件，保留现场并先单独验证，以免覆盖尚可恢复的版本。中断情况下的文件系统边界见规范第 7 节。
- 吊销和 rekey 只影响新容器。旧备份仍受旧槽保护。具备相同材料的另一有效槽仍可用。不要把唯一应急因子与设备一起存放。
- 主路径用 `Zeroizing` 管理 VMK、KEK、帧、派生密钥与 Argon2 工作区，认证或填充失败还显式擦除帧。独立恢复器也使用自动清零缓冲。无法保证第三方库所有内部中间值、寄存器、系统换页和调用方副本均被擦除。
- 新头和帧使用系统随机源及标准库实现，内层选用仓库允许的 AES-256-GCM。禁止重用密钥和 nonce 对。Padmé 只隐藏桶内精确长度，仍泄露长度区间和槽结构。v3 仅为设计附录。

## 测试覆盖

- `src/crypto/tests.rs` 和 `src/stream/tests.rs` 在固定小样本上逐位修改完整头、内外层密文与标签，在有效外层下单独测试错误内层。逐位置遍历非零填充值并检查失败帧清零。属性测试补充不同大小和位置。
- `tests/containers.rs` 和 `tests/stream_errors.rs` 覆盖一至八槽边界、双因子、应急限制、重写、遗失设备、旧头移植、顺序、截断、短读、跨容器拼接、两遍间变化和输出错误。
- `tests/padding.rs` 穷举 0 至 1048576，检查幂边界、溢出及更大范围的属性。`src/store.rs` 在合成目录验证五代密文、竞争与错误保存。
- `tests/vectors.rs` 固定读取 `tests/vectors/` 的五个 KAT。向量由 PyNaCl/libsodium 与 Python cryptography 独立生成，正例逐字节比对，反例要求拒绝且零输出。测试运行无需 Python。固定向量仅用于解密，不为写入器提供固定随机源。

测试结果只适用于已覆盖的输入和平台。没有进行实际设备热插拔、断电、整 TiB 数据传输、外部安全审计或形式化证明。
