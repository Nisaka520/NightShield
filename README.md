# 夜盾 · NightShield（底层协议族 USBVault v1）

**夜盾（NightShield）**是面向可信电脑和可移动介质的离线密码管理器与文件归档套件，底层读写冻结的 **USBVault v1** 格式。Windows x64 提供原生桌面主入口 `nightshield-gui.exe` 与离线命令行 `usbvault.exe`；程序从可执行文件所在目录打开数据，支持主密码或主密码加独立的 32 字节 Keyfile。

[安全政策](SECURITY.md) · [演进路线图](docs/ROADMAP.md) · [便携使用指南](docs/USB_GUIDE.md) · [项目工作流](docs/WORKFLOW_GUIDE.md) · [v1 格式](docs/FORMAT.md) · [安全设计](docs/DESIGN.md) · [审计记录](docs/AUDIT.md) · [实机验收单](docs/HOST_CHECKLIST.md)

## 先做一次恢复演练

桌面日常使用可直接运行 `nightshield-gui.exe`（见 [gui/README.md](gui/README.md)）。命令行演练时，将已核验的 `usbvault.exe` 放在独立、可写、可信的目录，在交互控制台用合成数据试用。不要把真实主密码放进命令、环境、配置、管道或日志。

```powershell
.\usbvault.exe --help
.\usbvault.exe --high init
.\usbvault.exe open
```

以上创建单因子库。需要双因子时，请在建库前按[指南](docs/USB_GUIDE.md)生成 Keyfile、移至独立介质并另做离线备份，再带上 `--keyfile` 建库。默认灾备策略要求 256 MiB 和双因子。不要将 Keyfile、分片、绑定记录或明文输出加入同步源。先验证密文副本，再向空白私有目录提取归档。

## 架构与隔离边界

```mermaid
flowchart LR
    subgraph Desktop["主力电脑可信桌面（日常入口）"]
        GUI["nightshield-gui.exe\n桌面主入口（离线）"]
        CLI["usbvault.exe\nCLI / TUI（离线单文件）"]
        DONGLE["usbvault-dongle.exe\n托盘 / 硬件绑定 / 快搜 / SSH Agent"]
        PROXY["usbvault-proxy.exe\n可选回环 API 代理（独立联网进程）"]
    end

    subgraph Core["共享离线内核（v1 冻结契约）"]
        CRATES["crates/core + crates/platform\nArgon2id + XChaCha20-Poly1305"]
    end

    subgraph Data["本地 / U 盘密文数据"]
        VAULT["data/main.vault + backups/\nencrypted/*.uvenc"]
        KEY["独立 U 盘 32B Keyfile"]
    end

    subgraph Recovery["独立只读应急恢复族（零耦合）"]
        REC_RS["recovery\nRust + libargon2/libsodium"]
        REC_C["recovery-c\nC99"]
        REC_PY["recovery-py\nPython 参考"]
    end

    subgraph Sidecar["外围零知识灾备（仅密文）"]
        BACKUP["backup-sidecar\nPAR2 / Sync / 纸卡 / 分片"]
    end

    subgraph Net["外部网络"]
        UPSTREAM["白名单 HTTPS 上游"]
    end

    subgraph Research["研究隔离区（禁止用于真实秘密）"]
        LAB["cipher-lab\n教学与定量分析"]
        V2["v2-proto\n下一代容器原型"]
    end

    GUI --> CRATES
    CLI --> CRATES
    DONGLE --> CRATES
    PROXY --> CRATES
    CRATES --> VAULT
    KEY -.-> CRATES
    GUI -.->|"按需调用独立进程"| DONGLE
    GUI -.->|"按需托管独立进程"| PROXY
    PROXY -->|"127.0.0.1 占位令牌 → 真实鉴权头"| UPSTREAM
    VAULT --> REC_RS
    VAULT --> REC_C
    VAULT --> REC_PY
    VAULT --> BACKUP
```

**隔离要点**：`usbvault.exe`、`nightshield-gui.exe` 与三个独立应急读取器永久保持零联网；联网代理 `usbvault-proxy.exe` 与硬件伴侣 `usbvault-dongle.exe` 各自在独立进程运行；`backup-sidecar` 仅处理纯密文与纸质应急材料；`cipher-lab` 与 `v2-proto` **严格独立于日常使用之外**，不参与生产库读写。

## 组件总览

| 组件 | 用途与入口 |
| --- | --- |
| [gui](gui/README.md) | **`nightshield-gui.exe` 桌面主入口**：原生中文 Windows 界面，复用 v1 内核提供建库向导、密钥库管理、离线体检、主流 CSV 迁移、API 模板库、文件加解密、扫描脱敏与备份工具箱；按需配合同目录的 `dongle`（托盘授权、在位即同意模式与硬件绑定）、`proxy`（独立零明文 API 代理）、`nightshield-harness.ps1` 与 `usbvault`（CLI/TUI 工作流） |
| [usbvault](crates/app) | 离线单文件 CLI / TUI：密码库、历史、TOTP、分组、归档、环境变量导入与脱敏扫描（`--keyfile` 与 `--high` 支持任意顺序） |
| [dongle](dongle/README.md) | Windows 托盘授权、TPM/FIDO2/DPAPI 设备绑定、在位即同意模式（Presence-Consent）、防截屏快搜、受控 `run` 与内存 SSH Agent |
| [proxy](proxy/README.md) | 可选独立回环反向代理，配合 API 模板库与 `scripts/nightshield-harness.ps1` 为单次子进程发放短效占位令牌，按白名单路由向指定 HTTPS 上游注入真实鉴权头 |
| [recovery](recovery/README.md) | Windows x64 只读工具，Rust 解析器静态链接 PHC Argon2 和 libsodium |
| [recovery-c](recovery-c/README.md) | Windows 和 POSIX 的 C99 读取器，依赖 libargon2 与 libsodium |
| [recovery-py](recovery-py/README.md) | Python 参考读取器、离线依赖与公开演练向量 |
| [backup-sidecar](backup-sidecar/README.md) | 密文副本、PAR2 纠删码、巡检、离线纸卡和 Shamir 分片工具 |
| [cipher-lab](cipher-lab/README.md) | **研究隔离区（独立于日常使用）**：合成数据教学与定量分析环境，禁止用于真实秘密 |
| [v2-proto](v2-proto/README.md) | **研究隔离区（独立于日常使用）**：下一代容器原型，不能打开或迁移生产 v1 库 |

## Windows 构建与复验

在仓库根目录使用 PowerShell 7.3+、Rust 1.101.0 x64 MSVC（含 rustfmt 和 Clippy）、VS 2022 C++ x64 工具、Windows SDK、Git 和 CPython 3.12 x64。首次准备依赖需要联网。以下命令分别启动独立进程，离线复验时可在两个原生恢复器构建命令后追加 `-Offline`。

```powershell
cargo fetch --locked --target x86_64-pc-windows-msvc
cargo fetch --locked --manifest-path dongle/Cargo.toml --target x86_64-pc-windows-msvc
pwsh -NoProfile -File scripts/verify-release.ps1 -Test
pwsh -NoProfile -File scripts/build.ps1 -Zip
pwsh -NoProfile -File recovery/scripts/build.ps1 -Test
pwsh -NoProfile -File recovery-c/scripts/build_and_test.ps1
pwsh -NoProfile -File scripts/interop.ps1
```

需要一键构建 4 个核心 Windows 程序（`usbvault.exe`、`usbvault-dongle.exe`、`usbvault-proxy.exe`、`nightshield-gui.exe`）、同步 `scripts/nightshield-harness.ps1` 与 `gui/README.md`（交付名 `NIGHTSHIELD_GUI_README.md`）到 `release\` 并完整重算逐条核验 `release\SHA256SUMS.txt` 时，运行（兼容 Windows PowerShell 5.1 与 PowerShell 7）：

```powershell
pwsh -NoProfile -File scripts/release-all.ps1 -Test
```

### 日常协同：在位即同意、CSV 迁移、API 模板库与回退快照

- **在位即同意模式与单向盲录（Presence-Consent & `ingest`）**：启用并配对后，`usbvault-dongle.exe` 在物理 U 盘在位且桌面会话已解锁时可按需拉起守护与托管代理，配合权威脚本 [scripts/nightshield-harness.ps1](scripts/nightshield-harness.ps1)（支持 `status` / `proxy` / `ingest` / `exec -- <exe> [参数...]`）通过 `ProcessStartInfo` 向 `.exe` 子进程私有环境注入 `UVPX_TOKEN`、`UVPX_BASE_URL` 及按路由互斥映射的 Anthropic / OpenAI（默认补 `/v1`，设 `UVPX_OPENAI_NO_V1=1` 可关闭）/ Gemini 变量。新增 `ingest` 单向盲录接口：仅从 stdin 管道接收密钥，只增不读、不覆盖同名条目、拒绝 `ed25519:` SSH 私钥，仅向调用方返回 `uvref://分组/标题`。
- **离线 CSV 迁移**：`crates/platform/src/csv_import.rs` 纯离线解析 Bitwarden、KeePass（1.x / 2.x / KeePassXC，优先保留分组与 TOTP）、1Password 与 Chrome/Edge 导出文件，先预览总数、跳过行数与解析失败的 `dropped_totp` 数量，确认后原子写入主库。
- **API 模板库**：在桌面端「AI 安全台」提供 6 套零机密路由预设（OpenAI、Anthropic、DeepSeek、OpenRouter、Gemini 兼容、通用中转站多路径），支持读回编辑并生成待审查的 `proxy-routes.toml`；`.vault-map.toml` 则由环境变量迁移流程（`import-env`）生成，均绝不内置真实密钥。
- **回退快照 `rollback/`**：本地保留版本回退快照（如 `rollback/v1.2.1-20261225-2325/`），附带回退脚本用于发版异常时恢复上一版已核验的交付二进制；请勿向 `rollback/` 写入真实密码库或 Keyfile。

根工作区与 `crates/app` 各自保留一份内容相同的锁文件。升级依赖时应一起审查和更新。根脚本比较两份文件，调用应用与伴侣各自的构建入口，检查静态 CRT、导入表、路径、测试标记、启动和各自严格小于 1.5 MiB 的体积限制。主程序位于 `crates/app/target/x86_64-pc-windows-msvc/release/`，伴侣位于 `dongle/target/x86_64-pc-windows-msvc/release/`，桌面端位于 `gui/nightshield-gui.exe`。可选便携 ZIP 写入根 `target/`。

在专用构建环境中准备离线 Python 依赖，然后运行四端互验。脚本只应在可信工作副本中执行。

```powershell
python -I -B -m pip download --only-binary=:all: --require-hashes -r recovery-py/requirements-win312.txt -d recovery-py/.local/wheels
python -I -B -m pip install --no-index --find-links recovery-py/.local/wheels --require-hashes -r recovery-py/requirements-win312.txt
python -I -B -X utf8 recovery-py/tests/test_recovery.py
python -I -B -X utf8 recovery-py/tests/test_capsule.py
pwsh -NoProfile -File scripts/four-way.ps1
```

四端测试每次新建隔离目录和独立随机因子。隐藏控制台在关闭回显后输入公开演练口令，调用四个发布程序读取同一库、验证和提取同一归档。归档比较目录集合、空目录与所有文件字节。密码库不提供明文导出，测试通过三个仅测试时编译的适配器及 Python 解析回调在内存中比对完整 VDB1 载荷。反例包括标签、头部、截断、保留设备名、穿越和大小写冲突。另由 `interop.ps1` 双向核验主线和独立恢复器写出的合成样本。

其余组件的准备步骤见上表。先按各自说明完成代理、纸卡及实验程序构建与验证。已有经验证的全套 Windows 成品时，执行 `pwsh -NoProfile -File scripts/package.ps1`。它校验实验程序清单，按白名单组装四类本地交付物，重建并复核两个冷备 ZIP，生成 UTF-8 的 `release/SHA256SUMS.txt`。已有 release 目录时停止，避免覆盖。胶囊只含公开合成向量与演练因子。请用独立可信渠道保存总清单摘要。

## Linux 与 macOS

[CI](.github/workflows/ci.yml)（`NightShield CI`）对三种系统执行格式、严格 Clippy、单元测试和产物检查；Windows 任务同时执行全仓 `.ps1` 的 Windows PowerShell 5.1 语法解析回归检查。Linux 主程序目标为 `x86_64-unknown-linux-musl`，C99 使用系统 GCC，macOS 使用原生 Rust 和 Clang。Windows 专属桌面端（`gui/`）、伴侣、代理和 C + Rust 恢复器只在 Windows 构建。POSIX 端没有 Windows 剪贴板和设备防护；其中 `redact --clip` 仅在 Windows 提供（非 Windows 的 `--help` 已自动隐藏），`scan --write-baseline`（及已有基线的加盐哈希比对）目前依赖 Windows CNG `BCryptHash`，非 Windows 端会返回不支持错误。原生 C 读取器需先安装 Argon2 和 libsodium 开发库，Python 需安装匹配平台的 cryptography 和 PyCryptodome。具体依赖命令见工作流。

```sh
cargo fmt --all --check
cargo clippy --locked --workspace --all-targets -- -D warnings
cargo test --locked --workspace -- --test-threads=1
cargo build --locked --release --bin usbvault
bash scripts/test-posix.sh
python -I -B -X utf8 recovery-py/tests/test_recovery.py Samples
```

以上使用本机默认目标。Linux 静态构建需安装 musl-tools 并先运行 `rustup target add x86_64-unknown-linux-musl`，再为 Cargo 设置 `CARGO_BUILD_TARGET=x86_64-unknown-linux-musl`。在私有本地文件系统上验收提取，避免系统临时目录与共享挂载。工作流定义本身不代表托管任务已通过。

## 安全边界与免责声明

- [冻结的 v1 规范](docs/FORMAT.md)使用 Argon2id 和 XChaCha20-Poly1305。完整公共头参与认证，归档以 1 MiB 分块，绑定块序号、长度与末块标记。保存生成新盐和 nonce，同目录写临时密文、同步并原子发布，默认保留五份滚动备份。旧副本仍可被重放，同盘备份无法抵御整盘损坏。
- 只在可信主机运行。锁页、清零、剪贴板限时清理和窗口保护有平台限制，无法排除同权限恶意程序、截屏、换页、转储或系统留痕。已交给子进程或远端的数据无法撤回。代理会联网，启用前须审查目标和配置权限。
- 红队复核的 5 项残余边界（详述见 [SECURITY.md](SECURITY.md)）：同用户横向风险、禁空闲锁需配合系统锁屏（`Win+L`）/拔盘撤销、子进程环境与运行时 GC 堆残留、同权限调试/注入边界，以及首次信任（TOFU）与预置 `.sha256` / `SHA256SUMS.txt` 校验边界。
- 归档提取写出最终明文，断电、拔盘或强杀可能留下残片。丢失任一必需因子可能永久无法恢复。不同 Unicode 版本和文件系统可能拒绝个别路径，保留原件并使用独立读取器复验。
- 扫描结果需要人工复核，不能证明不存在未知凭据。测试仅覆盖已列的环境与样本。硬件、断电、休眠、真实介质和灾难恢复须在隔离设备另行演练。更多详情见 [SECURITY.md](SECURITY.md)。[路线图](docs/ROADMAP.md)与历史审计记录含旧版数据。
- 软件按现状提供，无适用性、保密性或可恢复性保证。使用者自行评估风险、维护备份并验证恢复流程。

## 许可证

项目原创代码与文档可按 [MIT](LICENSE) 或 [Apache-2.0](LICENSE-APACHE) 使用。第三方材料保留原许可，详见[依赖声明](THIRD_PARTY.txt)、[独立恢复器说明](recovery/THIRD_PARTY.txt)和 [C99 声明](recovery-c/THIRD_PARTY.txt)。两份未经修改的 [EFF Large Wordlist for Passphrases](https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt) 由 Electronic Frontier Foundation 发布，按 [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/) 署名使用。分发时保留相应许可与署名。
