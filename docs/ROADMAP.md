# 夜盾 · NightShield 演进路线图（ROADMAP）

> 更新日期：2026-12-25 · 底层协议族：`USBVault` v1（`docs/FORMAT.md` 已冻结）
> 本路线图包含两大部分：第一部分为当前执行的 **v1.2 → v1.5 → v2.0 演进路线图** 与 **坚决不做（反膨胀黑名单）**；第二部分完整保留早期 **Phase 1～5 历史记录归档**，仅作追溯，不代表当前发行状态或文件名。

---

## 一、夜盾（NightShield）v1.2 → v1.5 → v2.0 演进路线图

> 总原则：**v1 磁盘格式永久冻结、桌面主入口与离线内核解耦、外围功能严禁污染离线主程序与独立恢复族。** 所有阶段交付均须通过合成数据自动化测试、静态 CRT/导入表核验与 `release\SHA256SUMS.txt` 回读校验。

### v1.2 · 安全清零与日常闭环（当前主线）

**目标**：清零红队审计识别的安全债，让桌面端日常密码管理、AI 零明文代理与旧工具迁移无需命令行即可闭环，完成品牌统一与 CI 覆盖。

1. **清零红队 6 项安全债**：
   - 逐项闭环红队复核发现的 6 项风险（覆盖路径/链接与权限校验边界、授权会话与撤销竞态、子进程私有环境与占位令牌生命周期、上游响应脱敏与错误回显边界、本地发版与哈希核验一致性、GUI 与伴侣交互中的敏感数据留痕收敛），每项须附对应回归测试与复验记录。
   - 不以静默放宽检查换取可用性；任何未在操作系统层面消除的残余风险须如实写入 [SECURITY.md](../SECURITY.md)。
2. **GUI 托管多路由 AI 零明文代理与 Git 钩子**：
   - 在 `nightshield-gui.exe` 中集成对 `usbvault-proxy.exe` 的受控托管启动与状态展示，支持多路由配置（`proxy-routes.toml`）、按需开启流式 SSE 透传、配额熔断与一键撤销断连。
   - 保持 `nightshield-gui.exe` 与 `usbvault.exe` 零网络代理栈；代理仍以独立进程运行，仅监听 `127.0.0.1:<随机端口>` 并使用短效占位令牌。
   - 在扫描与脱敏页提供 Git `pre-commit` 钩子安装/检查引导（底层复用离线扫描与基线机制，不修改远端或提交真实凭据）。
3. **离线主流 CSV 迁移**：
   - 纯离线、零联网解析 Bitwarden、KeePass（1.x / 2.x / KeePassXC，优先保留分组与 TOTP）、1Password 与 Chrome/Edge 导出的 CSV 备份，先做字段映射预览、重复/跳过行与 `dropped_totp`（解析失败被跳过的 TOTP 数）提示，用户显式确认后以单次原子事务写入 v1 主库。
   - 原导出文件默认只读且不自动删除；界面明确提醒迁移完成后按需安全处置明文导出件。
4. **品牌更名、在位即同意 Harness、回退快照与 CI / 发版闭环**：
   - 仓库主品牌统一为 **夜盾 · NightShield（底层协议族 USBVault v1）**，新增 [SECURITY.md](../SECURITY.md) 与架构隔离图，明确红队 5 项残余边界与 `scan --write-baseline` / `redact --clip` 的 Windows 平台限制。
   - 将权威脚本 [scripts/nightshield-harness.ps1](../scripts/nightshield-harness.ps1)（支持在位即同意模式 `Presence-Consent`、`.exe` 白名单与 `ProcessStartInfo` 私有环境注入）及 `gui/README.md`（交付名 `NIGHTSHIELD_GUI_README.md`）正式纳入 [scripts/release-all.ps1](../scripts/release-all.ps1) 与 [scripts/package_release.py](../scripts/package_release.py) 发布同步清单，并保留 `rollback/` 版本回退快照机制。
   - `.github/workflows/ci.yml` 更名为 `NightShield CI`，在 `windows` 任务纳入全仓 `.ps1` 的 Windows PowerShell 5.1 语法解析回归检查、`gui/` 依赖预取优化与 `-NoMirror -Offline` 发布构建。
   - 跨 PS 5.1 / PS 7 的一键发版脚本 [scripts/release-all.ps1](../scripts/release-all.ps1) 顺序构建 4 个核心 EXE、同步配套脚本与说明并逐条回读核验 `release\SHA256SUMS.txt`。

### v1.5 · 桌面效率、运维协同与硬件强化

**目标**：打通 Linux 小主机日常协同、减少手工复制摩擦、收敛部署目录并完成从纯 DPAPI 到硬件根信任的默认升级。

1. **小主机 SSH Agent 上屏**：
   - 在桌面端可视化呈现内存受控 SSH Agent 的当前授权状态、加载身份指纹、管道会话状态与一键撤销开关，私钥种子始终仅存于可清零/受保护内存。
2. **`Sync.ps1` 集成**：
   - 在「备份与工具箱」提供对 `backup-sidecar/sidecar/Sync.ps1` 的只读状态检查与手动触发入口，严禁将 Keyfile、分片或绑定记录纳入同步链路。
3. **Auto-Type（受控按键填充）**：
   - 仅限用户主动触发、目标窗口标题/焦点前置确认的短时受控输入，避免长驻剪贴板；失焦或按中止键立即中断并清空临时缓冲。
4. **API 模板库（`proxy-routes.toml` 已于 v1.3 落地，`.vault-map.toml` 草案仍待扩展）**：
   - 桌面端「AI 安全台」已内置 6 套零机密路由配置模板（OpenAI、Anthropic、DeepSeek、OpenRouter、Gemini 兼容、通用中转站多路径）与读回编辑，生成待审查的 `proxy-routes.toml`（`.vault-map.toml` 当前由 `import-env` 迁移流程生成），绝不内置真实密钥或跳过上游主机校验。
5. **`bin/` + `data/` 目录收敛**：
   - 统一主力电脑部署的目录布局为程序文件归入 `bin/`、库与备份归入 `data/`（兼容旧平铺布局自动识别，不强制覆盖已有数据）。
6. **纸卡向导 / PAR2 / 四端自检**：
   - 桌面端内置纸质应急卡（`uv-paper.exe`）与空白打印卡引导、密文级 PAR2 冗余生成与校验状态面板，以及基于合成样本的一键四端（主内核 / Rust / C / Python）互验入口。
7. **DPAPI → TPM / FIDO2 升级**：
   - `usbvault-dongle` 默认引导向 TPM 2.0（PCP）或 FIDO2 `hmac-secret`（UP/UV）迁移，对纯用户级 DPAPI 降级路径显式告警并支持一键吊销旧槽位。

### v2.0 · 深度零明文、供应链可信与下代容器门槛

**目标**：进一步压缩进程间与上下游明文暴露面，建立可复现发布验证机制，并以严格门槛评估 `v2-proto` 转正条件。

1. **去明文管道与 Windows Hello 集成**：
   - 消除组件间不必要的明文凭据传递，演进为短时句柄/会话断言与受控签发模型。
   - 评估并接入 Windows Hello 用户验证（UV）与平台密钥保护，减少口令输入频次同时保持硬件强绑定。
2. **代理双向脱敏**：
   - 在现有上游响应回显脱敏基础上，增加受控请求/错误/流式通道的双向规则脱敏与可审计统计（不记录明文样本）。
3. **可复现构建（Reproducible Builds）**：
   - 锁定编译器、工具链、依赖锁文件与构建参数（`/Brepro`、路径重映射、确定性打包顺序），输出可交叉复核的构建清单与独立重编比对报告。
4. **`v2-proto` 转正门槛**：
   - 在满足以下全部条件前，`v2-proto` 仅保持独立原型隔离，**严禁用于生产数据**：
     - 完成 `FORMAT_V2.md` 冻结、独立第三方面向字节级与原语级的密码学审阅；
     - 完成多密钥槽（含纯软件应急恢复槽）与主备硬件吊销/回滚的全场景故障测试；
     - 独立只读恢复族（Rust / C / Python）全部完成 v2 实现并通过交叉互操作测试；
     - 提供可校验、可回滚、默认只读保留原 v1 库的显式迁移路径，且永久保留 v1 只读兼容。

---

## 二、坚决不做（反膨胀黑名单）

为守住个人离线安全工具的极简攻击面，以下需求在可预见的全部版本中**明确拒绝**：

1. **不做内置云端账号、中心化同步或遥测上报**：零注册、零心跳、零匿名崩溃上传；跨设备同步只走用户自控的只追加密文外围（`backup-sidecar`）。
2. **不做浏览器扩展或全局网页自动填充/DOM 注入**：拒绝把高权限秘密注入不受控浏览器脚本上下文。
3. **不做多用户团队权限系统或公网监听服务**：定位是个人单用户可信主机与便携介质；代理严格限定回环 `127.0.0.1`。
4. **不向 `usbvault.exe` 与 `recovery*` 引入联网、GUI 框架或复杂硬件驱动依赖**：CLI 主程序永久保持离线、单文件、静态 CRT 与克制体积；三个独立恢复器永久保持零耦合、极简只读。
5. **不以自研/教学密码替代生产标准 AEAD**：`cipher-lab` 中任何原型即使通过统计或侧信道测试，也永远禁止进入生产依赖图。
6. **不破坏 v1 冻结格式、不做静默降级或强推不可逆自动迁移**：新容器必须启用新 Magic 与新版本，严禁在 v1 保留位夹带隐藏开关。
7. **不静默吞没安全限制或宣称“绝对安全”**：不承诺对抗已沦陷宿主内核、管理员权限、恶意调试器、物理冷启动或任意硬件侧信道；不把真实秘密写入命令行、配置、日志或测试。

---

## 三、历史归档：Phase 1～5 原始路线图与记录

> **归档说明**：以下内容完整保留早期 USBVault 阶段规划与收口记录，仅作历史参考。当前项目结构、构建命令、CI 配置与发行摘要请以 [根 README](../README.md)、[SECURITY.md](../SECURITY.md) 及本次生成的 `release\SHA256SUMS.txt` 为准。

> 更新日期：2026-12-25 · 基准版本：`FORMAT.md` v1（已冻结）
> 目标：在不破坏 v1 磁盘格式兼容与极简离线安全底线的前提下，按投入产出比从高到低分四阶段（Phase 1 → Phase 4）完成可用性止血、零知识 3-2-1 灾备、硬件防克隆升级与密码学纵深研究。

**Phase 5 收口**（2026-12-25）  当前构建、四端复验、CI 和分发说明见[根 README](../README.md)。下表保留前期历史记录，文件名、大小、哈希及阶段写权限不代表当前发行。最终本地交付以 release 目录和本次生成的 SHA256SUMS.txt 为准。

---

### 归档零、早期 v1 交付基线（历史记录）

| 组件 | 交付物 | 状态与核验摘要 |
| :--- | :--- | :--- |
| **主程序** | `work/USBVault-Windows-x64.zip`（内置 `usbvault.exe`，980,480 字节，SHA-256 `515BE62F...`；ZIP SHA-256 `07A645F7...`） | 已完成 M0–M5 与红队审计修复（1 高危 / 5 中危 / 3 低危全部闭环），46/46 测试通过，Clippy 零警告，静态 CRT 仅导入 7 个 Windows 系统 DLL/API 集 |
| **插盘授权伴侣** | `dongle/target/x86_64-pc-windows-msvc/release/usbvault-dongle.exe`（684,544 字节，SHA-256 `288A941B...`） | DPAPI + U 盘 Keyfile 熵绑定，支持插盘识别（USB 物理序列号 + 卷序列号 + 钥匙指纹）、拔盘/锁屏/休眠撤销、`run`/`clip`/`extract`，12 项自动化测试通过 |
| **独立应急恢复器** | `recovery/target/msvc/release/usbvault-recover.exe`（776,704 字节，SHA-256 `3F25974F...`） | 洁净室独立解析器，静态链接 PHC `libargon2 20190702` + `libsodium 1.0.23`，已与主程序完成真实双向互解联调（`Both directions passed.`） |
| **密码学实验台** | `cipher-lab/target/release/cipher-lab.exe`（独立工作区） | `USBLAB02` 级联原型、`verify.ps1` 离线复验、4 套公开无密钥可逆教学编码与 `my_custom.rs` 离线改造模板 |

**冻结契约**：`docs/FORMAT.md` v1（`USBVLT01` / `USBENC01`、80B 公共头、16B 帧头、Argon2id + XChaCha20-Poly1305-IETF、默认归档后缀 `.uvenc`）已冻结。**Phase 1 与 Phase 2 全部 100% 兼容 v1，无需迁移任何已有密文。**

---

### 归档一、已识别的高优现场短板（S1～S3）

| 编号 | 所在模块与位置 | 真实问题 | 影响 |
| :--- | :--- | :--- | :--- |
| **S1** | `crates/app/src/ui.rs`（第 90、147–155 行） | `key()` 对 `Event::FocusLost` 直接返回错误终止会话，而 `copy()` 的 15 秒剪贴板倒计时循环每 150ms 调用 `self.key()`。 | 复制后 `Alt+Tab` 切去浏览器或终端粘贴会触发失焦，导致提前退出会话并立刻清空剪贴板，实际无法顺畅完成“复制→切窗粘贴”。 |
| **S2** | `crates/platform/src/launch.rs`、`dongle`、`crates/platform/src/scan.rs` | `launch.rs` 剥离了 `PATH`/`TEMP`/`USERPROFILE` 等基础系统变量并将 `cwd` 锁死在 `exe` 父目录；`dongle run` 的 `--allow-exe` 无法安全放行通用解释器；`scan.rs` 对环境变量读取、类型注解和 `.env.example` 误报率偏高，且缺少忽略列表与熵检测。 | 真实 Python `.venv` 与运维脚本难以顺畅通过 `run` 启动；安全通道摩擦过大容易迫使用户退回明文环境文件，增加 AI 协作时泄露风险。 |
| **S3** | 进程级 OS 防护与单盘灾备边界（`AUDIT.md`、`DESIGN.md`） | 尚未关闭进程级 WER Crash Dump、未启用 `SetProcessMitigationPolicy`（CIG/ACG/禁扩展点）与系统化 `VirtualLock` 锁页；真机剪贴板历史、拔盘时延、ProcMon 零留痕尚未实测；单块 U 盘缺乏 PAR2 纠删码自愈与外部只追加防回滚账本。 | 极端崩溃时敏感内存可能落盘转储；长期断电 U 盘一旦翻转 1 bit 即导致整库/整归档报废，离线旧副本回滚无外部感知手段。 |

---

### 归档二、四阶段演进路线图（Phase 1 → Phase 4）

#### Phase 1（P0 · 体验止血 + 抗取证基座 + 明文工作区与 AI 零泄密闭环）

> **目标**：修掉 S1/S2/S3 近期硬伤，让每天跑明文脚本与 AI 协作真正顺手无感。**100% 兼容 v1，不改 `FORMAT.md`、不改 `recovery/`。**

##### 1A. 交互失焦修复 + Windows 进程级抗取证基座 + 真机验收剧本
1. **解耦 `ui.rs` 失焦与剪贴板倒计时**：
   - 浏览/编辑态失焦：立即清屏并进入锁定遮罩（按需验证恢复，超时仍锁）。
   - 剪贴板 15 秒倒计时态失焦：允许后台继续走完倒计时并在第 15 秒校对序列号/随机标记后清空，同时立刻擦除主界面明文显示。
   - 改善输入渲染，以安全转义字符映射替代原始 `{:?}` 调试格式重绘。
2. **Windows 进程级自加固基座**（同时接入 `usbvault` 与 `usbvault-dongle`，仅扩展现有 `windows-sys` 特性，零新增第三方 crate）：
   - `SetProcessMitigationPolicy`：启用 `ProcessSignaturePolicy`（`MicrosoftSignedOnly`）、`ProcessDynamicCodePolicy`（`ProhibitDynamicCode`）、`ProcessExtensionPointDisablePolicy`、`ProcessImageLoadPolicy`（禁远程与低完整性加载）。
   - 禁用 WER Crash Dump：`SetErrorMode` + `WerSetFlags` + `SetUnhandledExceptionFilter` 兜底（跳过转储生成，尽力擦除敏感区域后终止）。
   - `LockedSecret<T>`：对 3B 会话缓存、主密码、Keyfile 与输入缓冲按页调用 `VirtualLock`（配额不足时探测调整工作集；失败时明示降级，绝不静默伪装）；在 `dongle` 临时缓冲上按需叠加 `CryptProtectMemory(CRYPTPROTECTMEMORY_SAME_PROCESS)`。
3. **真机物理验收剧本**（`scripts/verify-host.ps1` + 操作核验单，仅限隔离测试机与合成数据）：
   - 真实 `Win+V` 剪贴板历史屏蔽、15 秒自动清空与同文/异文覆盖保护；
   - 真实 USB 2.0/3.0 安全删除与热拔 P50/P95/Max 撤销时延基准；
   - `Win+L`、S3 睡眠、Modern Standby（S0ix）唤醒与会话断开重连；
   - Process Monitor（ProcMon）全流程零留痕断言（零写入临时目录/用户配置/CrashDumps、零注册表修改、零联网事件）。

##### 1B. 声明式 `.vault-map.toml` + 脚本友好版 `run` + AI/Git 防泄密门禁
1. **声明式项目映射清单（`.vault-map.toml`）与安全占位规范**：
   - 定义零机密 `.vault-map.toml`：声明默认分组、环境变量映射（支持条目字段与简单模板组合）、受控执行目标（`exe`、固定参数、可选脚本路径与 `script_sha256`、显式 `cwd`、以及允许从宿主**只读透传**的非敏感系统变量白名单如 `PATH`/`TEMP`/`USERPROFILE`/`SSL_CERT_FILE`）。
   - 统一明文工作区与接力文档占位语法：`uvref://<group>/<entry>[#<field>]`（可安全提交 Git 与发给云端 AI）。
2. **`launch.rs` 与 `dongle run` 联动增强**：
   - 新增 `usbvault-dongle run --manifest .vault-map.toml --target <name> [-- extra_args...]` 与 `--wait`（等待子进程退出并透传退出码）。
   - 解决解释器白名单死结：允许策略绑定「解释器路径 + 脚本路径与 `script_sha256`」，拦截任意未批准的 `-c` 或交互式 REPL 参数借道窃密。
   - 严格双通道隔离：宿主非敏感变量只读透传走独立白名单通道，秘密注入通道继续执行控制变量黑名单检查，两者严禁重名。
3. **`scan.rs` 引擎升级与 AI 发前脱敏门禁**（严格保持拆段特征匹配写法，遵守防 DLP 误杀铁律）：
   - 默认忽略 `.git/`、`.venv/`、`node_modules/`、`target/` 及二进制文件，支持 `.vaultignore`；对高危凭据文件名直接告警并豁免 `.env.example`/`.template`/`.sample`。
   - 扩充常见 AI/云厂商令牌特征（拆段字节切片构造）、多类私钥头、JWT 与带凭据 URI 模式。
   - 语义降噪 + 香农熵双因子：自动放行环境变量读取函数调用、类型注解、空值与 `uvref://` 占位符；对可疑长字面量叠加长度与熵阈值分级告警。
   - 零明文基线（`.vault-scan-baseline.json`，仅存相对路径、规则 ID 与加盐哈希）。
   - 新增 `usbvault scan --staged`（Git `pre-commit` 增量门禁）与 `usbvault redact --stdin` / `--clip`（在 `Zeroizing` 内存中将命中片段替换为脱敏占位标记，不落盘）。
4. **存量环境文件安全迁移（`usbvault import-env`）**：
   - 交互预览后**单次原子事务**批量导入主库，并生成 `.vault-map.toml` 与占位示例文件；绝不自动删除用户原有文件。

---

#### Phase 2（P0/P1 · Linux 小主机零知识 3-2-1 灾备 + 防腐烂 + 纸质应急恢复）

> **目标**：把现有的 Linux 小主机激活为 7×24 无人值守密文保险库与巡检哨兵，补齐“密文不丢不坏 + 钥匙不丢不坏”。**100% 兼容 v1，全部在纯密文外围层（Zero-Knowledge Sidecar）运行，不修改 `usbvault` 主程序与 `data/` 内部结构。**

##### 2A. 独立外围套件 `backup-sidecar/`
1. **3-2-1 拓扑与防勒索只追加（Append-Only）**：
   - 副本 1：日常 U 盘 A；副本 2：离线异品牌冷备 U 盘 B + Linux 小主机本地盘；副本 3：Linux 小主机单向推送至异地存储/私有网盘。
   - Keyfile 物理隔离，**绝不进入**上述任何密文同步链路。
   - Linux 小主机运行 `restic rest-server --append-only` 或 Borg `append-only` 接收端 + Btrfs/ZFS 只读快照（GFS 保留策略：7 日 / 4 周 / 12 月 / 年度永久），Windows 端仅持追加权限，阻断勒索软件连带删除历史备份。
2. **PAR2 纠删码冗余自愈**：
   - 使用公开稳定的 `par2cmdline` 在外围 `parity/` 目录（**严禁放入 `data/` 或 `data/backups/`**）生成纠删码：主库及活跃旧代 **50%～100%** 冗余，`.uvenc` 大归档 **15%～20%** 冗余，可在无密码情况下直接修复静默比特翻转。
3. **每周免密巡检 + 外部防回滚熔断**：
   - Linux 小主机通过 systemd timer / cron 每周自动执行 `sha256sum -c`、`par2 verify` 与 **80 字节公开头防降级校验**（确认版本未降级、Argon2id 内存档位未从 256 MiB 降到 64 MiB、因子标志未从双因子降到单因子）。
   - 维护只追加哈希水位账本：若发现 `main.vault` 回退到历史上曾出现过的旧 SHA-256，同步立即熔断告警并保留原最新水位，人工以 `usbvault-recover` 核对内部代数。
   - 冷备 U 盘季度通电刷新 + 半年度 `usbvault-recover verify` 实操演练清单。

##### 2B. 纸质应急恢复包（Paper Emergency Kit）
1. **独立离线工具**（位于 `backup-sidecar/paper-kit/`，仅在纯离线可信机运行）：
   - 将 32 字节随机 Keyfile 双轨编码：人眼手录轨（BIP-39 24 词助记词或基于项目已内置 **EFF 7776 词表**的带校验词串）+ 机器快扫轨（**Level H 30% 纠错 QR 码**）+ `SHA-256` 前 12 位指纹防错核验。
   - 支持纯 Rust GF(256) **Shamir M-of-N（推荐 2-of-3）门限分片**，消除“丢唯一 Keyfile 永久锁死”与“多份明文副本扩大暴露”的两难。
   - 输出可打印单页应急操作卡模板（主密码线索留白、严禁填明文；3-2-1 位置索引；`usbvault-recover` 4 步恢复命令），明确严禁云打印/共享打印/联网扫码。

---

#### Phase 3（P1 · 托盘可视化中枢 + 防截图快搜 + 硬件防克隆升级）

> **目标**：把日常高频使用体验拉满，并彻底消除静态 32B U 盘 Keyfile 可被复制与 DPAPI 可被静默解封的物理短板。

##### 3A. 可视化交互与离线凭据体检
1. **`usbvault-dongle` 原生 Win32 托盘状态中枢**（直接复用 `daemon` 隐藏消息窗口 + `Shell_NotifyIconW`，零新增 GUI 框架依赖）：
   - 四态图标：绿灯（在位已授权）/ 琥珀闪烁（15s 剪贴板倒计时中）/ 红灯（已拔盘/已急锁/锁屏挂起）/ 灰灯（未绑定或库变更失效）。
   - 右键菜单：一键急锁（同步撤销许可并触发剪贴板归属清理）、快速 `unlock`、查看最近锁定原因、`stop`。
   - 通知文本严格脱敏，禁止出现组名、条目标题或密钥摘要；优先自绘瞬时无痕浮层，规避系统通知历史落盘。
2. **全局热键 + 防截图快搜浮窗**（如 `Ctrl+Alt+V`）：
   - 自有顶级无边框 Win32 窗口，创建即施加 `SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE)`，彻底阻断普通截屏/录屏捕获。
   - 仅加载只读元数据索引（分组/标题/用户名），回车 15s 限时复制密码、`Ctrl+T` 复制 TOTP，`Esc` 或失焦立即销毁窗口并清零全部搜索与候选缓冲，消除命令行历史泄露。
3. **`usbvault` 增强型 TUI（`ratatui` 关闭默认特性，单文件体积门禁 `< 1.5 MiB`）**：
   - 双栏视图、`/` 实时模糊检索、`u`/`c`/`t`/`s`/`h`/`Tab` 高频快捷键流、30 秒 TOTP 实时进度条与 5 代历史 diff 还原。
   - 纯内存离线凭据体检视图：弱密码筛查、跨条目重复密码聚类（单次随机盐 keyed hash，退出即毁）、超过 180/365 天久未轮换告警、缺失 2FA 标记。

##### 3B. 硬件防克隆（`UVBIND02`）与内存受控 SSH Agent
1. **`dongle` 升级 `UVBIND02`（仍零改 v1 磁盘格式）**：
   - 接入 Windows 原生 `webauthn.dll` 的 **FIDO2 `hmac-secret`** 扩展（YubiKey 5 / CanoKey / Nitrokey 3），芯片内密钥永不导出，强制物理触摸（UP）+ 可选硬件 PIN（UV）。
   - 使用 **TPM 2.0（`MS_PLATFORM_CRYPTO_PROVIDER`）/ Windows Hello** 替代纯用户级 DPAPI 密封 `(主密码, 原 32B Keyfile)`，防离线脱盘提取与同账户恶意进程静默解封。
   - 支持登记多把硬件钥匙并单独吊销本机授权；TPM 单调计数器可选校验主库内部 `generation` 防回滚。
2. **内置内存受控 SSH Agent**（独立本地命名管道）：
   - `dongle daemon` 授权期间按需从双因子库加载 SSH 私钥到可清零内存完成签名，私钥永不落盘为 `~/.ssh/id_*`，也不注入子进程环境。
   - `.vault-map.toml` 声明 `[ssh] keys = [...]` 后 `dongle run` 仅注入 `SSH_AUTH_SOCK`；拔盘/锁屏/休眠立即清零私钥并关闭管道。
3. **多项目分组治理**：`usbvault audit-age`、`usbvault rotate --group <g>`（单次事务 + 5 代历史回滚）、`usbvault export-group` 与出行只读子库导出。

---

#### Phase 4（P1/P2 · `cipher-lab` 定量密码分析 + 跨平台十年可读 + 远期 v2/v3）

> **目标**：补齐深度密码学研究闭环、打通多操作系统十年可读性，并为未来的下一代容器格式做好验证准备。

##### 4A. `cipher-lab` 真·带子密钥调度可减轮引擎与定量体检台
1. **新增 `KeyedBlockCipher` trait**（保留原有公开无密钥编码做对照），实现三类可配置轮数 `rounds` 的纯 Rust 无查表教学结构：ARX（带轮常数密钥调度）、平衡 Feistel、位切片 4-bit S-box SPN。
2. **定量密码分析套件（`cipher-lab analyze`）**：
   - SAC（严格雪崩准则）与 BIC（比特独立准则）$128 \times 128$ 矩阵统计与偏差报告；
   - 减轮退化曲线（`r = 1, 2, 3, 4, 6, 8, 12, 16...`）：定位完全扩散拐点；
   - NIST SP 800-22 核心统计检验子集（Monobit、Block Frequency、Runs、Longest Run、Serial、Approximate Entropy、Cumulative Sums）；
   - `dudect`（Welch's t-test）恒定时间侧信道微基准 + release 反汇编抽检；
   - S-box DDT/LAT 差分均匀度与非线性度计算（远期）。
3. **离线可复现参数治理与自动化模糊审计**：
   - `profile.toml` + `build.rs` 静态校验与 `PROFILE_FINGERPRINT` 自动嵌入、`BUILD_MANIFEST.json` 锁定主程序与配套 `lab-read.exe` 哈希。
   - 引入 `proptest` 属性测试、`cargo-fuzz` 模糊测试与跨实现确定性 KAT 向量回归（生产侧与实验侧隔离执行）。

##### 4B. 跨平台原生支持与「十年时间胶囊」
1. **主程序与独立恢复器跨平台实测发布**：Linux `x86_64/aarch64-unknown-linux-musl` 静态单文件（直接服务小主机与容器）+ macOS（重点回归 APFS 大小写与 NFD/NFC 路径规范化）。
2. **单文件跨语言参考恢复器**：约 250～350 行纯 Python 只读脚本（`recovery-py/uv_recover.py`）与远期 POSIX C99 单文件 `uv_recover.c`，接入三端互操作向量验证（注意校验 `Unicode 18.0.0` `unidata_version` 差异）。
3. **时间胶囊冷备包**：归档 `FORMAT.md` + `USB_GUIDE.md` + `THIRD_PARTY.txt` + 全平台静态恢复器 + Python/C 参考脚本 + 源码包 + 公开合成向量 + SHA-256 清单 + PAR2 冗余（远期可选刻录 M-DISC）。

##### 4C. 独立可选伴侣：零明文 API 反向代理（`usbvault-proxy.exe`）
- 彻底隔离于离线主程序与 `dongle` 之外（**不向 `usbvault.exe` 或 `usbvault-dongle.exe` 引入任何 HTTP/TLS 网络栈**）。
- 为单次 `run` 在 `127.0.0.1:<随机端口>` 发放短效假令牌 `uvproxy-ephemeral-...`，在代理出口层按白名单上游域名强绑定替换真实鉴权头（防 SSRF 套密），并对上游错误回显自动脱敏；子进程退出、拔盘或锁屏即刻注销端口与令牌。
- 即使把脚本代码、报错堆栈与调试日志直接发给云端 AI，其中永远只有已作废的短效占位令牌。

##### 4D. 远期 `FORMAT.md` v2 / v3 容器演进预研
- **v2（`USBVLT02` / `USBENC02`）**：引入 `VMK` 与 1～8 多密钥槽（原生支持主备多把 FIDO2 热备、丢盘容器级吊销与 `rekey`、保留纯软件应急恢复槽供极简 `usbvault-recover` v2 解封）、异构双标准 AEAD 级联（**`v2-proto` 当前实际实现为内层 `AES-256-GCM` + 外层 `XChaCha20-Poly1305-IETF`**，见 `v2-proto/FORMAT_V2.md`；规范冻结前再裁决内层采用 `AES-256-GCM` 还是 `AES-256-GCM-SIV`）、Padmé 隐蔽长度填充（隐藏精确字节数 `L`）。
- **v3**：抗量子混合密钥封装预研（FIPS 203 ML-KEM-1024 + X25519 Hybrid KEM）与 Kani / ProVerif 轻量级形式化验证。

---

### 归档三、全周期不可违背的架构红线

1. **v1 磁盘格式冻结**：任何新算法、多密钥槽、级联或填充必须另立全新 Magic 与版本号（v2/v3），严禁在 v1 保留位夹带开关或静默回退；所有新工具永久保留对 v1 的只读兼容。
2. **主程序绝对离线与依赖克制**：`usbvault.exe` 永久保持零联网、零注册表、零 AppData、零明文临时文件、单文件静态 CRT；联网代理（`usbvault-proxy`）与备份同步（`backup-sidecar`）必须作为独立外围组件隔离。
3. **自研算法零生产入网**：`cipher-lab` 中任何自研/教学密码（即使通过全部 SAC/BIC/NIST 与 `dudect` 检验）永远严禁替代或削弱生产标准 AEAD；生产 `Cargo.toml` 严禁依赖 `cipher-lab`。
4. **独立恢复器极简哲学**：`recovery/` 始终保持独立构建、零耦合主程序业务与 GUI/FIDO2/TPM 库；v2 恢复器仅靠 `libargon2 + libsodium` 解析纯软件应急恢复槽即可完整恢复。
5. **诚实安全边界与防 DLP 误杀铁律**：不在源码/测试/文档/终端输出中写入连续敏感字面量（`scan.rs` 保持拆段构造），不倾倒环境变量，不读取工作区外真实目录；所有 OS 抗取证加固与统计检验报告均如实标注能力边界，不作“安全评级”承诺。

---

### 归档四、分阶段写权限边界与交接文件对照

| 阶段 | 允许写入目录 | 禁止触碰 | 独立交接文件 |
| :--- | :--- | :--- | :--- |
| **Phase 1（1A + 1B）** | `crates/`、`dongle/`、`scripts/`、`docs/`（不含 `FORMAT.md`/`DESIGN.md`） | `recovery/`、`cipher-lab/`、`work/`、`docs/FORMAT.md` | `HANDOFF.md` |
| **Phase 2（2A + 2B）** | `backup-sidecar/` | `crates/`、`dongle/`、`recovery/`、`cipher-lab/`、`docs/FORMAT.md` | `backup-sidecar/HANDOFF.md` |
| **Phase 3A（托盘 + 快搜 + TUI）** | `dongle/`、`crates/app/`、`crates/platform/`（UI 相关） | `crates/core/`、`recovery/`、`cipher-lab/`、`docs/FORMAT.md` | `dongle/HANDOFF.md` |
| **Phase 3B（`UVBIND02` + SSH Agent）** | `dongle/` | `crates/core/`、`recovery/`、`cipher-lab/`、`docs/FORMAT.md` | `dongle/HANDOFF.md` |
| **Phase 4A（`cipher-lab` 体检台）** | `cipher-lab/` | `crates/`、`dongle/`、`recovery/`、`docs/`、根 `HANDOFF.md` | `cipher-lab/HANDOFF.md` |
| **Phase 4B（跨平台 + 参考恢复器）** | `recovery/`（跨平台分支）、`recovery-py/`、`scripts/` | `docs/FORMAT.md`、v1 字节语义 | `recovery/HANDOFF.md` |
| **Phase 4C（零明文代理）** | `proxy/` | `crates/`、`dongle/`、`recovery/`、`cipher-lab/` | `proxy/HANDOFF.md` |
