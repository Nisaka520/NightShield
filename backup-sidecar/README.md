# USBVault 外围灾备与纸质恢复套件

两套工具互相独立。**sidecar 只处理密文，paper-kit 只在断网可信机和独立介质上使用。** 不把 paper-kit、Keyfile、分片、指纹卡、SSH 身份或仓库访问材料放进任何同步源。保留日用盘 A、异品牌冷备 B、小主机本地盘和独立异地副本。冷备同步后安全弹出。

- [Windows 同步](sidecar/Sync.ps1) · [检出](sidecar/Checkout.ps1) · [两端共用的校验与接收程序](sidecar/uvside.py)
- [Linux 部署、GFS、异地取回与异常处理](sidecar/linux/DEPLOY.md)
- [纸质工具](paper-kit/) · [A4 单页应急卡](paper-kit/emergency.html) · [合成测试](tests/Run.ps1)

## 2A　从空冷备开始

Windows 使用 PowerShell 7、Python 3.11+、[par2cmdline](https://github.com/Parchive/par2cmdline/releases) 2.0.0。把可信的 par2.exe 放在受控 PATH 中。在本目录打开终端，以下盘符和名称仅作示例。所有脚本的位置参数均为路径或选项，禁止传入凭据。Python 入口接收的相对路径以 sidecar 目录为基准。不要在不受信任的工作目录运行。

~~~powershell
python -I -B .\sidecar\uvside.py init --store B:\cold
.\sidecar\Sync.ps1 -Data A:\data -Archives A:\encrypted -Store B:\cold
python -I -B .\sidecar\uvside.py audit --store B:\cold
.\sidecar\Checkout.ps1 -Store B:\cold -Target R:\case
~~~

1. 首次建仓前用可信恢复器核对基线。每库单独建仓，目标必须不存在，父目录须已存在。默认只接收 256 MiB、双因子 v1 文件。仅主密码的独立仓库在两端首次 init 时增加 --single-factor。因子策略写入账本首行并绑定后续记录。混用因子、64 MiB 旧库或旧归档都会停机，原件不动。不要为绕过告警而重置策略或删除旧代。
2. 退出主程序。同步以独占只读句柄持有已有的空 main.lock，直到采集和源复查完毕。缺锁、占用、非空、重解析点或多链接文件均拒绝。不要用手工创建空锁代替正常停写。归档目录也要停写。只读 main.vault、backups 直接子目录下 32 位十六进制名的 .vault 和可选归档目录第一层的 .uvenc。归档名使用 1 至 96 位 ASCII 字母、数字、下划线或短横线，首字符为字母或数字。最多 4096 项。不递归、不打包源目录。其他扩展名忽略。32 字节文件即使改名也不合格。
3. 先检查 80 字节头。核对魔数、v1、头长、Argon2id 版本、算法及因子、内存、3 趟和 4 通道、块长、载荷范围、精确物理长度及归档 nonce 加法上界。无法从公开头验证 AEAD、内部代数或证明载荷一定是密文。必须信任制备端，严禁把未加密材料伪装成容器。
4. 按 SHA-256 复用 objects 下已有对象。每个对象含 blob 和独立 parity 目录，库及旧代使用 -r75，归档 -r18。百分比为恢复块目标，实际文件大小还包含 PAR2 元数据。sets 下以目录表摘要命名的集合包含 catalog.json 和 manifest.sha256，后者覆盖密文和所有恢复卷。从仓库根目录解析清单路径。仅新增内容才复制、生成冗余并传输，每次仍需读盘核验。对象及清单经刷盘后发布，最后追加并刷入 ledger.log。中断可能留下未提交对象，它们不会被自动检出。
5. 成功输出集合 ID 和新增对象数。默认检出账本最新集合。要调查旧代，显式指定 -Snapshot 后接完整集合 ID。目标必须全新、位于仓库和 data 树之外。禁用链接和目录别名，确保工作目录只有本人可写。普通检出按原哈希和公开头核验每份输出。损坏时在另一个全新目录使用 -Repair，先验证恢复卷摘要，在临时密文副本上运行 par2 repair，再验证原 SHA-256。不会原地修复、写回 A 盘或改写水位。所有检出内容仍是密文。
6. 若主库摘要不同于当前水位，且已作为主库或旧代出现，立即拒收。相同集合重试不追加。新哈希、加密后再提交的旧内容及外部完整重放账本不一定能被识别。哈希链不能替代受保护的独立账本或签名。遇到异常应停写、保存可信账本、手动核对同库内部代数。

### 增量上传

先完成 [Linux 接收端部署](sidecar/linux/DEPLOY.md)。复制 sidecar/ssh.conf.example 为同目录 ssh.conf，使用独立传输身份并离线核验 known_hosts。不要复用 USBVault Keyfile。使用 OpenSSH 的强制命令通道。下例将刚采集的集合同时投递给小主机。

~~~powershell
.\sidecar\Sync.ps1 -Data A:\data -Archives A:\encrypted -Store B:\cold -SshAlias uvbox
~~~

接收端先做回滚判定，再按摘要请求缺少的对象。发送端只接受本次目录表内的摘要，每个最多一次。接收端独立生成冗余和清单，因此两端清单摘要可能不同。仅向 restic 提交精确白名单，Windows 不持有仓库管理凭据。任一端失败都应查明原因后再重试。远端已经提交但回执丢失时，重试同一集合即可。将本地及异地最新账本另行封存。

### 演练日历

- 每周检查 timer、两个告警标志、剩余容量、最新收据、GFS 和异地账本。出现告警先隔离再核实。
- 每季度给冷备 B 通电，执行 audit，另盘检出并抽验，按介质状态刷新到新盘。先验证新副本，再轮换旧盘。保护好至少一份断开的副本。
- 每半年从冷备和异地各取回一次。在可信离线机实际运行 usbvault-recover verify 和 view，核对代数，验证归档并演练分片恢复。仅在安全卷上执行必要的提取。记录日期与结果，不记录秘密。

## 2B　离线纸质恢复

只将独立发布的 uv-paper.exe 和要操作的材料放在单独的可信离线介质。使用本地交互终端，关闭会话记录、屏幕捕获、剪贴板、云同步及终端滚动保存。文件名仅限简单 ASCII 基名，相对于可执行文件目录。以下示例中 sample.key 指恰好 32 个原始字节的合成样本，命令不会生成或接收主密码。

~~~powershell
.\uv-paper.exe fingerprint sample.key
.\uv-paper.exe split sample.key 2 3
.\uv-paper.exe restore new.key
~~~

- 先把 SHA-256 前 12 位十六进制指纹单独密封。split 每次生成新随机组号和新系数，一次展示一份。将每份词串和同份 QR 放在同一封套，分地保管。推荐 2-of-3，任意 2 份即可。分片本身不带完整材料的指纹。不要把不同批次或多个分片放在一起。
- 若确实需要整份纸质副本，用 issue sample.key。整份词串或 QR 任一轨都等价于原始文件。拿到整份卡即可绕过分片保管安排，不建议和门限方案并用。
- restore 提示隐藏输入独立指纹，再输入一行词串，或让断网的扫码器以键盘方式输入 QR 文本。按提示输入足量不同分片，两轨可混用。仅在校验、组号、门限及指纹匹配后创建新文件，刷盘并读回。禁止覆盖已有文件。指纹用于查错，不提供强身份认证。重组后还需要正确主密码。
- print-card final.svg 从一份隐藏输入的词串或扫码文本制成单份最终矢量纸卡。该文件是敏感原件，仅在明确需要时直接写入专用离线介质。工具不建立明文临时文件，不自动调用打印机。禁止云打印、共享打印、联网扫码和手机拍照。检查打印机存储、系统假脱机、终端回滚、浏览器预览和交换文件。优先采用无持久化的隔离设备，手抄后复核，粉碎废页。程序清零可控缓冲，无法保证系统、驱动、第三方库和强杀后的副本均被抹除。
- [应急操作卡](paper-kit/emergency.html) 是独立的空白模板，A4 纵向、原始比例、关闭浏览器页眉页脚。仅手写线索及位置代号。卡中的 F 盘指独立因子介质，单因子文件去掉对应选项。

### 纸卡 v1 互操作约定

| 项目 | 定义 |
|---|---|
| 整份 | 一个字节 0x11，后跟 32 字节原文及 4 字节校验，总长 37 字节 |
| 分片 | 0x12、M、N、非零索引 x 各 1 字节，16 字节随机组号、32 字节 y、4 字节校验，总长 56 字节 |
| 校验 | SHA-256 对前面全部字节计算，取开头 4 字节。手录错误拒绝并要求重输，不自动猜词 |
| 词串 | 含校验的完整帧视为大端无符号整数，转为 7776 进制，最高位在前，保留前导零。整份 23 词，分片 35 词。词表按文件行序从 0 计数，使用第二列英文词 |
| QR | ASCII 前缀 UV1 加冒号，再接整帧大写十六进制。使用 [H 级纠错](https://www.qrcode.com/en/about/error_correction.html)，约 30% 码字恢复能力不保证任意同面积遮挡均可恢复 |
| 门限 | GF(256) 模多项式 0x11B，2 ≤ M ≤ N ≤ 255。每字节作常数项，其余 M−1 个系数各自从系统 CSPRNG 独立均匀抽取，允许零。按 x 从 1 到 N 求值，在 0 处拉格朗日插值 |

词表原样取自项目资产。[EFF Large Wordlist for Passphrases](https://www.eff.org/files/2016/07/18/eff_large_wordlist.txt) 由 Electronic Frontier Foundation 发布，按 [CC BY 3.0 US](https://creativecommons.org/licenses/by/3.0/us/) 使用。词表摘要由 Rust 测试固定。独立 Cargo.lock 锁定依赖，QR 生成使用 qrcodegen-no-heap，独立纠错测试使用 quircs。

## 构建与验收

在独立构建机准备 Rust 工具链、rustfmt、Clippy 及平台链接工具。Windows 验证使用 Rust 1.101、Python 3.12、PowerShell 7、par2cmdline 2.0.0、[restic 0.20.0](https://github.com/restic/restic/releases/tag/v0.20.0)、[rest-server 0.15.0](https://github.com/restic/rest-server/releases/tag/v0.15.0) 和 GNU sha256sum。将工具置于受控 PATH。首次构建需要准备 Cargo.lock 对应的公开依赖，构建机和实际纸卡机分离。

~~~powershell
pwsh -NoProfile -File .\tests\Run.ps1
pwsh -NoProfile -File .\tests\Run.ps1 -Offline
~~~

第二条用于依赖缓存已备齐的离线复测。脚本将 Cargo 缓存和合成夹具限制在 .lab，构建产物在 paper-kit/target，发布文件为 paper-kit/target/release/uv-paper.exe。Python 测试临时启动仅监听回环的合成 rest-server，测试专用空认证不得沿用至部署。测试不访问真实密码库、外部 SSH 主机或真实异地存储。

已完成 Windows 本地验收。11 项外围测试覆盖锁、路径与因子边界、头降级、增量、真实 PAR2 单比特修复、旧哈希拒收、清单与恢复卷损坏、收据、GFS 日期、restic 还原和只追加删除拦截。5 项 Rust 测试覆盖词串与 QR 往返、任意两份、混组拒收、指纹、校验和损坏 QR 的真实解码。单份保密测试穷举 2-of-3 的三个索引、所有秘密字节与所有斜率，验证每个可能输出恰出现一次。该测试不代替随机源及实现审计。Linux 系统单元、Btrfs 实盘、SSH 跨机、异地上传、真实打印与硬件扫码需在部署环境另行验证。
