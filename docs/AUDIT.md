# USBVault 主线安全审计与复验

2026-12-25 · Windows x64 MSVC · M5

本次逐文件核对了 `crates/core/`、`crates/platform/`、`crates/app/` 下的实现、示例、测试与清单，以及根清单和 `scripts/`。以只读的 `docs/FORMAT.md` 和 `docs/DESIGN.md` 为基准。行号均指交付版本，另标“原”的为修复前位置。测试只用合成数据。恢复端仅通过既有联调脚本复制到隔离目录并运行。

按可能造成的后果和成立条件分级。高危指可能丢失唯一可恢复数据，中危指明确影响保护边界、提交判断或发布正确性，低危指受限制的驻留、元数据或流程偏差。以下问题均已修复。证据限于应用实现与本机测试，不包括对底层原语的攻击、第三方源代码审计或硬件断电认证。

## 高危

### H1 同库同代的不同备份会被当作重复文件删除

- **依据**　原 `crates/platform/src/storage.rs:445–455` 只按代数去重。合法旧库恢复后重新编辑，有可能产生同库、同代、不同内容的两份认证快照。若两份都在受管备份目录，旧逻辑会删除排序靠后的一份，即使未超过五代。若它是该分支的唯一副本，内容无法恢复。此结论不涉及认证失败或异库对象。
- **修复**　`crates/platform/src/storage.rs:475–519` 按代分组并比较完整 Revision。出现分歧时整组保留并警告，允许暂超五份。只删除规则允许的多余副本，删除前从独占句柄重读认证并核对版本。
- **复验**　`crates/platform/src/storage/tests.rs:100–126,151–185` 同时验证正常保留五代、同代分支共存、异库和损坏副本逐字节不变。

## 中危

### M1 替换后的同步和异常提示不完整

- **依据**　原 `crates/platform/src/storage.rs:154–158,406–423` 重命名后立即关闭候选文件。`crates/platform/src/fs_guard/windows.rs:276–279` 的目录同步仅复核身份。原 `crates/app/src/book.rs:249` 和 `crates/app/src/main.rs:58–60` 把提交未确认、明文清理未完成折叠为普通失败。用户无法从提示判断何时应停止写入或检查残留。
- **修复**　`crates/platform/src/storage.rs:131–164,408–474` 在改名前同步、校验候选和备份。改名成功就进入未确认状态，再同步同一文件句柄、复核目录、重开并认证主库。任何复核失败都保留备份并封锁本会话后续写入。不会先删主库或自动用旧代覆盖结果。归档发布后也同步原句柄，见 `crates/platform/src/files.rs:195–212`。应用在终端恢复后给出单独提示，见 `crates/app/src/main.rs:17–58,126–155,221–230`、`crates/app/src/ui.rs:30–54`。
- **复验**　`crates/platform/src/storage/tests.rs:46–98` 在十个事务阶段模拟中断，核对旧代或新代可认证、替换后拒绝再次写入。`crates/app/src/main.rs:236–248` 核对错误分类。`crates/platform/src/files/tests.rs:40–101` 验证取消与回滚。
- **设计差异**　`docs/DESIGN.md:107` 提到 MoveFileExW。实际 `crates/platform/src/fs_guard/windows.rs:219–258` 使用 NtSetInformationFile 和 FileRenameInformation，目标相对已持有的父目录。保留该实现，避免重新按路径查找。没有调用 MoveFileExW，也没有把文件刷新当作目录元数据断电持久性的证明。[Windows 重命名信息](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/ntifs/ns-ntifs-_file_rename_information)与[文件刷新语义](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-flushfilebuffers)分别说明这两个操作。

### M2 长时间保存过程中会话失效后仍可能继续提交

- **依据**　原 `crates/app/src/book.rs:248–254` 仅在进入保存前检查会话。保存和备份轮转包含多次派生与磁盘操作，在此期间发生超时或挂起，原流程仍可继续写入。
- **修复**　`crates/platform/src/storage.rs:365–388,415–486,507–517` 和 `crates/app/src/book.rs:161–182,254–267` 在保存阶段、发布前、发布后及轮转时检查会话。发布前失效停止提交，发布后失效进入未确认处理，已完成复核时可推迟轮转。解锁后和启动子进程前再次检查。单次阻塞系统调用或 KDF 只能在返回后检查。
- **复验**　`crates/platform/src/storage/tests.rs:46–98,128–149` 验证失效中止、提交状态和延后轮转。`crates/app/src/ui.rs:198–217` 覆盖 180 秒阈值及取消键。

### M3 子进程仍可指定部分系统或运行时控制变量

- **依据**　原 `crates/platform/src/launch.rs:14–61,161–175` 遗漏了部分运行时和系统名称，并从父环境取得系统根目录。实际影响取决于用户选择的程序是否解释该变量。例如 [JDK 启动器](https://docs.oracle.com/en/java/javase/26/docs/specs/man/java.html)会解释专用选项变量。
- **修复**　`crates/platform/src/launch.rs:7–105,152–250` 补充 Java、CoreCLR、脚本解释器及系统目录等保留名。通过 [GetSystemWindowsDirectoryW](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-getsystemwindowsdirectoryw) 获取系统路径。只传必要系统项和经校验的显式映射。
- **复验**　`crates/platform/src/launch.rs:333–376` 核对大小写重复、控制名、内嵌空字符、排序、双终止及长度上限。`crates/app/tests/cli.rs:26–41` 验证真实子进程收到合成值且父进程不变。无法穷举任意第三方应用自定义的控制变量，仍只应运行可信程序。

### M4 扫描器在跨块长空白处漏报，敏感文件名可能原样输出

- **依据**　原 `crates/platform/src/scan.rs:59–61,78–101,138–174` 用 96 字节向后查找名称、256 字节尾部保留匹配上下文。较长空白会丢失名称，空引号位于两个读取块时可能误报。相对路径未经同类检测，若文件名本身包含可识别的敏感模式，输出仍会包含它。旧跨块样本未跨过首次实际读取的 16640 字节。
- **修复**　`crates/platform/src/scan.rs:53–139,140–248` 固定每次最多读取 16384 字节，保留 256 字节窗口和每行有限状态。只用新字节推进赋值判断，跨块保留空白和引号状态，按行、类别去重。相对路径命中检测规则时整体遮盖。匹配字节继续拆段构造，回调没有原行或命中片段参数。
- **复验**　`crates/platform/src/scan.rs:251–323` 覆盖真实块边界、单字节短读、多块空白、跨块空引号、二进制输入和路径遮罩。该工具按已定义的字节模式筛查，不能识别所有编码和任意无特征敏感名称。

### M5 发布脚本成功后 ZIP 仍可能是旧版本

- **依据**　原 `scripts/build.ps1:9–25` 仅构建并散列 EXE，没有更新用户实际分发的 ZIP。修复源码后只运行旧脚本，包内程序仍会停留在旧版。
- **修复**　`scripts/build.ps1:14–40` 和 `scripts/release-checks.ps1:1–67` 限制生产特性、导入和四个包内文件。先在同目录生成新包，逐项核对名称、唯一性、长度及 SHA-256 后再替换，并输出两份摘要。
- **复验**　`scripts/test-release.ps1:1–40` 验证拒绝异常特性、DLL、缺失输入、错误名称、长度和同长度内容变化，且失败保留旧包。发布后独立重新打开最终 ZIP 比对，四项全部一致。

## 低危

### L1 编辑和短显增加了可避免的明文驻留

原 `crates/app/src/ui.rs:99–104,144–154` 的退格仅截短字符串，已删除字节到最终析构才擦除。短显复用了进程级标准输出缓冲。原 `crates/app/src/main.rs:33–38` 还复制了一次主密码。现于截短前擦除字符，直接移交原输入分配，Keyfile 在填充前固定到堆上，Windows 短显使用可清零的 1024 单元缓冲及 WriteConsoleW。见 `crates/app/src/ui.rs:58–65,104–132,167–180`、`crates/app/src/main.rs:96–124`、`crates/core/src/crypto/mod.rs:33–73`、`crates/platform/src/session/windows.rs:15–64`。回归见 `crates/app/src/ui.rs:203–211`、`crates/app/src/main.rs:250–255`、`crates/core/src/crypto/tests.rs:4–13` 和 `crates/platform/src/session.rs:81–89`。没有证据表明旧缓冲已被外部读取。

### L2 请求解锁材料早于容器头预检

原 `crates/app/src/main.rs:28–38,55–73` 在打开已有对象前先读密码。现在 `crates/app/src/main.rs:60–89,99–124` 先核对头、物理长度和因子模式。`crates/platform/src/storage.rs:275–298` 预检仅取 80 字节，再读时核对原头后完整认证。归档复用原句柄。回归见 `crates/app/src/main.rs:257–296`、`crates/platform/src/storage/tests.rs:151–185`。头一致只用于预检，不能代替认证。

### L3 发布程序包含构建机路径信息

首轮重建的 EXE 有 28 处用户目录前缀和一处 PDB 引用。未输出路径原文。`scripts/build.ps1:8–13` 同时使用 Rust 路径重映射与链接器关闭调试输出选项，原因见 [Rust 路径重映射限制](https://doc.rust-lang.org/rustc/remap-source-paths.html) 和 [MSVC 调试输出选项](https://learn.microsoft.com/en-us/cpp/build/reference/debug-generate-debug-info)。`scripts/release-checks.ps1:14–29`、`scripts/test-release.ps1:12–17` 增加字节串和宽字符回归。最终 EXE 未检出上述路径、PDB 引用和 RSDS 标记。

## 已确认通过

下表中的“通过”仅针对列出的代码条件和实测范围。文件路径相对项目根目录。未完成的外部验证另列。

### 1. v1 格式与认证顺序

| 核查项 | 结论与证据 |
| --- | --- |
| Argon2id 输入及参数 | 已确认通过。`crates/core/src/crypto/header.rs:99–139` 先拒绝非法标识、成本、块长、物理长度及计数器上溢。`crates/core/src/crypto/mod.rs:58–66,91–136` 读取恰好 32 字节 Keyfile 并检查 EOF，未启用时传空切片。使用标准 secret 输入和头前 8 字节关联数据，版本 19，内存 65536 或 262144 KiB，3 趟、4 通道、输出 32 字节。与 `docs/FORMAT.md:14–56` 和 [RFC 9106 §3](https://www.rfc-editor.org/rfc/rfc9106.html#section-3) 的输入区分一致。 |
| AAD 和明文消费 | 已确认通过。`crates/core/src/crypto/mod.rs:165–250,268–285` 认证完整 80 字节头，归档另加 16 字节帧头。先逐字节核对实际帧头与推导值，才使用等值的 96 字节 AAD。完整标签验证失败清零正文，失败的读写器不再接受后续块。`crates/core/src/crypto/transform.rs:7–19` 为恒等变换。`crates/core/src/vault.rs:58–175,176–240` 在认证后约束 UTF-8、计数、排序、时间、历史、种子、剩余长度和 EOF。 |
| 随机值、进位、溢出 | 已确认通过。`crates/core/src/crypto/header.rs:4–37,141–215` 为每次尝试分别请求系统随机盐和起始值，按 24 字节小端逐字节进位。读端检查末块，写端溢出时重新取两项，最多三次。互斥表保留本进程写入尝试的盐和完整区间，同时检查传入的前代。没有跨进程全局账本。`crates/core/src/crypto/tests.rs:15–109,134–213` 覆盖进位、溢出、重复、错误因子、篡改和失败清零。 |
| 联调隔离 | 已确认通过。`crates/core/Cargo.toml:16–21` 与 `crates/core/src/crypto/mod.rs:290–304` 分别限制示例和进位向量。`crates/core/examples/usbvault-interop.rs:107–163` 只由显式联调入口构建。正式目标依赖图未启用 interop，EXE 未检测到适配器动作或符号标记，ZIP 不含测试程序。 |

### 2. 内存清零与 3B 会话

| 路径 | 结论与证据 |
| --- | --- |
| 编辑、搜索与还原 | 已确认通过。`crates/app/src/book.rs:54–126,186–253` 编辑值由可清零字符串持有，标签和参数列表持有借用。`crates/core/src/credentials.rs:27–52,79–94` 生成器按上限预分配，搜索迭代小写字符，仅检索指定字段。`crates/core/src/vault.rs:18–36,176–193,266–278` 历史克隆复制引用，编码先计量再一次性分配。恢复后旧当前值进入五份历史。 |
| TOTP | 已确认通过。`crates/core/src/credentials.rs:46–78,127–151` 从启用清零特性的库解码，应用侧原始种子使用 Secret，动态码直接格式化到预分配的 Text。三种哈希、六位和八位通过公开向量校验。第三方内部临时分配没有逐字节观测。 |
| 解锁、失败、锁定和退出 | 已确认通过应用所有权检查。`crates/core/src/crypto/mod.rs:33–136` 的输入及输出缓冲由清零守卫持有，工作块在 Drop 中逐块清除。`crates/app/src/book.rs:161–182,254–270` 将库快照和解锁因子限制在本次会话。手动锁定、输入取消和错误沿返回路径析构。控制台守卫在退出时清屏并恢复模式。`crates/app/src/ui.rs:23–103` 开始输入前及事件读取后复查 180 秒阈值和终端状态。关于已经扩容释放的副本，参见 [zeroize 的能力边界](https://docs.rs/zeroize/latest/zeroize/)。 |

### 3. Windows 事务、路径与归档

- **已确认通过，协作式独占锁与卷复核。** `crates/platform/src/storage.rs:232–274,376–408,427–467` 固定父目录和 data 身份，系统独占锁覆盖事务与轮转。原库必须匹配库标识、代数、头与标签，且重新认证。锁冲突、陈旧版本、硬链接、截断、只读恢复和不覆盖原库的回归见 `crates/platform/src/storage/tests.rs:46–249`。不宣称能阻止无视锁且拥有同等写权限的其他程序在最终检查与替换间改名。
- **已确认通过，两遍读取与失败清理。** `crates/core/src/archive/stream.rs:123–177,191–268,280–327` 首遍核对记录及全部帧，第二遍复核头、长度、标签和记录并重新认证后交付本块。`crates/platform/src/files.rs:214–289` 沿用同一源句柄并复查身份、长度和修改时间。Windows 读句柄仅共享读。`crates/platform/src/files/output.rs:70–197` 预检空间后独占创建，逐文件同步，反向按身份清理。后续块出错时可能已写入先前认证通过的块。回归见 `crates/core/src/archive/tests.rs:55–143`、`crates/platform/src/files/tests.rs:40–101`，包括保持读取期间拒绝写入和改名。
- **已确认通过，路径与目标隔离。** `crates/core/src/archive/index.rs:13–62,118–171` 固定 Unicode 18，拒绝设备名、非法分量和非 NFC 路径，按父目录做完整大写再 NFC 去重。`crates/platform/src/files/output.rs:12–51` 补充原生大小写与短名预检。`crates/platform/src/fs_guard/windows.rs:41–59,95–217,259–275` 限制本地盘、相对父句柄逐级打开、拒绝重解析点与多硬链接，按句柄删除。`crates/platform/src/files.rs:113–146,312–391` 排除程序目录和已选 Keyfile，复核源条目。非法路径、目录变化与空间边界回归见 `crates/core/src/archive/tests.rs:145–218` 和 `crates/platform/src/files/tests.rs:103–170`。

### 4. 子进程的秘密生命周期

**已确认通过。** `crates/app/src/book.rs:127–178` 只选择条目密码，预览不包含映射值。进入选择前释放解锁因子。Windows 通过固定的可执行文件和独立参数启动，不经 shell 拼接。`crates/platform/src/launch.rs:107–126,163–250` 构造排序、双空字符结尾的独立 Unicode 块，关闭句柄继承，调用成功立即释放清零守卫，出错由作用域析构。见 [CreateProcessW 环境块约定](https://learn.microsoft.com/en-us/windows/win32/api/processthreadsapi/nf-processthreadsapi-createprocessw)。库快照在返回子进程句柄前销毁，`crates/app/src/main.rs:212–220` 在 UI 退出后才等待。子进程及其后代拥有的环境副本不受父进程清零控制。

### 5. 离线扫描

**已确认通过。** `crates/platform/src/scan.rs:23–77,79–139` 每次只读用户指定目录，深度上限 64。单文件内容缓冲上限 16640 字节，与行长无关，目录枚举缓冲另计。输出只含处理过的相对路径、行号、固定类别、遮罩及汇总。`crates/app/src/main.rs:159–185` 区分无命中、命中、未读。`crates/app/tests/cli.rs:3–19` 复核相对路径。另用合成目录联接指向本目录，得到一条环境文件报告和未读退出码 3，未进入循环。

### 6. Windows 剪贴板和终端

- **已确认通过，代码顺序及模拟失败。** `crates/platform/src/session/windows.rs:129–206,214–335` 同一次独占打开期间先写三种排除格式，再写随机标记，最后写 Unicode 文本。任一前置步骤失败都不发布文本。序列号不可用时请求清空并报错。清理在同一次打开中检查序列号、标记和含终止符的内容，用户重新复制同文会保留。占用有限重试，析构失败发出提示。参数与 [Microsoft 剪贴板格式说明](https://learn.microsoft.com/en-us/windows/win32/dataxchg/clipboard-formats) 一致。前置步骤逐项失败和同文重复制测试见 `crates/platform/src/session/windows.rs:306–335` 与 `crates/platform/src/session.rs:68–99`。未读写用户真实剪贴板。
- **已确认通过，终端入口和输出转义。** `crates/app/src/ui.rs:34–54,79–132,143–180` 拒绝非终端输入输出，隐藏字段不打印字符，短显与复制分别使用 10 秒和 15 秒计时。`crates/platform/src/session/windows.rs:81–127` 检查电源事件、输入回显位与输出控制台有效性。短显通过调试转义后送入独立缓冲。列表、预览和扫描路径也使用转义输出。回归覆盖 ANSI、C1 和双向控制符，以及 `crates/app/tests/cli.rs:20–24` 的重定向拒绝。

### 7. 依赖与发布

**已确认通过。** `Cargo.toml:1–15`、`crates/core/Cargo.toml:7–21`、`crates/platform/Cargo.toml:7–22`、`crates/app/Cargo.toml:7–12` 与调用点逐项比对，未发现未使用的直接依赖。libc 仅在 Unix 分支使用，见 `crates/platform/src/fs_guard/unix.rs:49–139`、`crates/platform/src/launch.rs:253–328`。未新增依赖。Windows 生产图中 Argon2、AEAD、TOTP 的清零特性均启用。无第三方安全公告或许可全文复核结论。

`scripts/build.ps1:8–40` 采用静态 CRT，PE 机型为 0x8664。dumpbin 直接导入去重为 kernel32、user32、powrprof、advapi32、ntdll、bcryptprimitives、api-ms-win-core-synch-l1-2-0，共七个系统 DLL 或 API 集。没有动态 CRT 或第三方 DLL 直接依赖。这是当前工具链实测集合，未证明所有构建组合下的理论最少数量或运行时动态加载集合。

## 验证记录

Rust 与 Cargo 1.101.0。主线测试输出置于 `target/audit-msvc`，构建与联调置于 `target/msvc-target` 和独立副本。未检查旧工作缓存。

| 命令 | 真实结果 |
| --- | --- |
| `cargo fmt --all -- --check` | 退出 0 |
| `cargo clippy --locked --offline --workspace --all-targets -- -D warnings` | 退出 0，无警告 |
| `cargo test --locked --offline --workspace -- --test-threads=1` | 退出 0。应用单元 9、CLI 集成 3、核心 17、平台 17，共 46 项，零失败。子进程探针不重复计数 |
| `pwsh -NoProfile -File scripts/interop.ps1` | 退出 0，Both directions passed. 恢复侧指定测试 1 项通过，另 10 项由原联调脚本过滤 |
| `pwsh -NoProfile -File scripts/test-release.ps1` | 退出 0，Release checks passed |
| `pwsh -NoProfile -File scripts/build.ps1` | 退出 0，生成并重新校验下表产物 |

| 产物 | 字节 | SHA-256 |
| --- | ---: | --- |
| `work/USBVault-Windows-x64.zip` | 497717 | `07A645F71FB842FC33CF05172F562E65C1C13589C838770E14E3B231E28D9DF4` |
| `target/msvc-target/x86_64-pc-windows-msvc/release/usbvault.exe` | 980480 | `515BE62F0039A723389900D8E268AC72CB057C553DA2583CE6AAA76688AF1B26` |

ZIP 根目录恰含 `usbvault.exe`、`FORMAT.md`、`USB_GUIDE.md`、`THIRD_PARTY.txt`。重新打开最终包后逐项对照来源，名称、长度与摘要全部匹配。上述摘要对应本次实际交付包，重打包后应重新计算。

**合成控制台实测。** 首轮发布版通过隐藏输入建库、新增、保存、短显和空闲退出。仅更新路径重映射与调试输出选项后，用最终 EXE 再次打开这份合成库。编辑时分别按 Esc、Ctrl-C，均退出并返回 1。短显后按回车返回，随后保持空闲，观察到预警和约 180 秒后的退出，返回 1。计时采样始于回车处理结束后，秒级时钟读数为 10:12:19 至 10:15:18 UTC。输入阶段未观察到合成主密码回显。未把进程退出当作物理内存擦除证明。

## 验证边界

未在真实剪贴板、挂起恢复、专用 U 盘拔插、断电、全新离线系统、其他文件系统或 Unix 宿主上实测。没有进行分页、休眠、转储、注册表、网络或整机留痕监控。测试验证了可控缓冲清零逻辑及正常返回路径，不对编译器临时值、寄存器、系统接管内存、强制终止或物理介质残留作保证。独立冷备和恢复演练仍然必要。
