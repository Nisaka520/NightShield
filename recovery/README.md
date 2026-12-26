# usbvault-recover

独立的 Windows 10/11 x64 只读 v1 恢复器。磁盘格式依据上级目录的 docs/FORMAT.md，行为依据 docs/DESIGN.md。该目录有独立工作区和锁文件，可以单独复制。运行时只需发布版 EXE 和 Windows 系统库。请另存一份可信程序、第三方声明、本说明与格式规范，保留原始密文并分开保管 Keyfile。

## 运行

在本地交互控制台中启动。相对路径以 EXE 所在目录为基准，绝对路径使用本地盘符。程序按魔数识别内容，源文件和 Keyfile 必须是普通单链接文件。拒绝 UNC、设备名、路径穿越和重解析点。主密码只能在关闭回显的交互控制台中输入。不要把密码放入命令、脚本、环境或管道。

```powershell
.\usbvault-recover.exe verify data\main.vault
.\usbvault-recover.exe view data\main.vault --keyfile F:\private\vault.key
.\usbvault-recover.exe verify encrypted\sample.uvenc
.\usbvault-recover.exe extract encrypted\sample.uvenc recovered-01
```

- 解锁前检查 80 字节原始头、白名单、长度与 nonce 加法上界。仅在 flags 为 1 时提供 --keyfile，恰好 32 个原始字节。同卷有警告，错误不回退。
- verify 校验整库或完整首遍归档，绝不创建恢复目录。实际目标的容量、卷特性与可创建性在 extract 检查。退出码 0 表示成功，1 表示取消或失败。
- view 仅在全库认证和所有快照验证通过后进入交互查看。n/p 切换条目，j/k 查看更早或更新版本，0 号版本为当前值。1 到 9 按屏幕提示短显单个字段，方括号翻页。控制字符、双向控制符等按转义文本显示，TOTP 仅短显种子和配置。10 秒隐藏，空闲约 180 秒退出，q 退出，Esc 取消。不复制到剪贴板，不导出明文库。
- extract 的最后一个位置参数只能是一个全新目录名。示例输出到程序旁 out\recovered-01\ 下，保留归档内的根名。禁止合并已有目录，禁止临时目录。请确认最终明文所在卷安全并有足够空间。Windows ACL 可用时仅授予所有者及系统访问权。无持久 ACL 的卷会提示风险。
- 先认证全部 1 MiB 帧及 16 字节块头，校验 NFC、逐标量完整大写后 NFC 的键、Windows 大写键、父子关系、顺序、长度和 EOF。第二遍持有同一只读句柄，复核身份、头、原始标签、记录并再次认证。逐级持有目录句柄，使用 NtCreateFile 相对独占创建并禁止跟随重解析点。文件写完立即同步，结束前复核长度与身份。取消和受控失败按逆序通过原句柄清理。清理失败请检查提示中本次指定的目录，勿使用不完整结果。
- 直接写最终明文，拔盘、断电或强杀可能留下部分文件。先验证再恢复，完成后安全弹出。恢复器不能控制分页、系统转储、屏幕录制或外部程序。只在可信电脑上使用。显式擦除可控的密码、原始种子所在的库缓冲、帧、Keyfile、派生密钥、路径和显示缓冲。尽力锁住派生密钥所在内存页，系统及第三方库内部短暂副本、寄存器和强制终止不在此保证内。

## 从源码构建

使用 PowerShell 7、Rust 1.101.0 x86_64-pc-windows-msvc、VS 2022 Build Tools 14.44 和 Windows SDK 10.0.26100.0。脚本从用户的 .cargo\bin 和 VS 默认安装位置初始化环境。自定义安装可在 VS x64 开发工具终端运行。无需临时编译器。用本目录作为当前目录，避免上层工作区的编译配置影响结果。

```powershell
.\scripts\build.ps1 -Test
.\scripts\build.ps1 -Offline -Test
```

首条命令联网获取锁定的 Rust 包及两个原生源码压缩包。后续离线重建需要保留 .build\cargo 和 .build\downloads 中的相应缓存。Windows 需具备 curl.exe 和 tar.exe。脚本校验压缩包、以 /MT 编译 C、归档为两个静态 .lib，并用 +crt-static 构建 Rust 发布版。内部同名 BLAKE2b 和 Argon2 符号通过 PHC 编译宏隔离。PHC 原始 argon2id_ctx 保留独立 secret 和 ad，使用 4 通道 1 线程，默认工作区清零并启用口令与 secret 擦除。libsodium 初始化后用 crypto_aead_xchacha20poly1305_ietf_decrypt_detached 原位认证。没有动态查找第三方 DLL 的逻辑。

| 原生源码 | 压缩包 SHA-256 |
| --- | --- |
| [PHC 20190702](https://codeload.github.com/P-H-C/phc-winner-argon2/tar.gz/refs/tags/20190702) | `daf972a89577f8772602bf2eb38b6a3dd3d922bf5724d45e7f9589b5e830442c` |
| [libsodium 1.0.23](https://download.libsodium.org/libsodium/releases/libsodium-1.0.23.tar.gz) | `7a43b97568d3a6b6dbfe1ccef8f13a7a0a04d8ec06499c0353014d5bfe47adf4` |

校验值锁定本次取得的源包字节，独立签名复核仍需在正式发布前完成。Rust 生产依赖仅有 zeroize、unicode-normalization、windows-sys 及其传递依赖。编译期核对 Rust 和规范化库使用 Unicode 18.0.0。THIRD_PARTY.txt 收录生产依赖声明。产物位于 target\msvc\release\usbvault-recover.exe，脚本用 dumpbin 检查导入表并打印文件 SHA-256。-Test 还执行 rustfmt、Clippy 拒绝警告、串行发布测试和恢复端联调自检。测试运行期间需要约 256 MiB 以上的可用内存和支持 NTFS 联接点及硬链接的本地测试目录。

## 测试与联调

tests/writer/mod.rs 是仅测试使用的独立 RustCrypto 写端，不调用恢复器编码或原生库。每次通过系统随机源重新生成盐、nonce、标识与测试 Keyfile。进位向量以随机重采样取得低字节 255。tests/vectors.rs 用合成材料核对所有快照字段、两档成本、两种因子、空对象、块边界、中文与跨块 UTF-8、故障变异、路径碰撞和回滚。合成密文和测试 Keyfile 只放在测试程序所在目录的独占测试子目录，合成恢复结果写入该测试程序旁的最终 out 子目录。测试结束清理本次样本。测试假口令只编译进测试二进制。

```powershell
.\scripts\interop_check.ps1 -SelfTest
.\scripts\interop_check.ps1 -MainAdapter '..\target\release\examples\usbvault-interop.exe'
```

第一条只验证本端协议。第二条调用受信任的 M1/M2 测试适配器，默认查找上级 target\release\examples\usbvault-interop.exe。缺失即失败，不自动改成本端自检。适配器应独立实现下述测试协议，勿在主程序生产 CLI 中增加免交互密码入口。双方约定使用 tests/writer/mod.rs 中的合成常量与字段，保留测试口令首尾空格和分解形式。适配器只接收动作与独占测试目录两个参数，无密码参数或管道。仅当全部断言满足时返回 0。

1. **emit-v1 DIR** 由主程序测试端在 DIR 生成下表文件。恢复端用正式读取路径逐字段检查历史，逐字节检查解密结果并验证反例拒绝。
2. **check-v1 DIR** 由恢复端测试写器先生成同构样本，主程序适配器只读验证正例的所有字段与正文、检查所有反例拒绝。两步均检查输入字节未变。详细构造见 tests/vectors.rs 的 emit、check_case 和 check_vault。

| 文件 | 样本约定 |
| --- | --- |
| test.key | 独立随机 32 字节测试因子 |
| history.vault | 64 MiB 单因子，代数 7，一个条目及两个历史，按 writer::vault(false) 编码 |
| tree.uvenc | 256 MiB 双因子，nonce 首字节 255，根目录“资料”，a.bin 长 1048577 字节且字节 i 等于 i mod 251，并包含空目录“空” |
| corrupt.vault | 上述库偏移 80 的字节最低位翻转 |
| corrupt.uvenc | 上述包末字节最低位翻转 |
| unsafe.uvenc | 64 MiB 单因子，合法认证，文件根 CON.txt，正文为空 |

## 实现限制

当前只实现 Windows x64。单文件上限按目标卷预检。NTFS 和 FAT 可能生成 8.3 短别名，有潜在歧义的同级短名与长名组合会保守拒绝，真实卷上的附加碰撞由独占创建兜底。首遍上限为 16 MiB 标签、16 MiB 路径原文、96 MiB 比较键载荷和最多 100000 条索引，另计哈希表及系统开销。第二遍为按原身份清理而持有每个新建对象的句柄，极大目录树可能耗尽系统句柄或卷资源。预判空间包含簇舍入及保守的逐项元数据余量，不能预留实际容量。未在实物 U 盘上模拟断电，未验证其他操作系统、所有文件系统、全新离线主机和宿主机全范围留痕。
