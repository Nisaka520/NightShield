# USBVault v1 单文件 C99 恢复器

恢复已有的 v1 密码库和加密归档。保留原密文，在可信机器上使用副本。只需 `uv_recover.c`、C 编译器和两个库的开发文件。发布的 Windows x64 EXE 静态链接两库及 CRT，运行时只需 Windows 系统库。无需 Rust、Python、联网或安装主程序。

## 操作

在本地交互控制台中运行。相对输入路径以程序所在目录为起点，也可使用绝对路径。Windows 使用本地盘符。路径按单个分量检查，避免 `.`、`..`、链接、重解析点和设备名。源文件及因子文件须为单链接普通文件。容器按头识别，与扩展名无关。

```powershell
.\uv_recover.exe verify main.vault
.\uv_recover.exe view main.vault --keyfile F:\private\factor.bin
.\uv_recover.exe verify archive.uvenc
.\uv_recover.exe extract archive.uvenc recovered-01
```

Linux 和 macOS 将程序名换成 `./uv_recover`。仅在头标志要求第二因子时提供 `--keyfile`，内容恰好 32 个原始字节。终端关闭回显，主密码为 1 至 1024 个 UTF-8 字节，保留首尾空格和原始 Unicode 表示，禁止 NUL、CR 和 LF。请勿将口令放入命令行、脚本、环境或管道。退出码 0 表示成功，其他退出码均视为失败。

- `verify` 在内存中完整校验。归档执行首遍，不创建任何输出。目标文件系统限制在 `extract` 中检查。
- `view` 对整库进行认证和语法检查后才能查看。用 `n/p` 切换条目，`j/k` 查看更早或更新的版本，版本 0 为当前值。按 `1–6` 分别查看标题、用户名、密码、网址、备注和分组。`7` 查看标签，`8` 查看 TOTP 算法、位数、周期和十六进制原始种子，`9` 查看两个 ID 和 UTC 秒数。`[`、`]` 翻页或切换标签。控制符及反斜线转义显示。单字段约 10 秒后隐藏，空闲约 180 秒退出。`q` 正常退出，Esc 取消。仅显示 TOTP 配置，不生成即时验证码或导出明文库。
- `extract` 的最后一个位置参数只能是一个新的目录名。上述命令直接在 EXE 旁创建 `recovered-01`，里面保留归档根名。请先确认该位置适合存放**最终明文**。拒绝合并或覆盖。校验或创建失败时不得使用残留结果。

## 编译

### Windows 10/11 x64，VS 2022

在本目录用 PowerShell 7.3 或更新版本运行。脚本使用 VS 2022 Build Tools 默认位置，其他安装方式可先打开 x64 Developer PowerShell。编译器临时文件位于本目录 `.build\tmp`，需要 `tar.exe`，缺少缓存并允许下载时还需要 `curl.exe`。

```powershell
pwsh -NoProfile -File .\scripts\build_and_test.ps1 -Offline -BuildOnly
```

离线包已含 `.build\downloads` 下的两个源包。脚本优先使用此处缓存，其次只读复制同级 `recovery\.build\downloads` 中的同名文件。删除 `-Offline` 可在缺包时从下表地址获取。每次解包前均核对 SHA-256。PHC 使用单工作线程和四通道，编译宏隔离内部 BLAKE2b 和重名 Argon2 符号，保留 `argon2id_ctx`。MSVC 以 C11 模式编译这份 C99 源码。

已生成静态库和头文件时，在 VS x64 开发命令行中也可以单行重编译。

```bat
cl.exe /nologo /std:c11 /O2 /MT /utf-8 /DSODIUM_STATIC=1 /I.build\phc-winner-argon2-20190702\include /I.build\libsodium-1.0.23\src\libsodium\include /Fo.build\uv_recover.obj uv_recover.c .build\argon2.lib .build\sodium.lib ntdll.lib advapi32.lib /Fe:uv_recover.exe /link /IMPLIB:.build\uv_recover.lib
```

### Linux GCC 或 Clang

安装 libargon2 和 libsodium 的开发头文件及链接库。将 `cc` 换成 `gcc` 或 `clang` 也可以。省略 `-o uv_recover` 时得到 `a.out`。

```sh
cc -std=c99 -O2 uv_recover.c -largon2 -lsodium -o uv_recover
```

### macOS Clang

若头文件和库已在默认搜索路径中，可直接使用 Linux 的命令。用 Homebrew 安装 `argon2` 和 `libsodium` 的机器也可运行下列命令。

```sh
clang -std=c99 -O2 uv_recover.c -I"$(brew --prefix argon2)/include" -I"$(brew --prefix libsodium)/include" -L"$(brew --prefix argon2)/lib" -L"$(brew --prefix libsodium)/lib" -largon2 -lsodium -o uv_recover
```

POSIX 命令按系统默认方式链接，若为动态链接，运行时仍需要相应的共享库。Linux 需要可读取 `/proc/self/exe`，macOS 使用 `_NSGetExecutablePath`。使用 UTF-8 终端并确保支持 ANSI 备用屏幕。提取时请把程序放在可信的私有目录中，避免系统临时目录。程序拒绝组或其他用户可写的程序目录，并检查新目录的所有者和私有权限。部分共享盘、可移动盘和 WSL 挂载无法保留这些权限，可改用本地私有文件系统上的程序副本，仍从原盘只读打开密文。

## 源码与校验

| 文件 | SHA-256 |
| --- | --- |
| `uv_recover.c` | `1b54d7436c25f9b86f217b238786acf5cb6bb70f0bfcf45df27b4b291a1f9aae` |
| 本次发布的 `uv_recover.exe` | `f302b69180821ab0f81b79f5a67cfb053bcc5989231d0b01a720e5e7f5749215` |
| [PHC 20190702](https://codeload.github.com/P-H-C/phc-winner-argon2/tar.gz/refs/tags/20190702) · `phc.tar.gz` | `daf972a89577f8772602bf2eb38b6a3dd3d922bf5724d45e7f9589b5e830442c` |
| [libsodium 1.0.23](https://download.libsodium.org/libsodium/releases/libsodium-1.0.23.tar.gz) · `sodium.tar.gz` | `7a43b97568d3a6b6dbfe1ccef8f13a7a0a04d8ec06499c0353014d5bfe47adf4` |

随附 `SHA256SUMS` 覆盖发行文件及源包。重编译前在解包根目录执行以下任意一种校验，先将清单与自己另存的可信副本比对。重建 EXE 可能含不同的时间戳。散列用于检查字节一致性，本次没有独立复核上游签名。许可证见 `THIRD_PARTY.txt`。

```powershell
Get-Content .\SHA256SUMS | ForEach-Object { $digest,$name = $_ -split '  ',2; if ((Get-FileHash -LiteralPath $name -Algorithm SHA256).Hash -ne $digest) { throw "Mismatch $name" } }
```

```sh
shasum -a 256 -c SHA256SUMS
```

路径规范化和逐标量完整大写映射固定使用 Unicode 18.0.0。数据已内嵌，无需 ICU、系统区域设置或外部表。仅维护者重新生成数据时才用 `scripts/unicode_tables.rs`。该生成器遍历 Unicode 标量，用 Rust 1.101.0 的 `char::to_uppercase` 和 `unicode-normalization` 0.1.26，断言二者版本。生成结果对应 C 内四张表，Hangul 由 C 按算法处理。生成所用 crate 包的 SHA-256 如下。

- `unicode-normalization-0.1.26.crate` 为 `75cd3fb03d5288b3ba9a1ee103ac7e9cbb59f0b03d64f8ddfcc04dd42758a85d`。
- `tinyvec-1.13.3.crate` 为 `fd3ca314f692efd6c868f8408f53fe444634a845f96c028b97d35f6a1f79f0ee`。

## 互操作回归

在原仓库的 `recovery-c` 目录执行下面的命令，需有同级 `recovery\target\msvc\release\usbvault-recover.exe`。独立离线包未附带参考 EXE，单独构建请使用 `-BuildOnly`。

```powershell
pwsh -NoProfile -File .\scripts\build_and_test.ps1 -Offline
```

`tests/vectors.c` 独立编码测试对象，每次从系统随机源生成盐、nonce、因子、标识和合成种子。进位样本通过重采样获得低字节 255。`tests/checks.c` 直接检查解析后的字段、长度边界、192 位溢出、Unicode、非法名称及第二遍标签不匹配回滚。`tests/console.c` 为每次执行创建隐藏的专用控制台，只输入合成样本。正式程序无测试口令入口。`scripts/test.ps1` 直接调用原 Rust EXE 执行校验与查看。由于 Rust 版固定向程序旁写入，提取用 SHA-256 相同的副本，在 `.build\case-*` 内隔离执行。测试末尾复核输入哈希并清理本轮合成目录。

本机 Windows x64 实测通过 82 项 CLI 检查。覆盖 64/256 MiB 与两种因子模式的四种组合、空库、两次历史及 TOTP、空目录、空文件、满块、多一字节、跨块 UTF-8、篡改、截断、尾随数据、块头错序、保留位、非法设备名、路径穿越、缺父目录、NFC、大小写碰撞、硬链接和联接点。6 个最终文件逐字节比对 C、Rust 与预期内容。验证使用的 Rust 查看界面由按键序列驱动，字段值由 C 单元测试断言。

WSL Ubuntu 22.04 的 GCC 11.4 已用上述源码包头文件和系统共享库编译，通过 `tests/posix_console.c` 驱动的校验、查看和拒绝测试。该挂载把权限报告为 `0777`，已确认提取会拒绝且没有创建结果。未在原生 Linux 私有卷上验证成功写出，未在 macOS 上实测。

## 格式与风险边界

- 先检查原始 80 字节头、白名单、物理大小和 nonce 上界。Argon2id 的口令、盐、原始第二因子和 8 字节魔数分别传入 `pwd/salt/secret/ad`。AEAD 认证整头，归档额外认证每个原始 16 字节块头。无弱参数回退。
- 归档只保留一块 1 MiB 正文，首遍校验全包及 EOF、目录关系、路径及冲突，并保存每块原标签。第二遍从同一源句柄复核身份、长度、头、标签和记录，重新认证后才写入。按父目录句柄逐级独占创建。Windows 使用 `NtCreateFile`，POSIX 使用 `openat/mkdirat`。目标容量检查含分配单元舍入和逐项余量，无法预留空间。极大目录树可能达到系统句柄、空间或文件系统限制。
- 清零可控的口令、因子、派生密钥、库缓冲、正文块及显示缓冲。无法保证系统分页、终端滚屏、屏幕录制、第三方库内部副本、寄存器和强制终止后的状态。只在可信且无并发修改的本地目录中恢复。POSIX 按名称删除前复核对象身份，身份检查与删除并非一个原子操作。
- 直接写最终恢复文件，不生成明文临时归档。受控失败会逆序清理本轮创建的可确认对象。断电、强杀、设备拔出或清理失败可能留下部分明文。请检查本次指定的目录，保留源密文，成功核对后再安全弹出。
