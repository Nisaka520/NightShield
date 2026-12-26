# USBVault v1 十年参考恢复器

单文件 `uv_recover.py` 按 `docs/FORMAT.md` 读取 v1。脚本自身是 Python 源码，密码学操作依赖已安装的二进制库。离线封存时请同时保留脚本、规范、已核验的 Python 安装介质和匹配的 wheel。仅在可信、断网、无录屏和无终端记录的设备上使用。

## 现场使用

使用本地交互控制台，先校验再查看或解出。相对路径从脚本所在目录解析。绝对路径请用本地盘符。不要在命令、环境、管道或脚本中提供主密码。提示出现后直接键入，保留首尾空格及 Unicode 原始形式。密文和因子文件必须是普通单链接文件。只有头要求第二因子时才加 `--keyfile`，提供原始 32 字节文件。

```powershell
$py = 'C:\Program Files\Python312\python.exe'
& $py -I -B .\uv_recover.py verify .\vectors\empty.vault
& $py -I -B .\uv_recover.py view .\vectors\history.vault
& $py -I -B .\uv_recover.py verify .\vectors\tree.uvenc --keyfile .\vectors\test.key
& $py -I -B .\uv_recover.py extract .\vectors\tree.uvenc F:\drill-01 --keyfile .\vectors\test.key
```

以上路径适用于生成的胶囊。演练口令只见 `vectors/PUBLIC.md`，该文件同时给出 UTF-8 十六进制。随包的 `test.key` 是每次打包时新生成的公开合成因子。不要把演练材料用于个人数据。

- `verify` 检查整个库或归档首遍，退出码 0 且显示 OK 才算成功。失败即停止，保留原件。
- `view` 在完整验证库之后启动。n/p 切换条目，j/k 切换历史，版本 0 是当前值。方括号翻页，1～6 单独查看标题、账户、密码、URL、备注、分组，7 查看标签，8 查看算法、位数、周期和 Base32 种子，9 查看库标识、代数、条目标识和创建、修改秒数。内容按 Python 转义形式显示，每页 120 字符，最多显示 10 秒，按键提前隐藏。菜单闲置约 180 秒退出，q 退出。空库仅返回 OK。不要复制显示内容到日志。
- `extract` 需要已存在的可信父目录和全新目标名。先认证全部块、检查路径、长度和结束位置，保存标签。再次核验文件身份、头和每块标签，重新认证，通过后才写对应数据，逐文件同步。失败按句柄逆序清理。不要合并到已有目录，不要把目标指向临时目录。使用私有、空间充足的加密卷，先设好父目录访问权限，Windows 子项继承父目录权限。
- 不改动源文件，不生成明文库或中间归档。只写明确指定的最终输出。异常断电、拔盘、强杀、文件系统故障可能留下明文残片。失败后检查整个指定目录，隔离残留，不要采信部分结果。

## 格式与边界

按魔数识别。只收 80 字节 v1 头、Argon2id v19 两档 64/256 MiB、3 趟、4 通道。解锁前核对精确物理长度和 192 位小端 nonce 上界。用 cryptography 的 Argon2id 原始派生，独立传递 Keyfile 与魔数关联数据。PyCryptodome 的 XChaCha20-Poly1305 校验完整头或头加原始块头，完整 16 字节分离标签验证成功后才向解析器交付缓冲区。未实现写库、修补或跳过校验的入口。

归档以 1 MiB 流式读取。路径和记录数上限按规范，另计 Python 对象、目录表、每块 16 字节标签和输出句柄开销。Windows 用 [NtCreateFile](https://learn.microsoft.com/en-us/windows/win32/api/winternl/nf-winternl-ntcreatefile) 按父目录句柄相对独占创建，拒绝重解析点，保守限制路径长度、FAT 单文件大小及可疑 8.3 短名冲突。POSIX 使用 dir_fd 和 O_NOFOLLOW，拒绝跨设备下降。仅在用户独占的本地文件系统操作。磁盘估算不能保留空间。卷别名、权限和句柄上限仍可能使创建失败。

本机 Unicode 15.0.0 与规范 18.0.0 有差异。归档操作会提示，按本机 NFC 和完整大写后 NFC 判重，并保守拒绝本机未分配字符。不同版本不保证所有码点等价。遇到差异请保留密文，改用核验过的 Unicode 18.0.0 恢复端复验。不得手工替换归档路径。

脚本在 finally 中显式擦除可控的口令、因子、派生结果和明文块可变缓冲。Python 的不可变字符串、传给库的字节副本、第三方内部副本、屏幕回滚、分页及崩溃转储无法保证擦净。使用可信隔离设备，结束后关闭终端。没有向剪贴板发送内容的功能。

## 在线准备与只读打包

在仓库的 `recovery-py` 中运行 PowerShell 7。依赖清单按本次 Windows x64 CPython 3.12 的 wheel 固定 SHA-256。先核对来源，未来换平台或 ABI 时另建匹配的经验证清单，保留原始组合和安装介质。清单前四项支持恢复，最后两项供互验。以下准备命令只向本目录的 .local 下载，临时目录变量仅在当前进程短暂指定。

```powershell
$py = 'C:\Program Files\Python312\python.exe'
$cache = [IO.Directory]::CreateDirectory((Join-Path $PWD '.local')).FullName
$oldTemp, $oldTmp = $env:TEMP, $env:TMP
try {
    $env:TEMP = $env:TMP = $cache
    & $py -I -B -m pip --isolated --disable-pip-version-check --no-cache-dir download --only-binary=:all: --require-hashes -r .\requirements-win312.txt --dest .\.local\wheels
    if ($LASTEXITCODE) { throw 'wheel download failed' }
} finally {
    $env:TEMP, $env:TMP = $oldTemp, $oldTmp
}
.\pack_time_capsule.ps1 -Destination F:\USBVault-cold-01 -Python $py -WithWheels -Par2Notes
```

打包机需要能导入 cryptography 和 Crypto。目标应在仓库外，父目录已存在，末级目录必须全新。禁止使用网络盘、链接或真实数据目录。脚本仅按白名单读取根许可证、两份指南、两份第三方声明、现有主程序和恢复程序、参考脚本、说明与依赖清单。仅这两个固定的发布程序源路径允许 Cargo 硬链接。发布程序缺失时有警告，封存前核对 bin 内容。向量写手只生成公开样本，不接收用户数据。选择 `-WithWheels` 才会按文件名及哈希加入六个 wheel。选择 `-Par2Notes` 加入冗余操作说明，实际 PAR2 数据需另备。Python 安装程序另行保管。

脚本最后写入 `SHA256SUMS.txt`，覆盖除自身以外的全部交付文件。请通过独立可信渠道另存脚本显示的清单 SHA-256，避免同介质的篡改无法察觉。若打包失败，丢弃本次未完成的副本，改用新目录重做。打开 `uv_recover.print.html`，选择 A4 纵向、100% 比例、关闭浏览器页眉页脚，检查预览共五页、行号连续、每页顶部脚本哈希相同后打印。纸本和数据分开保管。

## 十年后无网盲测恢复演练清单

1. 在干净离线机器上取出胶囊、独立保管的清单摘要、Python 安装介质和空白私有恢复卷。先对胶囊做只读工作副本。保留原介质。命令在胶囊根目录执行。
2. 先核对下方第一条命令的输出与独立摘要，确认一致后再逐项检查。若失败，先用冗余介质修复副本并重验。不要启动未验证的程序。

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath .\SHA256SUMS.txt
foreach ($line in Get-Content -LiteralPath .\SHA256SUMS.txt) {
    if ($line -notmatch '^([a-f0-9]{64})  ([A-Za-z0-9_./-]+)$') { throw 'Invalid manifest' }
    $expected, $name = $Matches[1], $Matches[2]
    if ($name.StartsWith('/') -or $name.Contains('..')) { throw 'Unsafe path' }
    if ((Get-FileHash -LiteralPath $name -Algorithm SHA256 -ErrorAction Stop).Hash -ne $expected) {
        throw "Digest mismatch $name"
    }
}
```

3. 在空白恢复卷准备本地虚拟环境。下例假设已从可信安装介质准备 CPython 3.12 x64。使用全新的工作目录，禁止联网补包。若没有匹配的 Python 运行环境，优先用核验过的 `bin\usbvault-recover.exe` 和格式规范。

```powershell
$base = 'C:\Program Files\Python312\python.exe'
$lab = (New-Item -ItemType Directory -Path F:\drill-tools-01 -ErrorAction Stop).FullName
$oldTemp, $oldTmp = $env:TEMP, $env:TMP
try {
    $env:TEMP = $env:TMP = $lab
    & $base -I -B -m venv (Join-Path $lab 'venv')
    if ($LASTEXITCODE) { throw 'venv failed' }
    $py = Join-Path $lab 'venv\Scripts\python.exe'
    & $py -I -B -m pip --isolated --disable-pip-version-check --no-cache-dir install --no-index --only-binary=:all: --no-compile --require-hashes --find-links .\wheels -r .\requirements-win312.txt
    if ($LASTEXITCODE) { throw 'offline install failed' }
} finally {
    $env:TEMP, $env:TMP = $oldTemp, $oldTmp
}
```

4. 使用上一步的虚拟环境解释器，执行“现场使用”代码块中四条以 & 开头的命令。核对空库、历史、中文路径、空目录和 PUBLIC.md 列出的两份正文摘要。再分别 verify 两个 corrupt 文件与 unsafe 归档，三者必须失败。损坏的双因子归档仍需配套演练因子。任一结果异常即停。
5. 用独立 EXE 再次验证演练样本。该程序相对路径以 EXE 为基准，建议给密文和演练因子传本地绝对路径。通过后才接入真实密文工作副本，另行取用自己的因子，先 verify 再按需 view 或 extract。检查最终文件长度、已知摘要及可读性。不要将真实因子放入胶囊。
6. 记录日期、程序和规范版本、清单摘要、成功或失败以及介质状态，不记录口令或字段。妥善处置演练输出，断开并分存介质，定期重新核验。

## 本机验证记录

2026-12-25，Windows x64，Python 3.12.10，Unicode 15.0.0，PowerShell 7.6.9。解释器已装 cryptography 50.0.1、PyCryptodome 3.17、PyNaCl 1.6.2、cffi 2.1.1、pycparser 3.0。系统目录未找到独立的 libargon2 或 libsodium DLL，测试额外使用本目录 .local 的 argon2-cffi-bindings 26.2.0。新环境可用上面的虚拟环境安装全部六项。交叉测试需 Windows 本地控制台和已有发布程序，打包测试还需 .local/wheels。

```powershell
& $py -I -B -X utf8 .\tests\test_recovery.py
& $py -I -B -X utf8 .\tests\test_capsule.py
```

- 恢复套件 13 组。两个独立后端各生成四个正例。Python 写手用 cryptography 和 PyCryptodome，C 库写手由 Python 调用 [PHC libargon2 原始上下文](https://argon2-cffi.readthedocs.io/en/stable/api.html#argon2.low_level.core) 及 PyNaCl 的 [libsodium](https://doc.libsodium.org/secret-key_cryptography/aead/chacha20-poly1305/xchacha20-poly1305_construction)。两组都送入 Python 读取器和原生 EXE。Python 将库中全部字段重新编码与原载荷逐字节比较，并由 libargon2 和 libsodium 直接打开库核对完整载荷。两端对归档恢复出的文件逐字节比较。另有 15 个共同拒绝样本，以及头白名单、同级冲突、短读、双因子错误、写入中断和第二遍标签变化等本地检查。
- 早期互验所用原生 EXE 的 SHA-256 为 `3f25974f9abe9189fc9a8f50eb5090204cbc5d119760e701f7a53f80c7777791`。测试仅在新建的 case 子目录运行哈希相同的副本，以便其 out 目录也在隔离区。隐藏控制台只输入公开假口令，控制台异常或超时判为测试失败。另用真实 Python 控制台执行正反例。EXE 只读，库仅能通过 verify 确认接受或拒绝。反向密文来自 C 库测试写手。没有运行主程序写端，没有提取 EXE 内部字段。本组向量独立于原生仓库的测试适配器协议。
- 胶囊套件 1 组。检查全量清单、重复目录拒绝、五页源码往返一致、离线安装和禁止系统站点包的独立解释器演练。仅在项目内新建的合成目录模拟外置目标。未对实物拔盘、十年老化、未来 Unicode 数据库、POSIX 主机或物理打印机进行验证。
