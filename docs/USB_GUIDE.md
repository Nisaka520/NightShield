# USBVault 便携使用指南

面向 Windows 10/11 x64。请先用合成数据走完建库、锁定、重新打开、恢复和归档验证流程。只在可信主机的交互控制台操作。程序使用 EXE 所在目录，切换工作目录不会切换密码库。

## 首次使用

将 usbvault.exe 放到可写的专用目录。将 FORMAT.md、本指南、THIRD_PARTY.txt 和独立恢复器及其说明另存一份。不要把测试适配器、测试库或构建目录带上盘。用 PowerShell 进入程序目录。

~~~powershell
.\usbvault.exe --help
.\usbvault.exe init
.\usbvault.exe open
~~~

主密码只在无回显提示中输入，两次输入须完全一致，首尾空格会保留。默认 Argon2id 为 64 MiB、3 趟、4 通道。新建库或加密归档可在命令前加 --high 选择 256 MiB。已有对象使用其记录的参数。

双因子模式需在建库时选定。空目录中运行 keygen 会在程序旁独占生成随机 32 字节文件并显示文件名，已有 data 时拒绝生成。将其安全移至独立介质并另做离线备份。假设另存为 F:\private\vault.key，首次建库及之后打开使用以下命令。

~~~powershell
.\usbvault.exe --keyfile F:\private\vault.key --high init
.\usbvault.exe --keyfile F:\private\vault.key open
~~~

丢失必需因子将无法解密。请勿向命令行、环境或脚本写入主密码。

## 日常操作

不带命令等同 open。菜单输入单个字母再回车。Esc 退出会话，q 锁定。空闲 165 秒提醒，180 秒退出，未提交编辑会丢弃。失败或取消后重新打开核查。

| 操作 | 用法 |
| --- | --- |
| l、f | 列出编号，或按关键词、分组和标签组合过滤。编号随删除变化 |
| a、e | 新增、编辑。普通字段留空保留，单个减号清除。标签用英文逗号分隔。标题必填 |
| p、g、d | 在编辑的密码提示中选择手输、随机生成或清除。默认 24 个字符，可选 8 词口令 |
| v、c | 短显一个字段最多 10 秒，或手动复制密码。短显使用引号与转义显示 |
| h、r、d | 查看历史列表、恢复指定版本、删除整条记录。最近 5 次修改前快照包含旧密码和种子 |
| t、g | 短显当前动态码、生成并复制新口令。菜单生成不会自动存入库 |

TOTP 输入 Base32 种子，再按提示输入算法编号、位数和周期，例如 2 8 30 表示 SHA256、8 位、30 秒。需与服务端一致，注意系统时钟。

Windows 复制后保持前台 15 秒，回车可提前清理。程序只在序列号、随机标记和内容一致时清空。其他进程可能读取剪贴板，强杀或占用可能阻止清理。请检查系统历史与云同步设置。终端录制、系统分页、休眠、转储和外部程序不受本工具控制。

## 文件与目录

加密源应在程序目录树之外，且不能包含程序目录。使用本地绝对路径。归档写入 encrypted，实际文件名由程序生成。把示例中的 sample.uvenc 换成实际名称。

~~~powershell
.\usbvault.exe encrypt D:\ExampleInput
.\usbvault.exe verify encrypted\sample.uvenc
.\usbvault.exe extract encrypted\sample.uvenc restored01
~~~

verify 适用于归档。extract 首遍认证，第二遍写入 out\restored01 下的最终明文，名称必须全新。中断后检查残留，勿使用不完整结果。文件作业也受会话计时限制，长任务可按空格保持活跃。双因子归档在命令前使用同一 --keyfile 选项。

## 离线扫描与运行子进程

~~~powershell
.\usbvault.exe scan D:\SyntheticExample
.\usbvault.exe run D:\TrustedTools\Example.exe --help
~~~

scan 仅扫描明确指定的本地目录，报告相对路径、行号和类别。退出码 0 表示无命中，2 表示命中，3 表示存在未读项，1 表示失败。路径自身可能敏感。规则存在误报和漏报。

run 使用绝对路径和分离的公开参数。解锁后选分组，逐个输入条目编号与变量名，空编号结束，核对预览并输入 YES。子进程使用单独的精简环境，可能需要显式提供依赖路径。子进程及后代可读取、记录和转发所选值。只启动可信程序，切勿将秘密放入参数。主程序释放解锁状态后等待子进程结束。

## 备份和故障恢复

主库位于 data\main.vault，data\backups 下默认保留 5 份可认证旧代。删除条目不会清除旧备份。看到轮转异常、写入失败或意外拔盘时停止写入，另存现有密文及候选文件。在独立副本上用 usbvault-recover.exe verify 检查，view 查看库，extract 恢复归档。按恢复器 README 提供所需 Keyfile。确认库身份、代数和条目后再决定使用哪个副本。定期做独立冷备并演练，完成所有写入并退出后再安全弹出。

## 重建

从项目根目录运行 pwsh -NoProfile -File scripts/build.ps1。需要 Rust 1.101.0 MSVC、VS 2022 Build Tools、Windows SDK 和已缓存的锁定依赖。脚本使用静态 CRT 并检查 dumpbin 导入表。输出位于 crates\app\target\x86_64-pc-windows-msvc\release\usbvault.exe。独立恢复器由其自己的工作区维护。


联调时用独立 PowerShell 进程执行 pwsh -NoProfile -File scripts/interop.ps1。脚本需要恢复器已经构建好的原生静态库和离线包缓存。每次在 work 中新建隔离副本，运行恢复器原有的 interop_check.ps1 和主线示例适配器。保留副本用于排查。此步骤不运行生产 CLI，也不改动 recovery 工作区。
