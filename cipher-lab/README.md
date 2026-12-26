# cipher-lab

独立 Rust 工作区。只用合成样本检查公开可逆编码、标准认证加密和只读互操作。没有 v1 读写入口、真实凭据输入或文件加密功能。

**统计检验仅用于发现低阶缺陷，不构成密码学安全评级，严禁替代生产标准 AEAD**

## 本机离线复验

在实验目录中用 PowerShell 执行以下命令。已有发布包时，先运行 `.\verify.ps1 -CheckManifest` 对照原清单，只核对文件，不启动两个程序。完整复验会重建并刷新清单。

```powershell
.\verify.ps1
.\verify.ps1 -CheckManifest
.\target\release\cipher-lab.exe analyze
.\target\release\cipher-lab.exe --profile
.\target\release\lab-read.exe --profile
.\target\release\cipher-lab.exe eval --cipher my_custom
.\target\release\cipher-lab.exe rounds --cipher arx
.\target\release\cipher-lab.exe cascade-test
.\target\release\cipher-lab.exe bench
```

脚本将构建和临时目录限制在 `target` 中，使用本地 `.offline` 和冻结的 `Cargo.lock`，退出时恢复进程环境。测试会启动子进程并运行多次 64 MiB Argon2id，内存有限时可先把 `RUST_TEST_THREADS` 设为 `1`。迁移时带上本工作区源码、锁文件、密文夹具和完整的 `.offline`，并准备相同的 Rust/MSVC 工具链。缓存已补齐构建期 TOML 解析和测试期 proptest 依赖。仅复制源码不会带上缓存。

| 文件 | 用途 |
|---|---|
| [改造手册](docs/CUSTOM_CIPHER_HANDBOOK.md) | 公开编码、认证边界、离线修改与结果解释 |
| [实验格式](docs/FORMAT.md) | USBLAB02 字节布局、派生、拒绝条件与只读恢复 |
| [实测记录](docs/REPORT.md) | 本机 Release 版 CLI 输出 |
| [公开参数](profile.toml) · [指纹记录](profile.lock) | 格式标识、编码参数与域标签 |
| [构建清单](BUILD_MANIFEST.json) | 两个发布程序和两个锁文件的 SHA-256 |
| [编码练习](src/ciphers/my_custom.rs) | 正向与逆向字节排列 |
| [只读入口](reader/main.rs) | 合成包的二进制管道读取器 |

`analyze` 汇总四套公开编码的已知答案、流往返和认证拒绝。可用 `analyze --cipher my_custom` 单独核对一套。`eval` 列出单套的样本组成。`rounds` 重复完整的公开编码，检查逆操作能否还原。其他教学模块也仅限合成数据，不能据此推断生产算法的安全性。
