# 离线改造手册

**统计检验仅用于发现低阶缺陷，不构成密码学安全评级，严禁替代生产标准 AEAD**

## 先看一次运行

所有命令都在 `cipher-lab` 中执行。如果手上已有发布程序和可信清单，先用 `.\verify.ps1 -CheckManifest` 核对原文件。首次从源码构建时直接运行下面的完整复验。

```powershell
.\verify.ps1
.\verify.ps1 -CheckManifest
.\target\release\cipher-lab.exe --profile
.\target\release\lab-read.exe --profile
.\target\release\cipher-lab.exe analyze
.\target\release\cipher-lab.exe analyze --cipher my_custom
.\target\release\cipher-lab.exe eval --cipher my_custom
.\target\release\cipher-lab.exe rounds --cipher arx
.\target\release\cipher-lab.exe cascade-test
.\target\release\cipher-lab.exe bench
```

四个名称为 `arx`、`feistel`、`spn` 和 `my_custom`。它们选择公开的 16 字节数据表示。所有带密钥的变换由库提供的 XChaCha20-Poly1305 完成。程序只生成合成样本，不读用户文件、剪贴板或真实口令。命令退出码 0 表示成功，1 表示运行或核对失败，2 表示参数错误。

## 公开参数如何进入两个程序

[profile.toml](../profile.toml) 保存八字节版本号、公开编码常量和六个用途标签。[build.rs](../build.rs) 在编译前调用 [校验模块](../build_support/profile.rs)，将结果写到 Cargo 的 `OUT_DIR/profile.rs`。[共享入口](../src/private_params.rs) 只引入生成的常量并显示指纹。两个程序在运行时都不加载配置文件。

| 项目 | 构建条件 |
|---|---|
| 版本 | `LAB` 后接五个 ASCII 数字，必须在 [profile.lock](../profile.lock) 中唯一登记 |
| 数值 | 两个 ARX 字常量为 u32。ARX 旋转 1～31 位，Feistel 旋转 1～63 位。SPN 恰有四项，各为 0～31 位。模板位移 0～15 字节 |
| 标签 | 各自长 1～128 字节，彼此不同，只允许 ASCII 字母、数字、短横线、下划线、点和斜杠 |
| 配置文件 | 缺项、重复项、未知项、类型错误、指纹不匹配都会中止构建。错误消息不回显配置内容 |

`PROFILE_FINGERPRINT` 是 UTF-8 配置文件将 CRLF 换成 LF 后的 SHA-256 小写十六进制值，包含注释、空格和末尾换行。锁文件每行是一个版本号、一个空格和对应指纹。构建不会自动改写锁文件。两个程序的 `--profile` 输出须与同一条记录完全一致。既有 USBLAB02 包继续只保存八字节版本号，头部大小和认证范围不变。

完整复验通过后才发布 [BUILD_MANIFEST.json](../BUILD_MANIFEST.json)。清单记录工具链版本、配置标识、指纹和四个文件的原始字节哈希。只核对清单时，脚本从固定路径读取 `Cargo.lock`、`profile.lock` 和 `target/release` 中的两个程序，另行算出当前配置指纹。此模式不运行 Cargo 和被核对的程序。清单未签名，应另存可信副本。重新生成清单会更新基准，不能用来判定旧文件是否被替换过。

## 公开编码与认证的边界

[模板](../src/ciphers/my_custom.rs) 中的 `BlockCipher` 只定义 128 位分组的正向和逆向操作。`StreamTransform` 统一处理 32 字节独立密钥、24 字节 nonce、上下文和分离标签。模板无需接触这些值。容器层编号为零时只使用外层 AEAD，非零时先做公开编码并用标准内层 AEAD 封装，再由独立的外层 AEAD 保护。

| 模块 | 可观察到的可逆性 |
|---|---|
| `arx.rs` | 回绕加法可用回绕减法撤销，旋转可反向旋转，异或同一值两次恢复原值 |
| `feistel.rs` | 保留一个半块就能重新计算相同的 F，无需反求 F |
| `spn.rs` | 同一位号上的四个比特构成一个小单元。布尔代换保持两个控制位不变，便于写出逆操作 |
| `my_custom.rs` | 字节旋转和组内反转只改变位置，便于在纸上核对恢复顺序 |

### 如何维护回归样本

1. 先保留当前版本的配置、代码、锁文件、清单和配套读取器。登记过的格式有固定含义。改动公开编码或域标签时使用新版本号，人工核对并追加对应指纹，保留旧记录。各构建只读取自己对应的格式。
2. 对照 [格式说明](FORMAT.md) 独立算出固定输入的期望字节，写入 [已知答案表](../src/eval/kat.rs)。表按字节显示顺序排列，列号对应层编号 1～4。只读器用 [独立实现](../reader/decode.rs) 反向核对。当前只登记了 `LAB00001` 的答案，其他版本会明确失败。
3. [旧版密文](../tests/fixtures/lab00001-demo.bin) 来自参数迁移前的程序。它是去掉管道模式字节的完整合成包，只做解密回归。两个读取路径都要恢复相同的预期内容。不要用当前写入器自动刷新旧答案，也不要固定随机源来复刻密文。
4. [属性测试](../src/tests/properties.rs) 使用两组固定种子，生成 256 个公开分组和 64 组变长数据与上下文。每组遍历四套编码。只固定公开样本序列，认证材料和 nonce 单独取自系统随机源。失败用例不落盘，断言不打印样本。

## 怎样读结果

| 输出 | 当前通过条件 | 能说明什么 |
|---|---|---|
| `analyze` | 每套编码 4 个固定分组的正、逆向结果都正确，并通过下列往返和拒绝检查 | 输出每套编码和合计。KAT 计数按输入与编码的组合计算，正逆两次核对算一组 |
| `round trips` | 每种编码 126 个输入逐字节还原，含长度零 | 7 个长度、6 类样本和 3 类密钥的组合在本次运行均可往返 |
| `rejections` | 每种编码 504 次拒绝，失败缓冲区全零 | 正确密文遇到错误密钥位、nonce 位、上下文或标签时均未交付明文 |
| `rounds` | 1、2、4、8 次完整公开编码后，以相同次数逆编码，还原全部 384 块 | 多次复合的正逆顺序匹配。次数不改变标准算法的轮数 |
| `cascade-test` | 两种模式均还原，缺因子和四类改动全部拒绝 | 两条容器路径通过当前样本的认证检查 |
| `bench` | 12 行计时完整，每次解密都核对原文 | 单次调用平均微秒数和每秒 MiB，环境、编译模式和系统负载都会影响结果 |

长度为 0、1、15、16、17、1,024 和 65,536 字节。样本包括全零、全一、系统随机字节、重复的 `DEMO_PREFIX_0000` 等中性标签、结构化键值表和递增序列。测试密钥为全零、全一和随机三类。每次加密都由操作系统提供新 nonce。改变单个位的用例只尝试验证已有标签，绝不拿修改前后的同一密钥与 nonce 再次加密。

吞吐测试先预热一次，再按样本大小测量 32 至 2,048 次，统计公开编码、内层 AEAD 和对应认证解码。生成 nonce、比对结果、Argon2id 和外层容器均不计时。64 B 输入的固定调用开销占比较大，比较数据时应使用同一机器、同一构建模式和相同长度。

## 安全解释的边界

- 公开映射都能由任何人撤销。常量、轮换位置、版本号或域标签保持私有也不构成安全保证。可逆性不能排除弱扩散、线性相关或其他密码学风险。
- 主要编码使用算术、固定位操作或公开索引。没有秘密索引查表也无法据此断言编译后的程序恒定时间，吞吐测试同样无法证明不存在缓存计时泄漏。
- 每次封装使用新的随机盐和外层 nonce。内层 nonce 由标准 HKDF 在独立用途下派生。不得通过固定随机源让样本可重现。标签验证失败时丢弃缓冲区，禁止返回部分数据。
- 本版已补充独立的**带密钥可减轮教学分组密码引擎与定量统计分析模块**（`src/keyed/` 与 `src/analysis/`，见下文），与 `USBLAB02` 生产/实验容器路径物理隔离。
- 公开的演示口令可被任何人使用。该实验没有密码库保存、备份、文件分块、剪贴板或实际凭据管理功能。仅限合成数据。

## 带密钥教学引擎与定量体检（`study` / `degrade` / `timing`）

在保持原有无密钥公开编码与 `USBLAB02` 兼容不变的前提下，`cipher-lab` 新增了 `src/keyed/`（4 套带 256-bit 密钥调度、支持任意轮数的 128-bit 教学结构）与 `src/analysis/`（纯 Rust 定量统计评测台）：

```powershell
.\target\release\cipher-lab.exe study-all
.\target\release\cipher-lab.exe study --cipher arx
.\target\release\cipher-lab.exe study --cipher my_custom --rounds 4
.\target\release\cipher-lab.exe degrade --cipher arx
.\target\release\cipher-lab.exe degrade --cipher spn
.\target\release\cipher-lab.exe timing --cipher arx
```

### 离线修改 `src/keyed/my_custom.rs`

- 仅需编辑 `src/keyed/my_custom.rs` 中的 `mix_fn`、`CUSTOM_RC`、`CUSTOM_ROT` 与 `DEFAULT_ROUNDS`，广义 4×`u32` Feistel 骨架会自动保证整块严格可逆。
- 改完后运行 `.\verify.ps1` 重新离线编译并验证可逆性，再用 `study --cipher my_custom` 与 `degrade --cipher my_custom` 观察统计指标变化。

### 指标解读参考

| 指标 | 含义与理想趋近值 | 常见低阶缺陷信号 |
| :--- | :--- | :--- |
| `pt_sac` / `pt_dev` | 明文单比特翻转后输出各比特翻转概率均值（趋近 `0.500`）及最大偏差 `max \|p - 0.5\|` | 减轮时 `pt_dev` 接近 `0.500`，说明存在未扩散的输出位 |
| `k_sac` / `k_dev` | 密钥单比特翻转后输出翻转概率均值（趋近 `0.500`）及最大偏差 | 若均值显著偏低，通常表明密钥调度扩散不足或轮数过少 |
| `bic_max` | 输出差分位对 Pearson 相关系数最大绝对值（越接近 `0` 越独立） | 接近 `1.0` 说明存在固定位联动或恒零差分 |
| `NIST`（7 项） | Monobit、Block Frequency、Runs、Longest Run、Serial、Cumulative Sums、字节 χ² 均匀性（`p >= 0.01` 视为通过） | 在 `counter-ecb` 样本下，轮数不足会大面积 `p < 0.01` |
| `H(B)` | 字节香农熵（16 KiB 均匀随机流趋近 `7.98～7.99 bits/byte`） | 显著低于 `7.9` 说明字节分布明显偏斜 |
| `\|t\|` | `dudect` 风格 Welch t 检验（固定类 vs 随机类，5% 截尾；参考阈值 `4.5`） | 用户态计时易受 OS 调度与睿频干扰，异常时应多次复测 |

> 再次强调：**统计检验仅用于发现低阶缺陷，不构成密码学安全评级，严禁替代生产标准 AEAD。**
