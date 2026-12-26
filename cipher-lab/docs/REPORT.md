# cipher-lab 本机实测

**统计检验仅用于发现低阶缺陷，不构成密码学安全评级，严禁替代生产标准 AEAD**

## 2026-12-25 带密钥教学引擎与定量密码分析实测

Windows `x86_64-pc-windows-msvc`，rustc 1.101.0，Cargo 1.101.0，零新增依赖、零 `unsafe`。在保留原有全部功能与 `USBLAB02` 兼容不变的前提下，新增 `src/keyed/`（4 套带 256-bit 密钥调度、支持任意轮数的 128-bit 教学结构）与 `src/analysis/`（SAC / BIC / NIST SP 800-22 核心 7 项 / 减轮退化曲线 / `dudect` Welch t 检验）。

- `.\verify.ps1`：**23/23 测试全部通过**（主程序单元 15 项含 `proptest`、CLI 集成 5 项、配置集成 3 项），Clippy `-D warnings` 零警告，`BUILD_MANIFEST.json` 校验通过。
- 最新程序 SHA-256：`cipher-lab.exe` = `8cd33ce9a0de66f1a160594b2c6fdf17739a79f51efcb6df55a73caa14099443`；`lab-read.exe` 保持不变 = `162c79fc506d7c54edc837d3f4bdc969950332579452e6ff25c0f00f1be9a0e0`。

### `study-all` / `degrade` / `timing` 实际输出

```text
> .\target\release\cipher-lab.exe study-all
统计检验仅用于发现低阶缺陷，不构成密码学安全评级，严禁替代生产标准 AEAD
cipher-lab | study-all | keyed teaching ciphers | samples=512 | synthetic only
cipher      rnd   pt_sac  pt_dev    k_sac   k_dev  bic_max    H(B)   chi2_p    nist
arx          32   0.4998  0.0898   0.5000  0.0859   0.1603  7.9897    0.828     6/7
feistel      16   0.4997  0.0898   0.4999  0.0938   0.1994  7.9884    0.369     7/7
spn          12   0.5001  0.0859   0.4999  0.0957   0.1720  7.9886    0.495     7/7
my_custom    16   0.5002  0.0898   0.5000  0.0879   0.1861  7.9882    0.280     7/7

> .\target\release\cipher-lab.exe study --cipher arx
统计检验仅用于发现低阶缺陷，不构成密码学安全评级，严禁替代生产标准 AEAD
cipher-lab | study | arx | rounds=32/34 | samples=512
  SAC (plaintext)  mean=0.5001 max_dev=0.0898 rms_dev=0.0220
  SAC (key)        mean=0.5000 max_dev=0.0977 rms_dev=0.0222
  BIC (output)     mean|r|=0.0358 max|r|=0.1940
  NIST [counter-ecb] pass=7/7 | mono=0.930 blk=0.086 runs=0.017 lrun=0.048 ser=0.026 cusum=0.930 | H=7.9891 chi2=0.607
  NIST [prefix-ctr ] pass=7/7 | mono=0.588 blk=0.220 runs=0.577 lrun=0.910 ser=0.114 cusum=0.582 | H=7.9883 chi2=0.327

> .\target\release\cipher-lab.exe degrade --cipher arx
统计检验仅用于发现低阶缺陷，不构成密码学安全评级，严禁替代生产标准 AEAD
cipher-lab | degrade | arx | reduced-round curve | samples=256
 rnd   pt_sac  pt_dev   k_sac bic_max  mono_p  chi2_p   H(B)  diffusion
   1   0.0335  0.5000  0.0039  1.0000   0.000   0.000 4.4371  [................]
   2   0.0903  0.5000  0.0214  1.0000   0.000   0.000 5.9065  [................]
   3   0.1626  0.5000  0.0654  1.0000   0.000   0.000 6.5472  [................]
   4   0.2717  0.5000  0.1260  1.0000   0.000   0.000 7.1378  [................]
   6   0.4466  0.5000  0.3061  1.0000   0.005   0.049 7.9872  [................]
   8   0.5002  0.2031  0.4479  0.5574   0.133   0.796 7.9897  [#########.......]
  12   0.5004  0.1250  0.4998  0.2426   0.410   0.973 7.9906  [############....]
  16   0.4996  0.1250  0.4997  0.2668   0.452   0.029 7.9869  [############....]
  24   0.4999  0.1328  0.5000  0.2343   0.600   0.890 7.9899  [############....]
  32   0.5001  0.1211  0.5001  0.2578   0.490   0.612 7.9890  [############....]

> .\target\release\cipher-lab.exe degrade --cipher spn
统计检验仅用于发现低阶缺陷，不构成密码学安全评级，严禁替代生产标准 AEAD
cipher-lab | degrade | spn | reduced-round curve | samples=256
 rnd   pt_sac  pt_dev   k_sac bic_max  mono_p  chi2_p   H(B)  diffusion
   1   0.1665  0.5000  0.3646  1.0000   0.000   0.000 7.4295  [................]
   2   0.3703  0.5000  0.4998  1.0000   0.145   0.000 7.9819  [................]
   3   0.4816  0.1914  0.4997  0.3093   0.145   0.231 7.9880  [##########......]
   4   0.4993  0.1211  0.5003  0.2505   0.877   0.670 7.9892  [############....]
   6   0.5000  0.1172  0.5004  0.2183   0.774   0.456 7.9887  [############....]
   8   0.4998  0.1328  0.5000  0.2451   0.107   0.117 7.9877  [############....]
  10   0.5000  0.1250  0.5002  0.2432   0.855   0.584 7.9891  [############....]
  12   0.5002  0.1250  0.4999  0.2428   0.125   0.487 7.9887  [############....]

> .\target\release\cipher-lab.exe timing --cipher arx
统计检验仅用于发现低阶缺陷，不构成密码学安全评级，严禁替代生产标准 AEAD
cipher-lab | timing | arx | rounds=32 | Welch t-test (fixed vs random, 5% trimmed)
  n_trimmed=900  fixed=79.3 ns/blk  random=79.2 ns/blk  |t|=1.100 (threshold 4.5)  [WITHIN_THRESHOLD]
  note: user-mode timing is affected by OS scheduling and CPU frequency scaling.

> .\target\release\cipher-lab.exe timing --cipher spn
统计检验仅用于发现低阶缺陷，不构成密码学安全评级，严禁替代生产标准 AEAD
cipher-lab | timing | spn | rounds=12 | Welch t-test (fixed vs random, 5% trimmed)
  n_trimmed=900  fixed=210.0 ns/blk  random=210.0 ns/blk  |t|=0.238 (threshold 4.5)  [WITHIN_THRESHOLD]
  note: user-mode timing is affected by OS scheduling and CPU frequency scaling.
```

> 注：单次随机种子在 `α = 0.01` 显著性水平下，7 项检验偶现 `6/7` 属正常一类错误波动（`study --cipher arx` 换用另一固定种子时 `counter-ecb` 与 `prefix-ctr` 均通过 `7/7`）。本机 `n = 512` 下理想均匀翻转的二项标准差约为 `0.022`，因此 16,384 格的最大偏差 `pt_dev ≈ 0.086–0.098` 处于理论随机波动区间。

---

## 2026-12-25 19:14（UTC+8）功能与离线复验

Windows `x86_64-pc-windows-msvc`，PowerShell 7.6.9，rustc 1.101.0，Cargo 1.101.0。本次复验的 **19 项测试全部通过**。四套公开编码共通过 16 组已知答案、504 次流往返和 2,016 次认证拒绝检查。所有数据都是合成样本。

本版 `analyze` 仅汇总功能核对。未实现自定义带密钥分组引擎，未运行 SAC、BIC、减轮扩散曲线、NIST SP 800-22 或 dudect。下表和命令输出没有统计检验、侧信道测量或密码强度结论。

| 运行项 | 本次结果 |
|---|---|
| `.\verify.ps1` | 格式检查、全目标 Clippy 严格检查、冻结依赖测试和 Release 双程序构建通过 |
| 主程序单元测试 | 12 项通过，含独立只读实现和旧包逐字节比对 |
| CLI 集成测试 | 4 项通过，含二进制管道、错误参数、双程序指纹与汇总计数 |
| 配置集成测试 | 3 项通过，含换行归一化、未登记变更、重复记录与无效参数 |
| `proptest` | 包含在 12 项中。256 个分组各核对两条逆向实现，64 组变长数据和上下文各测试四套编码 |
| `cascade-test` | 2 次容器往返、5 次拒绝通过，独立于流计数 |
| `.\verify.ps1 -CheckManifest` | 当前配置、两个锁文件、两个程序与清单相符 |

### Release 实际输出

```text
> .\target\release\cipher-lab.exe analyze
cipher-lab | analyze | synthetic functional checks only
统计检验仅用于发现低阶缺陷，不构成密码学安全评级，严禁替代生产标准 AEAD
LAB00001 7389a133404c2308651f91db63cfe590dd3ce35f31edf556b557c8c9790e76ca
codec       block KAT   round trips   rejections
arx                 4           126          504   PASS
feistel             4           126          504   PASS
spn                 4           126          504   PASS
my_custom           4           126          504   PASS
total              16           504         2016   PASS

> .\target\release\cipher-lab.exe cascade-test --emit-demo | .\target\release\lab-read.exe
USBLAB02 | recovered 16 bytes | PASS

> .\verify.ps1 -CheckManifest
BUILD_MANIFEST.json | profile, locks and both binaries | PASS
```

单独运行 `analyze --cipher my_custom` 只列出该编码，合计为 4、126、504。每组已知答案分别核对固定输入的正向输出和固定输出的逆向结果。每套流检查覆盖 7 种长度、6 类样本和 3 类测试材料。样本包括全零、全一、随机、重复前缀、重复配置和递增序列。每次往返附带 4 次错误输入检查，分别改变认证材料、nonce、上下文和标签，同时核对失败缓冲区已清零。

### 兼容性与可复现范围

迁移前的写入器生成了一份 [128 字节合成密文](../tests/fixtures/lab00001-demo.bin)。当前主程序和只读实现分别打开该包，恢复的 16 字节都与已知内容一致。只读回归不重放加密过程。新封装仍使用系统随机源。

| [构建清单](../BUILD_MANIFEST.json) 中的程序 | SHA-256 |
|---|---|
| `cipher-lab.exe` | `ebf1cdc3d68ed74847b5cca48e21bde613d519c22ee5841770e6431a61bf1609` |
| `lab-read.exe` | `162c79fc506d7c54edc837d3f4bdc969950332579452e6ff25c0f00f1be9a0e0` |

本机缓存最初缺少测试和配置解析依赖。准备时通过 Cargo 补齐公开包，随后 `verify.ps1` 和独立重建都在离线模式运行。使用相同源码目录、缓存和工具链，在空目标目录执行 `cargo build --release --frozen --bins`，两个程序的 SHA-256 均与表中结果一致。未验证跨主机或不同工具链的字节一致性。

另在隔离副本中逐项改错清单记录的两个程序哈希、两个锁文件哈希和配置指纹，并单独改动配置源文件。六次核对均拒绝。清单未签名，只能与可信副本比对，无法单独证明发布者身份。

<details>
<summary>参数迁移前的历史记录，含当时的吞吐测试</summary>

2026 年 12 月 25 日，Windows x86_64 MSVC，Release 构建。下方为同一次复验的命令与标准输出，仅限合成数据。

格式检查、Clippy 严格检查及全部 10 项测试通过。四种编码合计 504 次逐字节往返和 2,016 次错误输入拒绝。表中耗时单位为微秒，吞吐单位为 MiB/s，未计入随机数生成、密码派生或外层封装。

```text
rustc 1.101.0 (4fe83d837 2026-12-22)
cargo 1.101.0 (6b5fa4792 2026-12-16)

> cipher-lab eval --cipher arx
cipher-lab | eval | arx | synthetic only
lengths (B)   0 1 15 16 17 1024 65536
samples       zero ones random prefix config increment
keys          zero ones random | fresh OS nonce per seal
round trips   126 PASS | byte-for-byte
rejections    504 PASS | key bit, nonce bit, context, tag + clear buffer
scope         functional checks only | no security rating

> cipher-lab eval --cipher feistel
cipher-lab | eval | feistel | synthetic only
lengths (B)   0 1 15 16 17 1024 65536
samples       zero ones random prefix config increment
keys          zero ones random | fresh OS nonce per seal
round trips   126 PASS | byte-for-byte
rejections    504 PASS | key bit, nonce bit, context, tag + clear buffer
scope         functional checks only | no security rating

> cipher-lab eval --cipher spn
cipher-lab | eval | spn | synthetic only
lengths (B)   0 1 15 16 17 1024 65536
samples       zero ones random prefix config increment
keys          zero ones random | fresh OS nonce per seal
round trips   126 PASS | byte-for-byte
rejections    504 PASS | key bit, nonce bit, context, tag + clear buffer
scope         functional checks only | no security rating

> cipher-lab eval --cipher my_custom
cipher-lab | eval | my_custom | synthetic only
lengths (B)   0 1 15 16 17 1024 65536
samples       zero ones random prefix config increment
keys          zero ones random | fresh OS nonce per seal
round trips   126 PASS | byte-for-byte
rejections    504 PASS | key bit, nonce bit, context, tag + clear buffer
scope         functional checks only | no security rating

> cipher-lab rounds --cipher arx
arx | complete public codec passes | reversibility only
passes=1 | blocks=384 | decoded blocks=384 | PASS
passes=2 | blocks=384 | decoded blocks=768 | PASS
passes=4 | blocks=384 | decoded blocks=1536 | PASS
passes=8 | blocks=384 | decoded blocks=3072 | PASS

> cipher-lab cascade-test
USBLAB02 | single + nested (feistel) | round trips=2 PASS
missing keyfile, salt, nonce, body, tag | rejections=5 PASS

> cipher-lab bench
stream | release | public codec + XChaCha20-Poly1305 | excludes RNG, KDF, outer container
layer       bytes      n    seal_us      MiB/s    open_us      MiB/s
arx            64   2048      1.664      36.69      1.719      35.51
arx          1024   2048      2.542     384.13      2.564     380.86
arx         65536     32     71.591     873.02     75.656     826.10
feistel        64   2048      1.576      38.74      1.567      38.94
feistel      1024   2048      2.520     387.57      2.551     382.83
feistel     65536     32     69.947     893.54     68.966     906.25
spn            64   2048      1.630      37.45      1.628      37.48
spn          1024   2048      2.608     374.52      2.603     375.21
spn         65536     32     70.984     880.48     70.331     888.65
my_custom      64   2048      1.661      36.74      1.627      37.52
my_custom    1024   2048      3.235     301.91      3.124     312.58
my_custom   65536     32    112.556     555.28    105.325     593.40

> cipher-lab cascade-test --emit-demo | lab-read
USBLAB02 | recovered 16 bytes | PASS
```

每次执行都会生成新的随机输入，吞吐数字也会随负载变化。以上结果仅验证功能和本次运行的计时，不能证明分布均匀或密码学安全性。

</details>
