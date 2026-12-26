# usbvault-proxy

Windows x64 的可选 API 反向代理。每次运行只读解锁一个标准 v1 库，为一个子进程开放指定路由。子进程使用本机地址和本次运行的占位令牌，代理在与指定上游建立通过验证的 TLS 连接后写入真实请求头。离线主程序与 dongle 均不依赖本项目。

## 构建与检查

使用 Rust 1.101.0 MSVC、VS 2022 Build Tools（C++ x64）和 Windows 10/11。在 PowerShell 中进入仓库的 `proxy` 目录执行以下命令。构建脚本从当前目录的 Cargo 配置使用中科大镜像，第一次运行需要下载编译依赖。

```powershell
# 在 proxy 目录执行
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\scripts\build.ps1
```

发布程序在 [target/x86_64-pc-windows-msvc/release/usbvault-proxy.exe](target/x86_64-pc-windows-msvc/release/usbvault-proxy.exe)。脚本使用独立锁文件、静态 CRT、构建路径重映射和符号剥离。它通过 VS 的 dumpbin 检查 PE 直接导入表，拒绝动态 CRT 和白名单外的 DLL，并检查程序中的本机构建路径。网络库与根证书集随程序编译，更新时需重新构建。

在单独的 PowerShell 窗口运行检查可将依赖缓存、编译临时目录及产物都留在本工作区。

```powershell
# 在 proxy 目录执行
$env:CARGO_TARGET_DIR = Join-Path (Get-Location) 'target'
$env:CARGO_HOME = Join-Path $env:CARGO_TARGET_DIR 'cargo-home'
$env:TEMP = Join-Path $env:CARGO_TARGET_DIR 'tmp'
$env:TMP = $env:TEMP
New-Item -ItemType Directory -Force -Path $env:TEMP,$env:CARGO_HOME | Out-Null
cargo fmt --check
cargo clippy -- -D warnings
cargo clippy --all-targets -- -D warnings
cargo test
```

测试使用合成数据和 127.0.0.1。用例涵盖单/双因子、重复引用、目标和路径校验、真实子进程、跨会话拒绝、多路由隔离、TLS 证书信任及地址校验、302、分块回显、异常报文、端口关闭、空闲及总时限、在途取消。独立无窗口控制台检查回显恢复与 Ctrl-C。锁屏使用模拟状态，介质失联通过移除合成文件验证。

## 使用

1. 将发布程序放到 U 盘，复制 [examples/proxy-routes.toml](examples/proxy-routes.toml) 到程序旁，命名为 `proxy-routes.toml`。示例域名保留给演示。使用前核对可信上游、端口、路径权限、注入头及库引用。每次运行只配置当前任务需要的路由。
2. 从交互式 Windows 控制台启动程序。库、钥匙和路由相对路径均以代理 EXE 所在目录为基准，也可显式传入绝对路径。子进程必须使用绝对 EXE 路径。脚本可由解释器执行，解释器后的参数都视为公开信息。
3. 在无回显提示中输入主密码。仅接受控制台输入。请勿把解锁信息写进命令行、路由、环境变量或脚本。双因子库必须提供原始 32 字节钥匙文件。

```powershell
.\usbvault-proxy.exe run --vault .\data\example.vault --routes .\proxy-routes.toml -- 'C:\Tools\client.exe' --mode demo
.\usbvault-proxy.exe run --vault .\data\example.vault --keyfile .\keys\example.keyfile --routes .\proxy-routes.toml -- 'C:\Tools\client.exe' --mode demo
```

### 子进程接口

| 变量 | 含义 |
| --- | --- |
| `UVPX_BASE_URL_DEMO` | 示例路由的基址，格式为 `http://127.0.0.1:<port>/r/demo`。每条路由都有以大写 ID 结尾的独立变量 |
| `UVPX_BASE_URL` | 仅单路由时提供，指向同一个基址 |
| `UVPX_TOKEN` | 本次运行共用，格式为 `uvpx-ephemeral-` 后接 32 个小写十六进制字符 |
| `SystemRoot` | 由 Windows 系统接口提供，供 Winsock 加载系统组件 |

代理清空继承环境。脚本需要的解释器、模块和工作文件请使用明确路径。客户端将获准的路径附加在基址之后，例如 `/v1/models`，并用 HTTP Bearer 认证提交占位令牌。保留基址里的 `/r/demo`，不要让 URL 拼接函数用根路径覆盖它。客户端应直连回环，禁止为此次请求使用外部代理。令牌在本次运行内可多次使用，任何取得它的本机进程都可能在会话有效期内调用全部已配置路由。不要输出、持久化或分享仍在使用的占位令牌。

### 配置约束

- 顶层允许 `idle_seconds`（默认 300，范围 1–3600）、`lifetime_seconds`（默认 3600，范围 1–86400）和 1–64 个 `[[routes]]`。配置用 UTF-8，最多 256 KiB。未知字段、重复 ID 或无效引用将阻止启动。
- `route_id` 使用 1–48 个 ASCII 字母、数字、下划线或连字符。ID 在 URL 内区分大小写，配置中按大写形式去重。
- `scheme` 在发布版固定为 `https`。`host` 填 ASCII DNS 名或 IPv4 地址，`port` 为 1–65535。程序直连该地址，使用 rustls 的 ring 提供程序及内置 WebPKI 根证书验证 TLS 1.2/1.3 和主机身份。仅测试程序和 `cargo build --features loopback-test` 的调试构建允许 HTTP，目标严格限制为 `127.0.0.1`。
- `paths` 按路径段前缀匹配。允许 `/v1` 即允许其下级路径，排除 `/v11`。路径只接受 ASCII 字母数字、斜线和 `-._~`。拒绝百分号编码的路径、空的中间路径段和末尾带点的路径段。查询串独立透传，脚本能控制获准接口的业务参数和正文。
- `header` 指定上游鉴权头，`prefix` 可省略。需要 Bearer 时保留前缀末尾空格。禁止用路由修改 Host、报文长度、代理和连接控制字段。库中当前值需为 1–8192 字节的可见 ASCII，不含空格或控制符。
- `reference` 按 `uvref://分组/标题` 精确匹配当前快照，未分组使用 `uvref:///标题`。分组与标题原样匹配，不解码，不能包含斜线、反斜线、问号、井号或控制字符。只使用当前密码字段，跳过历史、备注和 TOTP。无匹配或多匹配均拒绝启动。

### 转发及撤销

仅接受回环 HTTP/1.1 的 GET、POST、PUT、PATCH、DELETE。Host 必须为实际回环地址和随机端口。每个连接处理一次请求，最多并发 12 个。报头上限 32 KiB，请求正文、解码后的响应正文和脱敏结果各限 4 MiB。上传正文请提供 Content-Length。转发处理限时 30 秒，向客户端写回限时 5 秒。只复制请求的 Content-Type，重建其余必要头部。禁止升级协议、压缩、分块上传和 trailer。所有 3xx 都直接返回 502。

上游分块响应先合并再检查。成功和错误正文中出现当前路由凭据的原始字节、URL 编码形式或常见 JSON 转义形式（`\/`、`\u002d`）都会替换为 `[REDACTED_UPSTREAM_ECHO]`。当路由显式启用 `allow_stream = true` 且上游返回 `200` + `text/event-stream` 时，代理自动切换为实时流式 SSE 透传（`Transfer-Encoding: chunked`、`TCP_NODELAY`、跨分片流式脱敏、取消 64 KiB 单块硬限）；流中异常或超配额时直接断连，不发送终止块 `0\r\n\r\n`。

支持可选路由级三维配额熔断（`max_requests`、`rate_per_min`、`max_tx_bytes`、`max_rx_bytes`、全局 `max_streams` 及 `stream_idle_seconds`），超限返回 `429`。支持客户端请求使用 `Transfer-Encoding: chunked` 与 `pass_headers` 公开头部白名单（如 `Accept`、`anthropic-version`）。U 盘文件与锁屏探测在独立 OS 线程中执行，避免可移动介质强拔卡死事件循环。异常上游响应返回 502，处理超时返回 504。

子进程退出、Ctrl-C、Ctrl-Break、空闲超时或总时限到达时，代理关闭监听并取消在途请求，释放令牌和所选凭据。只有通过校验的请求刷新空闲时间。Windows 活动和解锁状态以及程序、库、路由、可选钥匙路径的可用性约每 250 毫秒检查一次。锁屏、断开会话、状态查询失败或输入文件失联都会触发撤销。撤销时终止仍在运行的直接子进程。已发送到上游的操作无法撤回。

## 安全边界与扩展

v1 由 [usbvault-core](../crates/core) 整库认证和解密。代理提取所需条目后立即释放整库明文。解锁输入、选中条目、会话令牌及代理管理的消息缓冲区使用 Zeroizing，不写明文临时文件或请求日志。操作系统、TLS 库内部缓冲区、交换区和故障转储不受应用层清零保证覆盖。

请保护路由配置的完整性并信任指定的上游。可修改配置的人能更换目标和引用。原文替换无法识别编码、变形或分散在不同响应中的故意泄露。代理没有为本机脚本提供操作系统级沙箱，无法防御同权限内存读取、恶意调试或受控的宿主系统。

未来的 dongle 集成点位于 `src/unlock.rs` 的条目选择边界。可由经用户确认的本机受保护通道交付指定引用的短时结果，并把拔盘和锁定事件接入同一撤销流程。当前实现仅支持标准 v1 文件，不启动 dongle 或向其加入网络依赖。
