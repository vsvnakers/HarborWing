# HarborWing Core · 双内核验证

[项目首页](../README.md) · [架构](ARCHITECTURE.md) · [交互实验](index.html) · [第二阶段结果](PHASE2_RESULTS.md) · [第三阶段结果](PHASE3_RESULTS.md) · [第四阶段结果](PHASE4_RESULTS.md)

在桌面或浏览器控制台打开 **设置 → 代理内核**。Mihomo 仍为默认选项。切换会断开已有连接，启动新内核失败时服务尝试恢复原配置。Rust 不会把无法使用的代理出口自动切成直连。

## 一次请求经过哪些模块

1. [管理服务](../src/service.py) 编译规则和节点，调用 [适配器](../src/cores.py) 做能力检查。Rust 子进程通过标准输入输出接收逐行 JSON。节点凭据不会通过网页状态或命令行参数返回。
2. [入口](../native/core/src/protocol.rs) 在本机混合端口接收 HTTP、CONNECT 和 SOCKS5。普通 HTTP 支持明确长度和分块请求体。UDP ASSOCIATE 返回临时端口，客户端保留 TCP 控制连接，每个数据报携带目标地址。
3. [DNS](../native/core/src/dns.rs) 把有效的虚拟地址还原为原域名，再由 [规则引擎](../native/core/src/route.rs) 按原配置优先级选择拒绝、直连或节点。域名、IP、端口和网络类型可能同时命中，优先级由原规则顺序决定。
4. [拨号层](../native/core/src/upstream.rs) 建立到服务器的连接，并按配置协商 TLS（支持 SHA-256 证书指纹固定）、[VLESS Reality / Vision](../native/core/src/reality.rs)、WebSocket、HTTPUpgrade 或 gRPC；[Hysteria2](../native/core/src/hysteria2.rs) 基于 QUIC 连接池与 HTTP/3 认证复用 TCP 流和 UDP 数据报（含 Salamander 混淆）。[协议适配器](../native/core/src/tunnel.rs) 完成 SS/2022、VMess、VLESS 与 Trojan 编解码。VLESS 基础协议自身不加密，远程使用时应配置可信 TLS 或 Reality。HTTPS 目标站的 TLS 仍由应用和网站协商。
5. [UDP 转发器](../native/core/src/datagram.rs) 按目的地址与出口维护有界会话，连接关闭后释放关联任务。SS 使用 UDP 数据报，Hysteria2 使用 QUIC DATAGRAM（支持自动分片重组），VMess 和 VLESS 可通过流传输 UDP。
6. [监控](../native/core/src/main.rs) 汇总活动连接与流量。设置页显示 TCP、UDP、拨号失败、拒绝、UDP 队列丢弃及 DNS 计数。它们只覆盖内核观察到的事件。切换或重启后计数重置。

## AI 分流与静默后的请求恢复

在「代理节点」里打开「AI 综合」或单项服务，选择「AI 优选（避开香港）」。主节点在香港时，也可使用「一键让 AI 流量避开香港」。如果单项服务另有指定出口，先到「访问诊所」输入实际失败的域名，核对命中的策略。规则只影响经本应用转发的新连接，跟随系统模式使用上游的分流配置。

[地区解析](../src/filters.py) 依据节点名称筛选美国、日本、新加坡、台湾、韩国、英国、德国、加拿大、澳大利亚和欧洲节点，排除香港、澳门、信息提示、禁用及地区未知的节点。候选按延迟和历史丢包评分选择。主出口自动切换时，专用规则保持独立。已保存的 `REGION:AI` 规则在候选为空时编译成 `REJECT`，不会回落到主节点。地区提示仅为初步判断，名称与实际出口 IP 所在地可能不同。

### 静默期间发生了什么

| 连接 | 保活行为 | 断开后的处理 |
| --- | --- | --- |
| 兼容内核 TCP | 空闲 15 秒后探测，探测间隔 15 秒 | 由系统和内核判断连接状态 |
| Rust TCP | 本地接入和远端拨号均开启 TCP_NODELAY，空闲 15 秒后探测，间隔 10 秒 | 失败计入节点和目标主机的故障记录 |
| Rust WebSocket | 写方向空闲 25 秒后发送带掩码的 Ping，Pong 不传给应用 | 控制帧与业务帧共用写队列，避免交错 |
| Rust gRPC | HTTP/2 每 20 秒发送 PING，等待应答 5 秒 | 超时或连接结束后移除对应的复用连接 |
| Rust Hysteria2 | QUIC 保活间隔 10 秒 | 会话关闭后清理对应缓存 |

Rust 内核在同一节点连续两次失败且间隔不足 45 秒时，降低该节点的优先级，并移除其 gRPC 和 Hysteria2 复用条目。收到有效响应后清除连续失败记录。单节点锁定保持原出口，AI 规则只在合格候选中重试。旧连接的关闭通知不能清除后来建立的新连接。

### 如何判断请求是否恢复

- **空闲后还能收到完整响应**。说明该连接在本次测试期间可复用。应用没有发送业务数据时，传输层仍可能发送心跳。
- **出现 EOF 或 reset**。先查看「访问诊所」的连接异常记录，区分拨号失败、握手失败和传输中断。已断开的 TCP 连接无法原地恢复，客户端需要丢弃旧连接并新建连接。
- **生成或工具调用进行到一半时中断**。先核对远端任务状态。代理无法确认加密请求是否已被处理，不会自动重放已发送的 AI POST 请求，以免重复执行或计费。

### 0.6.6-beta.1 Windows 回环实测

使用与桌面包一致的两个内核。ChatGPT、Gemini、Antigravity、Claude 和 Copilot 的域名仅用于匹配规则。代理上游、TLS 服务和流式响应均由本地模拟，证书仅在测试客户端内受信任。主节点标为香港，AI 候选标为日本。每次响应包含连接编号、请求序号和 SSE 结束标记。

| 场景 | 观察结果 |
| --- | --- |
| 同一条 TLS 隧道静默 930 秒后再次请求 | 两个内核各 5/5 成功，10 条连接均未重拨，香港模拟节点收到 0 次连接 |
| Hysteria2 流静默 930 秒后再次收发 | 原流回显完整 |
| 上游主动断开后再次使用旧连接 | 10 次均报告重置，测试客户端各新建一次连接后 10/10 成功 |
| Rust gRPC 对端不应答 PING | 前两次请求复用同一连接，约 20 秒发出 PING，约 25 秒关闭旧连接，下一次请求在新连接上成功 |

这组结果只验证本机代理链路。真实网络的空闲超时、账号权限、出口地区及客户端是否自动重试仍须单独验证。

## DNS 和 Fake-IP

DNS 默认关闭。启用后，请在应用中指定本机地址与单独端口（默认 1053），并让应用的数据连接也经过同一个 Rust 内核。工作台不改系统 DNS。系统解析模式向操作系统查询 A / AAAA。高级配置可指定 UDP、TCP 或 TLS 解析器。显式上游失败时仅配置了 system 才允许回退到系统解析器。

Fake-IP 模式为 A 查询分配 198.18.0.0/16 网段的虚拟地址，有效期 30 秒。AAAA、HTTPS 和 SVCB 在虚拟映射路径返回空应答。过滤列表中的名称走实际解析。映射仅存于内存，工作台在进程内重载时传递最近五分钟的映射。地址池满时保护近期使用的地址，必要时返回 SERVFAIL。退出整个应用后映射不持久化，重开后如遇旧地址请刷新客户端缓存。

## 验证范围

| 项目 | 覆盖方式 | 仍需验证 |
| --- | --- | --- |
| SS / SS-2022、VMess、VLESS | 临时 Mihomo 服务端，比较两个客户端的 TCP、UDP 回显与服务端流量 | 实际订阅、跨网丢包和高延迟 |
| VLESS Reality / Vision、Hysteria2 (Salamander / 端口跳跃 / Brutal) | 临时 Mihomo v1.19.20 服务端，验证 Chrome/Firefox/Safari/Randomized 指纹、TCP/UDP、内层 TLS 1.3 直通、多端口动态跳跃、Brutal 拥塞控制与负向安全拦截 | 跨公网高丢包环境长期对照 |
| 进程与 Geo 分流 | Windows 本机 `PROCESS-NAME` 实时匹配、离线 `GEOIP` (`CN`/`PRIVATE`) 与 `GEOSITE` (`cn`/`private`/`geolocation-!cn`/`ads`) | 大规模外部 MMDB/GeoSite 自动更新 |
| Trojan、gRPC、HTTPUpgrade | Rust 客户端、临时 TLS 桥或模拟升级服务器 | 原生 TLS 全链、不同服务端和证书轮换 |
| TUN | smoltcp 双栈 IPv4/IPv6 内存数据包测试（TCP/UDP/DNS/ICMP/ICMPv6）与残留路由清理逻辑 | 真实 Wintun 驱动下的物理切网、休眠与异常恢复 |
| 长稳与性能 | 15 分钟混合负载长稳、交替配对吞吐与进程内存采样 | 跨平台与公网长时间运行对照 |

Windows TUN 需要管理员权限和可信的 wintun.dll，启动时自动清理历史残留分裂路由并在运行期监控默认物理网卡切换。当前阶段仍默认使用 Mihomo，待真实驱动长稳验证后可切为纯 Rust 内核。

## 复现

在仓库根目录用带 MSVC 的 PowerShell，准备 Python 3.12、PyYAML、Rust、Mihomo 和 OpenSSL。回环测试生成临时证书，不写入系统信任库。测试与构建依次执行，避免 Windows 锁定已加载的 DLL。

~~~powershell
python scripts/build_native.py
$env:PYTHONPATH = "$PWD\src"
python -m unittest discover -s tests -v
python tests/vmess_probe.py
python tests/bench_cores.py
python tests/soak_test.py
~~~

[节点导入](../src/nodes.py) 与 [自动切换](../src/health.py) 由两种内核共用。新协议需要同时补齐导入、能力检查、转发、错误处理与回归测试。只有通过真实驱动及网络恢复验证，并且不带 Mihomo 的独立构建能覆盖现有日常配置，才考虑移除兼容内核。
