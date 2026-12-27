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
