# Stage 4 · VLESS Reality / Vision 与 Hysteria2 实测结果

[项目首页](../README.md) · [内核说明](CORE.md) · [第三阶段结果](PHASE3_RESULTS.md)

本阶段在自研 Rust 代理内核 **HarborWing Core** 中补齐了现代订阅最常用的两类高性能抗干扰协议：**VLESS Reality（含 `xtls-rprx-vision` 零双重加密直通）** 与 **Hysteria2（QUIC 多路复用 + HTTP/3 233 认证 + Salamander 混淆 + QUIC Datagram UDP 分片重组 + SHA-256 证书指纹固定）**，并与本机 **Mihomo Meta v1.19.20** 真实服务端完成端到端互操作与交替配对性能对比。

## 1. 新增能力与安全策略

| 模块 | 实现要点 | 安全边界 |
| --- | --- | --- |
| **VLESS Reality** ([reality.rs](../native/core/src/reality.rs)) | 纯 Rust TLS 1.3 客户端（`x25519-dalek` + `ring`），支持 `AES-128-GCM-SHA256`、`AES-256-GCM-SHA384`、`ChaCha20-Poly1305-SHA256`；使用 32 字节 HKDF-SHA256 `AuthKey` 与 AES-256-GCM 封装 `ClientHello.session_id`；解析临时 X.509 Ed25519 证书并用常量时间 `HMAC-SHA512(AuthKey, pubkey)` + `CertificateVerify` + `Finished` 验证 | 当 `public-key` 或 `short-id` 不匹配导致服务端回落到伪装站时，客户端因证书 HMAC 校验不通过立即失败退出（fail-closed），绝不静默连接伪装站 |
| **XTLS-Vision** ([reality.rs](../native/core/src/reality.rs)) | 编码 VLESS Protobuf `Addons { Flow: "xtls-rprx-vision" }`；对首包及内层 TLS 握手包进行随机填充与去填充；检测到内层 TLS 1.3 握手后支持双向 `COMMAND_PADDING_DIRECT` 直通，绕过外层 Reality TLS 记录加解密，消除双重 TLS 开销 | 仅允许在 `vless + reality-opts + network: tcp` 组合下启用；非匹配组合在启动校验阶段明确拒绝 |
| **Hysteria2** ([hysteria2.rs](../native/core/src/hysteria2.rs)) | 基于纯 Rust `quinn` (QUIC) + `h3` / `h3-quinn` (HTTP/3) 实现单连接多路复用连接池；`POST https://hysteria/auth` 验证状态码 `233`；TCP 流 `0x401` 延迟解析服务端 `TCPResponse` 兼容延迟响应与标准半关闭；UDP 经 QUIC `DATAGRAM` 帧传输，支持大包自动分片与有界重组；支持 `salamander`（预哈希 BLAKE2b-256 + 栈缓冲零堆分配 + SplitMix64 salt + 批量收包）与 2 MiB UDP 套接字缓冲 | 拒绝 `skip-cert-verify: true`；自签 Hysteria2 服务端通过标准 SHA-256 `fingerprint` / `pinSHA256` 常量时间证书指纹固定 + TLS 签名校验安全连接；密码、混淆口令或指纹错误均 fail-closed |

## 2. 本机互操作测试矩阵（对真实 Mihomo v1.19.20 服务端）

全部在 `127.0.0.1` 回环环境运行，使用每次运行临时生成的 EC 证书与 `mihomo generate reality-keypair` 密钥对，不写入系统信任库，不触碰外部网络：

- **VLESS Reality（普通模式）**：128 KiB TCP 回显 + SOCKS5 UDP 回显全部通过。
- **VLESS Reality + `xtls-rprx-vision`**：8 路并发 64 KiB 明文 TCP 回显通过；内层 TLS 1.3 隧道（100 B / 16 KiB / 64 KiB）双向成功触发 Mihomo 服务端 `XTLS Vision direct read/write start` 零双重加密直通并通过 15 轮连续验证。
- **VLESS Reality 负向安全测试**：错误 `public-key` 与错误 `short-id` 均触发回落拦截并返回 `502 Bad Gateway`。
- **Hysteria2（明文 QUIC & Salamander 混淆）**：8 路并发 128 KiB TCP 流复用同一 QUIC 会话通过；UDP 小包及 2,400 B 超 MTU 分片重组包回显全部通过。
- **Hysteria2 负向安全测试**：错误认证密码、错误 SHA-256 证书指纹、错误 Salamander 混淆口令均拒绝建连并返回 `502 Bad Gateway`。
- **URI 解析与校验**：支持 `vless://...security=reality&pbk=...&sid=...&flow=xtls-rprx-vision` 与 `hy2://...obfs=salamander&obfs-password=...&pinSHA256=...&alpn=h3`；明确拒绝非法公钥、奇数长 `short-id`、`ws`+Vision、未知混淆、端口跳跃（`ports`）与 `skip-cert-verify`。

## 3. 抗干扰交替配对性能对比（Windows x64 回环）

使用 [`tests/compare_phase4.py`](../tests/compare_phase4.py) 进行每场景 **7 轮 A/B 交替轮换**（每轮先 Rust 后 Mihomo 与先 Mihomo 后 Rust 交替，单次 8 MiB 双向回显，取配对比值中位数以抵消桌面后台波动）：

| 测试场景 | HarborWing Core (Rust) 中位数 | Mihomo v1.19.20 中位数 | 配对比值中位数 (Rust/Mihomo) | Rust 私有内存 (Private) | Mihomo 私有内存 (Private) |
| --- | --- | --- | --- | --- | --- |
| **VLESS Reality + Vision TCP (8 MiB)** | **80.68 MiB/s** | 75.94 MiB/s | **1.186× (+18.6%)** | **1.58 MiB** | 22.22 MiB |
| **VLESS Reality + Vision 内层 TLS 1.3 直通 (8 MiB)** | **71.17 MiB/s** | 73.86 MiB/s | **0.933×** | **1.44 MiB** | 23.09 MiB |
| **Hysteria2 明文 QUIC TCP (8 MiB)** | **38.62 MiB/s** | 44.39 MiB/s | **0.901×** | **2.68 MiB** | 24.69 MiB |
| **Hysteria2 + Salamander TCP (8 MiB)** | **29.98 MiB/s** | 34.52 MiB/s | **0.882×** | **2.79 MiB** | 25.16 MiB |
| **Hysteria2 + Salamander UDP (100 包 × 512 B)** | **0.821 ms** (0 丢包) | 0.863 ms (0 丢包) | 延迟略低、零丢包 | — | — |
| **内核发布体积** | **4.08 MiB** | 33.02 MiB | **缩小 8.1×** | — | — |

> 注：以上为本机回环对比，内层 TLS 1.3 测试吞吐受限于 Python 测试端 `asyncio` SSL 线程。对比过程中还发现 Mihomo v1.19.20 的 Hysteria2 出站客户端在客户端主动 TCP 半关闭（`write_eof`）时会提前中止未读完的下行数据（8 MiB 回显丢失尾段 ~137 KiB），而 HarborWing Core 的 `Hy2Stream` 严格分离 QUIC `SendStream` FIN 与 `RecvStream` 读取，完整支持 TCP 半关闭。

## 4. 复现命令

```powershell
python scripts/build_native.py
$env:PYTHONPATH = "$PWD\src"
python -m unittest tests/test_phase4.py -v
python tests/compare_phase4.py
```

---

## 5. P0 专项强化（为彻底替代 Mihomo 扫清障碍）

在 Stage 4 基础上进一步补齐了面向日常替代 Mihomo 的 4 项 P0 能力：

1. **进程分流 + 离线 GeoIP / GeoSite 规则引擎**（[`process.rs`](../native/core/src/process.rs)、[`geo.rs`](../native/core/src/geo.rs)、[`route.rs`](../native/core/src/route.rs)、[`filters.py`](../src/filters.py)）
   - 原生 Windows `GetExtendedTcpTable` / `GetExtendedUdpTable` + `QueryFullProcessImageNameW`（带 5 秒 PID 缓存，未配置进程规则时零开销）实时匹配 `PROCESS-NAME` 并在活动连接监控中直接上报 `metadata.process`。
   - 内置零外部依赖的 `GEOIP`（`PRIVATE`、`CN`，支持 `HARBORWING_GEOIP_CN` 扩展自定义 CIDR 表，二分查找）与 `GEOSITE`（`private`、`cn`、`geolocation-!cn`、`ads`），并在规则文本中支持 `proc:`、`geoip:`、`geosite:` 语法。
2. **VLESS Reality 浏览器 uTLS 指纹模板**（[`reality.rs`](../native/core/src/reality.rs)）
   - 完整支持 `client-fingerprint`: `chrome`（默认）、`firefox`、`safari`、`edge`、`randomized`（含 RFC 8701 GREASE、浏览器真实密码套件/扩展排序、ALPS、压缩证书扩展、`randomized` 扩展乱序与 >= 512 B TLS Padding），全部 5 种指纹均通过真实 Mihomo v1.19.20 Reality + Vision 端到端回显测试。
3. **Hysteria2 端口跳跃（`ports` / `hop-interval`）与 Brutal 拥塞控制（`up` / `down`）**（[`hysteria2.rs`](../native/core/src/hysteria2.rs)）
   - 统一 `Hy2UdpSocket` 同时承载 Salamander 混淆与多端口范围动态跳跃（按 `hop-interval` 定时切换目的端口并在收包时映射回规范地址，QUIC 会话不断连、零重握手）。
   - 实现 `Hy2BrutalController`（未配 `up` 时回退 Quinn Cubic；配置 `up` 后按 `min(up, Hysteria-CC-RX)` 与 5 秒滑动窗口丢包率动态补偿发送窗口）。
   - 已通过真实 3 端口 UDP 转发器 + Mihomo Salamander 服务端的中途动态跳端口端到端测试。
4. **Windows TUN 双栈 IPv6 与路由自愈加固**（[`tun.rs`](../native/core/src/tun.rs)）
   - `smoltcp` 启用 `proto-ipv6`，支持 IPv4 + IPv6 TCP/UDP/DNS 劫持与 ICMP/ICMPv6 回显，并接入 `PROCESS-NAME` 分流。
   - Windows 启动 TUN 前自动扫描清理历史异常退出残留的分裂路由（`0.0.0.0/1`、`128.0.0.0/1`、`::/1`、`8000::/1`），并在运行期每 2 秒监控默认物理网卡切换自动更新 `outbound_if`。
