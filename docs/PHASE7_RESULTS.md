# Phase 7 · 共享拨号、分流与故障恢复

本轮在 Apple Silicon macOS 上用本机回环服务验证。对照组为原生 arm64 Mihomo v1.19.35，测试使用独立端口和临时配置。没有接管系统流量。以下吞吐仅反映本机测试，不能推算公网速度或电池续航。

## 内核行为

- TCP、UDP、QUIC 出站共享系统解析结果。按主机名与接口编号合并并发请求，最多 1,024 项。系统解析没有记录 TTL，成功缓存 30 秒，失败缓存 1 秒。显式 DNS 上游沿用独立的 TTL 缓存。
- TCP 最多尝试四个地址，IPv4 和 IPv6 交替，间隔 150 毫秒。明确失败后立即启动下一次连接，成功后取消其余尝试。UDP 和 QUIC 只取首个可用候选地址。
- 普通代理的 TCP 建连失败时，按首选节点、同地区和近期拨号表现选择备用节点。对同一目的地主机失败的节点冷却五分钟。指定节点不切换，指定地区只能在区内切换。不会自动改成直连。已建立的流和 UDP 数据报不做重放。
- 非 TUN 监听模式每 10 秒检查系统选择的本地源地址。地址变化时清理解析缓存、DoH 连接池、节点评分和冷却记录，保留 Fake-IP 租约。源地址未变的网络切换可能无法识别。
- 规则、通道、规则源和默认出口可在选择组结构不变时热更新。节点、监听器、DNS 等配置变动仍走重启流程。新表编译失败保留原表，保存失败尝试回滚，回滚失败停止内核。现有 TCP 长连接继续传输。
- TUN 空闲时暂停 5 毫秒 TCP 定时轮询。此次使用模拟设备覆盖 TCP、UDP、DNS、Fake-IP 和 ICMP，未重新切换真实 utun。

## 同地区节点占用

每组先预热一次，交替启动变更前和当前的 Rust 发布构建各五次。只配置节点，不连接远程服务器。统计进程就绪时间和就绪后 50 毫秒的 RSS 中位数。

| 节点数 | 原 RSS MiB | 当前 RSS MiB | 原就绪 ms | 当前就绪 ms |
|---:|---:|---:|---:|---:|
| 100 | 3.52 | 3.39 | 7.97 | 7.58 |
| 1,000 | 12.92 | 4.98 | 13.39 | 7.04 |
| 2,000 | 38.14 | 6.70 | 24.55 | 6.58 |

同一地区共享一份索引，消除了逐节点复制整份列表造成的平方级增长。2,000 节点时 RSS 降低约 82%。

## 最终构建对照

TCP 每项预热后传输三次，每次 12 MiB，核对回显内容，取中位数，单位为 MiB/s。UDP 为回环每秒数据报数。表内各项均无 TCP 失败和 UDP 丢包。Trojan 仅运行 HarborWing 一侧，未纳入比较。

| 协议 | HarborWing TCP | Mihomo TCP | HarborWing UDP | Mihomo UDP |
|---|---:|---:|---:|---:|
| DIRECT | 1,278.2 | 1,069.5 | 14,705 | 11,188 |
| SS AES-256 | 1,141.1 | 713.5 | 10,964 | 9,001 |
| SS 2022 AES-128 | 980.2 | 1,389.4 | 11,115 | 10,209 |
| VMess AES-128 | 1,446.7 | 691.2 | 11,075 | 10,520 |
| VMess WS | 981.3 | 969.6 | 11,017 | 10,370 |
| VLESS | 792.9 | 646.9 | 6,715 | 6,005 |

| 测量项 | HarborWing | Mihomo |
|---|---:|---:|
| 空闲 RSS 均值 MiB | 3.25 | 32.52 |
| DIRECT 建连及 64 字节回显 P95 ms | 0.29 | 1.19 |
| DIRECT 96 路并发 MiB/s | 938.0 | 325.3 |
| Fake-IP QPS | 23,077 | 22,667 |
| Fake-IP P99 ms | 1.01 | 0.97 |

首轮 VMess WS 为 843.6 对 1,052.8 MiB/s，Fake-IP 为 20,055 对 21,868 QPS。两项在重复测试中排名反转，不能认定领先。SS 2022 TCP 在两轮均落后，值得单独分析。macOS 使用 ps 读取 RSS，不报告 Windows 专用的私有内存指标。

## 回归与持续负载

Rust 41 项通过、1 项忽略。Python 104 项通过、9 项跳过。Windows x64 GNU 目标通过 cargo check，尚未在 Windows 上运行。桌面 JavaScript 语法检查、交互实验和移动页测试通过。Mac 应用通过启动自测和签名校验，DMG 校验通过。

专项回归使用本地 HTTP 代理模拟前三个节点握手挂起，第四个在总预算内成功，后续同主机请求直接走第四个节点。另覆盖地区及固定出口限制、保存失败回滚、长连接保持，以及切网前 DNS 响应晚到。

首轮 90 秒 VMess 混合负载共 85 轮。HarborWing 第 73 轮第一笔 UDP 等待超过 2 秒，测试程序结束了该轮 UDP 循环，其余 39 笔未发出。共收到 3,360 次 UDP 回显，Mihomo 收到 3,400 次。此超时的根因尚未确认。

最终构建缩短轮间等待后复测 100 秒，共 109 轮。双方各完成 4,360 次 DNS、2,180 次短连接和 1,744 次大流传输。HarborWing 收到 4,280 次 UDP 回显，有 2 轮首包超时，Mihomo 收到 4,320 次，有 1 轮首包超时。每轮末尾采样时 HarborWing 活跃连接数均为 0。这些短测不能证明全天稳定性。

## UDP 首包专项复测

每次重新建立 SOCKS UDP 关联并发送一份随机 1,024 字节载荷，等待回显 2 秒。每组独立启动客户端和测试端，VMess 的服务端均为 Mihomo。测试记录回显服务是否在截止前看到该份载荷。

| 路径 | 成功 / 测试次数 | 超时前服务未收到 | 服务已收到但客户端超时 |
|---|---:|---:|---:|
| HarborWing DIRECT | 250 / 250 | 0 | 0 |
| Mihomo DIRECT | 250 / 250 | 0 | 0 |
| HarborWing VMess | 248 / 250 | 1 | 1 |
| Mihomo VMess | 247 / 250 | 3 | 0 |

另用同一 VMess 测试端连续建立 1,200 次 HarborWing 关联，出现 34 次首包超时，采样时内核未报告拨号失败或队列丢包。插入本地 TCP 转发器观察到 5 次超时时均有出站字节，但没有返回字节，回显服务也未收到对应载荷。结果尚不足以区分客户端、共用服务端和系统网络栈的影响。后续应换用独立服务端交叉验证。没有自动重发可能造成重复操作的 UDP 载荷。

## 复现

先设置 HARBORWING_CORE 指向本地可执行的 Mihomo，保存修改前的 HarborWing 二进制路径为 PREVIOUS_CORE。下列命令在仓库根目录执行。

```sh
export PYTHONPATH=src:tests
export XDG_CONFIG_HOME="$(mktemp -d)"
cargo build --locked --release --manifest-path native/core/Cargo.toml --target-dir build/rust
cargo test --locked --release --manifest-path native/core/Cargo.toml --target-dir build/rust
.venv/bin/python -m unittest discover -s tests
.venv/bin/python tests/bench_regions.py "$PREVIOUS_CORE"
.venv/bin/python tests/bench_cores.py
.venv/bin/python tests/long_run.py --seconds 100 --pause 0.05
.venv/bin/python tests/bench_udp_sessions.py --sessions 250
```

## 后续专项优化（Windows x64 · SS-2022 / AEAD 吞吐与 VMess UDP 加固）

针对上文留下的两项待排查问题（Shadowsocks / SS-2022 TCP 吞吐与 VMess UDP 首包超时），在 Windows x64 本机回环环境（对照组 Mihomo v1.19.20，均无需管理员权限）完成了根因定位、优化与复测。

### 根因与改动

1. **Shadowsocks AEAD / SS-2022 TCP（`native/core/src/main.rs`、`native/core/src/tunnel.rs`）**：
   - `COPY_BUF_SIZE` 原为 `65536`（64 KiB），比 SS-2022 单片上限 `0xFFFF`（65,535 字节）多 1 字节，导致每 64 KiB 写入都会拆成 `65535 + 1` 字节两帧；SS v1（上限 `0x3FFF = 16383`）也会拆成 `4 × 16383 + 4` 字节五帧。将其调整为 `65532`（`4 × 16383`，且 `<= 65535`），彻底消除 1–4 字节尾帧。
   - `ProxyClientStream` 原先直接包裹无缓冲 `Pipe`，每个分片都要单独触发 `read(18)` 长度头和 `read(len)` 载荷两次系统调用，且 SS v1 写入无法合并。新增 `SsPipe`（80 KiB 懒分配读写缓冲）并在 `SsStream` 上实现读写合并与写前反压刷盘，单次 64 KiB 传输降至 1 次写入并显著减少读系统调用。
2. **VMess UDP 首包与边界处理（`native/core/src/tunnel.rs`）**：
   - `VmessUdp` 原先在建立会话时单独 `write_all(&head)` 且未 `flush()`，随后再单独写出首个数据包，在经过 TLS / WebSocket / gRPC 等缓冲传输时存在拆分与未刷盘风险。改为将请求头暂存在 `VmessUdpTx::pending_head`，与首个 UDP 载荷合并为单次连续写出并立即 `flush()`（同时为 VLESS UDP 补齐请求头 `flush()`）。
   - `VmessUdpRx` 解析响应头与分片后由 `raw.clear()` 改为 `raw.drain(..consumed)`，避免多字节黏连场景下误清尾随数据。
   - 新增独立非 Mihomo 的 `marmo_proto::vmess` 服务端单元测试（`duplex(257)` 极限拆包 + 100 轮连续会话）与 Shadowsocks AEAD / SS-2022 `duplex(257)` 极限分片单元测试，交叉验证客户端行为无异常。

### Windows x64 复测结果

- 单元测试与回归：Rust **43/43 通过**（1 项需 OpenSSL CLI 忽略），Python **127 项通过**（9 项因平台或权限跳过）。
- **单轮标准基准（`tests/bench_cores.py`，12 MiB × 3 取中位数，单位 MiB/s）**：
  - `ss-aes256` TCP：HarborWing Core 由优化前 `132.8` 提升至 **`265.9`**（优化前落后 Mihomo `141.3`，优化后对比 Mihomo `94.4`）。
  - `ss-2022-128` TCP：HarborWing Core **`290.6`**（单次峰值 `338.1`）对比 Mihomo `198.4`。
  - `vmess-aes128` UDP：HarborWing Core 由 `3,584 pps` 提升至 **`4,560 pps`**（Mihomo `2,640 pps`）。
  - 96 路高并发：HarborWing Core **`60.7 MiB/s`**（结束后残留连接 `0`，私有内存 `1.95 MiB`）对比 Mihomo `36.3 MiB/s`（残留 `1`，私有内存 `30.67 MiB`）。
- **10 轮交替配对复测（每轮 12 MiB，交替先手消除桌面波动）**：
  - `ss-aes256` TCP：HarborWing Core 中位数 **`194.9 MiB/s`**（最高 `328.5`，10 轮赢 8 轮）对比 Mihomo **`139.1 MiB/s`**（领先 **+40.1%**）。
  - `ss-2022-128` TCP：HarborWing Core 中位数 **`230.4 MiB/s`**（最高 `347.9`）对比 Mihomo **`226.4 MiB/s`**（已接近本机单线程 Python 回环上限，macOS 端高带宽场景下消除 `65535 + 1` 拆帧与 `read(18)` 系统调用后的最终涨幅仍待在 Apple Silicon 真机复测确认）。
- **1,200 轮 SOCKS5 UDP 会话复测（`tests/bench_udp_sessions.py --sessions 1200`）**：
  - `direct`：HarborWing Core **`1200 / 1200`**，Mihomo **`1200 / 1200`**。
  - `vmess`：HarborWing Core **`1200 / 1200`**，Mihomo **`1200 / 1200`**，零超时。
  - 结合 Phase 7 中 macOS 上 Mihomo 客户端自身也出现 `3/250` 超时且本次独立服务端 100 轮与 Windows 1,200 轮均零超时，先前 macOS 的偶发首包超时更可能与共用 Mihomo 入站或 macOS 端并发回收行为相关，待 macOS 环境复跑确认。
