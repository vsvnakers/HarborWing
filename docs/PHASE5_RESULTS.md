# 第五阶段 · Rust 单内核验证

2026-12-27，Windows x64，开发分支。Mihomo Meta v1.19.20 作为配对客户端与本机回环服务端。无真实订阅、无系统代理变更、无发布。以下为应用程序观测，不能直接推断公网速率。

## VMess 持续吞吐

保留 4 KiB 首帧和后续 15,000 字节帧的边界。写入批次上限从 30,000 字节改为 64 KiB，写入前预留足够空间。读取时合并缓冲区内已到达的完整帧，避免每帧都唤醒下游写入。缺少下一帧时立即交付已有数据。推迟移动剩余密文，待缓冲区空间不足时再移动。读缓冲初始容量从 32 增至 64 KiB，增加了每连接的内存预算，仍需高并发压测。

每轮 6 字节预热回显，随后传输 192 块 × 65,536 字节，即 12 MiB。每块比对返回内容。按单向有效字节除以往返完成时间计算 MiB/s。每轮轮换三种客户端的起始顺序。21 轮三方均完成。旧版为开始本轮前保留的 Rust 可执行文件。

| 指标 | 新 Rust | 旧 Rust | Mihomo |
| --- | ---: | ---: | ---: |
| VMess 中位数，MiB/s | 79.20 | 67.82 | 65.86 |
| 单轮最小值至最大值，MiB/s | 25.46–106.01 | 45.53–97.09 | 24.58–84.84 |
| Fake-IP 中位数，QPS | 17,339 | 17,003 | 14,363 |

Rust 与 Mihomo 各自中位数之比为 1.203。逐轮计算 Rust/Mihomo 再取中位数为 1.287，Rust 赢得 14/21 轮。相对旧版逐轮比值中位数为 1.231，同样赢得 14 轮。第一批试验另跑 15 轮，三者中位数分别为 87.22、68.69、70.90 MiB/s。样本波动较大，结论仅限这两批同机回环测试。Fake-IP 使用 64 个域名循环 2,048 次，窗口 16，不反映实际 DoH 上游延迟。

### 长测后的独立复核

结束长测、编译和其他回归任务后，用打包暂存的同一内核运行 24 轮双客户端交替测试，双方都完成了所有轮次。VMess 中位数 Rust 87.59、Mihomo 71.58 MiB/s，以各自中位数计算领先约 22.4%，逐轮比值中位数 1.2601，赢 22/24 轮。Fake-IP 中位数分别为 19,889.5、16,367.5 QPS，逐轮比值中位数 1.2227。测试为本机回环，不能代表所有机器或服务端。

## 15 分钟混合稳定性测试

实际 904.69 秒，每个客户端 128 轮。两个进程持续运行，交替先后，每轮并发发起 16 条 256 KiB VMess 回显，另有短连接、Fake-IP 与 UDP。每轮结束 250 ms 后采样，成对轮次间暂停 2 秒。期间同时进行了回归测试、编译和其他回环测试，适合观察后台负载下的稳定性。持续吞吐的对比单独计时。

| 结果 | Rust | Mihomo v1.19.20 |
| --- | ---: | ---: |
| 大流完整 | 2,048 / 2,048 | 923 / 2,048 |
| 短连接 | 2,560 / 2,560 | 2,560 / 2,560 |
| Fake-IP | 5,120 / 5,120 | 5,120 / 5,120 |
| UDP | 5,120 / 5,120 | 5,120 / 5,120 |
| 采样仍有活动连接的轮次 | 0 / 128 | 128 / 128 |
| 私有内存首值、峰值、末值，MiB | 2.27、9.92、3.40 | 27.21、38.48、37.83 |
| 整轮耗时中位数、P95，ms | 469、750 | 4,078、4,125 |

Mihomo 客户端 1,125 次超时，目标均收到 251,240 字节，少 10,904 字节。1,120 次首个差异在偏移 4,096，另 5 次在 4,097。回传与目标实收相同。双方使用同一个 Mihomo 入站，独立接收端测试两端都通过，详见 [第三阶段记录](PHASE3_RESULTS.md)。整轮耗时含失败等待，不能计算为速度倍数。连接快照与内存峰值也不能证明存在或不存在泄漏。

## 第四阶段复核

`fa3f933` 在当前分支历史中。现有代码还包含后续加入的 Hysteria2 端口跳跃等功能。重新执行协议测试，真实回环验证了 Vision 内层 TLS 连接、Reality 和 Hysteria2 的正负例。没有用调试日志或指令级计数确认每次都进入直通路径。仅由可用性测试不能推出协议实现全面等价。

改进旧脚本，在开始计时前生成随机数据，接收后逐字节比较，另外测量客户端半关闭。每项轮换 7 轮，8 MiB，测试期间有混合负载并行运行。以下绝对值与早期报告的系统负载及校验开销不同。

| 场景 | Rust MiB/s | Mihomo MiB/s | 配对比值中位数 |
| --- | ---: | ---: | ---: |
| Reality + Vision | 55.37 | 39.86 | 1.101 |
| Reality + Vision，内层 TLS 1.3 | 47.39 | 46.63 | 1.027 |
| Hysteria2 无混淆 | 16.84 | 23.96 | 0.818 |
| Hysteria2 + Salamander | 20.96 | 16.51 | 1.047 |

Hysteria2 基于 QUIC，未启用混淆时仍有 TLS 加密。Salamander UDP 两端各 100 包均无丢失，中位往返时间为 0.801 / 0.868 ms。额外 3 次 Hysteria2 无混淆半关闭各发送 8,388,608 字节。Rust 全部收齐，Mihomo 分别少收 66,004、60,290、108,636 字节，均为提前 EOF。仅描述当前链路的表现，不能单凭这项观测定位到特定库。独立 VMess 回显对端另测 10 次均完整。

## 新功能与边界

- **DoH** 在设置中选择真实解析，输入 HTTPS 地址和路径。HTTP/2 POST 发送 DNS 消息，使用内置公开根校验证书，拒绝重定向、非 DNS 响应和超过 4096 字节的响应。界面不接受用户名、密码、查询参数或片段。选定单个显式上游后失败返回 SERVFAIL。解析器自身域名启动时依赖系统解析。Fake-IP 合成记录不访问 DoH。当前按查询建连，尚未复用 HTTP/2 连接。测试覆盖内存临时信任根下的本地 TLS + HTTP/2 消息往返和正式内核 TLS 失败分支，未访问公网服务。
- **规则集** 在规则页选出口，选择文件或粘贴 YAML payload、纯域名、CIDR、经典规则。普通域名精确匹配，`+.example.org` 表示域名及子域。支持 DOMAIN、DOMAIN-SUFFIX、DOMAIN-KEYWORD、IP-CIDR、IP-CIDR6、PROCESS-NAME、NETWORK、DST-PORT 与内置 GEO 标签。上限 256 KiB、4,096 条，整批检查后追加草稿，保存后生效。暂不执行外部脚本、远程自动更新或二进制规则库。
- **订阅** 支持 YAML 裸列表、IPv6、hy2、socks、https、shadowsocks 等别名，增加 method、auth、证书指纹和 ALPN 字段兼容。重复、未知协议、格式或选项不兼容分开汇总。不接受跳过验证的常用开关。配置预检只覆盖成功解析的节点，不能证明全部订阅兼容。
- **进程规则** 可用 `BLOCK proc:My App.exe`，支持带空格的可执行文件名和单条件预览。Windows 进程表访问被拒时先拦截变更，避免已运行的代理被停掉。单一连接无法识别属主时仍可能落入下一条规则，不应作为安全隔离边界。
- **Windows TUN** 仅清理本次创建的路由，IPv6 地址或分流路由创建失败时回滚，TCP、UDP、Hysteria2 与显式 DNS 上游使用出站接口。`HARBORWING_WINTUN` 可指定可信的绝对 DLL 路径，预览包不附带驱动。新代码仍需验收双栈使用不同物理接口及实际切网的情况。

## 验收范围

- 原生组件测试通过 36 项内核测试和 1 项排序测试。前者包含按需运行的本地临时证书测试，进程表受限时覆盖权限异常分支。
- Python 85 项，83 项通过。两项需要 Windows 进程表的实机验证因系统拒绝访问跳过。Node 交互演示、移动端测试和 WebView 自检通过，当前会话托盘注册返回 false。
- 单内核桌面和网页 EXE 均通过自检及隐私扫描。正常重编译打包时排序 DLL 被长测锁定，本地预览直接复用已测试二进制，未覆盖原双内核包。已核对载荷中内核的 SHA-256 与长测相同。
- 以上测试不能覆盖所有订阅、跨平台系统接管、长时间休眠、真实驱动和完整 Geo 数据库。当前仍保留双内核方案。

## 复测方法

在仓库根目录使用 PowerShell，准备原生编译环境与本地互通对端。保留优化前的文件再使用 `--baseline`，没有旧文件时可省略该参数。

```powershell
$env:PYTHONPATH="$PWD\src;$PWD\tests"
python scripts/build_native.py
cargo test --manifest-path native/core/Cargo.toml --locked --release --target-dir build/rust -- --include-ignored
python -m unittest discover -s tests -v
python tests/compare_phase3.py --rounds 21 --baseline build/before5.exe > build/phase5-final.jsonl
python tests/summarize_pairs.py build/phase5-final.jsonl
python tests/compare_phase4.py --half-close
python tests/long_run.py --seconds 900 --pause 2 > build/soak5.jsonl
python tests/summarize_long_run.py build/soak5.jsonl
python tests/compare_phase3.py --rounds 24 > build/phase5-pair.jsonl
python tests/summarize_pairs.py build/phase5-pair.jsonl
python tests/check_tun_windows.py
```

包含可选 TLS 测试的 Rust 命令需要 OpenSSL 命令行工具，可通过 `OPENSSL` 指定路径。Windows 检查默认只报告能力。在隔离的管理员虚拟机准备可信 Wintun 且确认 `172.19.0.0/30` 和 `fdfe:dcba:9876::/126` 空闲后，额外的 `--isolated-vm` 模式会临时创建适配器，关闭自动路由，检查本地 DNS、Fake-IP 和退出清理。此模式未在当前受限会话执行，不能替代全局路由、断网恢复和真实进程归属验收。
