# HarborWing Core 嵌入与桌面兼容

## 入口

- [Rust 库](../native/core/src/lib.rs) 提供代理协议、路由、DNS、流量统计及 TUN 协议栈。[Core](../native/core/src/engine.rs) 持有自己的 Tokio 运行时、配置和连接计数器。系统解析缓存仍在同一进程内共享。
- [桌面入口](../native/core/src/main.rs) 负责文件描述符限制、标准输入输出和进程退出。Windows 和 macOS 保留独立子进程及原有 JSON 消息格式，均链接同一个 Rust 库。
- [iOS Packet Tunnel](../native/ios/Tunnel/PacketTunnelProvider.swift) 直接链接静态库。系统提供双栈 IP 包，Rust 复用桌面的协议栈。应用进程仅保存配置、管理 VPN 和读取汇总指标。

## Rust 宿主

在同步线程构造实例。配置为核心内部 JSON，与桌面服务发送给 Rust 子进程的首行相同。代理名称按数组顺序使用 N0、N1 等。原始订阅需要先完成解析和校验。

```rust
use harborwing_core::Core;
use serde_json::json;

fn main() -> std::io::Result<()> {
    let core = Core::start(&json!({
        "mixed-port": 17890, "proxies": [], "rules": ["MATCH,DIRECT"]
    }))?;
    println!("{}", core.metrics());
    // 由宿主持有 core，离开作用域会停止监听。
    Ok(())
}
```

- `Core::start` 仅启用配置的本地监听器，拒绝原生 TUN。通过 `Core::request` 传入 reload_rules、select、metrics、incidents、connections、delay 等请求。测速回调在工作线程执行。
- `Core::with_packets` 要求 `tun.enable=true`，拒绝 mixed-port 和 dns.listen，返回实例与 PacketPort。宿主负责虚拟网卡、系统路由和 DNS 设置。send 非阻塞，receive 在专用同步线程上使用，两个方向的队列各容纳 128 个包。停止前退出收发循环。
- 桌面专用的 unsafe desktop 入口接受操作系统适配器。macOS 启动器独占移交已授权的 utun 描述符，其他宿主应使用上述两个安全入口。

[C 头文件](../native/core/include/HarborWingCore.h) 只暴露外部数据包模式。输入为借用缓冲区，调用返回后宿主可复用。每次启动仅对应一次停止，停止前必须等所有并发调用结束。hw_metrics 返回 UTF-8 JSON 的字节数，不带尾零。hw_send 返回 0 表示队列拥塞，禁止自动重放可能产生重复操作的流量。

## 构建与测试

```sh
cargo build --locked --release --manifest-path native/core/Cargo.toml --target-dir build/rust
cargo test --locked --release --manifest-path native/core/Cargo.toml --target-dir build/rust
cargo build --locked --lib --profile embedded --manifest-path native/core/Cargo.toml --target-dir build/rust
```

macOS 安装 native/macos/requirements.txt 后以 Python 执行 scripts/build_macos.py。Windows 沿用 scripts/build_native.py 和 scripts/build_windows.py。Apple 移动平台见 [iOS 工程说明](../native/ios/README.md)。

## 目前的桌面功能边界

| 能力 | Windows | macOS |
| --- | --- | --- |
| 自研内核、本地代理、分流、热更新、诊断、连接统计 | 共用 Rust 与桌面服务 | 同左 |
| 系统代理例外及恢复 | 用户注册表 | 主网络服务 SystemConfiguration，检查外部改动 |
| TUN | Wintun | 获得授权后使用 utun |
| 进程分流 | Windows IP Helper | libproc 查询当前用户可见的套接字。进程规则开启时才查询，无法读取的进程可能不匹配 |
| 登录启动 | Run 键 | macOS 13 以上 SMAppService，可能需要在登录项中批准 |
| 应用代理 | 快捷方式与手动启动 | 扫描 .app，验证包内可执行文件后从港翼启动。已运行的单实例应用可能需要先退出 |
| 开发工具 | Git、npm 和 IDE | Git、npm 和 macOS 用户目录内的 IDE |
| 平台专用 | Windows 快捷方式、用户注册表环境变量、自动停止其他代理、可选 Mihomo | 当前打包为纯 Rust，保留已有代理的占用保护，未提供 Windows 专用操作 |

本轮在 Apple Silicon 上测试。Rust 54 个单元测试与 3 个嵌入测试通过，1 个忽略。Python 153 个通过，10 个跳过。嵌入测试包含启动与释放端口、配置拒绝以及构造 IP 包经本地 SOCKS5 UDP 中继返回。Mac 包已做启动、停止、重新启动、应用管理入口显示、签名及镜像校验。系统设置修改与登录项使用模拟测试，没有修改当前机器的代理或登录项。Windows x64 GNU 做了交叉编译检查，仍需要原生 Windows 运行和 Wintun 回归。
