# 港翼 iOS 开发版

工程包含 SwiftUI 应用 HarborWing 和独立的 PacketTunnel 扩展，最低 iOS 17。支持订阅、手动节点、策略组、后缀直连列表、连接控制和汇总流量统计。订阅地址和节点配置保存在应用与扩展共享的本机钥匙串。VPN 配置中只放服务器名称和扩展标识。

可选协议为 Shadowsocks AEAD、VMess AEAD TCP（无 TLS）及 SOCKS5。SOCKS5 本身不加密。没有内置服务器。连接状态只表示隧道状态，不能证明远端节点可达。当前支持的传输方式少于桌面端。

## 概览与导航

窄屏使用底部导航，宽屏使用侧栏和双栏概览。右上角可切换浅色、深色或跟随系统。概览中的电源键和「TUN 模式」控制同一条隧道。选中策略组后，可在断开时切换故障转移。「分流规则」里的直连域名对所有节点生效。

前台每两秒读取隧道统计，用相邻计数差计算速率，展示最近 60 秒的下载和上传。断开会清空统计。最近活动仅在内存中保留三条简短记录，不保存地址或凭据。

## 管理节点

1. 断开隧道后，在「代理节点」中手动添加或搜索节点，在「订阅管理」中添加 HTTPS 订阅、手动刷新或左滑删除。订阅地址可能包含令牌，请勿放入截图或日志。
2. 订阅支持 ss://、socks5://、vmess:// 链接列表、整体 Base64、JSON 节点数组或带 proxies 数组的对象，以及 proxies 下的扁平 YAML 映射。复杂 YAML、插件、TLS 和 WebSocket 节点暂不支持。服务端应直接返回 200，客户端不跟随重定向、不导入远程规则。每次响应上限 1 MiB，最多保存 512 个节点。
3. 同一订阅内按节点参数去重。刷新失败或全部不兼容时保留旧数据。更名和重新排序不改变匹配节点的标识。地址、凭据或协议变化会产生新节点，引用失效节点的组会移除，原选项失效时需要重新选择。旧版单节点在读取时转换，下次保存时写入新格式。
4. 依次点选 2 到 4 个节点组成策略组。手动模式仅使用第一个。故障转移模式只把该组成员交给内核，TCP 失败时根据冷却记录和拨号表现尝试组内其他节点。UDP 使用首选，不重放数据包。需要更换首选时编辑组内顺序。直连列表对所有选择生效。
5. 连接后打开「流量与连接」，在「联网检测」中按需发送 HTTPS HEAD 请求。观察 HTTP 状态、握手与请求总时延以及隧道连接数变化。统计可能包含后台流量，不能单凭计数判断具体出口。

## 本地构建

在仓库根目录和已选择 Xcode 的 Apple Silicon Mac 上运行。

```sh
rustup target add aarch64-apple-ios aarch64-apple-ios-sim
./scripts/build_apple_core.sh
./scripts/test_apple_core.sh
open native/ios/HarborWing.xcodeproj
```

第一次打开前生成 build/ios/HarborWingCore.xcframework。Rust 代码变更后重新执行构建脚本。已提供 Xcode 工程，仅在修改 project.yml 后需要用 XcodeGen 重新生成工程。

```sh
xcodegen generate --spec native/ios/project.yml
xcodebuild -project native/ios/HarborWing.xcodeproj -scheme HarborWing -sdk iphoneos \
  -configuration Release -derivedDataPath build/ios/Derived ARCHS=arm64 CODE_SIGNING_ALLOWED=NO build
xcodebuild -project native/ios/HarborWing.xcodeproj -scheme HarborWing -sdk iphonesimulator \
  -configuration Debug -derivedDataPath build/ios/Derived ARCHS=arm64 CODE_SIGNING_ALLOWED=NO build
```

未签名构建只用于检查编译和链接。真机部署时在两个目标中选择同一个开发团队，按需替换项目级 HARBORWING_ID。扩展标识必须为应用标识加 .PacketTunnel。两者都需要匹配的 Packet Tunnel 和共享钥匙串签名权限。签名文件、个人开发者信息与节点密钥均不入库。

## 低内存构建

iOS 默认启用移动端内存策略。单方向 TCP 转发缓冲区为 8 KiB，两条桥接队列各为 4 个 8 KiB 分块，UDP 发送队列深度为 8。写队列满时先等可用位置再复制，关闭时排空已有数据。SOCKS5 UDP 接收原地去头。桌面默认保留较大的转发缓冲区。

在 Mac 上使用相同的低内存参数测量 64 条并发回显连接。每条连接收发并校验 64 KiB，保持连接后采样 RSS，交替运行，预热一次后取五次中位数。本轮优化前为 16.20 MiB，低内存构建为 9.98 MiB，降低约 38.4%。这是 Mac 进程的本地 TCP 结果，未测量 iOS 扩展的实际峰值或持续吞吐。

```sh
cargo build --release --locked --features low-memory --manifest-path native/core/Cargo.toml --target-dir build/low
PYTHONPATH=src:tests .venv/bin/python tests/bench_buffers.py "$BASELINE_BINARY" build/low/release/harborwing-core
```

## 验证范围

- CatalogSmoke 覆盖链接和订阅格式、拒绝不兼容传输、去重、策略组隔离、重排刷新、旧配置迁移及删除。尚未用真实订阅地址在手机上下载。
- Mac 上用不可用的主节点和本地 SOCKS5 备用节点访问项目 GitHub 页面，默认和低内存构建均收到 HTTP 200，各记录一次故障恢复，最终拨号失败为零。此测试不涉及手机系统 VPN。

- macOS 主机的 BridgeSmoke 用三个协议配置分别执行 Swift → C → Rust → TUN Fake-IP DNS → Swift 往返，检查返回地址和统计。这个测试不需要节点，不会启动系统 VPN。
- iPhoneOS Release 和 Apple Silicon 模拟器 Debug 完成无签名构建。真机包中的 PacketTunnel 已链接六个 hw_ 接口。尚未在 iPhone 或模拟器上启动。
- 真机验收应检查首次 VPN 授权、保存后重启、共享钥匙串读取、真实代理和直连出口、DNS、IPv4/IPv6、Wi-Fi 与蜂窝切换、后台内存和断开后的网络恢复。iOS 目前限制 64 个 TUN TCP 流和 48 个 UDP 流，仍需真机调优。
