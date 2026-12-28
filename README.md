<div align="center">

<img src="docs/harbor.png" width="88" alt="港翼 HarborWing">

# HarborWing · 港翼

**把自研 Rust 内核、节点优选、应用代理托管与每一条连接放进同一个工作台。**

[官方网站](https://vsvnakers.github.io/HarborWing/)　·　[交互实验室](https://vsvnakers.github.io/HarborWing/lab.html)　·　[下载体验版 v0.6.0-beta.4](https://github.com/vsvnakers/HarborWing/releases/tag/v0.6.0-beta.4)　·　[核心特性](#核心特性)　·　[快速开始](#快速开始)　·　[双内核能力](#自研-rust-内核与双内核架构)　·　[本地开发](#本地开发)　·　[架构与文档](#文档与交互实验)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/night.png">
  <img src="docs/dashboard.png" alt="HarborWing 工作台：HarborWing Core 运行状态、节点切换、实时流量曲线与连接概况">
</picture>

[浅色界面](docs/dashboard.png)　·　[深色界面](docs/night.png)　·　截图使用独立合成演示数据

</div>

---

## 下载与版本

> [稳定版下载（Latest）](https://github.com/vsvnakers/HarborWing/releases/latest)　·　[体验版 v0.6.0-beta.4](https://github.com/vsvnakers/HarborWing/releases/tag/v0.6.0-beta.4)　·　[全部发布记录](https://github.com/vsvnakers/HarborWing/releases)
>
> 项目是本地代理客户端，远程节点与订阅由你自行提供。所有 Windows x64 安装包均内置 Python 与代理内核，下载单个 EXE 即可直接运行，无需另装运行环境。

| Windows x64 体验版直链 | 双内核版（Mihomo + HarborWing Core） | 纯自研 Rust 单内核版（无 Mihomo） |
| --- | --- | --- |
| **桌面窗口（WebView2）** | [HarborWing-Desktop.exe](https://github.com/vsvnakers/HarborWing/releases/download/v0.6.0-beta.4/HarborWing-Desktop.exe) | [HarborWing-Core-Desktop.exe](https://github.com/vsvnakers/HarborWing/releases/download/v0.6.0-beta.4/HarborWing-Core-Desktop.exe) |
| **浏览器控制台（后台常驻）** | [HarborWing-Web.exe](https://github.com/vsvnakers/HarborWing/releases/download/v0.6.0-beta.4/HarborWing-Web.exe) | [HarborWing-Core-Web.exe](https://github.com/vsvnakers/HarborWing/releases/download/v0.6.0-beta.4/HarborWing-Core-Web.exe) |

- 稳定版（`main` 分支）与体验版（`develop` 分支）使用独立配置目录（体验版位于独立的 `Preview` 目录），互不覆盖。
- 普通代理与跟随模式**无需管理员权限**；Windows TUN 需要管理员权限与 Wintun 驱动，macOS TUN 使用系统自带的 utun。
- 可执行文件目前未进行代码签名，下载后请对照 Release 中的 `SHA256SUMS.txt` 校验完整性。

---

## v0.6.0-beta.4 更新

- **共用一台电脑上的多个代理**　可选自动避让、继承系统端口或固定端口。继承模式可在原代理退出后自动接回空闲端口，保留备用入口的现有连接。[查看适用条件](#与已有代理共用一台电脑)
- **按需测速**　可单测一个节点，或先按地区和地址筛选再批量测速。支持取消任务，测速时仍可切换出口和修改设置。
- **独立官网**　[请求路径与内核原理](https://vsvnakers.github.io/HarborWing/lab.html)和[移动端规则演示](https://vsvnakers.github.io/HarborWing/mobile.html)可直接在线使用，客户端不再附带教学页面。

## 核心特性

- **双内核与自研 HarborWing Core（Rust）**：体验版内置自研 Rust 代理内核，支持在「设置 → 代理内核」中随时与 Mihomo 切换，也提供完全不依赖 Mihomo 的独立单内核版。
- **主流现代协议全覆盖**：Rust 内核原生实现 HTTP/SOCKS5、Shadowsocks（AEAD / 2022）、VMess AEAD、VLESS（含 Reality uTLS / Vision）、Trojan、Hysteria2（含 Salamander 混淆、端口跳跃、Brutal 拥塞控制与 QUIC GSO/GRO 优化），支持 TCP/UDP 转发、Fake-IP 与 DoH HTTP/2 连接池。
- **多代理友好共存**：默认「跟随系统」模式只读继承本机代理及通配绕过规则，端口被占用时自动避让；开启/关闭系统代理具备所有权保护与冲突保留，不覆盖其他代理软件的配置。
- **可视化分流与完整 Geo 数据库**：支持专属服务频道（如 Gemini / ChatGPT / Claude / 开发者服务）、按地区（`REGION:JP`）或指定节点（`N0`）路由、进程名分流（`proc:`）、远程规则集 24 小时自动刷新，以及可选完整 `geoip.dat` / `geosite.dat`（支持 SHA-256 校验安装）。
- **稳连与容错机制**：延迟与稳定性综合选优、主节点异常自动故障切换、单请求坏 IP 冷却回退，首页一键「换个 IP」与 5 项网络体检诊断。
- **应用代理托管中心**：免管理员权限托管常用软件快捷方式（保留原图标、动态读取当前端口、停服自动直连防断网），同时支持用户级环境变量与 Git / npm / IDE 代理配置一键同步与还原。
- **高度可定制工作台**：圆形运行状态标识、6 套主题色预设、5 种内置艺术背景与本地壁纸上传（含磨砂透明度调节），支持浅色/深色自动切换，桌面窗口与浏览器控制台双入口任选。

---

## 快速开始

1. **启动工作台**　双击 `HarborWing-Desktop.exe`（或 `HarborWing-Web.exe` 直接在默认浏览器打开控制台）。新版界面基于系统 WebView2，异常时自动回退经典界面。
2. **确认监听入口**　首次启动默认「跟随系统」，优先监听 `127.0.0.1:7890`；若本机已有其他代理占用该端口，将自动切换至空闲端口并在概览卡片明确提示。点击地址即可复制，也支持一键「导入原机代理」。
3. **导入订阅与测速**　在「订阅管理」粘贴 HTTPS 链接、导入文件或节点文本；在「代理节点」一键测速或开启自动优选，选中节点后即可切到本地代理并按规则分流。
4. **核对连接与托管应用**　在「流量与进程」实时查看每条连接的命中规则、出口节点与速率；需要让特定工具或 IDE 自动走代理时，在「应用托管」一键配置；需要接管全系统时，在概览单独开启系统代理或 TUN。

---

### 与已有代理共用一台电脑

设置中的「端口策略」决定 HarborWing 在本机监听哪个端口。「跟随系统」决定流量发往哪个上游。两个选项可以分别设置。

| 端口策略 | 运行行为 |
| --- | --- |
| 自动避让（默认） | 优先使用填入的端口，默认 7890。遇到冲突先尝试上次成功的监听端口。 |
| 继承系统端口 | 优先读取本机手动代理的回环端口，其次使用上次检测值。没有记录时使用填写的端口。 |
| 固定端口 | 只使用指定端口。遇到占用或上游回环风险时提示冲突。 |

例如原代理监听 7897，可以保留它并使用「跟随系统」。HarborWing 会另开入口，继续使用原代理和例外规则。准备接手时，先选好自己的远程节点，切换到本地代理，再关闭原代理。「继承系统端口」每两秒检查一次，连续空闲约四秒后会增加一个回环 TCP 入口转发到当前内核，原有连接仍走备用端口。系统代理设置不会因此改写，TUN 模式或启用了进程分流规则时不做自动接手。新入口的连接在进程分析中可能显示为工作台进程。如果已经将 7897 导入为本地上游，需先移除该上游以免转发回自己。重新尝试会重启当前代理。PAC 脚本不会转换成固定节点。

在「代理节点」选择地区，再输入 IP、主机名或关键词，即可只测当前筛选结果，也可单独测试一个节点。地区按节点名称识别，测速记录 HTTPS 请求延迟和历次成功率。局部测速不会自动更换出口。可以随时停止测速，切换出口或编辑规则。节点池、内核或测试目标发生变化时，旧任务自动取消。设置中的「自动测速范围」独立控制定时任务。

## 自研 Rust 内核与双内核架构

| 能力维度 | HarborWing Core（Rust 自研） | Mihomo |
| --- | --- | --- |
| **本地入口** | HTTP/1.1、HTTPS CONNECT、SOCKS5（TCP + UDP ASSOCIATE） | 混合代理端口 |
| **节点协议** | SS / SS-2022、VMess AEAD、VLESS（Reality uTLS / Vision）、Trojan、Hysteria2（Salamander / 端口跳跃 / Brutal）、HTTP/SOCKS5 | 含更多冷门扩展协议 |
| **传输与复用** | TCP、TLS / uTLS、WebSocket、HTTPUpgrade、gRPC（HTTP/2 池）、QUIC（GSO/GRO） | 完整支持 |
| **DNS 与 Fake-IP** | 本地 DNS 监听、缓存、Fake-IP 域名还原、DoH（HTTP/2 单飞连接复用） | 完整支持 |
| **分流与 Geo** | 域名 / 关键词 / CIDR / 端口 / 进程名（`proc:`）、远程规则集、外部文本与完整 `geoip.dat` / `geosite.dat` | 完整支持 |
| **监控与容错** | 实时字节与连接统计、原生 Windows 进程归属、单请求回退与坏 IP 冷却 | 内核统计与进程识别 |
| **Windows TUN** | 双栈 IPv4/IPv6 协议栈、异常路由清理与切网自愈（需管理员权限与 Wintun） | 支持 |

- Rust 内核遇上游失败时严格不静默回退直连；配置预检会在节点页清晰标出不兼容字段。
- 详细内核设计与第六阶段 Hysteria2 / VMess / DoH / 弱网实测报告见 [内核设计文档](https://github.com/vsvnakers/HarborWing/blob/develop/docs/CORE.md) 与 [第六阶段验证报告](https://github.com/vsvnakers/HarborWing/blob/develop/docs/PHASE6_RESULTS.md)。
- [第七阶段实测与验证](https://github.com/vsvnakers/HarborWing/blob/develop/docs/PHASE7_RESULTS.md) 包含共享拨号、规则热更新、故障恢复、大订阅内存及 macOS 双内核对照。

---

## 入口模式与权限说明

| 入口模式 | 工作方式 | Windows 权限要求 |
| --- | --- | --- |
| **跟随系统** | 每约 4 秒读取当前系统代理与例外名单，冲突自动避让端口 | 普通用户（只读） |
| **本地代理** | 仅监听 `127.0.0.1` 混合端口，按本地规则与节点池转发 | 普通用户 |
| **系统代理** | 写入当前用户 WinINET 代理，停止时校验归属并恢复原值 | 普通用户（受组策略限制） |
| **TUN 模式** | 创建虚拟网卡接管系统流量与 DNS | 管理员权限 + Wintun 驱动 |

### 分流规则语法示例

规则自上而下首条命中生效，支持在界面中拖拽排序、启停、导入静态/远程规则集与本地命中预览：

~~~text
DIRECT =login.example.org
REGION:JP api.openai.com
N0 github.com
BLOCK geosite:ads
DIRECT geoip:cn
DIRECT 192.168.0.0/16
PROXY proc:Code.exe
~~~

### 浏览器控制台与隐私保护

- **浏览器模式**：双击 `HarborWing-Web.exe`（或运行 `python HarborWing.pyw --web`）在默认浏览器打开本机授权页（默认 `http://127.0.0.1:18765/`，可通过 `$env:HARBORWING_WEB_PORT` 自定义）。关闭标签页后服务仍在后台运行，可在「设置 → 退出后台服务」彻底退出。
- **本地加密与隐私**：Windows 下使用当前用户 DPAPI 加密保存节点与敏感配置（`%LOCALAPPDATA%\HarborWing\profile.bin`，体验版独立存放），内核仅在启动瞬间读取配置并随即清理，无遥测上传。
- **异常恢复**：如遇异常中断，重新打开后可在设置页恢复系统代理；若检测到其他代理修改了注册表，将自动保留对方设置并把冲突记录写入 `wininet-conflict.json`。

---

## 本地开发

下方构建说明对应 [develop 分支](https://github.com/vsvnakers/HarborWing/tree/develop)。如需复现本次体验版，请使用 [v0.6.0-beta.4 源码](https://github.com/vsvnakers/HarborWing/tree/v0.6.0-beta.4)。

Windows 完整构建需要 Python 3.12（x64）、Tk、PyYAML、Node.js、.NET Framework 编译器及 Rust / Cargo（MSVC 工具链）；双内核模式另需指定可信的 Mihomo 可执行文件路径。

~~~powershell
python -m pip install -r requirements.txt
$env:HARBORWING_CORE = '.\tools\mihomo.exe'
python scripts/build_native.py
.\dev.ps1 doctor
.\dev.ps1 run
.\dev.ps1 test
.\dev.ps1 build        # 双内核版 -> dist/
.\dev.ps1 build-rust   # 纯自研 Rust 单内核版 -> dist/rust-only/
~~~

| 平台 | 支持范围 |
| --- | --- |
| **Windows x64** | 完整桌面工作台（WebView2）、浏览器控制台、双内核与纯 Rust 单内核独立打包 |
| **macOS Apple 芯片** | AppKit + WKWebView 桌面版，内置 HarborWing Core，支持菜单栏、跟随系统、本地代理、系统代理和实验性 utun 双栈接管，见下方构建说明 |
| **Linux** | 安装 Python 3.11+、Tk、PyYAML 及对应内核后运行 `python3 HarborWing.pyw`（支持 `--web`） |
| **移动端浏览器** | [移动端预览工具](https://vsvnakers.github.io/HarborWing/mobile.html) 支持规则匹配测试与请求流程演示（不接管设备流量） |

### macOS 桌面版

在 Apple 芯片 Mac 上安装 Xcode 命令行工具、Rust 和 Python 3.13，在仓库根目录执行以下命令。

~~~sh
python3.13 -m venv .venv
.venv/bin/python -m pip install -r native/macos/requirements.txt
.venv/bin/python scripts/build_macos.py
open dist/HarborWing.app
~~~

构建脚本会校验本地签名，在隔离目录测试工作台和菜单栏启停，然后生成 `dist/HarborWing.dmg`。打开磁盘映像，将应用拖到「应用程序」即可安装。本地构建使用临时签名，未做 Apple 公证。

首次启动默认跟随系统。选择「系统代理」会请求修改当前网络服务的 HTTP 和 HTTPS 设置。已有其他代理或 PAC 时会保留原设置。关闭窗口后，可从菜单栏「港翼」重新打开、选择节点或退出。停止或退出时会尝试恢复原代理，异常中断后可在设置中点击「恢复上次代理设置」。

**TUN 模式（实验性）**　在「概览」选择节点，确认默认出口和分流规则，再启用 TUN 并完成 macOS 管理员授权。已有 VPN 或其他 TUN 接管时，请先断开。授权工具创建临时 utun 网卡，内核就绪后添加 IPv4 和 IPv6 分段路由。已有更具体的路由（如局域网）仍然优先。停止、退出或内核结束后，系统随虚拟网卡移除这些路由。主网卡或 DNS 变化时会停止 TUN，需手动重新启用。

TUN 默认用当前网络的 DNS 地址处理进入隧道的常规 DNS 请求。独立启用 Fake-IP 或 DoH 监听时，请在应用里指定该监听端口。为避免节点解析回环，系统解析器的请求会沿原网络发送，拒绝规则仍然生效。

配置位于 `~/Library/Application Support/HarborWing/`，节点和订阅配置使用 AES-GCM 加密，密钥存放在登录钥匙串。暂不支持按进程分流和 Windows 应用托管。

---

## 文档与交互实验

- [官网与交互实验室](https://vsvnakers.github.io/HarborWing/)　·　[请求逐步讲解](docs/GUIDE.md)　·　[模块与架构说明](docs/ARCHITECTURE.md)
- [自研内核设计与协议支持](https://github.com/vsvnakers/HarborWing/blob/develop/docs/CORE.md)　·　[第六阶段实测与验证](https://github.com/vsvnakers/HarborWing/blob/develop/docs/PHASE6_RESULTS.md)　·　[Windows 发行流程](https://github.com/vsvnakers/HarborWing/blob/develop/docs/RELEASING.md)　·　[第三方组件与许可](THIRD_PARTY.md)
