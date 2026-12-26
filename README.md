<div align="center">

<img src="docs/harbor.png" width="88" alt="港翼">

# HarborWing · 港翼

**把代理入口、节点和每一条连接放在同一个工作台。**

[Windows 快速开始](#快速开始)　·　[功能与权限](#功能与权限)　·　[交互实验](docs/index.html)　·　[开发指南](#本地开发)　·　[架构](docs/ARCHITECTURE.md)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/night.png">
  <img src="docs/dashboard.png" alt="工作台显示继承的上游、实际监听端口、快捷设置和一分钟流量曲线">
</picture>

[浅色界面](docs/dashboard.png)　·　[深色界面](docs/night.png)　·　截图使用独立的演示数据

</div>

> [下载最新 Windows x64 版本](https://github.com/vsvnakers/HarborWing/releases/latest) · 桌面版和浏览器版任选其一。项目是本地代理客户端，远程服务和订阅由你提供。

## 快速开始

1. **运行**　双击 Windows x64 桌面版 `HarborWing-Desktop.exe`。已包含 Python 和 Mihomo。新版界面使用系统 WebView2，无法启动时尝试经典界面。两个版本均未签名，请核对 SHA256SUMS.txt。
2. **检查入口**　默认跟随 Windows。本地代理首选端口为 `7890`，已有配置优先。跟随模式下若端口已被占用或与上游冲突，自动改用空闲端口。概览上方显示上游，左下方显示本应用实际监听地址。点击地址复制，把它填入需要转发的应用。已有系统代理可继续使用。
3. **选择节点**　在「订阅管理」导入 HTTPS 链接、文件或文本。「代理节点」支持搜索、测速和选择最快的可用结果。选择节点会将默认出口改成代理，从跟随模式切到本地代理。
4. **确认路径**　在「流量与进程」搜索目标域名，核对出口与规则。只有经过本实例的连接才会出现。需要系统接管时，在概览单独启用。

## 浏览器控制台

双击 **HarborWing-Web.exe**，默认浏览器会打开已授权的管理页，不需要启动桌面窗口。两个 EXE 各自独立可用，任选一个即可。也可以给 HarborWing-Desktop.exe 加上 `--web` 参数。源码环境支持 `python HarborWing.pyw --web`。

- **从桌面接入**　在设置中点击「在浏览器打开」，等待网页显示运行状态。此时可以关闭桌面窗口，代理和网页服务继续运行。两个界面使用同一个内核和配置，编辑时建议一次只在一个界面保存。
- **管理端口**　默认 `http://127.0.0.1:18765/`，与代理端口、内核 API 独立。冲突时自动换空闲端口，以地址栏为准。启动前可以在 PowerShell 设置 `$env:HARBORWING_WEB_PORT='19280'`。
- **再次打开**　刷新同一标签页会保留授权。新标签页直接输入地址没有凭证，Windows 下再次双击网页启动器即可。请勿转发启动链接。关闭所有标签页后，服务仍会运行。
- **完全退出**　在网页设置里点击「退出后台服务」并确认。此操作也会关闭仍在运行的桌面窗口。概览电源键仅控制代理转发。网页模式运行期间不需要 WebView2 桌面运行时。

## 功能与权限

| 入口 | 处理方式 | Windows 权限 |
| --- | --- | --- |
| 跟随系统 | 约每 4 秒读取上游与例外，变更时重启转发，遇到冲突自动选空闲端口 | 普通用户，只读 |
| 本地代理 | 监听 127.0.0.1，接受 HTTP 和 SOCKS 请求，使用本地规则 | 普通用户 |
| 系统代理 | 更新当前用户的代理地址和开关，停止时尝试恢复 | 普通用户，受组策略限制 |
| TUN | 建立虚拟网卡，处理 IPv4 路由和常规 DNS | 管理员，需要可用驱动 |

统一代理直接继承地址和端口。分开的 HTTP、HTTPS 上游按目标端口 80、443 近似匹配。支持常见域名、网段和本地名称例外。PAC 或仅自动发现时保留系统原有选路，停止固定转发。系统代理和 TUN 需要主动确认。改变入口或重载配置可能中断现有连接。

### 自动化

| 功能 | 何时执行 | 行为 |
| --- | --- | --- |
| 订阅更新 | 勾选保存后，每 15 分钟检查是否满 6 小时 | 合并新增节点，更新同源同名同地址同协议的凭据，保留本地节点。系统代理模式暂停 |
| 延迟测试 | 手动，或勾选后约每 5 分钟 | 通过节点请求 HTTPS 目标，最多并发 5 个，单次超时 5 秒。结果单位 ms |
| 智能切换 | 自定义模式使用 PROXY 且至少两个节点 | 每 30 秒探测，连续两次失败后分批找替代节点。切换后冷却 90 秒，仅影响新连接 |
| 流量监测 | 运行时约每秒 | 60 秒速率曲线，按流量列出前 500 条活跃连接。进程汇总基于显示范围 |

测速默认访问 `https://www.gstatic.com/generate_204`，可在设置更换。测速产生网络请求，反映访问延迟。托盘注册失败时最小化到任务栏。未接入网页时，点击窗口关闭按钮会退出并清理内核。

### 分流规则

支持列表编辑、排序、停用、批量粘贴与本地匹配预览。首条命中生效。跟随模式保留自己的上游规则，本地规则在其余三种入口应用。

~~~text
DIRECT =login.example.org
PROXY example.org
BLOCK ads.example.net
DIRECT 192.168.0.0/16
~~~

第一条仅匹配登录域名，第二条覆盖根域和其他子域。IP 网段匹配已有 IP，规则预览不会主动查询 DNS。

### 导入和隐私

- 支持常见 HTTP、SOCKS5、SS、VMess、VLESS、Trojan、Hysteria2 参数，支持 YAML、JSON、Base64 和逐行链接。每次最多 1 MiB，节点池最多 500 个。不支持插件、YAML 锚点、IPv6 节点字面量及部分扩展字段。只导入节点，忽略远端脚本和规则。
- 只导入可信订阅。默认不保存订阅地址。Windows 用当前用户 DPAPI 加密 `%LOCALAPPDATA%\HarborWing\profile.bin`。内核启动时短暂生成明文配置，加载完成后删除。避免分享配置、截图中的节点地址、旧版 settings.json 或临时目录。
- 如异常退出，重启后在设置恢复系统代理。检测到其他程序改写时保留现场，检查 `wininet-conflict.json` 及 Windows 网络设置。不要手动结束转发进程。

## 本地开发

Windows 打包使用 64 位 Python 3.12、Tk、PyYAML、Node.js、.NET Framework 编译器和可信的 Mihomo。可将可信的内核放到项目的 `tools/` 目录，或通过环境变量指定路径。首次构建窗口会下载并校验固定版本的 WebView2 SDK。Rust 组件可选，安装 Cargo 时需配套 MSVC 工具链。

~~~powershell
python -m pip install -r requirements.txt
$env:HARBORWING_CORE = '.\tools\mihomo.exe'
.\dev.ps1 doctor
.\dev.ps1 run
.\dev.ps1 test
.\dev.ps1 build
~~~

产物为 `dist/HarborWing-Desktop.exe` 和 `dist/HarborWing-Web.exe`，启动模式在编译时确定，文件改名不会影响默认入口。运行 `--self-test` 可在独立临时目录检查内核、经典窗口和 WebView2。手动构建仅生成测试附件。分发前请核对 [第三方组件](THIRD_PARTY.md) 和项目授权。

| 平台 | 当前范围 |
| --- | --- |
| Windows x64 | 新版桌面工作台，经典界面回退 |
| Linux | 安装 Python 3.11+、Tk、PyYAML 和 mihomo 后运行 `python3 HarborWing.pyw`。经典界面支持环境变量代理和本地转发，配置为权限 0600 的明文文件 |
| iOS / 移动浏览器 | [移动端工具](docs/mobile.html) 可预览规则和学习请求流程，不能接管设备流量。运行 `python scripts/package_web.py` 打包静态资源 |

## 从一次请求开始读代码

先在本地打开 [交互实验室](docs/index.html)，切换 DNS、分流与代理路径。再读 [请求逐步讲解](docs/GUIDE.md) 和 [模块与运行机制](docs/ARCHITECTURE.md)，对照教学内核与桌面实现。
