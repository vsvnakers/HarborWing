<div align="center">

<img src="docs/harbor.png" width="88" alt="港翼 HarborWing">

# HarborWing · 港翼

**轻盈、直观、开箱即用的本地代理工作台。**

[官方网站](https://vsvnakers.github.io/HarborWing/)　·　[交互实验室](https://vsvnakers.github.io/HarborWing/lab.html)　·　[下载 v0.6.2 正式版](https://github.com/vsvnakers/HarborWing/releases/latest)　·　[核心功能](#核心功能)　·　[快速开始](#快速开始)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/night.png">
  <img src="docs/dashboard.png" alt="HarborWing 工作台界面预览">
</picture>

[浅色界面](docs/dashboard.png)　·　[深色界面](docs/night.png)　·　截图使用模拟演示数据

</div>

---

## 下载 · v0.6.2

> [最新正式版（v0.6.2）](https://github.com/vsvnakers/HarborWing/releases/latest)　·　[全部发布记录](https://github.com/vsvnakers/HarborWing/releases)
>
> HarborWing 是本地代理客户端，节点与订阅由你自行提供。Windows x64 版本均为单文件独立包，下载后双击即可运行，无需另装运行环境。

| 版本 | 下载（Windows x64） | 说明 |
| --- | --- | --- |
| **桌面版** | [HarborWing-Desktop.exe](https://github.com/vsvnakers/HarborWing/releases/download/v0.6.2/HarborWing-Desktop.exe) | 独立桌面窗口，关闭时自动最小化到系统托盘 |
| **网页版** | [HarborWing-Web.exe](https://github.com/vsvnakers/HarborWing/releases/download/v0.6.2/HarborWing-Web.exe) | 在默认浏览器打开本机控制台，关闭标签页后后台常驻 |

- 普通代理与跟随模式**无需管理员权限**；TUN 模式需要管理员权限。
- 程序尚未进行代码签名，下载后请对照 Release 中的 `SHA256SUMS.txt` 校验文件完整性。

---

## 核心功能

- **多代理无缝接管与共存**：启动即可自动识别并平滑接管本机已有代理端口（支持先关闭原代理再接管原端口，停止时自动还原防断网），同时支持一键导入本机已有客户端的节点与系统排除域名。
- **高效节点管理与按需测速**：支持地区快筛药丸、协议分色标识、三格延迟信号条、紧凑/标准双视图切换、整卡点击即切节点，以及单节点/筛选范围按需测速与自动优选。
- **排除域名与可视化分流**：内置「排除域名（绕过代理）」列表，同步写入系统代理绕过项与最高优先级直连规则；概览页一键切换「默认代理 / 默认直连 / 默认拦截」，支持 Gemini、ChatGPT、Claude 等专用频道与远程规则集自动更新。
- **应用原图标无感托管**：无需管理员权限即可托管桌面或开始菜单快捷方式，直接双击原软件即可走代理，停止服务自动直连不报错；同时支持用户级环境变量与常用开发工具代理一键同步。
- **多语言、个性外观与本地隐私**：支持简体中文 / English 一键切换、圆形运行状态标识、6 套配色主题、内置艺术背景与本地壁纸上传；敏感配置本机加密保存，无任何遥测上传。

---

## 快速开始

1. **双击启动**：运行 `HarborWing-Desktop.exe`（或 `HarborWing-Web.exe`）。首次启动默认「跟随系统」，若默认端口被占用会自动避让并在概览页提示。
2. **导入节点**：在「订阅管理」粘贴 HTTPS 订阅链接、导入本地配置，或一键扫描迁移本机已有代理软件的节点。
3. **测速并切换**：在「代理节点」点击地区药丸筛选、点击闪电图标测速，直接点击目标节点卡片即可启用。
4. **按需接管**：需要接管系统流量时在概览开启「系统代理」或「TUN 模式」；只需代理特定软件时使用「应用托管」即可。

---

## 平台与文档

- **支持平台**：Windows x64（独立 EXE）、macOS Apple Silicon（本地构建 `.app` / `.dmg`）、Linux（源码运行 `python3 HarborWing.pyw`）。
- **相关链接**：[官方网站](https://vsvnakers.github.io/HarborWing/)　·　[移动端规则演示](https://vsvnakers.github.io/HarborWing/mobile.html)　·　[第三方组件与许可](THIRD_PARTY.md)
