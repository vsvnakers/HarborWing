"""Publish a verified draft. Never delete stable releases, tags, drafts, foreign versions or the other channel."""
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import tempfile


def gh(*args):
    return subprocess.check_output(["gh", *args])


def api(route, *args):
    raw = gh("api", "repos/{owner}/{repo}/" + route, *args)
    return json.loads(raw) if raw.strip() else None


def version(tag):
    match = re.fullmatch(r"v(\d+)\.(\d+)\.(\d+)(?:-beta\.(\d+))?", tag)
    if not match:
        return None
    major, minor, patch = int(match.group(1)), int(match.group(2)), int(match.group(3))
    beta = match.group(4)
    return (major, minor, patch, 0 if beta is not None else 1, int(beta or 0))


def eligible(releases, tag):
    # Prune older prerelease (-beta.*) releases superseded by this beta or stable release;
    # keep all official stable releases forever.
    target = version(tag)
    if not target:
        return
    for item in releases:
        old = item["tag_name"]
        old_ver = version(old)
        if (not item["draft"] and item["prerelease"] and old_ver
                and ("-beta." in old) and old_ver < target):
            yield item


def verify(release, files):
    if {a["name"] for a in release["assets"]} != set(files):
        raise RuntimeError("Unexpected assets")
    for asset in release["assets"]:
        data = gh("api", "-H", "Accept: application/octet-stream", asset["url"])
        if hashlib.sha256(data).digest() != files[asset["name"]]:
            raise RuntimeError("Asset mismatch: " + asset["name"])


def validate_release_text(text):
    """Protect public release copy without modifying active routing rules."""
    if re.search(r"\u516c\u53f8|\u56fd\u5185", text):
        raise ValueError("Release notes contain restricted wording. Use neutral feature descriptions.")


def main():
    tag = os.environ["VERSION"]
    sha = os.environ["GITHUB_SHA"]
    beta = "-beta." in tag
    branch = "develop" if beta else "main"
    if not version(tag) or os.environ["GITHUB_REF_NAME"] != branch:
        raise RuntimeError("Invalid release target")
    if api("commits/" + branch)["sha"] != sha:
        raise RuntimeError("Branch changed during the build")
    paths = sorted(Path("artifacts").iterdir())
    expected = {"HarborWing-" + prefix + mode + ".exe"
                for mode in ("Desktop", "Web") for prefix in ("", "Core-")}
    expected.update({"SHA256SUMS.txt", "mihomo-v1.19.20-source.zip", "Mihomo-LICENSE.txt",
                     "THIRD_PARTY.md", "WebView2-LICENSE.txt", "Rust-NOTICES.txt"})
    if {p.name for p in paths} != expected:
        raise RuntimeError("Incomplete package")
    subprocess.run(["sha256sum", "-c", "SHA256SUMS.txt"], cwd="artifacts", check=True)
    files = {p.name: hashlib.sha256(p.read_bytes()).digest() for p in paths}
    releases = api("releases?per_page=100")
    if any(r["tag_name"] == tag or (
            not r["draft"] and r["prerelease"] == beta and version(r["tag_name"])
            and version(r["tag_name"]) >= version(tag)) for r in releases):
        raise RuntimeError("Existing tag, draft or newer version. Inspect before retrying.")
    if any(ref["ref"] == "refs/tags/" + tag for ref in api("git/matching-refs/tags/" + tag)):
        raise RuntimeError("Tag already exists")
    previous = api("releases/latest")["tag_name"] if beta else None
    notes = """### Windows x64 · 下载一个 EXE 即可

| 入口 | 双内核 | 仅自研 Rust 内核 |
| --- | --- | --- |
| 桌面版 | HarborWing-Desktop.exe | HarborWing-Core-Desktop.exe |
| 网页版 | HarborWing-Web.exe | HarborWing-Core-Web.exe |

无需安装 Python 或另配内核。双内核默认使用 Mihomo，可切换 HarborWing Core。
支持多代理端口避让、DoH 复用、远程规则集和 Geo 数据库。
文件未签名，请核对 SHA256SUMS.txt。附第三方许可说明和 Mihomo 对应源码。
"""
    if tag == "v0.6.6":
        notes += """
### Windows v0.6.6 正式版更新

- **统一延迟测速（1-RTT）与四档延迟视觉分级**：
  - 节点测速默认对齐 `unified-delay` 1-RTT 口径（先完成节点建连与 TLS 握手，再测量 HTTP 204 往返耗时），并提升并发测速度（5 → 10），真实反映节点可用延迟；
  - 延迟色阶与信号格重构为四档（`<=150ms` 翠绿三格、`151–300ms` 琥珀两格、`>300ms` 珊瑚红一格、超时/失败红色零格），`100%` 稳定度标签改用低干扰中性底色，仅在丢包时亮灯预警。
- **Windows 开机自启全面进化（免权限优化 + 可选免 UAC 自动 TUN）**：
  - 支持 `--silent` 静默开机收起到系统托盘：**先起原生托盘与 Rust 转发核心、按需懒加载 WebView2 界面**（后台省去约 80–150 MB 渲染内存，期间托盘右键菜单与状态灯全功能可用）；
  - 构建期预写 Payload SHA-256 与 PEP 552 预编译字节码（`.pyc`），显著缩短冷启动耗时；
  - 设置页直出开机启动行为（含「恢复上次退出前状态」与「启用 TUN 模式」）并自动联动系统代理；启动时自动自愈注册表 EXE 路径；
  - 智能零发包网卡就绪检测取代固定等待（离线自动延后至联网即拉起），自动检测并一键恢复 Windows 任务管理器「启动应用」禁用状态，并可选「以最高权限自启（免 UAC，支持开机自动 TUN）」。
- **网盘 / 直播大流量直连保护与三色实时流量曲线**：
  - 新增默认启用的「网盘与下载」策略组（进程名 + CDN 域名泛化覆盖夸克、百度网盘、阿里云盘、115、123 云盘、天翼云盘、微云、迅雷、qBittorrent / aria2 / IDM 等），补齐抖音 / B 站 / 虎牙 / 斗鱼 / 快手直播拉流直连规则，并禁止高流量直连被误回退到代理节点；
  - 概览实时流量拆显「走代理 / 直连」实时速率，并以三色平滑曲线（浅绿直连 / 天蓝代理 / 琥珀上传）清晰分层；历史流量图重构为单调样条面积图与平底柱状图一键切换。
- **访问诊所升级：网络健康摘要与聚合异常雷达**：
  - 接入内核 30 秒聚合异常窗口（上限 48 组）与 `suppressedTargetRetries` 重复重试抑制指标，新增 6 张真实数据健康摘要卡、7 级异常严重度分级、4 维筛选、可折叠中文解释与平滑异常趋势图。
- **应用托管、Clash 风格订阅卡片与多代理和平共处**：
  - 应用托管新增任务栏固定图标扫描、中文名称 UTF-8 修复、`ALL_PROXY` 可选开关、自定义 CLI 参数标签（含 Antigravity `--remote-debugging-port=0` 建议）、动态 `.cmd` 脚本导出与开机端口零空窗同步；
  - 订阅管理升级为 Clash 风格可点击切换卡片（自动解析 FlClash / Clash Verge 等真实订阅名、原链接与流量进度条）；支持可选「自动完全接管其他代理」与跨版本无缝热接替，彻底修复高位随机端口漂移。
- **界面定制、五语种支持与自研 Rust 内核提速**：
  - 新增简体中文 / English / 繁體中文 / 日本語 / 한국어 五语种界面、10 款字体风格预览切换、侧边栏一键折叠（`Ctrl + B`）与默认关闭的可折叠「进阶配置」（网络 / DNS / NTP / 附加规则 / 覆写）；
  - 自研 Rust 内核持续优化并发缓冲预算、VMess WebSocket 吞吐、短连接延迟、AI 优选避让策略与 64–1024 并发峰值内存占用。
"""
    elif tag == "v0.6.6-beta.8":
        notes += """
### v0.6.6-beta.8 体验版更新

- **网盘与大流量下载直连保护 + 三色实时流量曲线**：
  - 新增默认启用的「网盘与下载」策略组（支持随时一键切换回代理或关闭），通过 **进程名 + CDN 域名** 双重规则泛化覆盖夸克、百度网盘、阿里云盘、115、123 云盘、天翼云盘、微云、迅雷及 qBittorrent / aria2 / IDM 等常见高速下载器，且禁止大流量下载自动回退到代理节点；
  - 概览页「实时流量」拆显「走代理 / 直连」实时下载速率，并在存在直连流量时以柔和浅绿（直连）、天蓝（走代理）、暖琥珀（上传）三条独立平滑曲线清晰分层，悬浮准星同步展示分流速率。
- **应用托管与 Antigravity 无脚本启动全面增强**：
  - 修复扫描桌面 / 开始菜单中文名称乱码问题，并新增扫描 **任务栏固定图标** 与本机安装入口；
  - 默认仅注入 `HTTP_PROXY` / `HTTPS_PROXY` / `NO_PROXY`（将 `ALL_PROXY (SOCKS5)` 改为可选开关，避免 Go / Node / Electron / gRPC 后台进程握手失败），并修复停止 HarborWing 自动清空环境变量后下次启动自动恢复；
  - 新增自定义命令行参数快捷标签（默认识别 Antigravity 建议 `--remote-debugging-port=0`）、VBS 命令行透传，以及一键预览 / 复制 / 导出动态 `.cmd` 启动脚本（自动读取实时端口并透传 `%*`）；
  - 「分流策略组 → Antigravity」新增进程匹配，开启后可直接将整个 Antigravity 客户端（含后台语言服务）与浏览器网页版 Gemini 独立分流。
- **界面定制与进阶配置升级**：
  - 设置页新增 **「进阶配置」** 可折叠分组（网络 / DNS / NTP / 附加规则 / 安全 YAML·JSON 覆写），默认全部关闭、按需展开，支持备份导入导出与一键恢复默认；
  - 设置页外观新增 **10 款字体风格** 下拉选择与单行实时预览条；
  - 新增侧边栏一键折叠/展开按钮（位于顶栏标题左侧，支持 `Ctrl + B` 快捷键与状态记忆）；
  - 访问诊所「最近异常趋势」迷你图重构为平滑单调 SVG 渐变曲线与末端高亮圆点。
"""
    elif tag == "v0.6.6-beta.7":
        notes += """
### v0.6.6-beta.7 体验版更新

- **访问诊所全面升级：网络健康摘要 + 聚合异常雷达**：
  - 接入内核 `incidents(grouped=true)` 聚合窗口（30 秒归并、上限 48 组）与 `suppressedTargetRetries` 重复重试抑制指标，同时完整兼容旧内核与原始记录按需查看；
  - 新增 6 张真实指标网络健康摘要卡（连接状态、已自动恢复、跳过重复重试、节点健康、DNS 状态、最近异常趋势），无数据时诚实显示「暂无数据」，不编造健康分；
  - 新增 7 级异常严重度分级（已自动恢复 / 偶发连接异常 / 持续访问异常 / 多节点共同异常 / 疑似目标服务不可用 / 疑似节点故障 / DNS 解析异常）、4 维筛选（级别 / 恢复状态 / 出口 / 域名）、可折叠详情解释与建议操作；
  - 增量 DOM 补丁保持展开态与滚动条位置，未变化时直接跳过渲染，页面不活跃时自动停止拉取异常。
- **流量趋势图重绘与配色升级**：
  - 历史流量图重构为单调三次样条面积图 + 平底柱状图一键切换，统一晴空蓝（下载）/ 暖琥珀金（上传）高对比冷暖配色、取整 Y 轴刻度与悬浮准星提示。
- **高流量边缘服务直连优先 + 自动切代理兜底**：
  - 微软认证 / M365 边缘 / Steam 下载等高流量 CDN 域名默认优先走直连以节省代理流量，若直连 TCP 建连或 TLS 握手失败/被重置，自研内核自动无感切回代理节点完成连接。
- **订阅卡片点击切换修复 & 自研内核性能与内存优化**：
  - 修复点击未激活订阅卡片主体无法切换生效订阅的问题；
  - 自研 Rust 内核进一步降低 64–1024 并发下的峰值内存占用（约降 28%–33%）并改善 P99 尾延迟与故障恢复稳定性。
"""
    elif tag == "v0.6.6-beta.5":
        notes += """
### v0.6.6-beta.5 体验版更新

- **恢复新旧版本 HarborWing 无感热接替 + 可选「完全接管其他代理」**：
  - 新版本 `.exe` 启动替换旧版 HarborWing 时自动延续旧版运行模式与 `7890` 端口，不再误落「跟随系统」；
  - 新增持久化可选开关「自动完全接管本机其他代理」：开启后自动关闭 FlClash / Clash Verge 等竞争代理内核、收回 `7890` 端口并覆盖系统代理；未开启时默认保护原代理，并在开启系统代理时直接弹出一步接管确认；
  - 已有节点时默认直入正常代理模式，关闭系统代理/TUN 切回本地代理而非「跟随系统」。
- **彻底修复端口莫名飘移到随机高位端口（如 `27710`）**：
  - 自动端口策略优先使用配置的 `7890`，被占时按 `7891`、`7892` 顺延，不再跳到历史残留随机端口。
- **Clash 风格可切换订阅配置卡片 + 自动识别真实订阅名与原链接**：
  - 订阅管理页升级为可点击切换的卡片网格（名称、域名、节点预览、相对更新时间、已用/总量流量条、一键刷新与复制链接），不同订阅节点独立管理、互不混杂；
  - 扫描本机 FlClash（含新版 `database.sqlite`）/ Clash Verge / Mihomo Party / CFW 时同时提取真实名称、原订阅链接与流量信息，并支持启动时自动修复历史纯数字 ID 卡片。
- **设置页保存入口优化与提权服务兼容**：
  - 「保存设置」按钮置顶至「网络与自动化」卡片右上角，修改端口等参数后显示「未保存」提示徽标；
  - 当系统里存在管理员权限运行的竞争代理核心时，开启自动接管会优雅降级到顺延端口并覆盖系统代理，不再红色报错中断。
- **抖音 / B 站 / 虎牙 / 斗鱼 / 快手直播拉流直连优化**：
  - 双内核 `geosite:cn`、TUN `fake-ip-filter` 与常用直连排除预设全面补齐字节/抖音直播拉流与弹幕 CDN（`douyinliving.com`、`douyincdn.com`、`amemv.com`、`zijieapi.com`、`bytefcdnrd.com`、`zjcdn.com`、`wscdns.com`、`bdydns.com`、`ovscdns.com` 等），并禁止 `GEOIP,CN` 直连被错误兜底回代理节点，彻底解决看直播一直转圈「直播加载中」的问题。
"""
    elif tag == "v0.6.6-beta.4":
        notes += """
### v0.6.6-beta.4 体验版更新

- 自研内核按并发量分配转发缓冲区，改善大量连接同时传输时的吞吐，维持原有的缓冲区总预算。
- 优化 Windows 本机连接建立和进程查询。限时拨号遇到临时端口冲突时自动重试一次。
- 简化 UDP 首包发送流程，补充首包和后续数据报的流量统计测试。

Windows 本机回环测试已覆盖 16 至 1024 路并发。不同负载下的表现仍有波动，部分中等并发场景的吞吐和尾延迟仍有改进空间。
"""
    elif tag == "v0.6.6-beta.3":
        notes += """
### v0.6.6-beta.3 体验版更新

- 修复自研内核 VMess WebSocket 大流量传输的性能回退，减少分帧和缓冲复制。
- 优化 Windows 本机回环拨号，缩短短连接等待时间，改善并发连接处理。
- 优化 VMess WebSocket 的 UDP 收发，合并队列中已有的数据报，首包立即发送。

Windows 本机回环测试中，短连接延迟中位数从约 15 ms 降至约 3 ms。实际体验取决于节点和网络环境。
"""
    elif tag == "v0.6.6-beta.2":
        notes += """
### v0.6.6-beta.2 体验版更新

- 新增按时间和节点查看流量历史，改进连接进程识别与目的地排行。
- 改进多代理共存与端口设置，测速遇到临时故障时自动重试。
- 支持按服务检查与调整分流，新增繁体中文、日语和韩语界面。
- 优化长连接缓冲区复用、并发调度、DNS 缓存和大规模 IP 规则匹配。

已知性能变化：Windows 本地回环测试中，自研内核的 VMess WebSocket 在 64 MiB、15 轮单独复测中，配对吞吐比上一体验版低约 10%。实际表现随平台和网络环境变化。

已有代理运行时，建议先确认监听端口与系统代理状态。
"""
    elif tag == "v0.6.6-beta.1":
        notes += """
### v0.6.6-beta.1 体验版更新

- 缩短空闲连接保活间隔，连续失败后回收复用连接并优先尝试健康节点。
- 新增 AI 优选策略，按延迟和稳定性选择节点，避开香港和澳门。无合适节点时阻止该流量回落到主节点。
- 访问诊所可提示 AI 服务的香港出口风险，并提供一键调整。

本地回环验证中，两种内核的 10 条模拟 AI 连接在静默 15 分 30 秒后均可复用。实际网络和服务端超时策略可能不同，已中断的请求需由客户端重连。

**托盘提示**：受限 Windows 测试环境拒绝注册托盘，普通桌面仍待验证。请先确认通知区域有图标，再关闭窗口。若已有其他版本正在代理，请在方便切换时再启动体验版。
"""
    elif tag == "v0.6.5":
        notes += """
### Windows v0.6.5 正式版更新

- **访问诊所**可检查网络、分流规则、DNS、直连和代理连接，并对比备用节点，帮助定位网站访问失败的原因。
- **连接异常记录**在内存中保留最近的重置、超时和恢复事件，方便从故障记录发起排查。
- **常用服务直连**支持在概览和分流规则页检查并补齐缺失规则，同时保留自定义配置。
- **HarborWing Core** 把转发逻辑抽取为共享 Rust 库，并优化数据转发时的缓冲区使用。

本次仅发布 Windows x64 版本。桌面版和网页版均提供双内核与仅 Rust 内核两种选择。
"""
    elif tag == "v0.6.5-beta.2":
        notes += """
### v0.6.5-beta.2 尝鲜版更新

- **常用服务直连优化**
  - 更新内核与客户端的预设规则，改善登录、协作与支付服务的连接稳定性。
  - 概览页和分流页可以检查直连规则是否完整，并在保留自定义配置的前提下补齐缺失项。
"""
    elif tag == "v0.6.5-beta.1":
        notes += """
### v0.6.5-beta.1 尝鲜版更新

- **全新「访问诊所」（Access Clinic）排障栏目与 6 步精准归因**：
  - 侧边栏新增独立「访问诊所」页面，输入任意无法访问的网址/域名（或一键粘贴自故障雷达），并发完成 6 项实测：本地 Wi-Fi/宽带连通性、分流规则与排除项、DNS 解析（含劫持/污染识别）、本机直连握手、当前代理通道实测、多地区备用节点对照实测；
  - 精准判断问题根因：本地 Wi-Fi 断网、规则误拦截、系统排除域名绕过、走直连被重置（ERR_CONNECTION_RESET）、当前节点 IP 被封/地区受限、直连正常但代理失败（站点访问限制）、或目标网站自身宕机；
  - 针对每类原因提供一键修复按钮：立即切换实测可用的备用节点、仅为该站点单独绑定可用节点、强制改走代理或直连、移出排除项、主节点一键换 IP、或刷新网络并重置连接池。
- **内核直连重置（ERR_CONNECTION_RESET）透明自动救援 + 实时连接故障雷达**：
  - 当默认/GEOIP 规则让某个公网域名走了直连并遭遇 TLS 握手重置或超时（如轻量分流模式漏判或运营商重置）时，自研内核自动在同一次浏览器握手内把 ClientHello 透明重放到当前代理节点完成无感救援；
  - 新增内核级有界内存故障雷达（最多保留最近 48 条，仅存内存不落盘），在「访问诊所」中实时展示最近发生的连接重置/超时与自动救援记录，支持点击任意域名一键深度体检。
"""
    elif tag == "v0.6.4":
        notes += """
### v0.6.4 正式版更新

- **Clash / FlClash 风格 19 组横向分流策略组与一体化节点点选**：
  - 内置 19 个高频场景分组（ChatGPT、Gemini、Claude、Copilot、AI 综合、YouTube、Netflix、TikTok、Telegram、Twitter / X、WhatsApp、哔哩哔哩、抖音、Steam、GitHub、微软服务、苹果服务、谷歌服务、磁力下载），老用户配置无损补齐；
  - 代理节点页升级为横向可滚动策略组标签栏，选中任意分组即可一键设为跟随主节点、直连、拦截、地区自动优选或直接点击节点卡片绑定出口；
  - 流量与进程页新增可折叠「专用频道 60 秒实时流量监控」，支持一键筛选该频道活跃连接与补充域名；
  - 分流规则页新增「小白一键分流方案」生效高亮状态与「＋ 常见游戏与平台直连」排除预设。
- **泛化中国大陆直连体系与自动 Geo 同步**：
  - 双内核支持未收录域名的异步 DNS 辅助 `GEOIP,CN` 归属判断（仅在未命中前置规则时按需触发，带缓存与超时兜底，`cn_smart` 预设将 `geosite:gfw` 提前避免 DNS 泄露）；
  - 内置常用网络服务商与云平台 IPv6 网段，扩充系统联网检测、常用 CDN、验证码/支付风控及游戏平台内置直连；
  - Geo 规则库支持 jsDelivr 双 CDN 镜像兜底与 7 天后台静默自动同步；新用户首次导入自动初始化为智能直连方案；TUN 模式补齐 `fake-ip-filter`。
- **网页偶发 `ERR_CONNECTION_RESET` 握手无感修复与内核稳定性升级**：
  - 自研内核新增首包握手守卫与 TLS ClientHello 无感切节点重放（兼容 Chrome/Edge 后量子分段 ClientHello，不重放 0-RTT 应用数据，不影响服务端先发协议），节点在握手期 0 字节重置或超时时自动切备用节点并记入 5 分钟冷却；
  - 为 gRPC 连接池增加 20s HTTP/2 PING 保活检测，网络切换时同步清理 gRPC / Hysteria2 连接池；
  - 完整支持旧版 VMess（`alterId > 0`）TCP/UDP 与部分不兼容节点自动跳过；修复 Windows TUN 被虚拟网卡抢占出口、Mihomo TUN IPv6 泄漏与 macOS FD 上限问题。
- **订阅兼容性与跨版本无缝接替**：
  - 支持开启系统代理时直接导入与定时刷新订阅（直连优先、被墙自动回退走 HarborWing 当前代理）；支持 `sub://`、`sing-box://`、整段文本提取、SIP008 JSON、sing-box JSON、`deflate` 解压与 1500 节点上限；放行 Clash Meta 无害提示字段；
  - Windows 启动器拉起后立即释放 `.exe` 文件锁，双击不同版本 `.exe` 自动通过 `Local\\HarborWingReplace` 平滑接替旧版并恢复原代理模式；
  - 异常退出残留系统代理启动自愈、彻底消除无窗口幽灵后台进程、Web → Desktop 无缝切回，以及 `10%–100%` 通透毛玻璃外观优化。
"""
    elif tag == "v0.6.4-beta.5":
        notes += """
### v0.6.4-beta.5 更新

- **泛化中国大陆直连体系（对齐 Clash 体验）**：
  - 双内核支持未收录域名的异步 DNS 辅助 `GEOIP,CN` 归属判断（仅在未命中前置规则时按需触发，带 120s 缓存与 400ms 超时兜底，`cn_smart` 预设将 `geosite:gfw` 提前避免 DNS 泄露）；
  - 内置常用网络服务商与云平台 IPv6 网段，扩充系统联网检测（`msftconnecttest` / `icloud.com.cn`）、常用 CDN、验证码/支付风控及常见游戏平台内置直连；
  - Geo 规则库支持 jsDelivr 双 CDN 镜像兜底与 7 天后台静默自动同步；新用户首次导入节点自动初始化为「智能分流 + 去广告」；TUN 模式补齐 Clash 标准 `fake-ip-filter`。
- **修复网页偶发 `ERR_CONNECTION_RESET`**：
  - 内核新增首包握手守卫与 TLS ClientHello 无感切节点重放（兼容 Chrome/Edge 后量子分段 ClientHello，不重放 0-RTT 应用数据，不影响 SSH/SMTP 等服务端先发协议）；节点在握手期 0 字节重置或超时时，在当前浏览器连接内直接无感切备用节点并记入 5 分钟域名级冷却；
  - 为 gRPC 复用池增加 20s HTTP/2 PING 保活检测，并在网络切换时同步清理 gRPC / Hysteria2 旧连接池。
- **Clash / FlClash 风格 19 组横向分流策略组与一体化节点点选**：
  - 内置 19 个高频场景分组（ChatGPT、Gemini、Claude、Copilot、AI 综合、YouTube、Netflix、TikTok、Telegram、Twitter / X、WhatsApp、哔哩哔哩、抖音、Steam、GitHub、微软服务、苹果服务、谷歌服务、磁力下载），老用户配置自动无损补齐；
  - 代理节点页升级为横向可滚动策略组标签栏，选中任意分组即可一键设为跟随主节点、直连、拦截、地区自动优选或直接点击下方节点卡片绑定出口；
  - 分流规则页新增「小白一键分流方案」当前生效高亮状态卡片，与「＋ 常见游戏与平台直连」一键排除按钮。
- **订阅兼容性全面升级**：
  - 开启系统代理时也可直接导入与定时刷新订阅（直连优先，被墙自动回退走 HarborWing 当前代理）；
  - 新增支持 `sub://` Base64、`sing-box://`、带说明文字的整段链接提取、SIP008 JSON、sing-box JSON、`deflate` 解压、缺失前导 `/` 的 WS 路径归一化与 1500 节点导入上限；
  - 放行 Clash Meta 常见无害提示字段（`client-fingerprint` / `tfo` / `mptcp` / `fast-open` 等），大幅提升 Trojan / SS / Hysteria2 节点在自研内核上的兼容率。
- **跨版本双击无缝接替与运行中不锁 `.exe`**：
  - 启动器拉起后台后立即释放 `.exe` 本体文件锁，支持运行中直接覆盖新版 `.exe`；
  - 双击不同版本 `.exe` 自动通过 `Local\\HarborWingReplace` 交接事件（并兼容接管旧版运行缓存进程）平滑替换旧版，且自动恢复替换前正在运行的代理模式。
"""
    elif tag == "v0.6.4-beta.4":
        notes += """
### v0.6.4-beta.4 更新

- **异常退出残留系统代理启动自愈**：遇到强杀进程、崩溃或断电后残留的 `backup.json` 时，启动或点击开启不再被「请先恢复上次系统代理」硬拦截，自动安全恢复自身残留设置并直接无缝接管启动；若期间有其他代理接管则仍严格保留原冲突保护不误覆盖。
- **彻底杜绝无窗口幽灵后台进程**：
  - 托盘菜单点击「退出 HarborWing」时强制同步结束后台网页面板与内核；
  - 浏览器控制台新增 15 秒活跃轮询心跳检测，关闭网页标签后不再长期把桌面后台锁死在保活状态；
  - 即使处于无窗口网页保活状态，再次双击 `HarborWing-Desktop.exe` 也能自动交接切回桌面窗口。
- **启动器缓存防误删保护**：清理旧版 `runtime/<hash>` 目录前先检测 `pythonw.exe` / `WingView.exe` / 内核文件占用，运行中的旧目录绝不再被半删破坏，避免网页控制台出现 `ERR_EMPTY_RESPONSE`。
- 包含 `v0.6.4-beta.1` ～ `beta.3` 全部更新：旧版 VMess 兼容、专用频道 60 秒实时流量监控、TUN 虚拟网卡防抢出口与 IPv6 防泄漏、macOS FD 上限提升及 `10%–100%` 通透毛玻璃优化。
"""
    elif tag == "v0.6.4-beta.3":
        notes += """
### v0.6.4-beta.3 更新

- **修复 Windows TUN 被第三方虚拟网卡抢占出口导致断网**：HarborWing Core（Rust）改用 `GetIfEntry2` 综合识别硬件网卡标志、类型、状态与描述，自动降权并避开 OPPO 互联、ToDesk、Tailscale、ZeroTier、Hyper-V/WSL 等虚拟/隧道网卡，即使其路由 Metric 更低也始终优先选择真实物理网卡作为出口。
- **修复 Mihomo TUN 模式双栈 IPv6 泄漏**：启用 TUN 时自动开启双栈 IPv6 路由接管（同时保持 `dns.ipv6: false` 兼容纯 IPv4 节点），防止双栈网络下 IPv6 流量与 IPv6 DNS 绕过虚拟网卡直连泄漏。
- **提升 macOS / Unix 文件描述符上限**：在 Rust 内核与 Python 宿主机启动时自动将 `RLIMIT_NOFILE` 软限制从 macOS 默认的 `256` 提升至 `10240～65536`，避免长时间高并发运行出现 `Too many open files (os error 24)`。
- **毛玻璃透明质感全面优化**：将「卡片毛玻璃不透明度」滑块范围从 `55%–100%` 扩展至 `10%–100%`、「背景模糊度」扩展至 `0–32px`，并同步对卡片内嵌子面板、输入框、按钮、表格表头与顶栏启用等比毛玻璃半透与玻璃高光描边，壁纸透出更通透自然。
- **修复 Windows 单文件版开机自启升级失效**：由 `Launcher.cs` 传入真实启动器路径 `HARBORWING_LAUNCHER`，开机自启直接登记 `HarborWing-Desktop.exe` 本体而非哈希缓存目录中的临时 `pythonw.exe`，升级版本清理旧缓存后不再失效。
- 包含 `v0.6.4-beta.1` / `beta.2` 全部更新：旧版 VMess（`alterId > 0`）支持、可折叠专用频道 60 秒实时流量监控、Web → Desktop 无缝切回桌面版。
"""
    elif tag == "v0.6.4-beta.2":
        notes += """
### v0.6.4-beta.2 更新

- **修复浏览器控制台模式 UI 文案覆盖**：修复网页版「设置 → 浏览器控制台」下按钮与说明被静态多语言覆盖回「在浏览器打开」的问题，现稳定展示红色「退出后台服务」按钮与准确说明，中英文切换同步生效。
- **Web → Desktop 无缝切回桌面版**：新增 `Local\\HarborWingOpenDesktop` 交接事件，当 `HarborWing-Web.exe` 正在后台运行时再双击 `HarborWing-Desktop.exe`，会自动优雅退出后台网页服务并直接拉起桌面窗口，不再反复弹回网页。
- **版本号对齐**：同步对齐 `Launcher.cs` 程序集版本与内置更新检查版本号为 `v0.6.4-beta.2`。
- 包含 `v0.6.4-beta.1` 全部改进：HarborWing Core（Rust）完整支持旧版 VMess（`alterId > 0`）TCP/UDP、部分不兼容节点自动跳过、可折叠专用频道 60 秒实时流量监控与扩展 AI 域名库。
"""
    elif tag == "v0.6.4-beta.1":
        notes += """
### v0.6.4-beta.1 更新

- **HarborWing Core（Rust）完整支持旧版 VMess（`alterId > 0`）**：零额外依赖实现 VMess Legacy MD5（`alterId` 派生 ID、HMAC-MD5、AES-128-CFB 与 MD5 响应解密），全面打通 TCP 与 UDP 转发并通过真实互操作测试，旧版 VMess 节点现可 100% 通过 Rust 预检。
- **Rust 内核部分不兼容节点自动跳过**：当订阅中存在少量 Rust 暂未支持的节点协议时，切换到 HarborWing Core 会自动跳过未使用的不兼容槽位，不再阻塞整包切换，也无需手动删除节点。
- **专用频道实时流量监控（流量与进程页）**：常驻展示 Gemini、ChatGPT、Claude、AI 综合及所有自定义频道的实时上传/下载速率、累计流量与活跃连接数；下方 60 秒双曲线波形区支持一键折叠/展开（点击任意频道卡片展开或切换曲线），支持「仅看此频道连接」一键筛选与「补充域名」自定义追加；Rust 内核新增短连接关闭队列确保短请求零漏算。
- **AI 专用域名库扩充 & 卡片联动**：同步扩充 Python 与 Rust 内置 AI 域名组（覆盖 Antigravity / CloudCode / Gemini Web / AI Studio / Vertex / ChatGPT / Claude / Cursor / DeepSeek / OpenRouter 等），并在「代理节点」频道卡片上新增独立行实时速率直达入口。
"""
    elif tag == "v0.6.3":
        notes += """
### v0.6.3 正式版更新

- **现代 Win11 任务栏托盘面板 & 快捷切节点**：全面重构右键托盘菜单（圆角阴影、深浅色与中英文自动同步、单击左键唤出），彻底修复右键菜单挂死问题；支持后台静默切换代理/直连/拦截、系统代理、TUN 开关、一键复制代理地址，以及「切换节点 ▸」二级面板（收藏/低延迟节点 + 一键选最快）。
- **固定哈希运行目录（启动提速 + 告别防火墙反复弹窗）**：单文件启动器改为按内容哈希原子解压至 `%LOCALAPPDATA%\\HarborWing\\runtime\\<hash>\\`，同版本二次启动秒开、自动清理旧缓存，Windows 防火墙仅需授权一次。
- **对外订阅与协议兼容大扩展**：订阅拉取自动适配 `clash.meta` / `ClashVerge` / `Shadowrocket` UA 并支持 `gzip` 与 8 MiB 大配置、自动提取 `proxies:` 避免规则与锚点误杀、支持 `clash://` 一键深链；新增 `tuic` / `anytls` / `hysteria` / `wireguard` / `ssr` 与 `xhttp` / `h2` / `http` / `xtls-rprx-vision-udp443` / 纯数字 `short-id` / uTLS `fingerprint` 兼容；自动跳过「剩余流量/到期时间」假节点作为默认节点；提供精确导入报错与默认关闭的 `skip-cert-verify` 可选兼容开关。
- **订阅流量进度条、节点收藏与休眠自愈**：解析 `Subscription-Userinfo` 展示已用/总流量进度条与剩余天数；支持节点 ★ 收藏置顶；监听 Windows 休眠唤醒与网卡切换自动复检代理并自愈。
- **完整双语、内置更新检查、配置备份与内核优化**：补齐全部中英文界面文案；新增零限流 GitHub 版本检查更新与 JSON 配置备份/换机还原；优化自研核心 Hysteria2 无混淆热路径与 Brutal 窗口，并在 Mihomo 模式下隐藏误导性 Rust 警告。
"""
    elif tag == "v0.6.3-beta.1":
        notes += """
### v0.6.3-beta.1 更新

- **全新 Clash 风格任务栏托盘菜单**：以现代 Win11 圆角阴影自定义面板替换原有灰边右键菜单，自动同步深浅色主题与中英文界面，支持高 DPI 与矢量图标。
- **彻底修复托盘菜单挂死问题**：弹出时主动接管前台焦点，并绑定失焦、`WM_ACTIVATE`、`WM_CANCELMODE`、`Esc` 与托盘折叠区外点检测，点击桌面/任务栏/其他窗口立即自动关闭；单击左键直接唤出工作台。
- **后台静默快捷控制**：托盘内新增顶部状态卡、三段式默认出口切换（代理 / 直连 / 拦截）、系统代理与 TUN 模式胶囊开关、代理启停、代理节点（含节点数角标）、流量与进程、一键复制代理地址及多行悬停提示。
- **任务栏图标微调**：优化圆形飞鸟徽标外环留白与右下角状态点比例，小尺寸下更清晰不裁切。
"""
    elif tag == "v0.6.2":
        notes += """
### v0.6.2 更新

- **启动无缝彻底接管**：无论本机原代理是否已启动，均可自动识别并关闭常见代理软件及内核（先关主界面防拉起再关内核）、自动清理残留回环节点、无节点时自动从本机已有配置导入并跳过信息横幅节点、直接占用原端口并接管系统代理，停止时防断网自动还原直连（可在设置中随时关闭）。
- **排除域名（绕过代理）**：在「分流规则」页新增排除域名管理，支持 `*zhihu.com`、`*.local`、`127.*`、`172.16.*`、`<local>` 等格式，支持一键添加常用服务与局域网、从系统读取、批量编辑与实时热更新，同步生效于 Windows `ProxyOverride` 与代理直连规则。
- **多语言适配（中文 / English）**：顶部工具栏新增 `EN / 中` 一键切换，设置页同步支持语言选择并本地持久化。
- **标题栏主题同步修复**：修复 Windows 10/11 下切换深浅色时原生标题栏偶发白底白字或黑底黑字的 DWM 重绘问题。
"""
    elif tag == "v0.6.1":
        notes += """
### v0.6.1 更新

- **界面与交互升级**：概览新增默认出口三段快捷切换、平滑贝塞尔实时流量曲线、活跃延迟徽章与侧边栏实时速率卡；节点页新增地区快筛药丸、协议分色标签、三格信号强度条、紧凑网格视图切换、整卡点击切节点与流光测速进度条；连接页新增 KPI 统计栏与单行防折行优化。
- **转发吞吐与稳定性优化**：优化 Shadowsocks AEAD / SS-2022 读写分片合并与 64 KiB 边界对齐，消除 1–4 字节尾帧拆包；合并 VMess UDP 请求头与首包写出并加固边界裁剪。
- **多代理共存与实用体验**：包含自动避让 / 继承系统端口与空闲接回、按地区/单节点按需测速、本机代理配置一键迁移、关闭窗口最小化到托盘以及应用原图标无感托管。
"""
    elif tag == "v0.6.0-beta.4":
        notes += """
### 本次更新

- 设置中可选自动避让、继承系统端口或固定端口。继承模式下，原端口空闲约 4 秒后自动接回 TCP 入口，保留备用端口的现有连接。原端口仍用作上游、启用 TUN 或进程规则时不自动接手。
- 保留系统代理的分协议配置与更多绕过规则。新增按地区、搜索结果和单节点测速，支持取消，测速时可继续切换出口。
- 教学页面移至[官方网站](https://vsvnakers.github.io/HarborWing/)和[交互实验室](https://vsvnakers.github.io/HarborWing/lab.html)，不再随客户端打包。
"""
    if beta:
        notes += """
### 体验版说明

使用独立的 Preview 配置目录。推荐先用本地代理模式。
Hysteria2 持续吞吐仍有波动，Windows 进程分流和 TUN 仍需更多真机验证。
TUN 需要管理员权限和可信 Wintun 驱动。反馈时请移除订阅、令牌和个人路径。
"""
    validate_release_text(notes)
    with tempfile.TemporaryDirectory() as folder:
        note = Path(folder) / "notes.md"
        note.write_text(notes, encoding="utf8")
        gh("release", "create", tag, *map(str, paths), "--draft", "--target", sha,
           "--title", "HarborWing " + tag + " · Windows x64", "--notes-file", str(note),
           *(["--prerelease"] if beta else []))
    draft = next(r for r in api("releases?per_page=100") if r["tag_name"] == tag and r["draft"])
    if draft["target_commitish"] != sha or draft["prerelease"] != beta:
        raise RuntimeError("Unexpected draft target")
    verify(draft, files)
    route = "releases/" + str(draft["id"])
    if api("commits/" + branch)["sha"] != sha:
        raise RuntimeError("Branch moved before publication")
    result = api(route, "-X", "PATCH", "-F", "draft=false", "-F", "prerelease=" + str(beta).lower(),
                 "-f", "make_latest=" + str(not beta).lower())
    if result["draft"] or result["prerelease"] != beta or api("commits/" + tag)["sha"] != sha:
        raise RuntimeError("Release verification failed")
    if api("releases/latest")["tag_name"] != (previous if beta else tag):
        raise RuntimeError("Latest check failed")
    for old in eligible(releases, tag):
        url = "releases/" + str(old["id"])
        current = api(url)
        if current["tag_name"] == old["tag_name"] and list(eligible([current], tag)):
            api(url, "-X", "DELETE")
    published = [r for r in api("releases?per_page=100") if not r["draft"]]
    for r in published:
        print("Published:", r["tag_name"], "preview" if r["prerelease"] else "stable")
        if r["tag_name"] == tag:
            for asset in r["assets"]:
                print(asset["browser_download_url"], asset["size"])
    if not any(r["tag_name"] == tag for r in published) or list(eligible(published, tag)):
        raise RuntimeError("Release channel verification failed")
    print(result["html_url"])


if __name__ == "__main__":
    main()
