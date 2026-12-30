# 工作台如何控制转发

[返回首页](../README.md)　·　[一次请求的细节](GUIDE.md)　·　[交互实验](index.html)

## 三层边界

| 目录 | 职责 | 建议从这里读起 |
| --- | --- | --- |
| [desktop](../desktop/) | 页面、配色、图标、图表与编辑草稿 | [shell.js](../desktop/shell.js) |
| [native/windows](../native/windows/) | 单文件启动器、WebView2、窗口消息和托盘 | [WingView.cs](../native/windows/WingView.cs) |
| [src](../src/) | 业务状态、订阅、规则、网络和进程生命周期 | [service.py](../src/service.py) |
| [native/traffic](../native/traffic/) | 大量连接的排序与截取 | [lib.rs](../native/traffic/src/lib.rs) |
| [tests](../tests/) | 单元测试、真实内核回环测试、桌面与打包自检 | [test_service.py](../tests/test_service.py) |
| [scripts](../scripts/) | SDK 校验、原生组件编译、文件白名单和打包 | [build_windows.py](../scripts/build_windows.py) |
| [docs](./) | 教学文档、离线 SVG、移动端规则工具和截图 | [index.html](index.html) |

## 控制路径与请求路径

~~~mermaid
flowchart TD
  UI[本地页面] -->|界面命令| View[Windows 窗口]
  View -->|标准输入输出| Service[Python 服务]
  Service -->|生成配置| Core[所选代理内核]
  Core -->|统计采样| Service
  Service -->|摘要与采样| View
  Client[应用] -->|HTTP 或 SOCKS| Core
  TUN[虚拟网卡] --> Core
  Core -->|直连| Site[目标站]
  Core -->|代理| Node[远程节点]
  Node --> Site
  Core -->|拒绝| Stop[结束连接]
~~~

打开 EXE 时，[启动器](../native/windows/Launcher.cs) 将白名单资源展开到独立的临时目录。Python 运行 [wing.py](../src/wing.py)，启动窗口并处理逐行 JSON 消息。WebView2 将虚拟域名映射到本地资源，页面无需启动 HTTP 服务。窗口只允许加载入口页面。用户输入的订阅交由服务解析，状态快照只返回节点显示字段和订阅域名。

点击「使用」会触发 select。服务先验证节点序号，再由 [bridge.py](../src/bridge.py) 把规则编译为内核配置。已运行智能选择组时可以更新选择器，否则需要重启内核。Mihomo 控制接口使用随机回环端口与临时令牌。Rust 内核使用父子进程管道。用户请求直接进入内核，网页渲染和 Python 控制消息不承载业务数据。

## 浏览器独立入口

[panel.py](../src/panel.py) 在显式启用时监听 IPv4 回环地址。[browser.js](../desktop/browser.js) 将相同的界面命令转换为本机 HTTP 请求，按事件序号取回状态变化和速率。静态文件仅按白名单提供。服务仅接受匹配 Host、Origin、JSON 类型和会话令牌的 API 请求。令牌通过首次启动链接的片段传给页面，前端立即清除地址栏片段并仅保存到标签页的 sessionStorage。服务重启时重新生成令牌。

桌面和网页共享 Service，只有第一次授权轮询成功后，桌面窗口关闭才会保留后台服务。Windows 上再次启动网页入口通过命名事件通知运行中的实例打开授权页。仅网页模式不启动 WingView.exe。管理端口只能访问本机，请勿通过端口映射对外开放。

## 从例子读懂端口

假设 Windows 的上游是 127.0.0.1:9321，工作台首选端口也填了 9321。[inherit.py](../src/inherit.py) 会避开上游端口和已占用端口。假如概览显示 127.0.0.1:18420，应用应填写 18420。这样请求会先到工作台，再到 9321。继续使用原系统设置的应用仍会直接访问 9321，工作台看不到这些流量。

更换上游时，工作台对比系统快照并重新加载。新的上游若指向工作台当前监听端口，会阻止循环转发。监听端口变更后，手动指定旧端口的应用需要更新。跟随和接管互斥，退出接管时先检查备份与注册表是否冲突。

## 观察连接和故障切换

- **曲线**　用两次累计字节差除以采样间隔。例如 1.25 秒增加 655360 字节，速率为 524288 B/s，即 512 KiB/s。重启内核时清空历史，避免累计值重置后出现尖峰。
- **归属**　先读内核的进程名或路径。缺失时，[processes.py](../src/processes.py) 仅为回环 TCP 连接查找客户端端口和进程。短连接可能在查询前消失。权限不足时保留内核提供的字段。
- **切换**　[health.py](../src/health.py) 按失败次数和冷却时间判断。候选每批最多五个，在首个有响应的批次中选择延迟最低者，切换后读回确认。全部失败时保留原出口。已建立的 TCP 连接不会迁移。
- **配置**　Windows 当前账户 DPAPI 保护持久配置。保存使用临时文件替换。订阅更新比对来源留存的节点指纹，本地手动改名后的节点受到保留，更新时可能产生新条目。

## Rust 的使用范围

连接数超过 500 时，[ranking.py](../src/ranking.py) 将每条连接的两项无符号字节计数传给 Rust。Rust 用 128 位和避免溢出，先分区，再排序前 500 条，同流量保留输入顺序。返回索引后才查询进程和展开节点名称。未构建 DLL 时使用 Python 的 heapq.nlargest。两条路径共用随机数据一致性测试。

[HarborWing Core](CORE.md) 是独立的 Rust 转发进程，负责连接、分流和双向数据复制。排序库用于两个内核的监控页面。

## Windows 托盘验收

桌面启动后，在通知区域和隐藏图标中查找 HarborWing。先确认图标存在，再验证左键恢复窗口、右键打开菜单、关闭窗口后仍可从托盘恢复。检查菜单时不必切换系统代理、节点或 TUN。若看不到图标，可先最小化到任务栏，避免关闭窗口导致应用退出。

[窗口程序](../native/windows/WingView.cs) 通过 `Shell_NotifyIcon` 注册托盘。桌面自测成功只代表启动、页面和内核等自测通过，托盘注册结果要单独核对。若日志显示 `Native tray registered: False`，请保留该结果并记录运行环境。受限桌面返回「拒绝访问」时，仍需在普通交互式桌面复验。不要为了测试直接启动第二个不同版本的常规实例，它可能接替正在运行的版本。

## 复现桌面截图

从仓库根目录执行以下命令。截图测试在隔离目录使用本机回环传输，约需一分钟。它不读真实订阅，也不切换系统代理或 TUN。

~~~powershell
$env:PYTHONPATH = "$PWD\src"
python scripts/build_view.py
python tests/check_view.py
~~~

测试截图保留在 build/，可能包含本机临时端口和时间。公开预览使用 python tests/preview.py 单独渲染的演示数据。打包自检使用短流程，仅检查页面、进入设置的确认框、规则草稿和两种主题。
