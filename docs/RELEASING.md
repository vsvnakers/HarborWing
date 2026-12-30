# Windows 发行流程

长期保留 main 稳定分支和 develop 体验分支。功能分支从 develop 创建，完成后通过 PR 回到 develop。
不要把本地快照分支推到远端。合入前检查 git diff、配置样例、图片元数据和提交作者。

## 发布

本流程的版本号和 GitHub Release 仅用于 Windows x64。iOS 的版本号与构建号由 `native/ios/project.yml` 单独管理。同步 iOS 源码不触发 iOS 分发，Windows 发版也不修改 iOS 版本。

普通 push、PR、手动运行仅构建和检查。仅仓库自身两个长期分支的 push 事件可发布。
更新 native/windows/Launcher.cs 和 src/updater.py 中的版本，确认最后一条提交消息只有以下格式的一行，替换为更高的版本。

- develop 使用 `Release HarborWing v0.6.0-beta.1`
- main 使用 `Release HarborWing v0.6.0`

标签由工作流创建，无需预先打标签。分支头变动时停止发布。
体验版与稳定版配置分开，两个入口分别打包双内核和仅 Rust 内核，生成四个 EXE。
先检查草稿中每个文件的 SHA-256，再发布并验证标签和 Latest。
体验版仅保留最新一个已发布 beta Release（自动清理更低版本的 beta）；正式版 Release（如 v0.6.1、v0.6.2）永久保留，不自动删除。始终保留 Git 标签、草稿和其他命名方式的版本。
若发现同名草稿或标签，先人工核对其来源及内容，工作流不会自动覆盖。

## 本地验证

使用 Windows x64、Python 3.12、Rust MSVC、Node.js 和 WebView2。
准备好已核验的 Mihomo 1.19.20 并用 HARBORWING_CORE 指定它。
在开发终端运行以下命令。正式版移除 --preview。

```powershell
python scripts/build_windows.py --test-suite --preview
python scripts/audit_release.py --preview
python scripts/build_windows.py --rust-only --preview
python scripts/audit_release.py --rust-only --preview
```
