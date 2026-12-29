# 参与贡献 · Contributing to HarborWing

感谢你关注 **HarborWing**！本项目目前由个人业余时间维护，非常欢迎通过 Issue 反馈问题、提出建议或提交 Pull Request。由于维护精力有限，回复与合并可能存在一定延迟，感谢理解。

---

## 1. 反馈 Bug 或提出建议（Issues）

提交前建议先在 [Issues](https://github.com/vsvnakers/HarborWing/issues) 中搜索，确认是否已有同类问题。

**反馈 Bug 时，请尽量包含：**
- **版本与形态**：例如 `v0.6.3` / `v0.6.4-beta.2`，以及使用的是桌面版还是网页版
- **系统环境**：操作系统版本（如 Windows 11 24H2 / macOS / Linux）
- **复现步骤**：按步骤描述如何触发问题，以及预期结果与实际表现
- **必要截图或报错信息**：可附上界面报错文案或脱敏后的运行日志

> **隐私安全提醒**：请务必在提交前**移除真实订阅链接、节点地址、UUID / 密码、令牌及本机个人目录路径**，切勿在公开 Issue 中上传敏感配置。

**提出功能建议时**，欢迎简述你的使用场景和期望效果，方便评估是否适合纳入项目规划。

---

## 2. 分支约定与 Pull Request

- `main`：稳定正式版分支，仅用于发布正式版本。
- `develop`：日常开发与体验版分支，**所有代码贡献请基于 `develop` 创建分支并向 `develop` 发起 PR**。

**提交 PR 的基本要求：**
1. **较大改动先沟通**：新增大型功能或架构调整前，建议先开 Issue 讨论，避免重复投入。
2. **保持改动聚焦**：单个 PR 尽量只解决一个问题或完成一项功能，提交说明清晰明了。
3. **不提交无关与敏感文件**：请勿包含编译产物（`dist/`、`build/`）、临时日志、本地配置或个人路径。
4. **通过基础测试**：提交前请在本地运行相关测试，确保没有破坏既有功能。

---

## 3. 本地开发与测试

```bash
# 安装 Python 依赖
pip install -r requirements.txt

# 源码直接启动
python HarborWing.pyw

# 运行单元测试（PowerShell）
$env:PYTHONPATH="src"; python -m unittest discover -s tests -v

# 检查前端脚本语法
node --check desktop/shell.js && node --check desktop/i18n.js
```

---

## 4. 安全问题与社区约定

- **安全漏洞**：如发现可能影响用户本地安全的隐患，请勿在公开 Issue 中披露利用细节，请通过 GitHub 仓库的 **Security → Advisories** 私密报告。
- **友善交流**：请保持理性、尊重与建设性的沟通；本项目仅用于合法合规的网络学习、开发调试与本地代理管理。
