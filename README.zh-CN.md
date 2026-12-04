# wxclaw

**[English](README.md) | [简体中文](README.zh-CN.md)**

超薄、无 OpenClaw 依赖的个人微信 ClawBot（腾讯官方 iLink Bot API）<-> Orca 多 Bot 桥接 CLI 与原生 Orca 插件——内置 SQLite WAL 状态引擎、存量 Bot 双模式无损接入，以及内存态所见即所签（WYSIWYS）敏感操作硬门禁。

`wxclaw` 让个人微信成为本机 Orca 智能体团队的低延迟移动端入口，无需公网 IP、内网穿透或额外部署第二套大模型：入站文字、语音转写、图片与文档经官方 HTTPS 长轮询直达本机，出站回复、AES-128-ECB 加密附件、`Needs you` 双端决策卡与审批卡经 `0600` 并发 Unix 套接字（`outbox.sock`）秒级回传。

## 平台与前置依赖矩阵

| 平台 / 组件 | 凭据后端与常驻方式 | 前置条件 |
|---|---|---|
| **macOS**（`arm64` / `x86_64`） | macOS Keychain（`security -q -i`）+ `launchd` LaunchAgent（`wxclaw service install`） | **Python 3.12+**（`cryptography`、`qrcode`）+ 微信 iLink ClawBot |
| **Linux**（`x86_64` / `arm64`） | `gopass` 或 `0600` `~/.config/wxclaw/secrets.env`（`WXCLAW_SECRET_BACKEND`）+ 用户态 `systemd` 服务（`wxclaw daemon`） | **Python 3.12+**（`cryptography`、`qrcode`）+ 微信 iLink ClawBot |
| **Orca 桌面端**（`>= 1.4.248`） | **推荐搭配**以获得开箱即用的 Webhook 自动化、多 Bot `SOUL.md` 同步与原生侧栏插件；在守护进程/CLI 层为**可选项**（支持向任意接收端投递标准 HTTP JSON Webhook，且 `wxclaw guard-hook` 可独立运行） | 按需选装（`orca plugin install PiaoyangGuohai1/wxclaw`） |

---

## 整体架构与配套生态

`wxclaw` 原生支持两种接入拓扑——60 秒直接挂载你现有的单个 Orca Bot（模式一），后续随时平滑升级为「快前台分流 + 多专职后台 Bot」（模式二）：

```mermaid
flowchart LR
  WX["手机微信 (ClawBot)"] <-->|"iLink 直连 HTTPS (IPv6/IPv4 交替, 绕过系统代理)"| Bridge["wxclaw daemon (LaunchAgent + SQLite WAL)"]
  Bridge -->|"AES-128-ECB 解密落盘"| Inbox["inbox_dir/ (UNTRUSTED DATA)"]
  Bridge -->|"POST Webhook (10 个 pick 字段)"| Hook["Orca Webhook 自动化"]

  subgraph Mode1["模式一：单存量 Bot 直连"]
    Solo["已有 Orca Bot (role=front)"]
  end

  subgraph Mode2["模式二：快前台分流 + N 个专职 Bot"]
    Front["前台接待 Bot (快模型, auto_header=false)"]
    Spec1["专职 Bot A (--chat new, 自动加【A｜事由】)"]
    Spec2["专职 Bot B (--chat new, 自动加【B｜事由】)"]
    Front -->|"重任务 handoff"| Spec1
    Front -->|"领域分流"| Spec2
  end

  Hook --> Solo
  Hook --> Front
  Solo -->|"reply / send / approve propose / exec"| Sock["outbox.sock (0600 并发 RPC + 硬门禁)"]
  Front -->|"轻问答秒回"| Sock
  Spec1 -->|"结果直回 / Needs you / 审批提案"| Sock
  Spec2 -->|"结果直回 / Needs you / 审批提案"| Sock
  Sock -->|"内存凭据 / 锁死绑定主人"| Bridge

  WXShare["wxshare (macOS 分享扩展)"] -.->|"桌面微信群聊合并转发补位"| Solo
  WXKit["wxkit (公众号检索与归档 CLI/MCP)"] -.->|"mp.weixin.qq.com 链接抓取与 FTS5 检索"| Solo
  XHSKit["xhskit (小红书归档与 Vision OCR)"] -.->|"xhslink.com 图文归档与长图 OCR"| Solo
```

### 四仓配套工具矩阵

套件内 4 个同源仓库职责单一、互不强耦合，可按需独立安装：

| 仓库 | 核心职责 | 支持平台 |
|---|---|---|
| **[`wxclaw`](https://github.com/PiaoyangGuohai1/wxclaw)** *(本仓)* | 1:1 手机微信 ClawBot（官方 iLink API）<-> Orca 多 Bot 桥接，支持语音、加密附件、`Needs you` 双端同步与 WYSIWYS 审批卡 | **macOS / Linux** |
| **[`wxshare`](https://github.com/PiaoyangGuohai1/wxshare)** | macOS 原生系统分享扩展（`com.apple.share-services`）+ 防 Zip Slip 解包 CLI，承接桌面微信群聊「合并转发」、卡片与文件 | **macOS** |
| **[`wxkit`](https://github.com/PiaoyangGuohai1/wxkit)** | 零第三方依赖微信公众号（`mp.weixin.qq.com`）全网检索、干净 Markdown 归档与本地中英文 SQLite FTS5 检索引擎（CLI + MCP） | **macOS / Linux / WSL** |
| **[`xhskit`](https://github.com/PiaoyangGuohai1/xhskit)** | 零第三方依赖小红书（`xiaohongshu.com` / `xhslink.com`）图文笔记归档 + macOS 原生 Apple Vision 双语长图 OCR（`xhskit ocr`） | **macOS / Linux** *(Vision OCR 限 macOS)* |

---

## 四层配置与数据分离模型

| 层级 | 默认路径 | 覆盖环境变量 | 存放内容与安全边界 |
|---|---|---|---|
| **1. 代码层** | Git 仓库 / `uv tool` | — | Python 3.12（仅依赖标准库 + `cryptography`、`qrcode`）+ TypeScript Orca 插件（`src/`），零个人数据。 |
| **2. 私有配置层** | `~/.config/wxclaw/`（`config.toml`、`bots.json`） | `WXCLAW_CONFIG_DIR`、`WXCLAW_CONFIG`、`WXCLAW_BOTS_FILE` | `0600` 非机密路径白名单与 Bot 名册；读取时自动兼容旧版 `~/.local/share/wxclaw/bots.json`。 |
| **3. 凭据密钥层** | macOS Keychain / `gopass` / `secrets.env` | `WXCLAW_SECRET_BACKEND` | 保存 `bot_token` 与 Webhook URL。Keychain 通过 `security -q -i` 标准输入写入十六进制，进程参数（`ps`）零明文泄露；`secrets.env` 权限宽于 `0600` 直接拒绝启动。 |
| **4. 运行时状态层** | `~/.local/share/wxclaw/` | `WXCLAW_STATE_DIR`、`WXCLAW_INBOX_DIR` | SQLite WAL 状态库 `state.db`（`synchronous=NORMAL`、`busy_timeout=5000`）、`outbox.sock`（`0600`）、`inbox/`（不可信附件）、`trash/`（7 天回收站）、`audit.jsonl`、`dead_letter/`。 |

> **`v0.1.x` 无损自动迁移**：升级后首次读写时，`wxclaw` 会自动将旧版 `~/.local/share/wxclaw/state.json` 迁移至带索引的 SQLite WAL 数据库 `state.db`，并保留 `0600` 备份 `state.json.bak`；旧版 `~/.local/share/wxclaw/bots.json` 无需手动搬移即可平滑读取。

---

## 快速安装与接入

### 1. 安装 CLI、轻量 Skill 与原生 Orca 插件

```sh
# 安装 wxclaw 命令行工具
uv tool install git+https://github.com/PiaoyangGuohai1/wxclaw
# （国内网络如遇 PyPI 较慢，可追加 --index-url https://pypi.tuna.tsinghua.edu.cn/simple）

# 可选：安装原生 Orca 侧边栏状态面板与底部状态栏插件（需 Orca >= 1.4.248）
orca plugin install PiaoyangGuohai1/wxclaw

# 可选：安装轻量 Agent Skill（skills/wxclaw/SKILL.md，<=150 行，Lean CLI + Thin Skill 零 MCP 开销）
# 全局供 Orca / Codex / Antigravity / OpenCode（~/.agents/skills）与 Claude Code（~/.claude/skills）共用：
mkdir -p ~/.agents/skills/wxclaw && curl -fsSL https://raw.githubusercontent.com/PiaoyangGuohai1/wxclaw/main/skills/wxclaw/SKILL.md -o ~/.agents/skills/wxclaw/SKILL.md
ln -sfn ~/.agents/skills/wxclaw ~/.claude/skills/wxclaw
# （或仅给指定 Orca Bot 挂载：复制或软链至 ~/.orca/bots/<你的Bot名>/skills/wxclaw）
```

想让你的 Orca Bot 自动盘点现有 Bot 并完成全套配置？直接把 **[`docs/AI_SETUP_PROMPT.zh-CN.md`](docs/AI_SETUP_PROMPT.zh-CN.md)** 粘贴发给它即可。

### 2. 选择接入模式（直接复用已有 Bot）

**方案 A —— 模式一（单个存量 Orca Bot 直接接入）：**
```sh
# 完整保留该 Bot 原有 SOUL.md 与 MEMORY.md 正文，仅幂等注入 <!-- wxclaw:protocol:* --> 托管段
wxclaw init --mode single --front-orca-name <你已有的Bot名> --sync-soul
```

**方案 B —— 模式二（1 个快前台路由 Bot + N 个专职后台 Bot）：**
```sh
wxclaw init --mode multi --front-orca-name front-desk --sync-soul
wxclaw bot add assistant --orca-name assistant --display "小助" --route "日常事务、文献调研与多步课题" --sync-soul
wxclaw bot add coder --orca-name code-bot --display "工程" --route "仓库代码开发与排障" --sync-soul
```

### 3. 扫码绑定、保存 Webhook 并启动常驻服务

```sh
# 1) 手机微信扫码绑定个人 ClawBot（强校验并锁死 owner_user_id）
wxclaw login

# 2) 在前台 Bot 的 Orca Webhook 自动化卡片点击 Copy URL 后，无回显写入凭据库：
wxclaw set-webhook --from-clipboard

# 3) 安装并启动 LaunchAgent（自动轮询等待 outbox.sock 就绪，消除重启竞态），随后自检
wxclaw service install
wxclaw doctor
```

---

## Bot 全生命周期与日常管理命令

```sh
# 对比 bots.json 与本机实时 `orca bot list`，检查各 Bot 在线状态与 SOUL.md 协议段同步情况
wxclaw bot list
wxclaw bot list --json

# 新增或更新专职 Bot，并自动刷新前台 Bot SOUL.md 中的分流路由表
wxclaw bot add analyst --orca-name data-bot --display "数据" --route "统计建模与可视化" --sync-soul

# 从模式一平滑升级到模式二：切换新的前台路由 Bot（原前台自动降级为开启抬头的 specialist）
wxclaw bot set-front router --sync-soul

# 移除专职 Bot（当前生效的 front Bot 禁止直接删除；自动清理该 Bot SOUL.md 中的托管标记段）
wxclaw bot remove analyst --sync-soul

# 幂等刷新所有已注册 Bot 的 <!-- wxclaw:protocol:start --> ... <!-- wxclaw:protocol:end --> 区块
wxclaw bot sync

# 诊断、一键升级与运行态排查
wxclaw doctor [--json]
wxclaw update --check [--json]
wxclaw update [--ref <tag|branch>] [--no-post] [--json]
wxclaw status [--json]
wxclaw inbox --limit 20 [--json]
wxclaw dlq list | wxclaw dlq replay <msg_id>
wxclaw service install|start|restart|status|uninstall
```

---

## 所见即所签（WYSIWYS）硬门禁与独立 `wxclaw guard-hook`

手机聊天通道天然混杂「主人手打指令」与「随手转发的外部文本」，仅靠提示词约定不足以拦截高风险误操作。`wxclaw` 内置双层代码级硬门禁：

### 1. 纯内存态加密指纹审批卡（`approve` + `exec` + 7 天回收站 `trash`）
- **零磁盘授权状态**：待批与已批准记录仅存于 `wxclaw daemon` 进程内存（`ApprovalManager`），守护进程重启即自动作废全部未消费审批单（Fail-Closed）；所有状态流转追加写入 `0600` `~/.local/share/wxclaw/audit.jsonl`。
- **单卡完整锁定（WYSIWYS）**：`wxclaw approve propose` 对目标文件快照（大小/`mtime_ns`）、覆盖写暂存文件 SHA-256、Gmail 草稿正文 SHA-256 或命令参数计算规范化指纹，向主人微信发送单条不切分的 `APR-XXXX` 审批卡。
- **严格原始引用校验**：仅当主人长按引用该审批卡（精确匹配原始 `ref_msg.message_item.msg_id`）且打字回复完整确认词（`确认`、`ok`、`yes`）才放行；语音回复**仅允许取消**（防语音转写误差误放行）；带附加修改意见的引用回复直接将原单置为 `superseded` 要求重新提案。
- **非 Git 数据 7 天回收站**：`file_ops` 默认走 `--file-op trash` 移入 `~/.local/share/wxclaw/trash/YYYY-MM-DD/APR-XXXX/`（支持 `wxclaw trash restore <APR-XXXX>` 一键还原；`wxclaw trash prune` 默认跳过 `>=500MB` 大文件，防止静默删库）。

```sh
# 1) 提请将非 Git 文件移入 7 天回收站：
wxclaw approve propose --from-bot assistant --kind file_ops --file-op trash ~/Downloads/old_archive.zip

# 2) 提请发送 Gmail 草稿（消费前通过 `orca gmail search` 二次核验草稿存在且主题未篡改）：
wxclaw approve propose --from-bot assistant --kind gmail_send \
  --draft-id gmail:draft:12345 --to alice@example.com --subject "季度总结" --body-file /tmp/mail.txt

# 3) 提请执行受控外部命令：
wxclaw approve propose --from-bot assistant --kind argv -- git push origin feature/login

# 4) 查询或撤销待批单：
wxclaw approve status [--json]
wxclaw approve cancel APR-7F3A
wxclaw approve cancel --all

# 5) 主人长按引用审批卡打字回复「确认」后，无参消费执行（禁止附加任何额外参数）：
wxclaw exec APR-7F3A
```

### 2. 零外部依赖独立拦截钩子（`wxclaw guard-hook`）
无需安装 `tracekit` 等任何外部工具，即可在 Claude Code 与 Antigravity 中开启会话级 `PreToolUse` 硬拦截：
- **桌面端 `<25ms` 零打扰快通道**：纯标准库极速入口，非微信桌面端会话在 `<25ms` 内直接放行；在 Orca 内通过只读查询 `agent-session-domain.db`（最多向上追溯 3 跳 Coordinator 会话），**仅对微信发起的会话及其派生的 Worker 会话生效**。
- **为什么 Orca 插件不直接挂载全局 `agent.tool.before`**：Orca 插件的 `agent.tool.before` 钩子会拦截宿主机所有工作区的桌面端 Claude Code 工具调用，且事件载荷不含 `ORCA_AGENT_SESSION_ID`。让 Orca 插件专注状态面板与诊断、由原生 `PreToolUse` 运行 `wxclaw guard-hook`，既避免拖慢桌面开发，又能跨 Claude Code 与 Antigravity 精准识别微信会话。

在 **`~/.claude/settings.json`**（Claude Code）中启用：
```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Write|Edit",
        "hooks": [{ "type": "command", "command": "wxclaw guard-hook" }]
      }
    ]
  }
}
```

或在 **`~/.gemini/config/hooks.json`**（Antigravity）中启用：
```json
{
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "run_command|write_file|edit_file",
        "hooks": [{ "type": "command", "command": "wxclaw guard-hook" }]
      }
    ]
  }
}
```

---

## 一键平滑升级（`wxclaw update`）

`wxclaw update` 自动识别安装方式完成原地升级，全程**绝不改动** `~/.config/wxclaw/` 与 `~/.local/share/wxclaw/`：
- **`uv tool` 安装模式**：执行 `uv tool install --force git+https://github.com/PiaoyangGuohai1/wxclaw[@ref]`（未装 `uv` 时给出 `pipx`/`pip` 手动升级命令）。
- **可编辑 Git 仓库模式**：若 `git status --porcelain` 非空则直接拒绝覆盖未提交修改（Fail-Closed）；工作区干净时执行 `git pull --ff-only`（传入 `--ref` 时执行 `git fetch --tags origin` 并打印切换指引）。
- **升级后自动收尾**（传 `--no-post` 可跳过）：若已安装 LaunchAgent 则调用 `wxclaw service restart`（自动轮询等待 `outbox.sock` 就绪），运行 `wxclaw doctor` 汇总自检，并在检测到 Orca CLI 时提示更新插件（`orca plugin update PiaoyangGuohai1.wxclaw`）。

```sh
# 仅查询 GitHub 最新 Release / main 提交并对比本地版本（只读不改文件）：
wxclaw update --check
wxclaw update --check --json

# 一键升级并自动重启守护进程与健康自检：
wxclaw update
wxclaw update --ref v0.2.0
wxclaw update --no-post --json
```

---

## 一键干净卸载（`wxclaw uninstall`）

`wxclaw uninstall` 会平稳停止并移除 LaunchAgent/systemd 服务，并从各已注册 Bot 的 `SOUL.md` 中**仅精准剥离** `<!-- wxclaw:protocol:start --> ... <!-- wxclaw:protocol:end -->` 托管区块，绝不删除你手写的 `SOUL.md` 或 `MEMORY.md` 内容：

```sh
# 停止服务并清理 SOUL.md 托管标记，保留 ~/.config/wxclaw 与 ~/.local/share/wxclaw 数据：
wxclaw uninstall --yes

# 彻底清理（同时删除 Keychain/secrets.env 中的凭据，以及 ~/.config/wxclaw 与 ~/.local/share/wxclaw）：
wxclaw uninstall --purge-data --yes

# 最后卸载 Orca 插件与 CLI 可执行文件：
orca plugin uninstall PiaoyangGuohai1.wxclaw
uv tool uninstall wxclaw
```

---

## 详细文档

- **[`skills/wxclaw/SKILL.md`](skills/wxclaw/SKILL.md)** — 轻量级即插即用 Agent Skill（`<=150` 行，Lean CLI + Thin Skill 零 MCP 开销，适配 Orca / Claude Code / Codex / Antigravity）。
- **[`docs/AI_SETUP_PROMPT.zh-CN.md`](docs/AI_SETUP_PROMPT.zh-CN.md)** ([English](docs/AI_SETUP_PROMPT.md)) — 复制即用的 AI 自动接入提示词（自动发现已有 Orca Bot、配置模式一/模式二并跑通 `wxclaw doctor`）。
- **[`docs/ORCA_MULTI_BOT_GUIDE.md`](docs/ORCA_MULTI_BOT_GUIDE.md)** — 完整双轨网络架构、SQLite WAL 台账与引用路由机制、端到端验收清单。
- **[`docs/SECURITY.md`](docs/SECURITY.md)** — 安全威胁模型、WYSIWYS 硬门禁、非 Git 文件 6 步保护算法与凭据后端对比。
- **[`examples/`](examples/)** — 开箱即用的 `config.toml`、`bots.json`、10 字段 Orca Webhook `pick` 与 `SOUL.md` 托管协议模板。

## 开源许可

[MIT](LICENSE)
