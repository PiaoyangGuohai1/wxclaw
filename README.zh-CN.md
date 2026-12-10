# wxclaw

**[English](README.md) | [简体中文](README.zh-CN.md)**

超薄、无 OpenClaw 依赖的 **个人微信 ClawBot（腾讯官方 iLink Bot API）<-> 任意 AI 智能体** 安全桥接 CLI 与原生 Orca 插件——既推荐搭配 **Orca 多 Bot 编排后端**，也支持零 Orca 依赖直连本地多轮命令行智能体（`claude`、`codex`、`gemini`、`agy`、`opencode`）、带鉴权/HMAC 的自定义 HTTP Webhook，以及零外部进程的 `inbox` 本地拉取队列，内置 SQLite WAL 状态引擎与内存态所见即所签（WYSIWYS）敏感操作硬门禁。

`wxclaw` 让个人微信成为本机任意 AI 助手的低延迟移动端入口，无需公网 IP、内网穿透或额外部署第二套大模型：入站文字、语音转写、图片与文档经官方 HTTPS 长轮询直达本机，出站回复、AES-128-ECB 加密附件、`Needs you` 双端决策卡与审批卡经 `0600` 并发 Unix 套接字（`outbox.sock`）秒级回传。

## 平台与入站后端矩阵

| 平台 / 入站后端 | 凭据与分发机制 | 前置条件 |
|---|---|---|
| **macOS**（`arm64` / `x86_64`） | macOS Keychain（`security -q -i`）+ `launchd` LaunchAgent（`wxclaw service install`） | **Python 3.12+**（`cryptography`、`qrcode`）+ 微信 iLink ClawBot |
| **Linux**（`x86_64` / `arm64`） | `gopass` 或 `0600` `~/.config/wxclaw/secrets.env`（`WXCLAW_SECRET_BACKEND`）+ 用户态 `systemd` 服务（`wxclaw daemon`） | **Python 3.12+**（`cryptography`、`qrcode`）+ 微信 iLink ClawBot |
| **Orca 桌面端**（`>= 1.4.248`） | **推荐多 Bot 编排后端**（`inbound.backend = "webhook"`）：开箱即用 Webhook 自动化、单/多 Bot `SOUL.md` 同步与原生侧栏插件 | 按需选装（`orca plugin install PiaoyangGuohai1/wxclaw`） |
| **独立本地 CLI / 自定义 Webhook / Inbox 队列** | `inbound.backend = "command"`（`claude` / `codex` / `gemini` / `agy` / `opencode` / 自定义 `command_argv`）、自定义鉴权/HMAC Webhook 或 `backend = "inbox"` | 零 Orca / 零 Webhook 即可启动；`wxclaw guard-hook` 与 `file_ops`/`argv` 审批完全独立可用 |

---

## 整体架构与配套生态

`wxclaw` 通过可插拔入站适配器层（`webhook`、`command`、`inbox`）将微信加密收发、防串线台账与 WYSIWYS 硬门禁同下游 Agent 运行时彻底解耦，并重点推荐搭配 **Orca** 实现多智能体协同：

```mermaid
flowchart LR
  WX["手机微信 (ClawBot)"] <-->|"iLink 直连 HTTPS (IPv6/IPv4 交替, 绕过系统代理)"| Bridge["wxclaw daemon (LaunchAgent + SQLite WAL)"]
  Bridge -->|"AES-128-ECB 解密落盘"| Inbox["inbox_dir/ (UNTRUSTED DATA)"]

  Bridge -->|"WebhookAdapter (默认 + 可选 Auth/HMAC)"| Hook["Orca Webhook (推荐) / 自定义 HTTP"]
  Bridge -->|"CommandAdapter (按会话串行非阻塞队列 + 多轮续传)"| CLI["claude / codex / gemini / agy / opencode"]
  Bridge -->|"InboxAdapter (status=queued)"| Pull["外部脚本拉取 (wxclaw inbox --status queued)"]

  subgraph OrcaModes["Orca 多 Bot 协同拓扑 (推荐)"]
    Solo["模式一：单存量 Bot 直连"]
    Front["模式二：快前台路由 + N 个专职 Bot"]
  end

  Hook --> OrcaModes
  OrcaModes -->|"reply / send / approve propose / exec"| Sock["outbox.sock (0600 并发 RPC + 硬门禁)"]
  CLI -->|"auto_stdout (自动防重发) 或 wxclaw reply / approve"| Sock
  Pull -->|"wxclaw reply"| Sock
  Sock -->|"内存凭据 / 锁死绑定主人"| Bridge

  WXShare["wxshare (macOS 分享扩展)"] -.->|"桌面微信群聊合并转发补位"| OrcaModes
  WXKit["wxkit (公众号检索与归档 CLI/MCP)"] -.->|"mp.weixin.qq.com 链接抓取与 FTS5 检索"| OrcaModes
  XHSKit["xhskit (小红书归档与 Vision OCR)"] -.->|"xhslink.com 图文归档与长图 OCR"| OrcaModes
```

### 三种可插拔入站后端（`[inbound]`）

| 后端（`inbound.backend`） | 适用场景 | 多轮会话与安全机制亮点 |
|---|---|---|
| **`webhook`** *(默认，推荐搭配 Orca)* | Orca 模式一（单 Bot 直连）/ 模式二（快前台路由 + 多专职 Bot），或任意 HTTP JSON 服务 | 指数退避重试，支持可选自定义鉴权头（Layer 3 `webhook-auth-token`）与 `X-Wxclaw-Signature-256` HMAC-SHA256 签名（Layer 3 `webhook-hmac-secret`），`config.toml` 零明文密钥。 |
| **`command`** *(独立本地 CLI)* | 不装 Orca，直接将微信桥接到本机 `claude`、`codex`、`gemini`、`agy`、`opencode` 或自定义命令 | 原生多轮 `--resume` / `exec resume` + SQLite `agent_sessions` 滚动摘要兜底；支持微信发 `/new` 或 `/reset` 即时重置会话、长按引用历史回复自动续接对应 `thread_key`、后台按 `thread_key` 串行队列（绝不阻塞长轮询与审批卡）、运行期间持续发送微信「正在输入」心跳、严格禁用 `shell=True` 的单遍占位符展开，并默认注入 `WXCLAW_GATE_ENFORCE=1` 激活独立硬门禁。 |
| **`inbox`** *(本地拉取队列)* | 定时脚本、自定义守护进程或极简离线集成 | 将解密文本与附件路径以 `status="queued"` 存入 `state.db`，任意脚本可通过 `wxclaw inbox --status queued --json` 拉取并用 `wxclaw reply` 回复。 |

> **选型建议**：
> - **最佳方案（长期个人秘书）：`wxclaw` + [Orca](https://github.com/stablyai/orca)（默认 `backend = "webhook"`）** —— 同样**零 API Key** 直接复用本机已登录的 `claude`、`codex`（ChatGPT 订阅）、`agy` 等 CLI，同时补齐了单 CLI 原生缺失的**长期个人记忆治理（`SOUL.md` / `MEMORY.md` 与公私角色隔离）、多话题并发分流不排队，以及桌面端 `Items` 待办看板与 `Needs you` 双端无缝接力**。
> - **极简尝鲜（单线程命令行助手）：`backend = "command"` 直连本机 CLI** —— 无需安装桌面编排端，3 分钟即可在微信远程驱动本机 `claude` / `codex` / `gemini` / `agy` / `opencode` 读写工作区与收发文件，适合轻度单会话问答与临时任务。

### 四仓配套工具矩阵

| 仓库 | 核心职责 | 支持平台 |
|---|---|---|
| **[`wxclaw`](https://github.com/PiaoyangGuohai1/wxclaw)** *(本仓)* | 1:1 手机微信 ClawBot <-> 任意 AI 智能体桥接（Orca 多 Bot、本地 CLI、自定义 Webhook 或 `inbox` 队列），支持语音、加密附件与 WYSIWYS 审批卡 | **macOS / Linux** |
| **[`wxshare`](https://github.com/PiaoyangGuohai1/wxshare)** | macOS 原生系统分享扩展（`com.apple.share-services`）+ 防 Zip Slip 解包 CLI，承接桌面微信群聊「合并转发」、卡片与文件 | **macOS** |
| **[`wxkit`](https://github.com/PiaoyangGuohai1/wxkit)** | 零第三方依赖微信公众号（`mp.weixin.qq.com`）全网检索、干净 Markdown 归档与本地中英文 SQLite FTS5 检索引擎（CLI + MCP） | **macOS / Linux / WSL** |
| **[`xhskit`](https://github.com/PiaoyangGuohai1/xhskit)** | 零第三方依赖小红书（`xiaohongshu.com` / `xhslink.com`）图文笔记归档 + macOS 原生 Apple Vision 双语长图 OCR（`xhskit ocr`） | **macOS / Linux** *(Vision OCR 限 macOS)* |

---

## 四层配置与数据分离模型

| 层级 | 默认路径 | 覆盖环境变量 | 存放内容与安全边界 |
|---|---|---|---|
| **1. 代码层** | Git 仓库 / `uv tool` | — | Python 3.12（仅依赖标准库 + `cryptography`、`qrcode`）+ TypeScript Orca 插件（`src/`），零个人数据。 |
| **2. 私有配置层** | `~/.config/wxclaw/`（`config.toml`、`bots.json`） | `WXCLAW_CONFIG_DIR`、`WXCLAW_CONFIG`、`WXCLAW_BOTS_FILE`、`WXCLAW_INBOUND_*` | `0600` 路径白名单、`[inbound]` 适配器配置与 Bot 名册（严禁在 `config.toml` 写明文密钥）。 |
| **3. 凭据密钥层** | macOS Keychain / `gopass` / `secrets.env` | `WXCLAW_SECRET_BACKEND` | 保存 `bot_token`、可选 Webhook URL 以及可选 `webhook-auth-token` / `webhook-hmac-secret`。Keychain 经 `security -q -i` 标准输入写入十六进制，`ps` 进程参数零泄露；`secrets.env` 权限宽于 `0600` 直接拒绝启动。 |
| **4. 运行时状态层** | `~/.local/share/wxclaw/` | `WXCLAW_STATE_DIR`、`WXCLAW_INBOX_DIR` | SQLite WAL 状态库 `state.db`（含 `messages`、`outbound_history`、`agent_sessions`）、`outbox.sock`（`0600`）、`inbox/`（不可信附件）、`trash/`（7 天回收站）、`audit.jsonl`、`dead_letter/`。 |

> **无损平滑升级**：首次访问时自动将旧版 `state.json` 迁移至 SQLite WAL，并对存量 `state.db` 幂等补建 `agent_sessions` 多轮会话表，100% 兼容现有配置与运行态。

---

## 快速安装与接入

### 1. 安装 CLI、轻量 Skill 与可选 Orca 插件

```sh
# 安装 wxclaw 命令行工具
uv tool install git+https://github.com/PiaoyangGuohai1/wxclaw
# （国内网络如遇 PyPI 较慢，可追加 --index-url https://pypi.tuna.tsinghua.edu.cn/simple）

# 可选（推荐搭配 Orca >= 1.4.248 时安装）：原生 Orca 侧边栏状态面板与状态栏插件
orca plugin install PiaoyangGuohai1/wxclaw

# 可选：安装轻量 Agent Skill（skills/wxclaw/SKILL.md，<=85 行，零 MCP 上下文开销）
mkdir -p ~/.agents/skills/wxclaw && curl -fsSL https://raw.githubusercontent.com/PiaoyangGuohai1/wxclaw/main/skills/wxclaw/SKILL.md -o ~/.agents/skills/wxclaw/SKILL.md
ln -sfn ~/.agents/skills/wxclaw ~/.claude/skills/wxclaw
```

想让你的 AI 助手自动探测环境并完成全套配置？直接把 **[`docs/AI_SETUP_PROMPT.zh-CN.md`](docs/AI_SETUP_PROMPT.zh-CN.md)** 粘贴发给 Orca、Claude Code、Codex 或 Antigravity 即可。

### 2. 选择后端与接入模式

**方案 A —— Orca 多 Bot 协同编排（最佳长期个人秘书方案，默认 `backend = "webhook"`）：**
```sh
# 模式一：单个存量 Orca Bot 直连（完整保留原有 SOUL.md 与 MEMORY.md 手写正文）
wxclaw init --mode single --front-orca-name <你已有的Bot名> --sync-soul

# 或模式二：1 个快前台路由 Bot + N 个专职后台 Bot
wxclaw init --mode multi --front-orca-name front-desk --sync-soul
wxclaw bot add assistant --orca-name assistant --display "小助" --route "日常事务、文献调研与多步课题" --sync-soul
wxclaw bot add coder --orca-name code-bot --display "工程" --route "仓库代码开发与排障" --sync-soul
```

**方案 B —— 独立本地 AI CLI 直连（`backend = "command"`，零 Orca 依赖）：**
```sh
# 内置 5 大 CLI 预设：claude | codex | gemini | agy | opencode
wxclaw init --backend command --preset claude --command-cwd ~/Workspace
```

**方案 C —— 本地拉取队列（`backend = "inbox"`，零 Webhook / 零 Orca 依赖）：**
```sh
wxclaw init --backend inbox
```

### 3. 扫码绑定并启动常驻服务

```sh
# 1) 手机微信扫码绑定个人 ClawBot（强校验并锁死 owner_user_id）
wxclaw login

# 2) 仅 Webhook 模式需要：无回显写入 Orca（或自定义 HTTP）Webhook URL
wxclaw set-webhook --from-clipboard
# （自定义 HTTP Webhook 可选写入鉴权/签名密钥：wxclaw set-webhook --target auth-token | --target hmac-secret）

# 3) 安装并启动 LaunchAgent（自动轮询等待 outbox.sock 就绪），随后自检
wxclaw service install
wxclaw doctor
```

---

## 多轮 CLI 会话、Bot 生命周期与日常管理命令

当使用 `inbound.backend = "command"` 时，`wxclaw` 在 SQLite WAL（`agent_sessions`）中维护多轮上下文，并按 `thread_key` 后台串行调度：
- 在手机微信直接发送 `/new` 或 `/reset` 即可秒级重置当前会话上下文（无需唤醒 CLI）。
- 长按引用某条带特定 `thread_key` 的历史回复，自动续接该会话分支。
- `auto_stdout` 模式下若 CLI 在回合内已主动调用 `wxclaw reply <msg_id>`（例如附带 `--file`），守护进程会自动跳过标准输出回传，彻底杜绝双发。

```sh
# 查看或重置多轮 CLI 会话（SQLite WAL agent_sessions）
wxclaw session list [--json]
wxclaw session reset [thread_key]
wxclaw session reset --all

# 查看近期收件记录，或在 inbox 后端下按状态拉取待处理消息
wxclaw inbox --limit 20 [--json]
wxclaw inbox --status queued --json

# 管理 Orca 或独立模式的 Bot 档案（~/.config/wxclaw/bots.json）
wxclaw bot list [--json]
wxclaw bot add analyst --orca-name data-bot --display "数据" --route "统计建模与可视化" --sync-soul
wxclaw bot set-front router --sync-soul
wxclaw bot remove analyst --sync-soul
wxclaw bot sync

# 诊断（非 webhook 后端自动跳过 orca_cli 检查）、升级与运行态排查
wxclaw doctor [--json]
wxclaw update --check [--json]
wxclaw update [--ref <tag|branch>] [--no-post] [--json]
wxclaw status [--json]
wxclaw dlq list | wxclaw dlq replay <msg_id>
wxclaw service install|start|restart|status|uninstall
```

---

## 所见即所签（WYSIWYS）硬门禁与独立 `wxclaw guard-hook`

手机聊天通道天然混杂「主人手打指令」与「随手转发的外部文本」，`wxclaw` 内置双层代码级硬门禁，在独立 CLI 模式与 Orca 模式下均可完整闭环：

### 1. 纯内存态加密指纹审批卡（`approve` + `exec` + 7 天回收站 `trash`）
- **零磁盘授权状态**：待批与已批准记录仅存于 `wxclaw daemon` 进程内存（`ApprovalManager`），重启即自动作废全部未消费审批单；所有流转追加写入 `0600` `~/.local/share/wxclaw/audit.jsonl`。
- **单卡完整锁定（WYSIWYS）**：对文件快照（大小/`mtime_ns`）、覆盖写暂存 SHA-256 或命令 `argv` 计算规范化指纹，向主人微信发送单张不切分的 `APR-XXXX` 审批卡。
- **严格原始引用校验**：仅当主人长按引用该审批卡（匹配 `ref_msg.message_item.msg_id`）且打字回复完整确认词（`确认`、`ok`、`yes`）才放行；语音仅可取消，带修改意见的引用回复直接将原单置为 `superseded`。
- **独立 `file_ops` / `argv` 与可选 Orca 扩展 `gmail_send`**：`file_ops`（默认进 7 天回收站 `--file-op trash`）与 `argv` **零 Orca 依赖**；`gmail_send` 作为可选 Orca 扩展（`orca gmail`），在未安装 Orca 的环境下会给出清晰的说明并安全拒绝执行。

```sh
# 1) 提请将非 Git 文件移入 7 天回收站（独立 CLI 与 Orca 通用）：
wxclaw approve propose --from-bot front --kind file_ops --file-op trash ~/Downloads/old_archive.zip

# 2) 提请执行受控外部命令（独立 CLI 与 Orca 通用）：
wxclaw approve propose --from-bot front --kind argv -- git push origin feature/login

# 3) 可选 Orca 扩展 —— 提请发送 Gmail 草稿：
wxclaw approve propose --from-bot assistant --kind gmail_send \
  --draft-id gmail:draft:12345 --to alice@example.com --subject "季度总结" --body-file /tmp/mail.txt

# 4) 查询、撤销，或在主人长按引用回复「确认」后无参消费执行：
wxclaw approve status [--json]
wxclaw approve cancel [APR-7F3A | --all]
wxclaw exec APR-7F3A
```

### 2. 零外部依赖独立拦截钩子（`wxclaw guard-hook`）
- **`CommandAdapter` 自动注入**：当 `command_inject_guard = true`（默认）时，`CommandAdapter` 自动向子进程注入 `WXCLAW_GATE_ENFORCE=1` 与 `WXCLAW_INBOUND_MSG_ID=<msg_id>`，无需 Orca 即可对微信触发的本地 CLI 回合强制启用敏感操作拦截。
- **桌面端 `<25ms` 零打扰快通道**：日常桌面端会话在 `<25ms` 内直接放行；在 Orca 内通过只读查询 `agent-session-domain.db`（最多追溯 3 跳 Coordinator），仅对微信发起的会话及其 Worker 生效。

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

## 一键平滑升级与干净卸载

```sh
# 只读检查最新版本或原地升级（绝不改动 ~/.config/wxclaw 与 ~/.local/share/wxclaw）：
wxclaw update --check [--json]
wxclaw update [--ref <tag|branch>] [--no-post] [--json]

# 停止服务并精准剥离 SOUL.md 中的托管标记区块（保留手写 SOUL.md / MEMORY.md 与状态数据）：
wxclaw uninstall --yes
# （加 --purge-data 可一并清理凭据库、~/.config/wxclaw 与 ~/.local/share/wxclaw）
```

---

## 详细文档

- **[`skills/wxclaw/SKILL.md`](skills/wxclaw/SKILL.md)** — 轻量级即插即用 Agent Skill（`<=85` 行，Lean CLI + Thin Skill 零 MCP 开销，适配 Orca / Claude Code / Codex / Gemini CLI / Antigravity / OpenCode）。
- **[`docs/AI_SETUP_PROMPT.zh-CN.md`](docs/AI_SETUP_PROMPT.zh-CN.md)** ([English](docs/AI_SETUP_PROMPT.md)) — 复制即用的 AI 自动接入提示词（支持 Orca 模式一/二、独立本地 CLI 与收件队列）。
- **[`docs/ORCA_MULTI_BOT_GUIDE.md`](docs/ORCA_MULTI_BOT_GUIDE.md)** — 完整双轨网络架构、SQLite WAL 台账与引用路由机制、端到端验收清单。
- **[`docs/SECURITY.md`](docs/SECURITY.md)** — 安全威胁模型、WYSIWYS 硬门禁、非 Git 文件 6 步保护算法与凭据后端对比。
- **[`examples/`](examples/)** — 开箱即用的 `config.toml`、`bots.json`、10 字段 Orca Webhook `pick` 与 `SOUL.md` 托管协议模板。

## 开源许可

[MIT](LICENSE)
