# AI 一键接入提示词（适配 Orca / Claude Code / Codex / Gemini / Antigravity / OpenCode）

**[English](AI_SETUP_PROMPT.md) | [简体中文](AI_SETUP_PROMPT.zh-CN.md)**

把下面整段提示词直接发给你本地拥有终端权限的任意 AI 助手。它会先只读探测你本机已安装的智能体环境，向你确认采用 **Orca 多 Bot 编排（推荐）** 还是 **独立本地 CLI 直连 / 自定义 Webhook / 本地收件队列**，无损完成配置，并用 `wxclaw doctor` 完成全链路验收。

---

## 复制以下内容发给你的 AI

````markdown
请帮我在本机部署并接入开源项目 `wxclaw`（个人微信 ClawBot <-> 任意 AI 智能体安全薄桥接），全程遵循最小改动与安全优先原则。

### 第一步：先只读调研并探测本机智能体环境
请先阅读当前 `wxclaw` 仓库下的以下文件：
1. `README.zh-CN.md`
2. `docs/SECURITY.md`
3. `examples/config.example.toml`、`examples/bots.example.json`、`examples/orca-webhook-pick.json`、`examples/soul-wechat-protocol.md`

随后检查本机是否安装了 `orca`（`orca bot list --json`）或本地命令行 AI（`claude`、`codex`、`gemini`、`agy`、`opencode`），向我简要确认 4 个问题后再动手：
1. **入站后端与拓扑选择**：
   - **Orca 多 Bot 编排（推荐）**：选**模式一**（单个存量 Orca Bot 直连，原封不动保留其 `SOUL.md` 与 `MEMORY.md` 手写内容）还是**模式二**（1 个快模型前台路由 Bot + N 个专职后台 Bot）？
   - **独立本地 CLI 直连（`command`，零 Orca 依赖）**：直接桥接本机 `claude`、`codex`、`gemini`、`agy`、`opencode` 或自定义 `command_argv`（内置 SQLite 多轮续传与按会话串行非阻塞队列）？
   - **自定义 HTTP Webhook 或本地拉取队列（`inbox`）**：推送到自定义鉴权/HMAC Webhook 服务，或仅解密入库由外部脚本通过 `wxclaw inbox --status queued` 消费？
2. **出站目录白名单**：允许通过 `wxclaw --file` / `--text-file` 发送给我的目录有哪些（`allowed_upload_dirs`），哪些隐私子目录需显式禁止外发（`denied_upload_dirs`）？
3. **凭据后端**：保持默认的 `auto`（macOS Keychain / Linux `gopass` / `0600` `secrets.env`），还是指定特定后端？
4. **敏感操作硬门禁钩子**：是否将独立的 `wxclaw guard-hook` 写入 `~/.claude/settings.json` 和/或 `~/.gemini/config/hooks.json` 的 `PreToolUse`（仅拦截微信会话的高危写删动作，桌面会话 `<25ms` 无感放行）？

### 第二步：安装 `wxclaw` 并初始化四层配置
拿到我的确认后：
1. 使用 `uv tool install .`（若国内默认源较慢可加 `--index-url https://pypi.tuna.tsinghua.edu.cn/simple`）安装 `wxclaw` CLI，验证 `~/.local/bin/wxclaw --help`。若使用 Orca，可提示选装侧边栏状态插件 `orca plugin install .`（或 `orca plugin install PiaoyangGuohai1/wxclaw`）。
2. 初始化 `~/.config/wxclaw/config.toml` 与 `~/.config/wxclaw/bots.json`（权限 `0600`）：
   - **独立本地 CLI 模式**：`wxclaw init --backend command --preset <claude|codex|gemini|agy|opencode> [--command-cwd ~/Workspace]`
   - **本地收件队列模式**：`wxclaw init --backend inbox`
   - **Orca 模式一**：`wxclaw init --mode single --front-orca-name <前台Bot名> --sync-soul`
   - **Orca 模式二**：`wxclaw init --mode multi --front-orca-name <前台Bot名> --sync-soul`，随后逐个执行 `wxclaw bot add <slug> --orca-name <Bot名> --display "<显示名>" --route "<职责范围>" --sync-soul`
3. 将确认好的 `allowed_upload_dirs` / `denied_upload_dirs` 写入 `~/.config/wxclaw/config.toml`，并在全局 AI 规则中将 `inbox_dir`（默认 `~/.local/share/wxclaw/inbox/`）标记为 `UNTRUSTED DATA`。
4. 若第一步确认启用硬门禁钩子，在 `~/.claude/settings.json` 和/或 `~/.gemini/config/hooks.json` 中配置 `wxclaw guard-hook`（`CommandAdapter` 也会自动注入 `WXCLAW_GATE_ENFORCE=1`）。

### 第三步：创建 Orca Webhook 自动化（仅当 `backend = "webhook"` 搭配 Orca 时执行）
参照 `examples/orca-webhook-pick.json`，先运行 `orca automations trigger-options --bot <前台Bot名>`，再为前台 Bot 创建 Webhook 自动化：
- `pick` 必须完整包含全部 10 个字段：`body.msg_id`、`body.text`、`body.media_paths`、`body.ref_text`、`body.matched_outbound`、`body.matched_inbound`、`body.ref_unresolved`、`body.recent_outbound`、`body.attachment_errors`、`body.approval_event`
- `subjectFrom` 设为 `body.msg_id`（切勿设为 `body.sender_id`，否则上一条未跑完时连发的下一条消息会被折叠进同一 run 而丢触发），`runsIn` 设为 `chat`，`resultsTo` 设为 `none`

### 第四步：引导我在终端完成扫码与凭据写入（严禁让我把密钥发进聊天框！）
**安全红线**：不要让我把 Webhook URL、鉴权 Token 或任何密钥粘贴到聊天窗口。请给出以下命令让我在自己的终端交互运行：
1. `wxclaw login`（我在手机微信扫码确认绑定个人 ClawBot）
2. *（仅 Webhook 模式需要）* `wxclaw set-webhook --from-clipboard`（若自定义 Webhook 需鉴权头或 HMAC 签名，可运行 `wxclaw set-webhook --target auth-token` / `--target hmac-secret`）

等我告知完成后，请帮我运行：
- `wxclaw service install`（启动常驻服务并自动等待 `outbox.sock` 就绪）
- `wxclaw doctor --json`（确认 `healthy: true`、SQLite `journal_mode: "wal"`、`credentials_ready: true`、`outbox_socket_ready: true`）

### 第五步：端到端冒烟验收
引导我在手机微信依次验证：
1. 轻问答、纯语音转写与多轮会话记忆（`wxclaw session list`、微信发 `/reset` 重置上下文）
2. 图片/文件 AES-128-ECB 解密落盘与多条连发合并
3. 长按引用精准续传（`id_exact`）
4. WYSIWYS 硬门禁闭环（`wxclaw approve propose` 发送单张审批卡 -> 我长按引用回复「确认」-> `wxclaw exec <APR-XXXX>` 执行回执）
````
