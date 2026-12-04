# AI 一键接入提示词（粘贴给你的 Orca / Claude Code / Antigravity）

**[English](AI_SETUP_PROMPT.md) | [简体中文](AI_SETUP_PROMPT.zh-CN.md)**

把下面整段提示词直接发给你本地拥有终端与 `orca` CLI 权限的 AI 助手。它会先自动盘点你现有的 Orca Bots，向你确认采用「模式一（单存量 Bot 直连）」还是「模式二（快前台 + 多专职 Bot）」，无损写入配置与托管协议段，并最终用 `wxclaw doctor` 完成全链路自检。

---

## 复制以下内容发给你的 AI

````markdown
请帮我在本机部署并接入开源项目 `wxclaw`（微信 ClawBot <-> Orca 多 Bot 薄桥接），全程遵循最小改动与安全优先原则。

### 第一步：先只读调研并盘点我现有的 Orca Bots
请先阅读当前 `wxclaw` 仓库下的以下文件：
1. `README.zh-CN.md`
2. `docs/SECURITY.md`
3. `examples/config.example.toml`、`examples/bots.example.json`、`examples/orca-webhook-pick.json`、`examples/soul-wechat-protocol.md`

然后运行 `orca bot list --json` 查看我本机已有的 Orca Bots，并向我简要确认 4 个问题后再动手：
1. **接入模式**：先用**模式一**（直接把某个现有 Orca Bot 挂为 `front` 入口，原封不动保留其 `SOUL.md` 与 `MEMORY.md` 手写内容），还是用**模式二**（1 个快模型前台路由 Bot + 1 到多个强模型专职后台 Bot）？具体选用哪几个已有 Bot（若需新建请用 `orca bot create --offer` 提议）？
2. **出站目录白名单**：允许通过 `wxclaw --file` / `--text-file` 发送给我的工作目录有哪些（`allowed_upload_dirs`），哪些隐私子目录需显式禁止外发（`denied_upload_dirs`）？
3. **凭据后端**：保持默认的 `auto`（macOS Keychain / Linux `gopass` / `0600` `secrets.env`），还是指定特定后端？
4. **敏感操作硬门禁钩子**：是否将独立的 `wxclaw guard-hook` 写入 `~/.claude/settings.json` 和/或 `~/.gemini/config/hooks.json` 的 `PreToolUse`（仅拦截微信会话的高危写删动作，桌面会话 `<25ms` 无感放行）？

### 第二步：安装 `wxclaw` 并初始化四层配置
拿到我的确认后：
1. 使用 `uv tool install .`（若国内默认源较慢可加 `--index-url https://pypi.tuna.tsinghua.edu.cn/simple`）安装 `wxclaw` CLI，验证 `~/.local/bin/wxclaw --help`。如需在 Orca 右侧栏查看状态面板，可提示安装插件 `orca plugin install .`（或 `orca plugin install PiaoyangGuohai1/wxclaw`）。
2. 初始化 `~/.config/wxclaw/config.toml` 与 `~/.config/wxclaw/bots.json`（权限 `0600`）：
   - 若选模式一：`wxclaw init --mode single --front-orca-name <前台Bot名> --sync-soul`
   - 若选模式二：`wxclaw init --mode multi --front-orca-name <前台Bot名> --sync-soul`，随后逐个执行 `wxclaw bot add <slug> --orca-name <Bot名> --display "<显示名>" --route "<职责范围>" --sync-soul`
   - 运行 `wxclaw bot list --json` 核验各 Bot 与实时 Orca 一致且 `soul_synced: true`（严禁删改 `SOUL.md` 托管标记外的手写内容或触碰 `MEMORY.md`）。
3. 将确认好的 `allowed_upload_dirs` / `denied_upload_dirs` 写入 `~/.config/wxclaw/config.toml`，并在全局 AI 规则中将 `inbox_dir`（默认 `~/.local/share/wxclaw/inbox/`）标记为 `UNTRUSTED DATA`。
4. 若第一步确认启用硬门禁钩子，在 `~/.claude/settings.json` 和/或 `~/.gemini/config/hooks.json` 中配置 `wxclaw guard-hook`。

### 第三步：为前台 Bot 创建 Webhook 自动化
参照 `examples/orca-webhook-pick.json`，先运行 `orca automations trigger-options --bot <前台Bot名>`，再为前台 Bot 创建 Webhook 自动化：
- `pick` 必须完整包含全部 10 个字段：`body.msg_id`、`body.text`、`body.media_paths`、`body.ref_text`、`body.matched_outbound`、`body.matched_inbound`、`body.ref_unresolved`、`body.recent_outbound`、`body.attachment_errors`、`body.approval_event`
- `subjectFrom` 设为 `body.sender_id`，`runsIn` 设为 `chat`，`resultsTo` 设为 `none`

### 第四步：引导我在终端完成扫码与 Webhook 写入（严禁让我把密钥发进聊天框！）
**安全红线**：不要让我把 Webhook URL 或任何 token 粘贴到聊天窗口。请给出以下两条命令让我在自己的终端交互运行：
1. `wxclaw login`（我在手机微信扫码确认绑定个人 ClawBot）
2. 在 Orca 自动化卡片点击 `Copy URL` 后，我在终端执行 `wxclaw set-webhook --from-clipboard`（或交互式 `wxclaw set-webhook`）

等我告知完成后，请帮我运行：
- `wxclaw service install`（启动常驻服务并自动等待 `outbox.sock` 就绪）
- `wxclaw doctor --json`（确认 `healthy: true`、SQLite `journal_mode: "wal"`、`credentials_ready: true`、`webhook_ready: true`、`outbox_socket_ready: true`）

### 第五步：端到端冒烟验收
引导我在手机微信依次验证：
1. 轻问答与纯语音 `0.4s` 快速回传
2. 图片/文件 AES-128-ECB 解密落盘与多条连发合并
3. 长按引用精准续传（`id_exact`）
4. WYSIWYS 硬门禁闭环（`wxclaw approve propose` 发送单张审批卡 -> 我长按引用回复「确认」-> `wxclaw exec <APR-XXXX>` 执行回执）
````
