# 微信连接 Orca 多 Bot 协作指南

本文整理经过全链路实测验证的「微信 <-> Orca 存量单 Bot / 多 Bot」协作架构，供使用 Orca 与本地 AI 助手的开发者（以及你的 AI）直接落地复用。如需让 AI 自动完成盘点与配置，可直接配合 [`AI_SETUP_PROMPT.zh-CN.md`](AI_SETUP_PROMPT.zh-CN.md)（[English](AI_SETUP_PROMPT.md)）使用。

---

## 一、双模式拓扑与双轨网络架构

`wxclaw` 把个人微信变成 Orca 本地智能体团队的移动端入口，支持两种无缝切换的接入模式：
- **模式一（Single Existing Bot 直连模式）**：无需新建任何额外 Bot，直接把你正在使用的 Orca Bot 设为 `front` 入口（`wxclaw init --mode single --front-orca-name <bot> --sync-soul`），完整保留原有 `SOUL.md` 与 `MEMORY.md`。
- **模式二（Front Router + N Specialists 团队模式）**：1 个快模型前台 Bot 承接唯一入口 Webhook 负责秒回轻问答与路由分流，N 个强模型专职后台 Bot 在 `--chat new` 独立会话中异步推进并通过 `outbox.sock` 直回微信（随时可通过 `wxclaw bot add` 与 `wxclaw bot set-front` 从模式一平滑升级）。

```mermaid
flowchart LR
  WX["手机微信 / ClawBot"] <-->|"国内直连 (IPv6/IPv4 交替, 绕过代理)"| Bridge["wxclaw daemon (LaunchAgent + SQLite WAL)"]
  Bridge -->|"AES-128-ECB 解密落盘"| Inbox["inbox_dir/ (不可信数据区)"]
  Bridge -->|"POST Webhook (沿用系统代理 -> 云端中继)"| Hook["Orca Webhook 自动化 (pick 10 字段)"]
  Hook --> Front["前台 Bot (front / 快模型或单存量 Bot)"]
  Front -->|"轻任务直回 (无抬头)"| Sock["outbox.sock (0600 并发 RPC + 内存审批机)"]
  Front -->|"模式二: 重任务 handoff (--chat new)"| Back1["专职 Bot A (自动加【A｜事由】)"]
  Front -->|"模式二: 领域分流"| Back2["专职 Bot B (自动加【B｜事由】)"]
  Back1 -->|"结果直回 / Needs you / approve propose"| Sock
  Back2 -->|"结果直回 / Needs you / approve propose"| Sock
  Back1 -.->|"仅代码/长计算下沉"| Worker["Orca Worker (不直连微信)"]
  Sock -->|"内存凭据 / 锁死主人"| Bridge
```

四个工程原则：
1. **桥接层极薄**：`wxclaw` 只负责微信协议收发、附件加解密、SQLite WAL 台账、路径围栏与所见即所签（WYSIWYS）审批机，**不内置独立大模型、不建第二大脑**。所有理解、记忆和日常规划留在 Orca 内。
2. **四层职责分离**：代码层（Git） / 私有配置层（`~/.config/wxclaw/`：`config.toml` + `bots.json`） / 凭据密钥层（Keychain 默认 / `gopass` / `0600` `secrets.env`） / 运行时数据层（`~/.local/share/wxclaw/`：`state.db`、`inbox/`、`trash/`、`audit.jsonl`）。
3. **双轨网络隔离**：腾讯官方 iLink API（`ilinkai.weixin.qq.com`）使用进程私有直连拨号器（`ProxyHandler({})` + 4s 单地址超时 + IPv6/IPv4 交替拨号），而 Orca Webhook（`hooks.orca.dev`）继续沿用系统代理——零全局代理改动。
4. **手机与桌面生态互补**：手机端用 `wxclaw` 处理随时对话、语音、单文件与引用审批；桌面端群聊合并转发可搭配 [`wxshare`](https://github.com/PiaoyangGuohai1/wxshare)，微信公众号链接归档与全文检索可搭配 [`wxkit`](https://github.com/PiaoyangGuohai1/wxkit)。

---

## 二、`wxclaw` 解决的 8 个核心工程问题

1. **Fail-Closed 主人身份硬锁定**：登录、启动、入站过滤与出站 `reply`/`send`/`approve` 全链路强制绑定单一非空 `owner_user_id`，彻底杜绝向第三方误发消息或附件。
2. **SQLite WAL 索引状态库与旧版自动迁移**：
   - 使用 Python 标准库 `sqlite3`（`PRAGMA journal_mode=WAL; synchronous=NORMAL; busy_timeout=5000;`），按 `meta`、`processed_ids`、`messages`、`message_alt_ids`、`outbound_history`、`outbound_ref_ids`、`sender_contexts` 建索引表，每条入站/出站仅做单行增量事务写入，告别整文件 JSON 重写放大。
   - 升级时若检测到旧版 `state.json`，自动在单次加锁事务内无损迁入 `state.db` 并保留 `0600` `state.json.bak` 备份。
3. **消除服务重启竞态（Socket Readiness Wait）**：`wxclaw service install|start|restart` 在调用 `launchctl` 后主动轮询等待 `outbox.sock` 可连接（默认超时 `15s`），确保重启命令返回时即可立即无损收发 RPC。
4. **自适应连发合并 + 语音快通道**：
   - 独立完整文本与自带微信转写（`voice_item.text`）的纯语音默认跳过 `.silk` 下载，走 **`0.4s` 快窗口**秒级投递；图文连发、短句或续写标点自动扩至 **`1.5s` 完整窗口**合并为单次 Webhook。
5. **并发 `0600` Unix Socket Outbox 与防双发**：
   - 守护进程将凭据缓存在内存，`status` 查询无锁 `<5ms`；发送请求携带 `request_id`（LRU 256 去重）与 `deadline_epoch`（排队超时拒发），写出后遇读异常返回 `outcome unknown` 绝不盲目重发。
6. **服务端 ID 级 Quote Cache（解决微信引用不带原文）**：
   - 出站记录最近 100 条 `server_message_ids` + `from_bot` + `chat_id` + `task_title`；入站引用优先按 ID 精确还原 `matched_outbound`（`id_exact`）或 `matched_inbound`，未命中才走 `>=12` 紧凑字符的唯一前缀匹配（`text_fuzzy`），无法解析则显式标 `ref_unresolved: true`。
7. **存量 Bot 生命周期管理与幂等 `SOUL.md` 托管块**：
   - `wxclaw bot list|add|remove|set-front|sync` 只管理 `<!-- wxclaw:protocol:start --> ... <!-- wxclaw:protocol:end -->` 围栏内部文本（模式二自动生成专职 Bot 路由表），围栏外的用户手写 `SOUL.md` 与 `MEMORY.md` 字节级原样保留；`wxclaw uninstall` 卸载时自动剥离托管标记，不留脏配置。
8. **内存态所见即所签（WYSIWYS）硬门禁 + 独立 `wxclaw guard-hook`**：
   - 详见 [`SECURITY.md`](SECURITY.md)：高风险外发（Gmail/GitHub/Slack/Linear/`git push`）与非 Git 数据删改由 `wxclaw guard-hook` 在 `PreToolUse` 层静态拦截，强制走 `wxclaw approve propose` -> 主人长按引用审批卡打字回复「确认」-> 无参 `wxclaw exec <APR-XXXX>`（非 Git 删除默认进 7 天回收站 `trash`）。

---

## 三、前台 Webhook 配置要点（10 个 `pick` 字段）

参照 [`../examples/orca-webhook-pick.json`](../examples/orca-webhook-pick.json)，为 `front` Bot 配置 Webhook 自动化时，`pick` 须包含以下 10 个字段（新增 `body.approval_event` 用于承接审批放行事件）：

```json
"pick": [
  "body.msg_id",
  "body.text",
  "body.media_paths",
  "body.ref_text",
  "body.matched_outbound",
  "body.matched_inbound",
  "body.ref_unresolved",
  "body.recent_outbound",
  "body.attachment_errors",
  "body.approval_event"
]
```

当 `approval_event.status == "approved"` 时，前台（或单 Bot 模式下的自身）按 `approval_event.orca_target` 与 `approval_event.chat_id` 唤醒原任务对话执行 `wxclaw exec <approval_event.approval_id>`，守护进程自动核验快照/草稿指纹并向主人微信推送 `【执行回执｜APR-XXXX】`。

---

## 四、8 项端到端验收清单

1. **轻问答秒回**：发一句简单问题 -> `0.4s` 快窗口投递，几秒内收到无抬头直回。
2. **纯语音快通道**：发一段手机语音 -> 自动取 `voice_item.text`、跳过 `.silk` 下载，`0.4s` 窗口快速回复。
3. **图文连发合并**：连发文字 + 多张图 -> `1.5s` 窗口合并为单次 Webhook，附件解密至 `inbox_dir/YYYY-MM-DD/`。
4. **模式二专职协同与自动抬头**：重任务 handoff 到专职 Bot `--chat new` -> 完成后直回微信并自动前置 `【Bot｜事由】`（无重复抬头）。
5. **长按引用精准续传**：长按引用专职 Bot 汇报回复「继续」-> `matched_outbound` 按 `id_exact` 精准续传原 `chat_id`。
6. **`Needs you` 双端同步**：Orca 挂出带选项的 `Needs you` -> 手机微信同步收到编号选项，任选一端回复均可推进。
7. **WYSIWYS 硬门禁与 7 天回收站**：在微信会话要求删除非 Git 文件或发邮件 -> `wxclaw guard-hook` 拦截直接操作 -> Bot 调 `wxclaw approve propose` 发单卡 -> 语音回复仅能取消、长按引用打字回复「确认」后 `wxclaw exec <APR-XXXX>` 成功移入 `trash/` 并收到微信执行回执，`wxclaw trash restore <APR-XXXX>` 可无损恢复。
8. **全链路自检与无痕卸载**：运行 `wxclaw doctor --json` 全部检查项通过；测试环境运行 `wxclaw uninstall --yes` 验证服务卸载且 `SOUL.md` 用户原文分毫无损。
