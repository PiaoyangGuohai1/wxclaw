# wxclaw

**[English](README.md) | [简体中文](README.zh-CN.md)**

Thin, OpenClaw-free 1:1 **Personal WeChat ClawBot (official Tencent iLink Bot API) <-> Any AI Agent** secure bridge CLI & native Orca plugin—supporting **Orca multi-bot orchestration (recommended)**, standalone multi-turn local CLIs (`claude`, `codex`, `gemini`, `agy`, `opencode`), authenticated/HMAC custom HTTP Webhooks, and a zero-process `inbox` pull queue, backed by SQLite WAL state storage and an in-memory WYSIWYS hard approval gate.

`wxclaw` connects your personal WeChat account to local AI agents without opening any public port or running a second LLM brain: inbound text, voice transcripts, images, and documents arrive via HTTPS long-polling, while replies, AES-128-ECB encrypted attachments, `Needs you` option cards, and cryptographic approval cards flow back over a concurrent `0600` Unix Domain Socket (`outbox.sock`).

## Platform × Backend Prerequisites

| Platform / Backend | Secret / Dispatch Layer | Prerequisites |
|---|---|---|
| **macOS** (`arm64` / `x86_64`) | macOS Keychain (`security -q -i`) + `launchd` LaunchAgent (`wxclaw service install`) | **Python 3.12+** (`cryptography`, `qrcode`) + WeChat iLink ClawBot |
| **Linux** (`x86_64` / `arm64`) | `gopass` or `0600` `~/.config/wxclaw/secrets.env` (`WXCLAW_SECRET_BACKEND`) + user `systemd` unit (`wxclaw daemon`) | **Python 3.12+** (`cryptography`, `qrcode`) + WeChat iLink ClawBot |
| **Orca Desktop** (`>= 1.4.248`) | **Recommended multi-bot backend** (`inbound.backend = "webhook"`): turnkey Webhook automation, single-bot / multi-bot `SOUL.md` sync, and native sidebar plugin | Optional (`orca plugin install PiaoyangGuohai1/wxclaw`) |
| **Standalone Local CLI / Custom Webhook / Inbox** | `inbound.backend = "command"` (`claude` / `codex` / `gemini` / `agy` / `opencode` / custom `command_argv`), authenticated/HMAC HTTP Webhook, or `backend = "inbox"` | Zero Orca or webhook required; `wxclaw guard-hook` & `file_ops`/`argv` approvals run 100% standalone |

---

## Architecture & Companion Ecosystem

`wxclaw` decouples WeChat transport & WYSIWYS security from your agent runtime through three pluggable inbound adapters (`webhook`, `command`, `inbox`), with **Orca** as the recommended multi-bot orchestration backend:

```mermaid
flowchart LR
  WX["Mobile WeChat (ClawBot)"] <-->|"Direct iLink HTTPS (IPv6/IPv4, bypasses proxy)"| Bridge["wxclaw daemon (LaunchAgent + SQLite WAL)"]
  Bridge -->|"AES-128-ECB decrypt"| Inbox["inbox_dir/ (UNTRUSTED DATA)"]

  Bridge -->|"WebhookAdapter (default + optional Auth/HMAC)"| Hook["Orca Webhook (Recommended) / Custom HTTP"]
  Bridge -->|"CommandAdapter (per-thread serial queue + multi-turn)"| CLI["claude / codex / gemini / agy / opencode"]
  Bridge -->|"InboxAdapter (status=queued)"| Pull["External Consumer (wxclaw inbox --status queued)"]

  subgraph OrcaModes["Orca Multi-Bot Topologies (Recommended)"]
    Solo["Mode 1: Single Existing Bot"]
    Front["Mode 2: Front Router + Specialist Bots"]
  end

  Hook --> OrcaModes
  OrcaModes -->|"reply / send / approve propose / exec"| Sock["outbox.sock (0600 RPC + WYSIWYS Gate)"]
  CLI -->|"auto_stdout (dedup) or wxclaw reply / approve"| Sock
  Pull -->|"wxclaw reply"| Sock
  Sock -->|"Owner-locked in-memory creds"| Bridge

  WXShare["wxshare (macOS Share Extension)"] -.->|"Desktop WeChat merged group chats"| OrcaModes
  WXKit["wxkit (Official Account CLI/MCP)"] -.->|"mp.weixin.qq.com URL fetch & FTS5 archive"| OrcaModes
  XHSKit["xhskit (Xiaohongshu + Vision OCR CLI)"] -.->|"xhslink.com notes & slide OCR"| OrcaModes
```

### Pluggable Inbound Backends (`[inbound]`)

| Backend (`inbound.backend`) | Best For | Multi-Turn & Security Highlights |
|---|---|---|
| **`webhook`** *(default, recommended with Orca)* | Orca Mode 1 (single bot) / Mode 2 (front router + N specialists), or any HTTP JSON service | Exponential backoff retries, optional custom auth header (`webhook-auth-token`) and `X-Wxclaw-Signature-256` HMAC (`webhook-hmac-secret`) stored in Layer 3 secrets. |
| **`command`** *(standalone CLI)* | Running `claude`, `codex`, `gemini`, `agy`, `opencode`, or custom `command_argv` directly without Orca | Native `--resume` / `exec resume` (`claude`/`codex`/`agy`/`opencode`) + rolling summary fallback in SQLite `agent_sessions`, `/new` & `/reset` commands, quote-to-thread routing, non-blocking per-`thread_key` serial worker queue, periodic WeChat `typing` heartbeat, strict `shell=False` single-pass placeholder expansion, and automatic `WXCLAW_GATE_ENFORCE=1` injection. |
| **`inbox`** *(local pull queue)* | Cron jobs, custom scripts, or air-gapped local consumers | Writes decrypted text + `media_paths` into `state.db` (`status="queued"`); pull via `wxclaw inbox --status queued --json` and answer via `wxclaw reply`. |

> **Which backend should I pick?**
> - **Best for a long-term Personal Agent: `wxclaw` + [Orca](https://github.com/stablyai/orca) (`backend = "webhook"`, default)** — Reuses your existing signed-in local CLI subscriptions (`claude`, `codex` via ChatGPT Plus/Pro, `agy`, etc.) with **zero API keys**, while adding what bare coding CLIs lack: **structured personal memory (`SOUL.md` / `MEMORY.md` with role isolation), parallel multi-topic sub-chats without serial queue blocking, and a desktop `Items` / `Needs you` handoff board**.
> - **Fastest zero-dependency trial: `backend = "command"` (direct local CLI)** — Connects WeChat straight to `claude`, `codex`, `gemini`, `agy`, or `opencode` in 3 minutes with no desktop orchestrator. Ideal for single-thread remote coding, file lookups, and lightweight tasks.

### 4-Tool Suite Matrix

Each sibling repository is single-purpose and independently installable:

| Repository | Primary Role | Platform |
|---|---|---|
| **[`wxclaw`](https://github.com/PiaoyangGuohai1/wxclaw)** *(this repo)* | 1:1 mobile WeChat ClawBot (official iLink API) <-> Any AI Agent bridge (Orca multi-bot, standalone CLIs, custom Webhook, or `inbox` queue) with voice, encrypted files, and WYSIWYS approval cards | **macOS / Linux** |
| **[`wxshare`](https://github.com/PiaoyangGuohai1/wxshare)** | Native macOS Share Extension (`com.apple.share-services`) + zip-slip-safe unpacker for desktop WeChat merged chat histories (`合并转发`), cards, and files | **macOS** |
| **[`wxkit`](https://github.com/PiaoyangGuohai1/wxkit)** | Zero-dependency WeChat Official Account (`mp.weixin.qq.com`) search, clean Markdown archiver, and unified CJK SQLite FTS5 search CLI/MCP | **macOS / Linux / WSL** |
| **[`xhskit`](https://github.com/PiaoyangGuohai1/xhskit)** | Zero-dependency Xiaohongshu (`xiaohongshu.com` / `xhslink.com`) share-link Markdown archiver + native macOS Apple Vision bilingual slide OCR (`xhskit ocr`) | **macOS / Linux** *(Vision OCR on macOS)* |

---

## 4-Layer Configuration & State Model

`wxclaw` strictly separates code, private configuration, credentials, and runtime data:

| Layer | Default Location | Override Env Var | Contents & Security Guarantee |
|---|---|---|---|
| **1. Code** | Git repo / `uv tool` | — | Pure Python 3.12 (`cryptography` + `qrcode`) + TypeScript Orca plugin (`src/`). Zero personal data. |
| **2. Private Config** | `~/.config/wxclaw/` (`config.toml`, `bots.json`) | `WXCLAW_CONFIG_DIR`, `WXCLAW_CONFIG`, `WXCLAW_BOTS_FILE`, `WXCLAW_INBOUND_*` | `0600` non-secret paths, `[inbound]` adapter settings, upload boundaries, and bot roster (plain secrets in `config.toml` are rejected). |
| **3. Secrets** | macOS Keychain / `gopass` / `secrets.env` | `WXCLAW_SECRET_BACKEND` | `bot_token`, optional Webhook URL, and optional `webhook-auth-token` / `webhook-hmac-secret`. Keychain writes use `security -q -i` stdin (`-X` hex) so secrets **never** appear in `ps` arguments; `secrets.env` fails closed if looser than `0600`. |
| **4. Runtime Data** | `~/.local/share/wxclaw/` | `WXCLAW_STATE_DIR`, `WXCLAW_INBOX_DIR` | SQLite WAL `state.db` (`messages`, `outbound_history`, `agent_sessions`), `outbox.sock` (`0600`), `inbox/` (`UNTRUSTED DATA`), `trash/` (7-day recycle bin), `audit.jsonl`, `dead_letter/`. |

> **Seamless Upgrade**: On first access, `wxclaw` automatically migrates legacy `state.json` into SQLite WAL tables and idempotently adds the `agent_sessions` table to existing `state.db` files with zero data loss.

---

## Quick Install

### 1. Install CLI, Thin Skill & Optional Orca Plugin

```sh
# Install the wxclaw CLI
uv tool install git+https://github.com/PiaoyangGuohai1/wxclaw
# (China mainland mirror tip: append --index-url https://pypi.tuna.tsinghua.edu.cn/simple)

# Optional (Recommended when using Orca >= 1.4.248): install the native Orca sidebar & status bar plugin
orca plugin install PiaoyangGuohai1/wxclaw

# Optional: install the thin agent skill (skills/wxclaw/SKILL.md, <=85 lines, zero MCP overhead)
mkdir -p ~/.agents/skills/wxclaw && curl -fsSL https://raw.githubusercontent.com/PiaoyangGuohai1/wxclaw/main/skills/wxclaw/SKILL.md -o ~/.agents/skills/wxclaw/SKILL.md
ln -sfn ~/.agents/skills/wxclaw ~/.claude/skills/wxclaw
```

Want your AI agent to inspect your setup and wire everything automatically? Paste **[`docs/AI_SETUP_PROMPT.md`](docs/AI_SETUP_PROMPT.md)** into Orca, Claude Code, Codex, or Antigravity.

### 2. Choose Your Backend & Onboarding Mode

**Option A — Orca Multi-Bot Orchestration (Best for a Long-Term Personal Agent, `backend = "webhook"`):**
```sh
# Mode 1: Attach a single existing Orca bot directly (preserves existing SOUL.md & MEMORY.md)
wxclaw init --mode single --front-orca-name <your-existing-bot> --sync-soul

# Or Mode 2: Front Router + Specialist Bots
wxclaw init --mode multi --front-orca-name front-desk --sync-soul
wxclaw bot add assistant --orca-name assistant --display "Assistant" --route "Research, writing, and multi-step projects" --sync-soul
wxclaw bot add coder --orca-name code-bot --display "Coder" --route "Repository engineering and debugging" --sync-soul
```

**Option B — Standalone Local AI CLI (`backend = "command"`, Zero Orca Required):**
```sh
# Built-in presets: claude | codex | gemini | agy | opencode
wxclaw init --backend command --preset claude --command-cwd ~/Workspace
```

**Option C — Local Pull Queue (`backend = "inbox"`, Zero Webhook/Orca Required):**
```sh
wxclaw init --backend inbox
```

### 3. Bind WeChat ClawBot and Start Daemon

```sh
# 1) Scan the QR code in WeChat to bind your personal ClawBot (locks owner_user_id)
wxclaw login

# 2) Webhook mode only: save your Orca (or custom HTTP) webhook URL without echoing:
wxclaw set-webhook --from-clipboard
# (Optional for custom HTTP webhooks: wxclaw set-webhook --target auth-token | --target hmac-secret)

# 3) Install & start LaunchAgent (waits until outbox.sock is connectable) and run diagnostics
wxclaw service install
wxclaw doctor
```

---

## Multi-Turn CLI Sessions, Bot Lifecycle & Operations CLI

When running `inbound.backend = "command"`, `wxclaw` maintains non-blocking per-`thread_key` serial queues and persists multi-turn sessions in SQLite WAL (`agent_sessions`):
- Send `/new` or `/reset` from WeChat anytime to reset the active conversation context without invoking the CLI.
- Long-press quote an earlier bot reply carrying a `thread_key` to resume that exact thread.
- `auto_stdout` deduplication automatically skips sending CLI stdout if the CLI already called `wxclaw reply <msg_id>` during the turn.

```sh
# Inspect or reset multi-turn CLI sessions (stored in SQLite WAL agent_sessions)
wxclaw session list [--json]
wxclaw session reset [thread_key]
wxclaw session reset --all

# Inspect inbound messages or pull queued items in `inbox` backend mode
wxclaw inbox --limit 20 [--json]
wxclaw inbox --status queued --json

# Manage Orca or standalone bot profiles (~/.config/wxclaw/bots.json)
wxclaw bot list [--json]
wxclaw bot add analyst --orca-name data-bot --display "Analyst" --route "Data & statistics" --sync-soul
wxclaw bot set-front router --sync-soul
wxclaw bot remove analyst --sync-soul
wxclaw bot sync

# Health check, self-update & runtime inspection
wxclaw doctor [--json]
wxclaw update --check [--json]
wxclaw update [--ref <tag|branch>] [--no-post] [--json]
wxclaw status [--json]
wxclaw dlq list | wxclaw dlq replay <msg_id>
wxclaw service install|start|restart|status|uninstall
```

---

## WYSIWYS Hard Approval Gate & Standalone `wxclaw guard-hook`

Because a mobile chat channel mixes owner-typed instructions with forwarded third-party messages, prompt rules alone are not enough for irreversible actions. `wxclaw` provides a defense-in-depth **two-part hard gate** that works both standalone and inside Orca:

### 1. In-Memory Cryptographic Approval Cards (`approve` + `exec` + 7-Day `trash`)
- **Zero disk authorization state**: Pending and approved grants live strictly in `wxclaw daemon` RAM (`ApprovalManager`); restarting the daemon revokes all unconsumed cards fail-closed, while every transition appends to `0600` `~/.local/share/wxclaw/audit.jsonl`.
- **WYSIWYS single-card rendering**: `wxclaw approve propose` computes a canonical SHA-256 fingerprint (including file size/`mtime_ns` snapshots, staging SHA-256, or command `argv`) and sends one unchunked approval card (`APR-XXXX`) to your WeChat.
- **Strict raw quote verification**: Approval requires long-pressing that exact WeChat card (`ref_msg.message_item.msg_id` match) and typing a whole-message confirmation (`确认`, `ok`, `yes`). Voice replies can **cancel** (`取消`, `cancel`), never approve; any modified/conditional reply quoting a card immediately invalidates it (`superseded`).
- **Standalone `file_ops` & `argv` + optional Orca `gmail_send`**: `file_ops` (defaulting to 7-day `--file-op trash` recycle bin) and `argv` have **zero Orca dependency**. `gmail_send` is an optional Orca extension (`orca gmail`) that fails cleanly with an explicit message if Orca is not installed.

```sh
# 1) Propose non-Git file move to 7-day trash (works standalone & with Orca):
wxclaw approve propose --from-bot front --kind file_ops --file-op trash ~/Downloads/old_archive.zip

# 2) Propose controlled command execution (works standalone & with Orca):
wxclaw approve propose --from-bot front --kind argv -- git push origin feature/login

# 3) Optional Orca extension — propose Gmail draft send:
wxclaw approve propose --from-bot assistant --kind gmail_send \
  --draft-id gmail:draft:12345 --to alice@example.com --subject "Q4 Summary" --body-file /tmp/mail.txt

# 4) Inspect, cancel, or execute after owner quotes the card with "确认" / "ok":
wxclaw approve status [--json]
wxclaw approve cancel [APR-7F3A | --all]
wxclaw exec APR-7F3A
```

### 2. Standalone PreToolUse Hook (`wxclaw guard-hook`, Zero Extra Dependencies)
`wxclaw guard-hook` uses a stdlib-only `<25ms` fast-path entrypoint:
- **Automatic enforcement in `CommandAdapter`**: When `command_inject_guard = true` (default), `CommandAdapter` injects `WXCLAW_GATE_ENFORCE=1` and `WXCLAW_INBOUND_MSG_ID=<msg_id>` into spawned CLI subprocesses so `wxclaw guard-hook` enforces the hard gate automatically with zero Orca dependency.
- **Zero desktop friction**: Normal desktop CLI sessions without `WXCLAW_GATE_ENFORCE=1` exit in `<25ms` without blocking anything; inside Orca, `wxclaw guard-hook` inspects `agent-session-domain.db` (read-only, up to 3 coordinator hops) so **only** WeChat-originated chats and workers are gated.

Add `wxclaw guard-hook` to **`~/.claude/settings.json`** (Claude Code):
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

Or **`~/.gemini/config/hooks.json`** (Antigravity):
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

## One-Command Self-Update & Clean Uninstall

```sh
# Check GitHub releases/commits or self-update in place (preserves ~/.config/wxclaw & ~/.local/share/wxclaw):
wxclaw update --check [--json]
wxclaw update [--ref <tag|branch>] [--no-post] [--json]

# Stop service & strip managed <!-- wxclaw:protocol:* --> markers while preserving user SOUL.md & MEMORY.md:
wxclaw uninstall --yes
# (Pass --purge-data to also remove stored secrets, ~/.config/wxclaw, and ~/.local/share/wxclaw)
```

---

## Documentation

- **[`skills/wxclaw/SKILL.md`](skills/wxclaw/SKILL.md)** — Thin drop-in agent skill (`<=85` lines, CLI-only, zero MCP overhead) for Orca, Claude Code, Codex, Gemini CLI, Antigravity, and OpenCode.
- **[`docs/AI_SETUP_PROMPT.md`](docs/AI_SETUP_PROMPT.md)** ([简体中文](docs/AI_SETUP_PROMPT.zh-CN.md)) — Copy-paste onboarding prompt for Orca or standalone CLI setups.
- **[`docs/ORCA_MULTI_BOT_GUIDE.md`](docs/ORCA_MULTI_BOT_GUIDE.md)** — Full Orca multi-bot architecture, SQLite WAL & quote-routing internals, and end-to-end acceptance checklist.
- **[`docs/SECURITY.md`](docs/SECURITY.md)** — Threat model, WYSIWYS hard approval gate, 6-step non-Git file protection, and credential backend matrix.
- **[`examples/`](examples/)** — Ready-to-use templates for `config.toml`, `bots.json`, Orca Webhook `pick` (10 fields), and managed `SOUL.md` protocol markers.

## License

[MIT](LICENSE)
