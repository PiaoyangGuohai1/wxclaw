# wxclaw

**[English](README.md) | [简体中文](README.zh-CN.md)**

Thin, OpenClaw-free 1:1 WeChat ClawBot (official Tencent iLink Bot API) <-> Orca multi-bot bridge CLI & native Orca plugin—with SQLite WAL state storage, two-mode existing-bot onboarding, and an in-memory WYSIWYS hard approval gate.

`wxclaw` connects your personal WeChat account to one or more local Orca bots without opening any public port or running a second LLM brain: inbound text, voice transcripts, images, and documents arrive via HTTPS long-polling, while replies, AES-128-ECB encrypted attachments, `Needs you` option cards, and cryptographic approval cards flow back over a concurrent `0600` Unix Domain Socket (`outbox.sock`).

## Platform × Prerequisites

| Platform / Component | Secret & Service Backend | Prerequisites |
|---|---|---|
| **macOS** (`arm64` / `x86_64`) | macOS Keychain (`security -q -i`) + `launchd` LaunchAgent (`wxclaw service install`) | **Python 3.12+** (`cryptography`, `qrcode`) + WeChat iLink ClawBot |
| **Linux** (`x86_64` / `arm64`) | `gopass` or `0600` `~/.config/wxclaw/secrets.env` (`WXCLAW_SECRET_BACKEND`) + user `systemd` unit (`wxclaw daemon`) | **Python 3.12+** (`cryptography`, `qrcode`) + WeChat iLink ClawBot |
| **Orca Desktop** (`>= 1.4.248`) | **Recommended** for turnkey Webhook automation, multi-bot `SOUL.md` sync, and native sidebar plugin; **optional** at the daemon/CLI layer (posts standard HTTP JSON webhooks; `wxclaw guard-hook` runs standalone) | Optional (`orca plugin install PiaoyangGuohai1/wxclaw`) |

---

## Architecture & Companion Ecosystem

`wxclaw` supports two first-class topologies out of the box—start with a single existing bot in 60 seconds, and scale up to a front router + specialist team whenever needed:

```mermaid
flowchart LR
  WX["Mobile WeChat (ClawBot)"] <-->|"Direct iLink HTTPS (IPv6/IPv4, bypasses proxy)"| Bridge["wxclaw daemon (LaunchAgent + SQLite WAL)"]
  Bridge -->|"AES-128-ECB decrypt"| Inbox["inbox_dir/ (UNTRUSTED DATA)"]
  Bridge -->|"POST Webhook (10 pick fields)"| Hook["Orca Webhook Automation"]

  subgraph Mode1["Mode 1: Single Existing Bot"]
    Solo["Existing Orca Bot (role=front)"]
  end

  subgraph Mode2["Mode 2: Front Router + N Specialists"]
    Front["Front Bot (fast model, auto_header=false)"]
    Spec1["Specialist Bot A (--chat new, auto 【A｜Task】)"]
    Spec2["Specialist Bot B (--chat new, auto 【B｜Task】)"]
    Front -->|"Heavy task handoff"| Spec1
    Front -->|"Domain routing"| Spec2
  end

  Hook --> Solo
  Hook --> Front
  Solo -->|"reply / send / approve propose / exec"| Sock["outbox.sock (0600 RPC + WYSIWYS Gate)"]
  Front -->|"Fast Q&A reply"| Sock
  Spec1 -->|"Reply / Needs you / approve"| Sock
  Spec2 -->|"Reply / Needs you / approve"| Sock
  Sock -->|"Owner-locked in-memory creds"| Bridge

  WXShare["wxshare (macOS Share Extension)"] -.->|"Desktop WeChat merged group chats"| Solo
  WXKit["wxkit (Official Account CLI/MCP)"] -.->|"mp.weixin.qq.com URL fetch & FTS5 archive"| Solo
  XHSKit["xhskit (Xiaohongshu + Vision OCR CLI)"] -.->|"xhslink.com notes & slide OCR"| Solo
```

### 4-Tool Suite Matrix

Each sibling repository is single-purpose and independently installable:

| Repository | Primary Role | Platform |
|---|---|---|
| **[`wxclaw`](https://github.com/PiaoyangGuohai1/wxclaw)** *(this repo)* | 1:1 mobile WeChat ClawBot (official iLink API) <-> Orca multi-bot bridge with voice, encrypted files, `Needs you` sync, and WYSIWYS approval cards | **macOS / Linux** |
| **[`wxshare`](https://github.com/PiaoyangGuohai1/wxshare)** | Native macOS Share Extension (`com.apple.share-services`) + zip-slip-safe unpacker for desktop WeChat merged chat histories (`合并转发`), cards, and files | **macOS** |
| **[`wxkit`](https://github.com/PiaoyangGuohai1/wxkit)** | Zero-dependency WeChat Official Account (`mp.weixin.qq.com`) search, clean Markdown archiver, and unified CJK SQLite FTS5 search CLI/MCP | **macOS / Linux / WSL** |
| **[`xhskit`](https://github.com/PiaoyangGuohai1/xhskit)** | Zero-dependency Xiaohongshu (`xiaohongshu.com` / `xhslink.com`) share-link Markdown archiver + native macOS Apple Vision bilingual slide OCR (`xhskit ocr`) | **macOS / Linux** *(Vision OCR on macOS)* |

---

## 4-Layer Configuration & State Model

`wxclaw` strictly separates code, private configuration, credentials, and runtime data:

| Layer | Default Location | Override Env Var | Contents & Security Guarantee |
|---|---|---|---|
| **1. Code** | Git repo / `uv tool` | — | Pure Python 3.12 (`cryptography` + `qrcode`) + TypeScript Orca plugin (`src/`). Zero personal data. |
| **2. Private Config** | `~/.config/wxclaw/` (`config.toml`, `bots.json`) | `WXCLAW_CONFIG_DIR`, `WXCLAW_CONFIG`, `WXCLAW_BOTS_FILE` | `0600` non-secret paths, upload boundaries, and bot roster. Automatically falls back to legacy `~/.local/share/wxclaw/bots.json` on read. |
| **3. Secrets** | macOS Keychain / `gopass` / `secrets.env` | `WXCLAW_SECRET_BACKEND` | `bot_token` + Orca Webhook URL. Keychain writes use `security -q -i` stdin (`-X` hex) so secrets **never** appear in `ps` arguments; `secrets.env` fails closed if permissions are looser than `0600`. |
| **4. Runtime Data** | `~/.local/share/wxclaw/` | `WXCLAW_STATE_DIR`, `WXCLAW_INBOX_DIR` | SQLite WAL `state.db` (`synchronous=NORMAL`, `busy_timeout=5000`), `outbox.sock` (`0600`), `inbox/` (`UNTRUSTED DATA`), `trash/` (7-day recycle bin), `audit.jsonl`, `dead_letter/`. |

> **Seamless Upgrade from `v0.1.x`**: On first access, `wxclaw` automatically migrates any existing `~/.local/share/wxclaw/state.json` into indexed SQLite WAL tables in `state.db`, preserving a `0600` lossless backup at `state.json.bak`. Existing `~/.local/share/wxclaw/bots.json` files continue to work without manual file moves and copy into `~/.config/wxclaw/bots.json` on your first `wxclaw bot` update.

---

## Quick Install

### 1. Install CLI, Thin Skill & Native Orca Plugin

```sh
# Install the wxclaw CLI
uv tool install git+https://github.com/PiaoyangGuohai1/wxclaw
# (China mainland mirror tip: append --index-url https://pypi.tuna.tsinghua.edu.cn/simple)

# Optional: install the native Orca sidebar panel & status bar item (Orca >= 1.4.248)
orca plugin install PiaoyangGuohai1/wxclaw

# Optional: install the thin agent skill (skills/wxclaw/SKILL.md, <=150 lines, zero MCP overhead)
# Shared across Orca / Codex / Antigravity / OpenCode (~/.agents/skills) or Claude Code (~/.claude/skills):
mkdir -p ~/.agents/skills/wxclaw && curl -fsSL https://raw.githubusercontent.com/PiaoyangGuohai1/wxclaw/main/skills/wxclaw/SKILL.md -o ~/.agents/skills/wxclaw/SKILL.md
ln -sfn ~/.agents/skills/wxclaw ~/.claude/skills/wxclaw
# (Or per Orca bot: copy/symlink skills/wxclaw into ~/.orca/bots/<your-bot>/skills/wxclaw)
```

Want your Orca bot to discover your existing bots and wire everything automatically? Paste **[`docs/AI_SETUP_PROMPT.md`](docs/AI_SETUP_PROMPT.md)** into your Orca chat.

### 2. Choose Your Onboarding Mode

**Option A — Mode 1 (Attach a Single Existing Orca Bot Directly):**
```sh
# Preserves your existing SOUL.md and MEMORY.md, adding only a managed <!-- wxclaw:protocol:* --> block
wxclaw init --mode single --front-orca-name <your-existing-bot> --sync-soul
```

**Option B — Mode 2 (Front Router + Specialist Bots):**
```sh
wxclaw init --mode multi --front-orca-name front-desk --sync-soul
wxclaw bot add assistant --orca-name assistant --display "Assistant" --route "Research, writing, and multi-step projects" --sync-soul
wxclaw bot add coder --orca-name code-bot --display "Coder" --route "Repository engineering and debugging" --sync-soul
```

### 3. Bind WeChat ClawBot, Save Webhook, and Start Daemon

```sh
# 1) Scan the QR code in WeChat to bind your personal ClawBot (locks owner_user_id)
wxclaw login

# 2) Click "Copy URL" on your Front Bot's Orca Webhook automation card, then save without echoing:
wxclaw set-webhook --from-clipboard

# 3) Install & start LaunchAgent (waits until outbox.sock is connectable) and run diagnostics
wxclaw service install
wxclaw doctor
```

---

## Bot Lifecycle & Operations CLI

```sh
# Compare bots.json against live `orca bot list` and inspect SOUL.md marker sync
wxclaw bot list
wxclaw bot list --json

# Register or update a specialist bot and refresh the front router's SOUL.md routing table
wxclaw bot add analyst --orca-name data-bot --display "Analyst" --route "Data & statistics" --sync-soul

# Seamless Mode 1 -> Mode 2 upgrade: promote a dedicated router to front (demotes old front to specialist)
wxclaw bot set-front router --sync-soul

# Remove a specialist bot (refuses active front bot; strips managed markers from its SOUL.md)
wxclaw bot remove analyst --sync-soul

# Idempotently re-sync <!-- wxclaw:protocol:start --> ... <!-- wxclaw:protocol:end --> across all bots
wxclaw bot sync

# Health check, self-update & runtime inspection
wxclaw doctor [--json]
wxclaw update --check [--json]
wxclaw update [--ref <tag|branch>] [--no-post] [--json]
wxclaw status [--json]
wxclaw inbox --limit 20 [--json]
wxclaw dlq list | wxclaw dlq replay <msg_id>
wxclaw service install|start|restart|status|uninstall
```

---

## WYSIWYS Hard Approval Gate & Standalone `wxclaw guard-hook`

Because a mobile chat channel mixes owner-typed instructions with forwarded third-party messages, prompt rules alone are not enough for irreversible actions. `wxclaw` provides a defense-in-depth **two-part hard gate**:

### 1. In-Memory Cryptographic Approval Cards (`approve` + `exec` + 7-Day `trash`)
- **Zero disk authorization state**: Pending and approved grants live strictly in `wxclaw daemon` RAM (`ApprovalManager`); restarting the daemon revokes all unconsumed cards fail-closed, while every transition appends to `0600` `~/.local/share/wxclaw/audit.jsonl`.
- **WYSIWYS single-card rendering**: `wxclaw approve propose` computes a canonical SHA-256 fingerprint (including file size/`mtime_ns` snapshots, staging SHA-256, or Gmail draft body SHA-256) and sends one unchunked approval card (`APR-XXXX`) to your WeChat.
- **Strict raw quote verification**: Approval requires long-pressing that exact WeChat card (`ref_msg.message_item.msg_id` match) and typing a whole-message confirmation (`确认`, `ok`, `yes`). Voice replies can **cancel** (`取消`, `cancel`), never approve; any modified/conditional reply quoting a card immediately invalidates it (`superseded`).
- **7-day non-Git recycle bin**: `file_ops` defaults to `--file-op trash`, moving non-Git files into `~/.local/share/wxclaw/trash/YYYY-MM-DD/APR-XXXX/` with atomic `manifest.json` (`wxclaw trash restore <APR-XXXX>` restores in one command; `wxclaw trash prune` skips `>=500MB` entries unless `--include-large` is explicitly approved).

```sh
# 1) Propose non-Git file move to 7-day trash:
wxclaw approve propose --from-bot assistant --kind file_ops --file-op trash ~/Downloads/old_archive.zip

# 2) Propose Gmail draft send (verifies draft presence & subject via `orca gmail search` before consume):
wxclaw approve propose --from-bot assistant --kind gmail_send \
  --draft-id gmail:draft:12345 --to alice@example.com --subject "Q4 Summary" --body-file /tmp/mail.txt

# 3) Propose controlled command execution:
wxclaw approve propose --from-bot assistant --kind argv -- git push origin feature/login

# 4) Inspect or cancel pending approvals:
wxclaw approve status [--json]
wxclaw approve cancel APR-7F3A
wxclaw approve cancel --all

# 5) Execute after owner quotes the card with "确认" / "ok" (accepts ONLY the single APR-XXXX ID):
wxclaw exec APR-7F3A
```

### 2. Standalone PreToolUse Hook (`wxclaw guard-hook`, Zero Extra Dependencies)
External users do **not** need `tracekit` or any external wrapper to enforce the hard gate. `wxclaw guard-hook` uses a stdlib-only `<25ms` fast-path entrypoint:
- **Zero desktop friction**: Non-WeChat desktop sessions exit in `<25ms` without blocking anything. Inside Orca, `wxclaw guard-hook` inspects `agent-session-domain.db` (read-only, up to 3 coordinator hops) so **only** WeChat-originated chats and workers spawned by WeChat chats are gated.
- **Why the Orca plugin stays non-intrusive**: Orca's plugin worker `agent.tool.before` hook pauses every desktop Claude Code tool call across all workspaces without passing `ORCA_AGENT_SESSION_ID`. Keeping the Orca plugin focused on UI/status while running `wxclaw guard-hook` as a native `PreToolUse` hook guarantees session-accurate scoping across both Claude Code and Antigravity.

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

## One-Command Self-Update (`wxclaw update`)

`wxclaw update` upgrades code in place while strictly preserving `~/.config/wxclaw/` and `~/.local/share/wxclaw/`. It auto-detects how `wxclaw` was installed:
- **Packaged install (`uv tool`)**: runs `uv tool install --force git+https://github.com/PiaoyangGuohai1/wxclaw[@ref]` (with `pipx`/`pip` fallback guidance if `uv` is not installed).
- **Editable Git checkout**: fails closed if `git status --porcelain` has uncommitted changes; otherwise runs `git pull --ff-only` (or `git fetch --tags origin` with manual checkout guidance when `--ref` is specified).
- **Post-update checks** (skip with `--no-post`): restarts the LaunchAgent via `wxclaw service restart` (polling until `outbox.sock` is ready) if installed, runs a `wxclaw doctor` summary check, and prints an `orca plugin update` hint when Orca CLI is present.

```sh
# Check GitHub releases/commits without modifying anything:
wxclaw update --check
wxclaw update --check --json

# Upgrade CLI, restart LaunchAgent (if installed), and verify bridge health:
wxclaw update
wxclaw update --ref v0.2.0
wxclaw update --no-post --json
```

---

## Clean One-Command Uninstall

`wxclaw uninstall` cleanly stops and removes the LaunchAgent/systemd service and strips **only** the `<!-- wxclaw:protocol:start --> ... <!-- wxclaw:protocol:end -->` block from registered bot `SOUL.md` files—never deleting your bot's custom `SOUL.md` or `MEMORY.md`:

```sh
# Keep ~/.config/wxclaw and ~/.local/share/wxclaw history, remove service & SOUL markers:
wxclaw uninstall --yes

# Full wipe (also deletes stored Keychain/envfile secrets, ~/.config/wxclaw, and ~/.local/share/wxclaw):
wxclaw uninstall --purge-data --yes

# Then remove the Orca plugin and CLI binary:
orca plugin uninstall PiaoyangGuohai1.wxclaw
uv tool uninstall wxclaw
```

---

## Documentation

- **[`skills/wxclaw/SKILL.md`](skills/wxclaw/SKILL.md)** — Thin drop-in agent skill (`<=150` lines, CLI-only, zero MCP overhead) for Orca, Claude Code, Codex, and Antigravity.
- **[`docs/AI_SETUP_PROMPT.md`](docs/AI_SETUP_PROMPT.md)** ([简体中文](docs/AI_SETUP_PROMPT.zh-CN.md)) — Copy-paste prompt for your Orca bot to auto-configure Mode 1 or Mode 2 and run `wxclaw doctor`.
- **[`docs/ORCA_MULTI_BOT_GUIDE.md`](docs/ORCA_MULTI_BOT_GUIDE.md)** — Full architecture, SQLite WAL & quote-routing internals, and end-to-end acceptance checklist.
- **[`docs/SECURITY.md`](docs/SECURITY.md)** — Threat model, WYSIWYS hard approval gate, 6-step non-Git file protection, and credential backend matrix.
- **[`examples/`](examples/)** — Ready-to-use templates for `config.toml`, `bots.json`, Orca Webhook `pick` (10 fields), and managed `SOUL.md` protocol markers.

## License

[MIT](LICENSE)
