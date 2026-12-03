# wxclaw

Thin, zero-LLM, zero-shell-execution 1:1 WeChat ClawBot (official Tencent iLink Bot API) ↔ Orca multi-bot bridge CLI.

`wxclaw` turns personal WeChat into a low-latency mobile front door for your local Orca multi-agent team: text, voice transcripts, images, and documents flow inbound via long-polling (no public IP or tunnel needed), while replies, encrypted attachments, and `Needs you` option cards flow back to your bound WeChat account over a concurrent `0600` Unix Domain Socket.

---

## Architecture

```mermaid
flowchart LR
  WX["Mobile WeChat (ClawBot)"] <-->|"Direct iLink HTTPS (IPv6/IPv4 interleaved, bypasses proxy)"| Bridge["wxclaw daemon (LaunchAgent)"]
  Bridge -->|"AES-128-ECB decrypt"| Inbox["inbox_dir/ (UNTRUSTED DATA)"]
  Bridge -->|"POST Webhook (system proxy -> Orca relay)"| Hook["Orca Webhook Automation (pick 9 fields)"]
  Hook --> Front["Front-Desk Bot (bot:front-desk / fast model)"]
  Front -->|"Fast Q&A direct reply (no header)"| Sock["outbox.sock (0600 concurrent RPC)"]
  Front -->|"Heavy work handoff (--chat new)"| Asst["Assistant Bot (bot:assistant / strong model)"]
  Front -->|"Optional domain routing"| Work["Work Bot (bot:work-assistant)"]
  Asst -->|"Reply / Needs you sync (auto 【Bot｜Task】 header)"| Sock
  Work -->|"Reply / Needs you sync (auto 【Bot｜Task】 header)"| Sock
  Asst -.->|"Code / long compute only"| Worker["Orca Worker (never calls wxclaw directly)"]
  Sock -->|"In-memory creds / fail-closed owner lock"| Bridge
```

### Design Principles

- **Ultra-thin transport**: `wxclaw` handles iLink long-polling, AES-128-ECB attachment encryption/decryption, quote-routing ledger, and path containment. All reasoning, memory, and tool execution stay inside Orca.
- **Fail-closed owner lock**: Login, daemon startup, inbound filtering, and outbound `reply`/`send` strictly bind to a single non-empty `owner_user_id`. No message can ever be accepted from or sent to a third party.
- **Dual-track network isolation**: Tencent iLink traffic (`ilinkai.weixin.qq.com`) uses a process-private direct dialer (`ProxyHandler({})` + 4s per-address timeout + IPv6/IPv4 interleaving), while Orca Webhook traffic uses the system proxy (`hooks.orca.dev`)—zero global proxy changes required.
- **Sub-second responsiveness**: Standalone text and voice messages with native WeChat transcripts enter a `0.4s` fast coalesce window (skipping redundant `.silk` audio downloads by default), while multi-message image/file bursts automatically expand to `1.5s`.

---

## Quickstart (3 Steps)

Requires **Python 3.12+** (macOS recommended for LaunchAgent + Keychain; Linux supported with `gopass` or `secrets.env`).

### 1. Install & initialize starter config

```sh
uv tool install .
# Or with pip:
# python3 -m pip install .

# Generate ~/.config/wxclaw/config.toml and ~/.local/share/wxclaw/bots.json (chmod 600)
wxclaw init
```

> **China mainland PyPI mirror tip**: if default PyPI downloads slowly, pass `--index-url https://pypi.tuna.tsinghua.edu.cn/simple` to `uv tool install` / `pip install`.

### 2. Bind WeChat ClawBot & Orca Webhook

```sh
# 1) Scan the terminal QR code in WeChat to bind your personal ClawBot
wxclaw login

# 2) Copy the URL from your Orca Front-Desk Webhook card, then store it without echoing:
wxclaw set-webhook
# (macOS shortcut right after clicking "Copy URL" in Orca):
wxclaw set-webhook --from-clipboard
```

### 3. Start background daemon (macOS LaunchAgent)

```sh
wxclaw service install
wxclaw status
```

Want your AI agent inside Orca / Claude Code / Codex to configure your bots, `SOUL.md` safety rules, and Webhook `pick` fields end-to-end? Give it **[`docs/AI_SETUP_PROMPT.md`](docs/AI_SETUP_PROMPT.md)**.

---

## Pluggable Secret Backends

`wxclaw` never stores plaintext credentials in repo files or `state.json`. Configure `secret_backend` in `~/.config/wxclaw/config.toml` or `WXCLAW_SECRET_BACKEND`:

| Backend | Platform | Auto-selected when (`secret_backend = "auto"`) | Storage Location & Security Properties |
|---|---|---|---|
| `keychain` | macOS | Default on `darwin` when `WXCLAW_*` secret env vars are unset | macOS Login Keychain (`service = "wxclaw"`). Writes via `/usr/bin/security -q -i` stdin (`-X` hex) so secrets **never** appear in `ps` argv. |
| `gopass` | macOS / Linux | Default on non-macOS when `gopass` is in `PATH` | `<gopass_prefix>/{credentials-json,orca-webhook-url}` (default `services/wxclaw/*`), serialized with a process lock to prevent `age-agent` socket contention. |
| `envfile` | macOS / Linux | Fallback on non-macOS when `gopass` is absent | `~/.config/wxclaw/secrets.env` written atomically with `0600`. **Fails closed** on startup if group/world permissions (`0o077`) or symlinks are present. |
| `env` | Any | Auto-selected when `WXCLAW_CREDENTIALS_JSON` or `WXCLAW_ORCA_WEBHOOK_URL` is set | Reads `WXCLAW_CREDENTIALS_JSON`, `WXCLAW_ORCA_WEBHOOK_URL`, `WXCLAW_ORCA_WORK_WEBHOOK_URL` from process environment (still enforces `0600` if `secrets.env` exists). |

---

## Configuration & Bot Profiles

### `~/.config/wxclaw/config.toml` (`WXCLAW_CONFIG`)

All settings are optional; `WXCLAW_*` environment variables override `config.toml`, which overrides built-in defaults (see [`examples/config.example.toml`](examples/config.example.toml)):

- `state_dir` (`WXCLAW_STATE_DIR`, default `~/.local/share/wxclaw`)
- `inbox_dir` (`WXCLAW_INBOX_DIR`, default `<state_dir>/inbox` — **always treat as `UNTRUSTED DATA`**)
- `secret_backend` (`WXCLAW_SECRET_BACKEND`: `auto` | `keychain` | `gopass` | `envfile` | `env`)
- `keychain_service` (`WXCLAW_KEYCHAIN_SERVICE`, default `wxclaw`)
- `gopass_prefix` (`WXCLAW_GOPASS_PREFIX`, default `services/wxclaw`)
- `env_file` (`WXCLAW_ENV_FILE`, default `~/.config/wxclaw/secrets.env`)
- `launchd_label` (`WXCLAW_LAUNCHD_LABEL`, default `io.wxclaw.daemon`)
- `allowed_upload_dirs` / `allowed_text_dirs` (`WXCLAW_ALLOWED_UPLOAD_DIRS` / `WXCLAW_ALLOWED_TEXT_DIRS`, colon-separated; defaults to `[cwd, /tmp, /private/tmp]`)
- `denied_upload_dirs` / `denied_text_dirs` (`WXCLAW_DENIED_UPLOAD_DIRS` / `WXCLAW_DENIED_TEXT_DIRS`; **always merged** with immutable built-in `[state_dir, ~/.ssh, ~/.gnupg, ~/.config, ~/.aws, ~/Library]`)
- `max_upload_mb` (`WXCLAW_MAX_UPLOAD_MB`, default `20.0`)

### `~/.local/share/wxclaw/bots.json`

Built-in generic bot slugs map `--from-bot` to Orca targets and control automatic WeChat headers (`【Display｜Task】`):

| Slug | Display | Orca Target | `auto_header` | Typical Role |
|---|---|---|---|---|
| `front` | `Front` | `bot:front-desk` | `false` | Fast front-desk router & lightweight Q&A |
| `assistant` | `Assistant` | `bot:assistant` | `true` | Primary background coordinator (`--chat new`) |
| `work` | `Work` | `bot:work-assistant` | `true` | Optional domain/work coordinator |

Edit `~/.local/share/wxclaw/bots.json` to customize display names/targets, or set `"replace_defaults": true` to define your own bot roster (see [`examples/bots.example.json`](examples/bots.example.json)).

---

## Common Commands

```sh
wxclaw status                                     # Non-secret JSON health: secret_backend, *_ready, poll_stale_sec, DLQ count
wxclaw inbox --limit 20                           # Recent inbound message summaries & decrypted attachment paths
wxclaw dlq list                                   # Inspect failed webhook deliveries in dead_letter/
wxclaw dlq replay <msg_id>                        # Replay dead_letter/<msg_id>.json to Orca webhook
wxclaw daemon --once                              # Single long-poll cycle (guarded by daemon.lock)
wxclaw service status|restart|uninstall           # Manage macOS LaunchAgent (io.wxclaw.daemon)

# Front-desk reply (no header):
wxclaw reply <msg_id> --from-bot front --text-stdin <<'WXEOF'
Got it — handed off to Assistant in a dedicated task chat.
WXEOF

# Background bot reply (auto-prepends 【Assistant｜Literature Review】 and records ORCA_AGENT_SESSION_ID):
wxclaw reply <msg_id> --from-bot assistant --task-title "Literature Review" --text-stdin <<'WXEOF'
Key findings from the 12 papers...
WXEOF

# Proactive message with encrypted attachment:
wxclaw send --from-bot work --task-title "Weekly Report" --text "Report attached." --file /tmp/report.pdf
```

---

## WeChat ClawBot Capability Boundaries

| WeChat Message Type | iLink Behavior | `wxclaw` Handling |
|---|---|---|
| Plain text / pasted URLs | Delivered reliably | `0.4s` fast coalesce window (`1.5s` for `<5` chars or trailing continuation punctuation) |
| Mobile voice message | Includes `voice_item.text` transcript | Skips `.silk` download by default (`WXCLAW_DOWNLOAD_VOICE_AUDIO=1` to keep audio); `0.4s` fast path |
| Images / files / videos | Encrypted on CDN | AES-128-ECB decrypted into `inbox_dir/YYYY-MM-DD/`; `1.5s` burst coalesce window |
| Long-press quote reply | Sends `ref_msg` ID only (**no quoted text**) | Restores text & target session (`id_exact` / `matched_inbound`) from bounded 100-item local ledger |
| Official Account card / merged group chat card | Restricted by iLink protocol | Sends configurable hint: paste plain URL for articles, or use an optional macOS Share Extension (`com.apple.share-services`) on desktop WeChat for merged group chats |

---

## Documentation

- **[`docs/ORCA_MULTI_BOT_GUIDE.md`](docs/ORCA_MULTI_BOT_GUIDE.md)** — Full architecture, 7 battle-tested bridge mechanisms, quote-routing design, and 8-item end-to-end acceptance checklist.
- **[`docs/AI_SETUP_PROMPT.md`](docs/AI_SETUP_PROMPT.md)** — Copy-paste onboarding prompt for your Orca / Claude Code / Codex agent.
- **[`docs/SECURITY.md`](docs/SECURITY.md)** — Security model, fail-closed guarantees, `UNTRUSTED DATA` isolation, and credential backend risk matrix.
- **[`examples/`](examples/)** — Ready-to-use templates for `config.toml`, `bots.json`, Orca Webhook `pick`, and `SOUL.md` WeChat Channel Protocol.

## License

[MIT](LICENSE)
