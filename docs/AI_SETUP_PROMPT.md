# One-Paste AI Onboarding Prompt

**[English](AI_SETUP_PROMPT.md) | [简体中文](AI_SETUP_PROMPT.zh-CN.md)**

Copy the block below and send it to your local AI agent (Orca, Claude Code, Codex, Gemini CLI, Antigravity, or OpenCode). It will inspect your environment first, confirm whether you want **Orca multi-bot orchestration** (recommended) or a **standalone local CLI / custom Webhook / inbox queue**, configure everything non-destructively, and verify health with `wxclaw doctor`.

---

## Copy & Send to Your AI

````markdown
Please set up and wire `wxclaw` (Personal WeChat ClawBot <-> Any AI Agent bridge) on this machine, following minimal-change and security-first principles.

### Step 1: Read Documentation & Inspect Environment (Read-Only)
First read:
1. `README.md`
2. `docs/SECURITY.md`
3. `examples/config.example.toml`, `examples/bots.example.json`, `examples/orca-webhook-pick.json`, `examples/soul-wechat-protocol.md`

Check whether `orca` (`orca bot list --json`) or standalone AI CLIs (`claude`, `codex`, `gemini`, `agy`, `opencode`) are installed, then ask me 4 short questions before changing any files:
1. **Inbound Backend & Topology**:
   - **Orca Webhook (Recommended)**: Mode 1 (attach one existing Orca bot as `front`, keeping its `SOUL.md` & `MEMORY.md` intact) or Mode 2 (1 fast `front` router + `specialist` bots)?
   - **Standalone Local CLI (`command`)**: Direct multi-turn bridge to `claude`, `codex`, `gemini`, `agy`, `opencode`, or a custom `command_argv` (zero Orca required)?
   - **Custom HTTP Webhook or Pull Queue (`inbox`)**: Custom authenticated/HMAC webhook endpoint or local `wxclaw inbox --status queued` queue?
2. **Outbound path boundaries**: Which directories belong in `allowed_upload_dirs` for `--file` / `--text-file` attachments, and which belong in `denied_upload_dirs`?
3. **Secret backend**: Keep default `auto` (macOS Keychain / Linux `gopass` / `0600` `secrets.env`), or pick a specific backend?
4. **Hard Approval Gate Hook**: Register `wxclaw guard-hook` in `~/.claude/settings.json` and/or `~/.gemini/config/hooks.json` so WeChat-originated turns enforce the WYSIWYS hard gate automatically?

### Step 2: Install `wxclaw` & Configure 4-Layer Files
Once I confirm:
1. Install the CLI via `uv tool install .` (append `--index-url https://pypi.tuna.tsinghua.edu.cn/simple` if PyPI is slow) and verify `~/.local/bin/wxclaw --help`. If using Orca, optionally offer `orca plugin install .` (or `orca plugin install PiaoyangGuohai1/wxclaw`).
2. Initialize `~/.config/wxclaw/config.toml` and `~/.config/wxclaw/bots.json` (`0600`):
   - **Standalone CLI**: `wxclaw init --backend command --preset <claude|codex|gemini|agy|opencode> [--command-cwd ~/Workspace]`
   - **Pull Queue**: `wxclaw init --backend inbox`
   - **Orca Mode 1**: `wxclaw init --mode single --front-orca-name <front-bot> --sync-soul`
   - **Orca Mode 2**: `wxclaw init --mode multi --front-orca-name <front-bot> --sync-soul`, then `wxclaw bot add <slug> --orca-name <bot> --display "<Display>" --route "<Scope>" --sync-soul`
3. Update `~/.config/wxclaw/config.toml` with my confirmed `allowed_upload_dirs` / `denied_upload_dirs`, and mark `inbox_dir` (`~/.local/share/wxclaw/inbox/`) as `UNTRUSTED DATA` in my agent rules if desired.
4. If confirmed in Step 1, add `wxclaw guard-hook` to `PreToolUse` in `~/.claude/settings.json` / `~/.gemini/config/hooks.json` (`CommandAdapter` also injects `WXCLAW_GATE_ENFORCE=1` automatically).

### Step 3: Optional Webhook Automation (Only When `backend = "webhook"` with Orca)
If using Orca Webhook mode:
1. Run `orca automations trigger-options --bot <front-bot>` first, then create the Webhook automation matching `examples/orca-webhook-pick.json`:
   - `pick` MUST include all 10 fields: `body.msg_id`, `body.text`, `body.media_paths`, `body.ref_text`, `body.matched_outbound`, `body.matched_inbound`, `body.ref_unresolved`, `body.recent_outbound`, `body.attachment_errors`, `body.approval_event`
   - `subjectFrom`: `"body.msg_id"` (never `"body.sender_id"`, which folds follow-up messages sent while a turn is still running into the unfinished run), `runsIn`: `"chat"`, `resultsTo`: `"none"`

### Step 4: Guide Interactive QR Login & Secret Storage (Zero Secrets in Chat!)
**Security rule**: NEVER ask me to paste a Webhook URL, auth token, or bot token into chat. Give me the exact commands to run in my own terminal:
1. `wxclaw login` (scan the QR code in WeChat to bind my personal ClawBot)
2. *(Webhook mode only)* `wxclaw set-webhook --from-clipboard` (and optional `wxclaw set-webhook --target auth-token` / `--target hmac-secret`)

Once I tell you login is done, run:
- `wxclaw service install` (polls until `outbox.sock` is connectable)
- `wxclaw doctor --json` (confirm `healthy: true`, `journal_mode: "wal"`, `credentials_ready: true`, `outbox_socket_ready: true`)

### Step 5: Walk Through End-to-End Verification
Guide me through a quick mobile WeChat smoke test:
1. Fast text/voice reply (`0.4s` window) & multi-turn session continuity (`wxclaw session list`, `/reset`)
2. Image/document attachment decryption into `inbox_dir`
3. Long-press quote routing (`id_exact`)
4. WYSIWYS approval card test (`wxclaw approve propose` -> quote & reply `ok` -> `wxclaw exec <APR-XXXX>`)
````
