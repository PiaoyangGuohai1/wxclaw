# One-Paste AI Onboarding Prompt

**[English](AI_SETUP_PROMPT.md) | [简体中文](AI_SETUP_PROMPT.zh-CN.md)**

Copy the block below and send it to an Orca bot (or local Claude Code / Antigravity / Codex session) that has terminal and Orca CLI access. It will inspect your existing Orca bots first, confirm your preferred topology (Mode 1 single bot vs Mode 2 front router + specialists), configure everything non-destructively, and verify health with `wxclaw doctor`.

---

## Copy & Send to Your AI

````markdown
Please set up and wire `wxclaw` (WeChat ClawBot <-> Orca bridge) on this machine, following minimal-change and security-first principles.

### Step 1: Read Documentation & Discover Existing Bots (Read-Only)
First read:
1. `README.md`
2. `docs/SECURITY.md`
3. `examples/config.example.toml`, `examples/bots.example.json`, `examples/orca-webhook-pick.json`, `examples/soul-wechat-protocol.md`

Then run `orca bot list --json` to inspect my existing Orca bots and ask me 4 short questions before changing any files:
1. **Topology**: Should we start in **Mode 1** (attach one existing Orca bot directly as `front`, keeping its `SOUL.md` & `MEMORY.md` intact) or **Mode 2** (1 fast `front` router bot + 1 or more `specialist` bots)? Which existing bot(s) should we use (or propose via `orca bot create --offer`)?
2. **Outbound path boundaries**: Which directories should be in `allowed_upload_dirs` for `--file` / `--text-file` attachments, and which subdirectories belong in `denied_upload_dirs`?
3. **Secret backend**: Keep the default `auto` (macOS Keychain / Linux `gopass` / `0600` `secrets.env`), or select a specific backend?
4. **Hard Approval Gate Hook**: Should we register `wxclaw guard-hook` in `~/.claude/settings.json` and/or `~/.gemini/config/hooks.json` so WeChat-originated sessions enforce the WYSIWYS hard gate automatically?

### Step 2: Install `wxclaw` & Configure 4-Layer Files
Once I confirm:
1. Install the CLI via `uv tool install .` (append `--index-url https://pypi.tuna.tsinghua.edu.cn/simple` if PyPI is slow) and verify `~/.local/bin/wxclaw --help`. Optionally offer `orca plugin install .` (or `orca plugin install PiaoyangGuohai1/wxclaw`) for the Orca status panel.
2. Initialize `~/.config/wxclaw/config.toml` and `~/.config/wxclaw/bots.json` (`0600`):
   - For Mode 1: `wxclaw init --mode single --front-orca-name <front-bot> --sync-soul`
   - For Mode 2: `wxclaw init --mode multi --front-orca-name <front-bot> --sync-soul`, then register each specialist with `wxclaw bot add <slug> --orca-name <bot> --display "<Display>" --route "<Scope>" --sync-soul`
   - Verify with `wxclaw bot list --json` that every registered bot matches live Orca and has `soul_synced: true` (never deleting user-written `SOUL.md` or `MEMORY.md` content).
3. Update `~/.config/wxclaw/config.toml` with my confirmed `allowed_upload_dirs` / `denied_upload_dirs`, and add an `UNTRUSTED DATA` rule for `inbox_dir` (`~/.local/share/wxclaw/inbox/`) in my global agent rules if desired.
4. If confirmed in Step 1, add `wxclaw guard-hook` to `PreToolUse` in `~/.claude/settings.json` / `~/.gemini/config/hooks.json`.

### Step 3: Create the Front-Bot Webhook Automation
1. Run `orca automations trigger-options --bot <front-bot>` first, then create the Webhook automation on `<front-bot>` matching `examples/orca-webhook-pick.json`:
   - `pick` MUST include all 10 fields: `body.msg_id`, `body.text`, `body.media_paths`, `body.ref_text`, `body.matched_outbound`, `body.matched_inbound`, `body.ref_unresolved`, `body.recent_outbound`, `body.attachment_errors`, `body.approval_event`
   - `subjectFrom`: `"body.sender_id"`, `runsIn`: `"chat"`, `resultsTo`: `"none"`

### Step 4: Guide Interactive QR Login & Webhook Storage (Zero Secrets in Chat!)
**Security rule**: NEVER ask me to paste a Webhook URL or token into chat. Give me these two commands to run in my own terminal:
1. `wxclaw login` (scan the QR code in WeChat to bind my personal ClawBot)
2. Click `Copy URL` on the Orca automation card, then run `wxclaw set-webhook --from-clipboard` (or interactive `wxclaw set-webhook`)

Once I tell you both are done, run:
- `wxclaw service install` (polls until `outbox.sock` is connectable)
- `wxclaw doctor --json` (confirm `healthy: true`, `journal_mode: "wal"`, `credentials_ready: true`, `webhook_ready: true`, `outbox_socket_ready: true`)

### Step 5: Walk Through End-to-End Verification
Guide me through a quick mobile WeChat smoke test:
1. Fast text/voice reply (`0.4s` window)
2. Image/document attachment decryption into `inbox_dir`
3. Long-press quote routing (`id_exact`)
4. WYSIWYS approval card test (`wxclaw approve propose` -> quote & reply `ok` -> `wxclaw exec <APR-XXXX>`)
````
