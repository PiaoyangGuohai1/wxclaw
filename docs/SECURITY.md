# Security Architecture & Threat Model

`wxclaw` bridges mobile WeChat messages to local Orca AI agents that hold filesystem, shell, and connector access. Because a mobile chat channel mixes owner-typed instructions with forwarded third-party content, `wxclaw` enforces **hard code invariants** at both the bridge daemon layer and the agent `PreToolUse` tool-execution layer.

---

## 1. Minimal Attack Surface & 4-Layer Separation

- **Zero embedded LLM or shell interpreter**: `wxclaw daemon` never interprets natural language as shell commands; `wxclaw exec <APR-XXXX>` executes only pre-locked `argv` arrays (`shell=False`) or verified `file_ops` snapshots after cryptographic quote confirmation.
- **Zero inbound network listener**: `wxclaw` uses outbound HTTPS long-polling (`getupdates`) to Tencent's official iLink API and a local-only `0600` Unix Domain Socket (`outbox.sock`) inside a `0700` state directory.
- **Strict 4-layer isolation**:
  1. **Code** (Git repo / `uv tool`): stdlib + `cryptography` + `qrcode` + TypeScript Orca plugin (`src/`), scanned in CI by `scripts/check_sanitized.py`.
  2. **Private Config** (`~/.config/wxclaw/`, `0700` dir / `0600` files): `config.toml` + `bots.json`.
  3. **Secrets** (`keychain` / `gopass` / `0600` `secrets.env`): never written to `state.db` or command-line arguments.
  4. **Runtime Data** (`~/.local/share/wxclaw/`, `0700` dir / `0600` files): SQLite WAL `state.db`, `outbox.sock`, `inbox/` (`UNTRUSTED DATA`), `trash/`, `audit.jsonl`, `dead_letter/`.

---

## 2. Bridge-Layer Invariants

### 2.1 Fail-Closed Owner Lock (`owner_user_id`)
- `wxclaw login` refuses to save credentials if Tencent's confirmation response omits `ilink_user_id`.
- `Credentials.from_dict()` and `BridgeDaemon.__init__()` refuse startup if `user_id` is empty.
- Inbound messages whose `from_user_id != owner_user_id` are dropped before media download or Webhook dispatch.
- Outbound `reply`, `send`, and `approve propose` enforce `to_user_id == owner_user_id`.

### 2.2 Inbound Attachment & Outbound Path Containment
- `Credentials.baseurl` and CDN `full_url` require `https://` (`http://` and `file://` are rejected).
- Attachments use `sanitize_filename`, write via `0600` temp files (`mkstemp` + `fsync` + `os.replace`), and stay strictly inside `inbox_dir`.
- Outbound `--file` and `--text-file` resolve symlinks first (`resolve(strict=False)`), unconditionally block sensitive dot-segments (`.ssh`, `.gnupg`, `.config`, `.aws`, `.git`, `.env`, `.agents`, `.kube`), enforce the immutable built-in denylist (`[state_dir, ~/.ssh, ~/.gnupg, ~/.config, ~/.aws, ~/Library]`) before `allowed_upload_dirs`, and enforce size caps (`max_upload_mb`).

### 2.3 Cloud Relay Minimization & Redaction
- Webhook `recent_outbound` sends metadata tags only (`[HH:MM|from_bot|chat:<id>|task_title]`), never message bodies.
- `RedactingFormatter` and `redact_text()` scrub `bot_token`, Webhook URLs, `Bearer` tokens, JSON secret fields, and query tokens from logs and errors.

---

## 3. WYSIWYS In-Memory Approval Gate (`wxclaw/approvals.py`)

1. **RAM-Only Authorization State**: `ApprovalManager` keeps all pending/approved `ApprovalRecord` entries strictly in daemon memory (bounded to 1,024 entries; 2-hour pending TTL; 10-minute execution grant window after approval). Daemon restarts clear all pending grants fail-closed; every state change logs to `0600` `audit.jsonl`.
2. **Cryptographic Fingerprints & Re-Verification**:
   - `file_ops` (`trash` | `delete` | `overwrite`): locks canonical target paths, `(exists, is_dir, size_bytes, mtime_ns)` snapshots, and `--staging-file` SHA-256. At `consume` and execution time, any post-proposal modification raises `ApprovalVerificationError` and aborts.
   - `gmail_send`: locks `draft_id` (`gmail:draft:...`), `to`, `cc`, `subject`, `body_sha256`, and `attachments`, and runs a read-only `orca gmail search "in:drafts" --json` check before execution to confirm the draft still exists with the exact subject.
   - `argv`: locks exact `argv` token list (`shell=False`) and `cwd` directory.
3. **Strict Raw Quote Verification**:
   - Evaluates raw `getupdates` messages **before** SQLite state writes or burst coalescing.
   - Matches **only** `ref_msg.message_item.msg_id` against the single WeChat `server_message_id` returned when the card was sent (never fuzzy text or client IDs).
   - **Voice safety**: Voice transcripts (`MessageItemType.VOICE` or `[语音转文字]`) can cancel (`取消`, `cancel`), **never** approve.
   - **No partial modification**: Any reply quoting a pending card that is not an exact approval/rejection word marks the card `superseded` (`modified_needs_repropose`).
4. **7-Day Non-Git Recycle Bin (`~/.local/share/wxclaw/trash/`)**:
   - `--file-op trash` (the default) moves files into `trash/YYYY-MM-DD/APR-XXXX/` with an atomic `manifest.json`; `--file-op overwrite` backs up the previous file into `trash/` before atomic replacement.
   - `wxclaw trash prune` skips entries `>=500MB` unless `--include-large` is explicitly approved by the owner.

---

## 4. Standalone PreToolUse Hard Gate (`wxclaw guard-hook`)

`wxclaw guard-hook` (`wxclaw/guard.py`) enforces the gate at tool-invocation time in Claude Code (`~/.claude/settings.json`) and Antigravity (`~/.gemini/config/hooks.json`) with **zero external dependencies**:

- **Session-Scoped `<25ms` Fast-Path**:
  - Desktop sessions without `ORCA_AGENT_SESSION_ID` return immediately in `<1ms` (total CLI wall time `<25ms`).
  - Inside Orca, shell commands without red-trigger tokens skip SQLite completely; when a red-trigger token or file write occurs, `guard-hook` opens Orca's `agent-session-domain.db` read-only (`?mode=ro`) and walks up to 3 coordinator hops so **only** WeChat-originated sessions and their child workers are gated.
  - Why the native Orca plugin (`orca-plugin.json`) does **not** register `agent.tool.before`: Orca's plugin hook runs across all desktop workspaces without `ORCA_AGENT_SESSION_ID` and is observed-only for non-Claude agents. Running `wxclaw guard-hook` via native `PreToolUse` avoids desktop IPC overhead while protecting both Claude Code and Antigravity.
- **Self-Protection & 6-Step Non-Git Protection Algorithm**:
  - Unconditionally blocks WeChat sessions from modifying `/etc`, `LaunchAgents`, `~/.ssh`, proxy configs (`mihomo`/`clash`), `~/.config/wxclaw`, `~/.local/share/wxclaw`, `~/.local/share/uv/tools/wxclaw`, `.git/` internals, `~/.claude/settings*.json`, `~/.gemini/config/hooks.json`, and `~/.orca/bots/*/{SOUL.md,AGENTS.md,CLAUDE.md,bot.json}`.
  - Allows scratch writes/deletes strictly inside `/tmp`, `/private/tmp`, and Orca/Gemini `scratch` folders (verified on both lexical path and `realpath`), and allows edits to clean Git-tracked files (`git status --porcelain --ignored` empty).
  - Blocks `rm`/`mv`/`cp`/`dd`/`tee`/`rsync`/`find -delete`/shell redirections over non-Git or dirty files, blocks mutating `orca`/`gh`/`git push`/`gopass`/admin commands, and allows `wxclaw exec` **only** with a single `APR-XXXX` argument (blocking `--state-path`/`--config` overrides).

---

## 5. Credential Backend Matrix

| Backend | Confidentiality at Rest | Process Argument (`ps`) Safety | Operational Notes |
|---|---|---|---|
| `keychain` (macOS default) | Encrypted in macOS Login Keychain | **Safe**: pipes `add-generic-password ... -X <hex>` to `/usr/bin/security -q -i` via stdin (`argv` holds zero secrets) | Headless SSH sessions may require an unlocked login keychain |
| `gopass` | GPG / `age` encrypted store | **Safe**: pipes secret via stdin to `gopass insert -f` | Serialized via `_GOPASS_LOCK`; cached in daemon RAM (`<5ms` via `outbox.sock`) |
| `envfile` (`secrets.env`) | Filesystem ACL (`0600` in `0700` dir) | **Safe**: read in-process from disk | Fails closed if `(st_mode & 0o077) != 0` or symlinked |
| `env` (`WXCLAW_*`) | Process environment | Depends on supervisor | Recommended for secret-injected supervisors (`systemd` `LoadCredential` / `op run`) |

---

## 6. Reporting Security Issues

If you discover a security boundary bypass, credential leak, or path traversal issue in `wxclaw`, please open a GitHub Security Advisory on the repository (or contact the maintainers privately before public disclosure) with minimal reproduction steps.
