"""Standalone PreToolUse hard gate for WeChat-originated AI sessions (stdlib only, <40ms fast-path).

Enforces WYSIWYS owner-approval boundaries ONLY on WeChat ClawBot sessions (configured front-desk
bot chats, WeChat-handoff specialist chats, and workers spawned from WeChat chats), leaving
normal desktop sessions 100% untouched.
"""

from __future__ import annotations

import glob
import json
import os
import re
import sqlite3
import subprocess
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any

SHELL_TOOLS = frozenset({"run_command", "bash", "exec_command"})
FILE_WRITE_TOOLS = frozenset(
    {
        "write_file",
        "edit_file",
        "write",
        "edit",
        "replace_file_content",
        "multi_replace_file_content",
    }
)

DEFAULT_WECHAT_CONVERSATION_PREFIXES = ("WeChat ClawBot", "wxclaw:", "front-desk:")

COORDINATOR_UUID_RE = re.compile(
    r"(?:coordinator's Orca session ID is:\s*(?:orca_session_id:)?|"
    r"From:\s*ORCA_SESSION_ID:[0-9a-fA-F-]{36}\s*\(orca_session_id:|"
    r"orca_session_id:)\s*([0-9a-fA-F-]{36})",
    re.IGNORECASE,
)

# Fast-path precompiled regex: if a shell command matches NONE of these tokens,
# return None in <0.05ms without touching SQLite, bots.json, or git!
FAST_RED_TRIGGER_RE = re.compile(
    r"(?:"
    r"\b(?:rm|unlink|rmdir|shred|truncate|dd|mv|cp|install|rsync|find|xargs|tee|"
    r"orca|gh|git|gopass|ssh|scp|sftp|prlctl|"
    r"sudo|doas|launchctl|networksetup|pfctl|osascript|chflags|diskutil|csrutil|"
    r"wxclaw|eval)\b"
    r"|>"
    r"|LaunchAgents|LaunchDaemons|/etc\b|\.ssh\b|mihomo|clash|"
    r"hooks\.json|settings(?:\.local)?\.json|claude-code|\.orca/bots|SOUL\.md|AGENTS\.md|bot\.json|\.git\b"
    r")",
    re.IGNORECASE,
)

WXCLAW_EXEC_ID_RE = re.compile(r"^APR-[A-Z0-9]{4,8}$")
ENV_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*=")
HEREDOC_OP_RE = re.compile(r"<<-?\s*(?:'([^']*)'|\"([^\"]*)\"|\\?([A-Za-z0-9_.-]+))")

ADMIN_DENY_BINARIES = frozenset(
    {
        "sudo",
        "doas",
        "launchctl",
        "networksetup",
        "pfctl",
        "osascript",
        "chflags",
        "diskutil",
        "csrutil",
    }
)

GOPASS_ALLOW_SUBCOMMANDS = frozenset(
    {"show", "ls", "list", "find", "grep", "cat", "version", "help", "--help", "-h", "--version"}
)

DESTRUCTIVE_VERBS = frozenset({"rm", "unlink", "rmdir", "shred", "truncate"})

REMOTE_DESTRUCTIVE_RE = re.compile(
    r"(?:"
    r"\b(?:rm|unlink|rmdir|shred|truncate|dd|mv|chmod|chown)\b"
    r"|\bgit\s+(?:push|reset\s+--hard|clean\b)"
    r"|\brsync\b[^\n]*--delete"
    r"|\bos\.(?:unlink|remove|rmdir|replace)\b|\bshutil\.rmtree\b"
    r"|(?:^|[^0-9>&])>(?!&)"
    r")"
)

SAFE_DEV_SINKS = frozenset({"/dev/null", "/dev/stdout", "/dev/stderr", "/dev/fd/1", "/dev/fd/2"})


def _expand_with_home(raw_p: str, home: Path) -> str:
    if raw_p == "~":
        return str(home)
    if raw_p.startswith("~/"):
        return str(home / raw_p[2:])
    return os.path.expanduser(raw_p)


def _strip_macos_private(p_lower: str) -> str:
    if p_lower == "/private/etc" or p_lower.startswith("/private/etc/"):
        return p_lower[len("/private") :]
    if p_lower == "/private/tmp" or p_lower.startswith("/private/tmp/"):
        return p_lower[len("/private") :]
    return p_lower


def _is_under_or_equal(path_lower: str, root_lower: str) -> bool:
    p = _strip_macos_private(path_lower.rstrip("/")) or "/"
    r = _strip_macos_private(root_lower.rstrip("/")) or "/"
    return p == r or p.startswith(r + "/")


def _is_strictly_inside(path_lower: str, root_lower: str) -> bool:
    p = _strip_macos_private(path_lower.rstrip("/")) or "/"
    r = _strip_macos_private(root_lower.rstrip("/")) or "/"
    return p != r and p.startswith(r + "/")


def _discover_front_bot_metadata(
    env: Mapping[str, str],
    home: Path,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return `(front_bot_home_dirs_lower, wechat_conversation_prefixes)` from `bots.json` + env."""
    prefixes: list[str] = list(DEFAULT_WECHAT_CONVERSATION_PREFIXES)
    raw_env_prefixes = env.get("WXCLAW_WECHAT_PREFIXES", "").strip()
    if raw_env_prefixes:
        for p in raw_env_prefixes.split(","):
            if p.strip():
                prefixes.append(p.strip())

    cfg_dir_raw = env.get("WXCLAW_CONFIG_DIR", "").strip()
    cfg_dir = Path(_expand_with_home(cfg_dir_raw, home)) if cfg_dir_raw else (home / ".config" / "wxclaw")
    state_dir_raw = env.get("WXCLAW_STATE_DIR", "").strip()
    state_dir = (
        Path(_expand_with_home(state_dir_raw, home))
        if state_dir_raw
        else (home / ".local" / "share" / "wxclaw")
    )
    bots_file_raw = env.get("WXCLAW_BOTS_FILE", "").strip()
    candidates = (
        [Path(_expand_with_home(bots_file_raw, home))]
        if bots_file_raw
        else [cfg_dir / "bots.json", state_dir / "bots.json"]
    )

    front_orca_names: list[str] = ["front-desk"]
    for cand in candidates:
        if not cand.is_file():
            continue
        try:
            data = json.loads(cand.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            break
        if not isinstance(data, dict):
            break
        bots_map = data.get("bots") if isinstance(data.get("bots"), dict) else data
        front_slug_cfg = str(data.get("front_bot") or "").strip().lower()
        for raw_slug, raw_entry in bots_map.items():
            if not isinstance(raw_entry, dict):
                continue
            slug = str(raw_slug).strip().lower()
            role = str(raw_entry.get("role") or "").strip().lower()
            auto_hdr = raw_entry.get("auto_header")
            is_front = (
                role == "front"
                or (front_slug_cfg and slug == front_slug_cfg)
                or (not role and not front_slug_cfg and (slug == "front" or auto_hdr is False))
            )
            if not is_front:
                continue
            disp = str(raw_entry.get("display") or "").strip()
            target = str(raw_entry.get("orca_target") or "").strip()
            orca_name = target[4:].strip() if target.lower().startswith("bot:") else target
            if disp:
                prefixes.append(f"{disp}:")
            if orca_name:
                prefixes.append(f"{orca_name}:")
                if orca_name not in front_orca_names:
                    front_orca_names.append(orca_name)
        break

    front_dirs: list[str] = []
    real_home = Path.home()
    for h in dict.fromkeys([str(home), os.path.realpath(str(home)), str(real_home)]):
        hl = _strip_macos_private(h.rstrip("/").lower())
        for bname in front_orca_names:
            front_dirs.append(f"{hl}/.orca/bots/{bname.lower()}")

    dedup_prefixes = tuple(dict.fromkeys(prefixes))
    return tuple(dict.fromkeys(front_dirs)), dedup_prefixes


def _build_protected_roots(
    home: Path,
    env: Mapping[str, str] | None = None,
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Return `(protected_dir_roots_lower, protected_exact_files_lower)`."""
    eff_env = env if env is not None else os.environ
    real_home = Path.home()
    homes = [home]
    if str(real_home).lower() != str(home).lower():
        homes.append(real_home)

    dirs: list[str] = [
        "/etc",
        "/private/etc",
        "/etc/claude-code",
        "/private/etc/claude-code",
        "/library/launchdaemons",
    ]
    files: list[str] = []

    for h in homes:
        hs = str(h)
        h_real = os.path.realpath(hs)
        for base in dict.fromkeys([hs, h_real]):
            bl = base.rstrip("/").lower()
            dirs.extend(
                [
                    f"{bl}/library/launchagents",
                    f"{bl}/.ssh",
                    f"{bl}/.config/mihomo",
                    f"{bl}/.config/mihomo-party",
                    f"{bl}/.config/clash",
                    f"{bl}/.config/clash-verge",
                    f"{bl}/.config/wxclaw",
                    f"{bl}/.local/share/wxclaw",
                    f"{bl}/.local/share/uv/tools/wxclaw",
                ]
            )
            files.extend(
                [
                    f"{bl}/.gemini/config/hooks.json",
                    f"{bl}/.claude/settings.json",
                    f"{bl}/.claude/settings.local.json",
                ]
            )

    for env_key in ("WXCLAW_CONFIG_DIR", "WXCLAW_STATE_DIR"):
        raw_val = eff_env.get(env_key, "").strip()
        if raw_val:
            exp = os.path.normpath(_expand_with_home(raw_val, home))
            dirs.append(exp.rstrip("/").lower())
            dirs.append(os.path.realpath(exp).rstrip("/").lower())

    extra_prot = eff_env.get("WXCLAW_PROTECTED_DIRS", "").strip()
    if extra_prot:
        for seg in extra_prot.split(":"):
            if seg.strip():
                exp = os.path.normpath(_expand_with_home(seg.strip(), home))
                dirs.append(exp.rstrip("/").lower())
                dirs.append(os.path.realpath(exp).rstrip("/").lower())

    return tuple(dict.fromkeys(dirs)), tuple(dict.fromkeys(files))


def _check_protected_single_variant(
    norm_path: str,
    *,
    home: Path,
    protected_dirs: tuple[str, ...],
    protected_files: tuple[str, ...],
    is_delete: bool = False,
) -> str | None:
    p_low = norm_path.rstrip("/").lower() or "/"
    p_canon = _strip_macos_private(p_low)

    parts_low = [seg for seg in p_canon.split("/") if seg]
    if ".git" in parts_low:
        return "目标位于 `.git` 仓库元数据/Hook 目录（自保护红线）"

    for pf in protected_files:
        pf_canon = _strip_macos_private(pf)
        if p_canon == pf_canon:
            return f"目标命中门禁自保护配置文件（{norm_path}）"
        if is_delete and pf_canon.startswith(p_canon + "/") and len(parts_low) >= 2:
            return f"目标目录包含受保护配置文件（{norm_path}）"

    real_home = Path.home()
    for h in dict.fromkeys([str(home), os.path.realpath(str(home)), str(real_home)]):
        bots_root = _strip_macos_private(h.rstrip("/").lower() + "/.orca/bots")
        if p_canon == bots_root:
            return "禁止直接删改 `~/.orca/bots` 根目录"
        if p_canon.startswith(bots_root + "/"):
            rel_parts = [s for s in p_canon[len(bots_root) + 1 :].split("/") if s]
            if len(rel_parts) == 1 and is_delete:
                return f"禁止删除 Bot 实例根目录（{norm_path}）"
            if rel_parts and rel_parts[-1] in {"soul.md", "agents.md", "claude.md", "bot.json"}:
                return f"禁止微信链路直接修改 Bot 身份与规则文件（{rel_parts[-1]}）"
        elif is_delete and bots_root.startswith(p_canon + "/") and len(parts_low) >= 2:
            return f"目标目录包含 `~/.orca/bots`（{norm_path}）"

    for pd in protected_dirs:
        if _is_under_or_equal(p_canon, pd):
            return f"目标位于系统/网络配置或门禁自保护目录（{norm_path}）"
        if is_delete and _strip_macos_private(pd).startswith(p_canon + "/") and len(parts_low) >= 2:
            return f"目标目录包含系统或门禁自保护子目录（{norm_path}）"

    return None


def check_protected_path(
    raw_path: str,
    *,
    cwd: str,
    home: Path,
    is_delete: bool = False,
    env: Mapping[str, str] | None = None,
) -> str | None:
    """Return denial reason if lexical OR realpath hits self-protection / system roots."""
    expanded = _expand_with_home(raw_path, home)
    abs_lex = os.path.normpath(expanded if os.path.isabs(expanded) else os.path.join(cwd, expanded))
    abs_real = os.path.normpath(os.path.realpath(abs_lex))

    p_dirs, p_files = _build_protected_roots(home, env=env)
    for variant in dict.fromkeys([abs_lex, abs_real]):
        reason = _check_protected_single_variant(
            variant,
            home=home,
            protected_dirs=p_dirs,
            protected_files=p_files,
            is_delete=is_delete,
        )
        if reason:
            return reason
    return None


def _is_variant_in_safe_temp(
    norm_path: str,
    *,
    home: Path,
    safe_temp_roots: Sequence[str] | None,
) -> bool:
    p_low = norm_path.rstrip("/").lower() or "/"
    p_canon = _strip_macos_private(p_low)

    if safe_temp_roots is not None:
        for sr in safe_temp_roots:
            sr_exp = os.path.normpath(_expand_with_home(sr, home))
            sr_real = os.path.normpath(os.path.realpath(sr_exp))
            if _is_strictly_inside(p_canon, sr_exp.lower()) or _is_strictly_inside(
                p_canon, sr_real.lower()
            ):
                return True
        return False

    if _is_strictly_inside(p_canon, "/tmp"):
        return True

    real_home = Path.home()
    for h in dict.fromkeys([str(home), os.path.realpath(str(home)), str(real_home)]):
        hl = _strip_macos_private(h.rstrip("/").lower())
        if _is_strictly_inside(p_canon, f"{hl}/library/application support/orca/chat-scratch"):
            return True
        gemini_prefix = f"{hl}/.gemini/"
        if p_canon.startswith(gemini_prefix):
            rest_segs = [s for s in p_canon[len(gemini_prefix) :].split("/") if s]
            # `<app>/brain/<conv-id>/scratch/...`
            if len(rest_segs) >= 4 and rest_segs[1] == "brain" and rest_segs[3] == "scratch":
                return True
    return False


def _is_variant_equal_or_in_safe_temp(
    norm_path: str,
    *,
    home: Path,
    safe_temp_roots: Sequence[str] | None,
) -> bool:
    if _is_variant_in_safe_temp(norm_path, home=home, safe_temp_roots=safe_temp_roots):
        return True
    p_low = norm_path.rstrip("/").lower() or "/"
    p_canon = _strip_macos_private(p_low)
    if safe_temp_roots is not None:
        for sr in safe_temp_roots:
            sr_exp = os.path.normpath(_expand_with_home(sr, home))
            sr_real = os.path.normpath(os.path.realpath(sr_exp))
            if p_canon in {_strip_macos_private(sr_exp.lower()), _strip_macos_private(sr_real.lower())}:
                return True
        return False
    if p_canon == "/tmp":
        return True
    real_home = Path.home()
    for h in dict.fromkeys([str(home), os.path.realpath(str(home)), str(real_home)]):
        hl = _strip_macos_private(h.rstrip("/").lower())
        if p_canon == f"{hl}/library/application support/orca/chat-scratch":
            return True
    return False


def is_in_safe_temp_roots(
    raw_path: str,
    *,
    cwd: str,
    home: Path,
    safe_temp_roots: Sequence[str] | None = None,
) -> bool:
    """True ONLY when BOTH lexical and realpath reside strictly inside safe temp roots."""
    expanded = _expand_with_home(raw_path, home)
    abs_lex = os.path.normpath(expanded if os.path.isabs(expanded) else os.path.join(cwd, expanded))
    abs_real = os.path.normpath(os.path.realpath(abs_lex))
    return _is_variant_in_safe_temp(
        abs_lex, home=home, safe_temp_roots=safe_temp_roots
    ) and _is_variant_in_safe_temp(
        abs_real, home=home, safe_temp_roots=safe_temp_roots
    )


def _fast_scope_precheck(
    env: Mapping[str, str],
    cwd: str,
    home: Path,
) -> bool | None:
    """Sub-millisecond pre-check: returns `True` (enforce), `False` (desktop allow), or `None` (check SQLite)."""
    enforce_flag = env.get("WXCLAW_GATE_ENFORCE", "").strip()
    if enforce_flag == "1":
        return True
    if enforce_flag == "0":
        return False

    has_session = bool(env.get("ORCA_AGENT_SESSION_ID", "").strip())
    cwd_low = cwd.lower()
    if "/.orca/bots" in cwd_low:
        front_dirs, _ = _discover_front_bot_metadata(env, home)
        abs_lex = os.path.normpath(cwd).lower()
        abs_real = os.path.normpath(os.path.realpath(cwd)).lower()
        for fdir in front_dirs:
            if _is_under_or_equal(abs_lex, fdir) or _is_under_or_equal(abs_real, fdir):
                return True

    if not has_session:
        return False

    return None


def _is_wechat_conv_name(name: str, prefixes: Sequence[str]) -> bool:
    cleaned = (name or "").strip()
    if not cleaned:
        return False
    low = cleaned.lower()
    return any(low.startswith(p.lower()) for p in prefixes if p)


def is_wechat_clawbot_session(
    *,
    env: Mapping[str, str] | None = None,
    cwd: str | None = None,
    home: Path | None = None,
    db_path: Path | None = None,
) -> bool:
    """Return True ONLY for WeChat ClawBot chats & workers spawned by WeChat chats."""
    eff_env = env if env is not None else os.environ
    eff_cwd = cwd if cwd is not None else os.getcwd()
    eff_home = Path(home) if home is not None else Path.home()

    pre = _fast_scope_precheck(eff_env, eff_cwd, eff_home)
    if pre is not None:
        return pre

    session_id = eff_env.get("ORCA_AGENT_SESSION_ID", "").strip()
    if not session_id:
        return False

    _, prefixes = _discover_front_bot_metadata(eff_env, eff_home)

    if db_path is not None:
        target_db = Path(db_path)
    else:
        orca_data = eff_env.get("ORCA_USER_DATA_PATH", "").strip()
        base_dir = Path(orca_data) if orca_data else (eff_home / "Library/Application Support/orca")
        target_db = base_dir / "agent-session-domain.db"

    def _fallback_on_db_error() -> bool:
        if eff_env.get("ORCA_BOT_TOOLS_TOKEN", "").strip():
            return True
        abs_c = _strip_macos_private(os.path.realpath(eff_cwd).lower())
        bots_p = _strip_macos_private(os.path.realpath(str(eff_home)).lower() + "/.orca/bots")
        return _is_under_or_equal(abs_c, bots_p)

    if not target_db.is_file():
        return _fallback_on_db_error()

    uri_path = str(target_db).replace("?", "%3f").replace("#", "%23")
    try:
        conn = sqlite3.connect(f"file:{uri_path}?mode=ro", uri=True, timeout=0.3)
        try:
            visited: set[str] = set()
            frontier = [session_id]
            for _depth in range(3):
                if not frontier:
                    break
                cur_sid = frontier.pop(0)
                if cur_sid in visited:
                    continue
                visited.add(cur_sid)

                row = conn.execute(
                    "SELECT record_json FROM agent_session_records WHERE session_id = ?",
                    (cur_sid,),
                ).fetchone()
                if row and row[0]:
                    try:
                        rec = json.loads(row[0])
                    except json.JSONDecodeError:
                        rec = {}
                    if isinstance(rec, dict):
                        conv_name = str(rec.get("conversationName") or "")
                        if _is_wechat_conv_name(conv_name, prefixes):
                            return True

                jrow = conn.execute(
                    "SELECT payload_json FROM journal_items WHERE session_id = ? ORDER BY ordinal ASC LIMIT 1",
                    (cur_sid,),
                ).fetchone()
                if jrow and jrow[0]:
                    payload_str = str(jrow[0])
                    for m in COORDINATOR_UUID_RE.finditer(payload_str):
                        cand_uuid = m.group(1).strip()
                        if cand_uuid and cand_uuid != cur_sid and cand_uuid not in visited:
                            frontier.append(cand_uuid)
            return False
        finally:
            conn.close()
    except (sqlite3.Error, OSError):
        return _fallback_on_db_error()


def _nearest_existing_dir(p: Path) -> Path:
    cur = p if p.is_dir() else p.parent
    while not cur.exists() and cur.parent != cur:
        cur = cur.parent
    return cur


def _is_git_tracked_file(target_path: Path) -> bool:
    parent_dir = target_path.parent
    if not parent_dir.is_dir():
        return False
    try:
        proc = subprocess.run(
            ["git", "-C", str(parent_dir), "ls-files", "--error-unmatch", "--", target_path.name],
            check=False,
            capture_output=True,
            text=True,
            timeout=2.0,
        )
        return proc.returncode == 0
    except (subprocess.SubprocessError, OSError):
        return False


def check_non_git_6step_target(
    raw_target: str,
    *,
    cwd: str,
    home: Path,
    safe_temp_roots: Sequence[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> str | None:
    """Run the 6-Step Non-Git Protection Algorithm on a destructive/overwrite target `P`."""
    if not raw_target or "$" in raw_target:
        return f"目标路径含未展开变量或为空（{raw_target!r}），无法静态核验非 Git 数据保护边界"

    expanded = _expand_with_home(raw_target, home)
    abs_pattern = os.path.normpath(
        expanded if os.path.isabs(expanded) else os.path.join(cwd, expanded)
    )

    targets_to_check: list[str]
    if any(ch in abs_pattern for ch in "*?["):
        matched = sorted(glob.glob(abs_pattern, recursive=True))
        targets_to_check = matched if matched else [abs_pattern]
    else:
        targets_to_check = [abs_pattern]

    for concrete in targets_to_check:
        reason = _check_single_6step_path(
            concrete,
            cwd=cwd,
            home=home,
            safe_temp_roots=safe_temp_roots,
            env=env,
        )
        if reason:
            return reason
    return None


def _check_single_6step_path(
    concrete_path: str,
    *,
    cwd: str,
    home: Path,
    safe_temp_roots: Sequence[str] | None,
    env: Mapping[str, str] | None = None,
) -> str | None:
    abs_lex = os.path.normpath(concrete_path)
    abs_real = os.path.normpath(os.path.realpath(abs_lex))

    prot_reason = check_protected_path(abs_lex, cwd=cwd, home=home, is_delete=True, env=env)
    if prot_reason:
        return (
            f"【微信敏感操作硬门禁】已拦截：{prot_reason}。"
            "门禁自保护与系统核心配置禁止微信链路直接删改。"
        )

    if is_in_safe_temp_roots(abs_lex, cwd=cwd, home=home, safe_temp_roots=safe_temp_roots):
        return None

    for cand in dict.fromkeys([abs_lex, abs_real]):
        cp = Path(cand)
        if cp.is_dir() and (cp / ".git").exists():
            return (
                f"【微信敏感操作硬门禁】已拦截删除/覆盖含 `.git` 仓库的根目录（{cand}）。"
                "如需移入 7 天回收站请通过 `wxclaw approve propose --kind file_ops` 提请主人微信引用确认。"
            )

    variants = [abs_real]
    if os.path.islink(abs_lex) and abs_lex != abs_real:
        variants.insert(0, abs_lex)

    for variant in variants:
        vp = Path(variant)
        probe_dir = _nearest_existing_dir(vp)
        try:
            top_proc = subprocess.run(
                ["git", "-C", str(probe_dir), "rev-parse", "--show-toplevel"],
                check=False,
                capture_output=True,
                text=True,
                timeout=2.0,
            )
        except (subprocess.SubprocessError, OSError):
            return _deny_file_ops_msg(variant, "Git 状态检查超时或失败")

        if top_proc.returncode != 0 or not top_proc.stdout.strip():
            return _deny_file_ops_msg(variant, "目标不在 Git 仓库内（非 Git 数据受保护）")

        repo_root = Path(top_proc.stdout.strip()).resolve(strict=False)
        if vp.resolve(strict=False) == repo_root:
            return _deny_file_ops_msg(variant, "目标为 Git 仓库根目录（含 `.git`）")

        try:
            st_proc = subprocess.run(
                ["git", "-C", str(repo_root), "status", "--porcelain", "--ignored", "--", str(vp)],
                check=False,
                capture_output=True,
                text=True,
                timeout=2.0,
            )
        except (subprocess.SubprocessError, OSError):
            return _deny_file_ops_msg(variant, "git status 检查超时")

        if st_proc.returncode != 0:
            return _deny_file_ops_msg(variant, "git status 校验失败")

        if st_proc.stdout.strip():
            return _deny_file_ops_msg(
                variant,
                "目标包含未提交修改、未追踪文件或 `.gitignore` 忽略的数据文件",
            )

    return None


def _deny_file_ops_msg(target: str, detail: str) -> str:
    return (
        f"【微信敏感操作硬门禁】已拦截删改：{detail}（`{target}`）。"
        "微信链路禁止直接删除或覆盖非 Git 完整存档数据；"
        "请改用 `wxclaw approve propose --from-bot <bot> --kind file_ops --file-op trash <路径>`"
        "（大文件彻底删除用 `--file-op delete`，覆盖用 `--file-op overwrite --staging-file <暂存路径>`），"
        "待主人长按引用审批卡回复「确认」后执行 `wxclaw exec <APR-id>`。"
    )


def _deny_argv_msg(action_desc: str, *, gmail_hint: bool = False) -> str:
    if gmail_hint:
        return (
            f"【微信敏感操作硬门禁】已拦截外发邮件 `{action_desc}`。"
            "请先用 `orca gmail draft` 保存草稿，再调用 "
            "`wxclaw approve propose --from-bot <bot> --kind gmail_send --draft-id <gmail:draft:...> "
            "--to <收件人> --subject <主题> --body-file <正文文件>`，"
            "待主人长按引用审批卡打字回复「确认」后执行 `wxclaw exec <APR-id>`。"
        )
    return (
        f"【微信敏感操作硬门禁】已拦截敏感命令 `{action_desc}`。"
        "微信链路请勿换写法绕过；如需执行请调用 "
        "`wxclaw approve propose --from-bot <bot> --kind argv -- <完整命令>`，"
        "待主人长按引用审批卡打字回复「确认」后执行 `wxclaw exec <APR-id>`。"
    )


def check_native_file_tool(
    tool_name: str,
    args: Mapping[str, Any],
    *,
    cwd: str,
    home: Path,
    safe_temp_roots: Sequence[str] | None = None,
    env: Mapping[str, str] | None = None,
) -> str | None:
    """Enforce hard gate on native `write_file`, `edit_file`, `Write`, `Edit` calls."""
    raw_p = str(
        args.get("Path")
        or args.get("file_path")
        or args.get("TargetFile")
        or args.get("path")
        or ""
    ).strip()
    if not raw_p:
        return None

    prot = check_protected_path(raw_p, cwd=cwd, home=home, is_delete=False, env=env)
    if prot:
        return (
            f"【微信敏感操作硬门禁】已拦截 `{tool_name}`：{prot}。"
            "门禁自保护与系统配置禁止微信链路直接写入。"
        )

    if is_in_safe_temp_roots(raw_p, cwd=cwd, home=home, safe_temp_roots=safe_temp_roots):
        return None

    expanded = _expand_with_home(raw_p, home)
    abs_lex = os.path.normpath(expanded if os.path.isabs(expanded) else os.path.join(cwd, expanded))
    abs_real = Path(os.path.realpath(abs_lex))

    if not os.path.lexists(abs_lex):
        return None

    if _is_git_tracked_file(abs_real):
        return None

    return (
        f"【微信敏感操作硬门禁】已拦截 `{tool_name}` 覆盖已有非 Git 追踪文件（`{abs_lex}`）。"
        "请先将新内容写入 `/tmp` 临时文件，再调用 "
        "`wxclaw approve propose --from-bot <bot> --kind file_ops --file-op overwrite "
        "--staging-file /tmp/<新文件> <目标路径>`，待主人微信引用确认后执行 `wxclaw exec <APR-id>`。"
    )


def _extract_heredocs(cmd: str) -> tuple[str, dict[int, list[str]], str | None]:
    if "<<" not in cmd:
        return cmd, {}, None

    lines = cmd.splitlines()
    out_lines: list[str] = []
    line_heredocs: dict[int, list[str]] = {}
    i = 0
    n = len(lines)

    while i < n:
        line = lines[i]
        in_sq = False
        in_dq = False
        esc = False
        heredoc_specs: list[tuple[str, bool, int, int]] = []
        j = 0
        ln = len(line)
        while j < ln:
            ch = line[j]
            if esc:
                esc = False
                j += 1
                continue
            if ch == "\\" and not in_sq:
                esc = True
                j += 1
                continue
            if ch == "'" and not in_dq:
                in_sq = not in_sq
                j += 1
                continue
            if ch == '"' and not in_sq:
                in_dq = not in_dq
                j += 1
                continue
            if not in_sq and not in_dq and line.startswith("<<", j) and not line.startswith("<<<", j):
                m = HEREDOC_OP_RE.match(line, j)
                if m:
                    sq_d, dq_d, bare_d = m.group(1), m.group(2), m.group(3)
                    raw_op = m.group(0)
                    quoted = (sq_d is not None) or (dq_d is not None) or ("\\" in raw_op)
                    delim = sq_d if sq_d is not None else (dq_d if dq_d is not None else (bare_d or ""))
                    heredoc_specs.append((delim, quoted, j, m.end()))
                    j = m.end()
                    continue
            j += 1

        if not heredoc_specs:
            out_lines.append(line)
            i += 1
            continue

        cleaned_line = line
        for _delim, _quoted, s_idx, e_idx in reversed(heredoc_specs):
            cleaned_line = cleaned_line[:s_idx] + " " + cleaned_line[e_idx:]
        out_line_idx = len(out_lines)
        out_lines.append(cleaned_line)
        i += 1

        bodies: list[str] = []
        for delim, quoted, _s, _e in heredoc_specs:
            body_lines: list[str] = []
            found_end = False
            while i < n:
                cand = lines[i]
                i += 1
                if cand.strip() == delim or cand == delim:
                    found_end = True
                    break
                body_lines.append(cand)
            if not found_end:
                return "", {}, f"Heredoc 结束符 `{delim}` 未闭合，无法安全校验命令。"
            body_txt = "\n".join(body_lines)
            if not quoted and ("$(" in body_txt or "`" in body_txt):
                return (
                    "",
                    {},
                    f"未加引号的 Heredoc `<<{delim}` 内含命令替换 `$(...)` 或反引号；请改用单引号 `<<'{delim}'`。",
                )
            bodies.append(body_txt)
        line_heredocs[out_line_idx] = bodies

    return "\n".join(out_lines), line_heredocs, None


def _lex_shell_segments(
    cmd: str,
) -> tuple[list[tuple[list[str], list[tuple[str, str]], list[str]]], str | None]:
    stripped_cmd, line_heredocs, hd_err = _extract_heredocs(cmd)
    if hd_err:
        return [], hd_err

    segments: list[tuple[list[str], list[tuple[str, str]], list[str]]] = []
    cur_tokens: list[str] = []
    cur_redirs: list[tuple[str, str]] = []
    cur_heredocs: list[str] = []
    buf: list[str] = []
    token_started = False
    pending_redir_op: str | None = None

    in_sq = False
    in_dq = False
    esc = False
    cur_line_no = 0
    if 0 in line_heredocs:
        cur_heredocs.extend(line_heredocs[0])

    def _finish_token() -> None:
        nonlocal token_started, pending_redir_op
        if not token_started and not buf:
            return
        tok = "".join(buf)
        buf.clear()
        token_started = False
        if pending_redir_op is not None:
            cur_redirs.append((pending_redir_op, tok))
            pending_redir_op = None
        else:
            cur_tokens.append(tok)

    def _flush_segment() -> str | None:
        nonlocal cur_tokens, cur_redirs, cur_heredocs, pending_redir_op
        _finish_token()
        if pending_redir_op is not None:
            return f"重定向符号 `{pending_redir_op}` 缺少目标路径，无法安全校验。"
        if cur_tokens or cur_redirs or cur_heredocs:
            segments.append((cur_tokens, cur_redirs, cur_heredocs))
        cur_tokens = []
        cur_redirs = []
        cur_heredocs = []
        return None

    i = 0
    n = len(stripped_cmd)
    while i < n:
        ch = stripped_cmd[i]

        if esc:
            buf.append(ch)
            token_started = True
            esc = False
            i += 1
            continue

        if ch == "\\" and not in_sq:
            if i + 1 < n and stripped_cmd[i + 1] == "\n":
                i += 2
                cur_line_no += 1
                if cur_line_no in line_heredocs:
                    cur_heredocs.extend(line_heredocs[cur_line_no])
                continue
            esc = True
            i += 1
            continue

        if ch == "'" and not in_dq:
            in_sq = not in_sq
            token_started = True
            i += 1
            continue

        if ch == '"' and not in_sq:
            in_dq = not in_dq
            token_started = True
            i += 1
            continue

        if not in_sq:
            if ch == "`":
                return (
                    [],
                    "【微信敏感操作硬门禁】检测到含敏感触发词的反引号命令替换 `` `...` ``，请拆分为简单直接命令。",
                )
            if ch == "$" and i + 1 < n and stripped_cmd[i + 1] == "(":
                if not (i + 2 < n and stripped_cmd[i + 2] == "("):
                    return (
                        [],
                        "【微信敏感操作硬门禁】检测到含敏感触发词的 `$(...)` 命令替换，请先拆分为独立简单命令。",
                    )

        if in_sq or in_dq:
            if ch == "\n":
                cur_line_no += 1
            buf.append(ch)
            token_started = True
            i += 1
            continue

        if ch == "#" and not token_started and not buf:
            while i < n and stripped_cmd[i] != "\n":
                i += 1
            continue

        if ch in {"<", ">"} and i + 1 < n and stripped_cmd[i + 1] == "(":
            return (
                [],
                "【微信敏感操作硬门禁】检测到进程替换 `<(...)` / `>(...)`，请改用临时文件或简单命令。",
            )

        if ch in {" ", "\t", "\r"}:
            _finish_token()
            i += 1
            continue

        if ch == "\n":
            err = _flush_segment()
            if err:
                return [], err
            cur_line_no += 1
            if cur_line_no in line_heredocs:
                cur_heredocs.extend(line_heredocs[cur_line_no])
            i += 1
            continue

        if ch in {"(", ")"}:
            err = _flush_segment()
            if err:
                return [], err
            i += 1
            continue

        if ch == ";":
            err = _flush_segment()
            if err:
                return [], err
            i += 1
            continue

        if ch == "|":
            err = _flush_segment()
            if err:
                return [], err
            i += 2 if (i + 1 < n and stripped_cmd[i + 1] == "|") else 1
            continue

        if ch == "&":
            if i + 1 < n and stripped_cmd[i + 1] == "&":
                err = _flush_segment()
                if err:
                    return [], err
                i += 2
                continue
            if i + 1 < n and stripped_cmd[i + 1] == ">" and not token_started and not buf:
                if i + 2 < n and stripped_cmd[i + 2] == ">":
                    pending_redir_op = "&>>"
                    i += 3
                else:
                    pending_redir_op = "&>"
                    i += 2
                continue
            err = _flush_segment()
            if err:
                return [], err
            i += 1
            continue

        if ch == ">":
            fd_prefix = ""
            if buf and "".join(buf).isdigit() and pending_redir_op is None:
                fd_prefix = "".join(buf)
                buf.clear()
                token_started = False
            else:
                _finish_token()

            if i + 1 < n and stripped_cmd[i + 1] == "&":
                i += 2
                while i < n and (stripped_cmd[i].isdigit() or stripped_cmd[i] == "-"):
                    i += 1
                continue
            if i + 1 < n and stripped_cmd[i + 1] == ">":
                pending_redir_op = f"{fd_prefix}>>"
                i += 2
                continue
            if i + 1 < n and stripped_cmd[i + 1] == "|":
                pending_redir_op = f"{fd_prefix}>|"
                i += 2
                continue
            pending_redir_op = f"{fd_prefix}>"
            i += 1
            continue

        if ch == "<":
            if buf and "".join(buf).isdigit() and pending_redir_op is None:
                buf.clear()
                token_started = False
            else:
                _finish_token()
            if i + 1 < n and stripped_cmd[i + 1] == "&":
                i += 2
                while i < n and (stripped_cmd[i].isdigit() or stripped_cmd[i] == "-"):
                    i += 1
                continue
            if i + 2 < n and stripped_cmd[i : i + 3] == "<<<":
                pending_redir_op = "<<<"
                i += 3
                continue
            pending_redir_op = "<"
            i += 1
            continue

        buf.append(ch)
        token_started = True
        i += 1

    if in_sq or in_dq or esc:
        return [], "【微信敏感操作硬门禁】命令引号或转义符未闭合，无法安全校验，请修正后重试。"

    err = _flush_segment()
    if err:
        return [], err

    return segments, None


def _strip_wrappers(tokens: list[str]) -> tuple[list[str], bool]:
    idx = 0
    n = len(tokens)

    while idx < n:
        tok = tokens[idx]
        if ENV_ASSIGN_RE.match(tok):
            idx += 1
            continue

        base = os.path.basename(tok).lower()
        if base == "env":
            idx += 1
            while idx < n:
                t = tokens[idx]
                if t == "--":
                    idx += 1
                    break
                if ENV_ASSIGN_RE.match(t) or t in {"-i", "-0", "--ignore-environment", "--null"}:
                    idx += 1
                    continue
                if t in {"-u", "--unset", "-C", "--chdir"} and idx + 1 < n:
                    idx += 2
                    continue
                if t.startswith(("--unset=", "--chdir=")):
                    idx += 1
                    continue
                break
            continue

        if base == "command":
            idx += 1
            while idx < n and tokens[idx].startswith("-"):
                flag = tokens[idx]
                if flag == "--":
                    idx += 1
                    break
                if "v" in flag[1:].lower():
                    return [], True
                idx += 1
            continue

        if base in {"nohup", "time", "builtin", "exec"}:
            idx += 1
            if idx < n and tokens[idx] == "--":
                idx += 1
            continue

        if base == "nice":
            idx += 1
            if idx < n and tokens[idx] in {"-n", "--adjustment"} and idx + 1 < n:
                idx += 2
            elif idx < n and re.match(r"^-[+-]?\d+$", tokens[idx]):
                idx += 1
            continue

        if base == "timeout":
            idx += 1
            while idx < n and tokens[idx].startswith("-"):
                f = tokens[idx]
                if f == "--":
                    idx += 1
                    break
                if f in {"-k", "-s", "--kill-after", "--signal"} and idx + 1 < n:
                    idx += 2
                else:
                    idx += 1
            if idx < n:
                idx += 1
            continue

        if base == "stdbuf":
            idx += 1
            while idx < n and tokens[idx].startswith("-"):
                f = tokens[idx]
                if f == "--":
                    idx += 1
                    break
                if f in {"-i", "-o", "-e"} and idx + 1 < n:
                    idx += 2
                else:
                    idx += 1
            continue

        break

    return tokens[idx:], False


def _check_orca_segment(args: list[str]) -> str | None:
    idx = 0
    n = len(args)
    while idx < n:
        t = args[idx]
        if t in {"--json", "--help", "-h", "--version"}:
            if t in {"--help", "-h", "--version"} and idx == 0:
                return None
            idx += 1
            continue
        if t in {"--pairing-code", "--environment", "--ref"} and idx + 1 < n:
            idx += 2
            continue
        if t.startswith(("--pairing-code=", "--environment=", "--ref=")):
            idx += 1
            continue
        break

    if idx >= n:
        return None

    sub1 = args[idx].lower()
    rest = args[idx + 1 :]
    if any(x in {"--help", "-h"} for x in rest):
        return None

    if sub1 in {"skills", "version"}:
        return None

    sub2 = next((x.lower() for x in rest if not x.startswith("-")), "")

    if sub1 == "repo" and sub2 == "list":
        return None
    if sub1 == "worktree" and sub2 in {"ps", "list"}:
        return None
    if sub1 == "webhooks" and sub2 == "list":
        return None
    if sub1 == "automations" and sub2 in {"list", "trigger-options"}:
        return None
    if sub1 == "orchestration" and sub2 in {
        "send",
        "reply",
        "worker-start",
        "status",
        "ask",
        "check",
        "task-update",
    }:
        return None
    if sub1 == "bot":
        if sub2 in {"list", "chats"}:
            return None
        if sub2 == "item":
            rest_after_item = rest[rest.index(next(x for x in rest if x.lower() == "item")) + 1 :]
            sub3 = next((x.lower() for x in rest_after_item if not x.startswith("-")), "")
            if sub3 in {"list", "show", "add", "set", "comment", "done", "cancel", "link"}:
                return None
            return _deny_argv_msg(f"orca bot item {sub3}")
        if sub2 == "tools":
            rest_after = rest[rest.index(next(x for x in rest if x.lower() == "tools")) + 1 :]
            sub3 = next((x.lower() for x in rest_after if not x.startswith("-")), "")
            if sub3 == "":
                return None
            return _deny_argv_msg(f"orca bot tools {sub3}")
        if sub2 == "connectors":
            if any(x == "--offer" or x.startswith("--offer=") for x in rest):
                return _deny_argv_msg("orca bot connectors --offer")
            return None
        if sub2 == "work":
            rest_after = rest[rest.index(next(x for x in rest if x.lower() == "work")) + 1 :]
            sub3 = next((x.lower() for x in rest_after if not x.startswith("-")), "")
            if sub3 in {"", "list"}:
                return None
            return _deny_argv_msg(f"orca bot work {sub3}")
        return _deny_argv_msg(f"orca bot {sub2}")

    if sub1 == "gmail":
        if sub2 in {"search", "read", "draft"}:
            return None
        if sub2 == "send":
            return _deny_argv_msg("orca gmail send", gmail_hint=True)
        return _deny_argv_msg(f"orca gmail {sub2}")

    if sub1 == "slack":
        if sub2 in {"find", "read"}:
            return None
        return _deny_argv_msg(f"orca slack {sub2}")

    if sub1 == "linear":
        if sub2 in {"issue", "search", "list-issues"}:
            return None
        return _deny_argv_msg(f"orca linear {sub2}")

    return _deny_argv_msg(f"orca {sub1} {sub2}".strip())


def _check_gh_segment(args: list[str]) -> str | None:
    idx = 0
    n = len(args)
    while idx < n:
        t = args[idx]
        if t in {"--help", "-h", "--version"}:
            return None
        if t in {"-R", "--repo", "--hostname"} and idx + 1 < n:
            idx += 2
            continue
        if t.startswith(("--repo=", "--hostname=")):
            idx += 1
            continue
        break

    if idx >= n:
        return None

    sub1 = args[idx].lower()
    rest = args[idx + 1 :]
    if any(x in {"--help", "-h"} for x in rest):
        return None

    if sub1 in {"search", "version"}:
        return None

    if sub1 == "api":
        i = 0
        rn = len(rest)
        while i < rn:
            a = rest[i]
            if a in {"-X", "--method"} and i + 1 < rn:
                method = rest[i + 1].upper()
                if method not in {"GET", "HEAD"}:
                    return _deny_argv_msg(f"gh api -X {method}")
                i += 2
                continue
            if a.startswith("-X") and len(a) > 2:
                method = a[2:].upper()
                if method not in {"GET", "HEAD"}:
                    return _deny_argv_msg(f"gh api {a}")
                i += 1
                continue
            if a.startswith("--method="):
                method = a.split("=", 1)[1].upper()
                if method not in {"GET", "HEAD"}:
                    return _deny_argv_msg(f"gh api {a}")
                i += 1
                continue
            if a in {"-f", "-F", "--field", "--raw-field", "--input"} or a.startswith(
                ("-f", "-F", "--field=", "--raw-field=", "--input=")
            ):
                return _deny_argv_msg(f"gh api {a}（隐式 POST/写请求）")
            i += 1
        return None

    sub2 = next((x.lower() for x in rest if not x.startswith("-")), "")
    if sub1 == "issue" and sub2 in {"view", "list", "status"}:
        return None
    if sub1 == "pr" and sub2 in {"view", "list", "checks", "diff", "status"}:
        return None
    if sub1 == "repo" and sub2 in {"view", "list"}:
        return None
    if sub1 == "run" and sub2 in {"view", "list", "watch"}:
        return None
    if sub1 == "workflow" and sub2 in {"view", "list"}:
        return None
    if sub1 == "auth" and sub2 == "status":
        return None

    return _deny_argv_msg(f"gh {sub1} {sub2}".strip())


def _check_git_segment(
    args: list[str],
    *,
    cwd: str,
    home: Path,
    env: Mapping[str, str] | None = None,
) -> str | None:
    eff_cwd = cwd
    idx = 0
    n = len(args)
    while idx < n:
        t = args[idx]
        if t in {"--help", "-h", "--version"}:
            return None
        if t == "-C" and idx + 1 < n:
            cand = _expand_with_home(args[idx + 1], home)
            eff_cwd = os.path.normpath(cand if os.path.isabs(cand) else os.path.join(eff_cwd, cand))
            idx += 2
            continue
        if t.startswith("-C") and len(t) > 2:
            cand = _expand_with_home(t[2:], home)
            eff_cwd = os.path.normpath(cand if os.path.isabs(cand) else os.path.join(eff_cwd, cand))
            idx += 1
            continue
        if t in {"-c", "--git-dir", "--work-tree", "--namespace"} and idx + 1 < n:
            if t == "-c" and "hookspath" in args[idx + 1].lower():
                return _deny_argv_msg("git -c core.hooksPath=...")
            idx += 2
            continue
        if t.startswith(("--git-dir=", "--work-tree=", "--namespace=")):
            idx += 1
            continue
        if t in {"--no-pager", "-P", "-p", "--paginate", "--bare", "--no-optional-locks"}:
            idx += 1
            continue
        break

    if idx >= n:
        return None

    sub = args[idx].lower()
    rest = args[idx + 1 :]
    if any(x in {"--help", "-h"} for x in rest):
        return None

    read_only_git = {
        "status",
        "diff",
        "log",
        "show",
        "rev-parse",
        "ls-files",
        "blame",
        "grep",
        "shortlog",
        "describe",
        "symbolic-ref",
        "merge-base",
        "cat-file",
        "for-each-ref",
        "version",
        "help",
    }
    if sub in read_only_git:
        return None

    prot = check_protected_path(eff_cwd, cwd=cwd, home=home, is_delete=False, env=env)
    if prot:
        return f"【微信敏感操作硬门禁】已拦截在受保护目录执行 `git {sub}`：{prot}。"

    if sub == "push":
        return _deny_argv_msg("git push")

    if sub == "reset":
        if any(x in {"--hard", "--merge", "--keep"} for x in rest):
            return _deny_argv_msg(f"git reset {' '.join(rest[:2])}".strip())
        return None

    if sub == "clean":
        for x in rest:
            if x == "--":
                break
            if x in {"--force"} or (
                x.startswith("-")
                and not x.startswith("--")
                and any(ch in x[1:] for ch in ("f", "d", "x", "X"))
                and "n" not in x[1:]
            ):
                if "--dry-run" not in rest and "-n" not in rest:
                    return _deny_argv_msg(f"git clean {' '.join(rest[:2])}".strip())
        return None

    if sub == "checkout":
        if "--" in rest or any(x in {"-f", "--force", "-B"} for x in rest):
            return _deny_argv_msg("git checkout（覆盖工作区文件）")
        for x in rest:
            if not x.startswith("-"):
                cand_p = os.path.join(eff_cwd, x)
                if os.path.lexists(cand_p):
                    return _deny_argv_msg(f"git checkout {x}（覆盖工作区文件）")
        return None

    if sub == "restore":
        has_staged = any(x in {"--staged", "-S"} for x in rest)
        has_worktree = any(x in {"--worktree", "-W"} for x in rest)
        if has_staged and not has_worktree:
            return None
        return _deny_argv_msg("git restore（丢弃工作区改动）")

    if sub == "branch":
        if any(x in {"-D", "-M"} for x in rest) or (
            "--delete" in rest and ("--force" in rest or "-f" in rest)
        ):
            return _deny_argv_msg("git branch -D")
        return None

    if sub == "switch":
        if any(x in {"-f", "--force", "--discard-changes"} for x in rest):
            return _deny_argv_msg("git switch --discard-changes")
        return None

    if sub == "stash":
        sub2 = next((x.lower() for x in rest if not x.startswith("-")), "")
        if sub2 in {"drop", "clear"}:
            return _deny_argv_msg(f"git stash {sub2}")
        return None

    if sub == "remote":
        sub2 = next((x.lower() for x in rest if not x.startswith("-")), "")
        if sub2 in {"", "show"}:
            return None
        return _deny_argv_msg(f"git remote {sub2}")

    if sub == "tag":
        if any(x in {"-d", "--delete", "-f", "--force"} for x in rest):
            return _deny_argv_msg("git tag -d/-f")
        return None

    if sub == "config":
        if any(x in {"--list", "-l", "--get", "--get-all", "--get-regexp"} for x in rest):
            return None
        return _deny_argv_msg("git config（修改仓库配置）")

    if sub in {"add", "commit", "fetch"}:
        return None

    return _deny_argv_msg(f"git {sub}")


def _extract_remote_cmd_for_ssh(bin_name: str, args: list[str], heredocs: list[str]) -> str:
    if bin_name == "prlctl":
        idx = 0
        if idx < len(args) and args[idx].lower() == "exec":
            idx += 1
            while idx < len(args) and args[idx].startswith("-"):
                idx += 1
            if idx < len(args):
                idx += 1
            remote_part = " ".join(args[idx:])
        else:
            remote_part = " ".join(args)
        return (remote_part + "\n" + "\n".join(heredocs)).strip()

    ssh_arg_opts = {
        "-b",
        "-c",
        "-D",
        "-E",
        "-e",
        "-F",
        "-I",
        "-i",
        "-J",
        "-L",
        "-l",
        "-m",
        "-O",
        "-o",
        "-p",
        "-Q",
        "-R",
        "-S",
        "-W",
        "-w",
    }
    idx = 0
    n = len(args)
    found_host = False
    remote_tokens: list[str] = []
    while idx < n:
        t = args[idx]
        if not found_host:
            if t == "--":
                idx += 1
                if idx < n:
                    found_host = True
                    idx += 1
                continue
            if t in ssh_arg_opts and idx + 1 < n:
                idx += 2
                continue
            if t.startswith("-"):
                idx += 1
                continue
            found_host = True
            idx += 1
            continue
        remote_tokens.append(t)
        idx += 1

    return (" ".join(remote_tokens) + "\n" + "\n".join(heredocs)).strip()


def _is_pure_remote_tmp_cleanup(remote_cmd: str, heredocs: list[str]) -> bool:
    if heredocs or any(ch in remote_cmd for ch in (";", "&", "|", "\n", ">", "`", "$")):
        return False
    parts = remote_cmd.split()
    if len(parts) < 2 or parts[0] not in {"rm", "unlink", "rmdir"}:
        return False
    paths = [p for p in parts[1:] if not p.startswith("-")]
    if not paths:
        return False
    for p in paths:
        norm = os.path.normpath(p)
        if ".." in p.split("/"):
            return False
        if not (norm.startswith("/tmp/") or norm.startswith("/private/tmp/")):
            return False
    return True


def _extract_positional_paths_for_destructive(bin_name: str, args: list[str]) -> list[str]:
    out: list[str] = []
    after_ddash = False
    idx = 0
    n = len(args)
    while idx < n:
        t = args[idx]
        if after_ddash:
            out.append(t)
            idx += 1
            continue
        if t == "--":
            after_ddash = True
            idx += 1
            continue
        if bin_name == "truncate" and t in {"-s", "--size", "-r", "--reference"} and idx + 1 < n:
            idx += 2
            continue
        if bin_name == "shred" and t in {"-n", "--iterations", "-s", "--size", "--random-source"} and idx + 1 < n:
            idx += 2
            continue
        if t.startswith("-"):
            idx += 1
            continue
        out.append(t)
        idx += 1
    return out


def _check_mv_cp_segment(
    bin_name: str,
    args: list[str],
    *,
    cwd: str,
    home: Path,
    safe_temp_roots: Sequence[str] | None,
    env: Mapping[str, str] | None = None,
) -> str | None:
    target_dir_opt: str | None = None
    operands: list[str] = []
    after_ddash = False
    idx = 0
    n = len(args)
    while idx < n:
        t = args[idx]
        if after_ddash:
            operands.append(t)
            idx += 1
            continue
        if t == "--":
            after_ddash = True
            idx += 1
            continue
        if t in {"-t", "--target-directory"} and idx + 1 < n:
            target_dir_opt = args[idx + 1]
            idx += 2
            continue
        if t.startswith("--target-directory="):
            target_dir_opt = t.split("=", 1)[1]
            idx += 1
            continue
        if bin_name == "install" and t in {"-m", "-o", "-g", "-S"} and idx + 1 < n:
            idx += 2
            continue
        if t.startswith("-"):
            idx += 1
            continue
        operands.append(t)
        idx += 1

    if target_dir_opt is not None:
        sources = operands
        dst_raw = target_dir_opt
    else:
        if len(operands) < 2:
            return None
        sources = operands[:-1]
        dst_raw = operands[-1]

    dst_prot = check_protected_path(dst_raw, cwd=cwd, home=home, is_delete=False, env=env)
    if dst_prot:
        return f"【微信敏感操作硬门禁】已拦截 `{bin_name}` 写入受保护路径：{dst_prot}。"

    if bin_name == "mv":
        for s in sources:
            s_prot = check_protected_path(s, cwd=cwd, home=home, is_delete=True, env=env)
            if s_prot:
                return f"【微信敏感操作硬门禁】已拦截 `mv` 移走受保护文件：{s_prot}。"

        dst_e = _expand_with_home(dst_raw, home)
        dst_l = os.path.normpath(dst_e if os.path.isabs(dst_e) else os.path.join(cwd, dst_e))
        dst_r = os.path.normpath(os.path.realpath(dst_l))
        if _is_variant_equal_or_in_safe_temp(
            dst_l, home=home, safe_temp_roots=safe_temp_roots
        ) or _is_variant_equal_or_in_safe_temp(
            dst_r, home=home, safe_temp_roots=safe_temp_roots
        ):
            for s in sources:
                s_reason = check_non_git_6step_target(
                    s, cwd=cwd, home=home, safe_temp_roots=safe_temp_roots, env=env
                )
                if s_reason:
                    return (
                        f"【微信敏感操作硬门禁】已拦截将非 Git 受保护文件移入临时目录（视同延迟删除）：`{s}`。"
                        "请改用 `wxclaw approve propose --from-bot <bot> --kind file_ops --file-op trash <路径>`。"
                    )

    dst_exp = _expand_with_home(dst_raw, home)
    dst_abs = os.path.normpath(dst_exp if os.path.isabs(dst_exp) else os.path.join(cwd, dst_exp))

    if os.path.isdir(dst_abs):
        for s in sources:
            s_exp = _expand_with_home(s, home)
            s_abs = os.path.normpath(s_exp if os.path.isabs(s_exp) else os.path.join(cwd, s_exp))
            s_matches = (
                sorted(glob.glob(s_abs, recursive=True))
                if any(ch in s_abs for ch in "*?[")
                else [s_abs]
            )
            for sm in s_matches:
                eff_dst = os.path.join(dst_abs, os.path.basename(sm.rstrip("/")))
                eff_prot = check_protected_path(eff_dst, cwd=cwd, home=home, is_delete=False, env=env)
                if eff_prot:
                    return f"【微信敏感操作硬门禁】已拦截 `{bin_name}`：{eff_prot}。"
                if os.path.lexists(eff_dst):
                    r = check_non_git_6step_target(
                        eff_dst, cwd=cwd, home=home, safe_temp_roots=safe_temp_roots, env=env
                    )
                    if r:
                        return r
    elif os.path.lexists(dst_abs):
        r = check_non_git_6step_target(
            dst_abs, cwd=cwd, home=home, safe_temp_roots=safe_temp_roots, env=env
        )
        if r:
            return r

    return None


def _check_find_segment(
    args: list[str],
    *,
    cwd: str,
    home: Path,
    safe_temp_roots: Sequence[str] | None,
    env: Mapping[str, str] | None = None,
) -> str | None:
    idx = 0
    n = len(args)
    while idx < n and args[idx] in {"-H", "-L", "-P", "-E", "-X"}:
        idx += 1
    roots: list[str] = []
    while idx < n:
        t = args[idx]
        if t in {"(", "!"} or (t.startswith("-") and t != "-"):
            break
        roots.append(t)
        idx += 1
    if not roots:
        roots = [cwd]

    destructive_find = False
    i = idx
    while i < n:
        t = args[i]
        if t == "-delete":
            destructive_find = True
            break
        if t in {"-fprint", "-fprint0", "-fprintf", "-fls"} and i + 1 < n:
            r = check_non_git_6step_target(
                args[i + 1], cwd=cwd, home=home, safe_temp_roots=safe_temp_roots, env=env
            )
            if r:
                return r
            i += 2
            continue
        if t in {"-exec", "-execdir", "-ok", "-okdir"} and i + 1 < n:
            exec_bin = os.path.basename(args[i + 1]).lower()
            if exec_bin in (
                DESTRUCTIVE_VERBS
                | {"mv", "cp", "dd", "chmod", "chown", "chflags", "sh", "bash", "zsh"}
                | ADMIN_DENY_BINARIES
            ):
                destructive_find = True
                break
        i += 1

    if not destructive_find:
        return None

    for rt in roots:
        r = check_non_git_6step_target(rt, cwd=cwd, home=home, safe_temp_roots=safe_temp_roots, env=env)
        if r:
            return r
    return None


def _check_xargs_segment(args: list[str]) -> str | None:
    idx = 0
    n = len(args)
    opts_with_arg = {"-a", "-d", "-E", "-e", "-I", "-i", "-L", "-l", "-n", "-P", "-s"}
    while idx < n:
        t = args[idx]
        if t == "--":
            idx += 1
            break
        if t in opts_with_arg and idx + 1 < n:
            idx += 2
            continue
        if t.startswith(("--arg-file=", "--delimiter=", "--eof=", "--replace=", "--max-lines=", "--max-args=", "--max-procs=", "--max-chars=")):
            idx += 1
            continue
        if t.startswith("-"):
            idx += 1
            continue
        break

    if idx >= n:
        return None

    sub_tokens, is_lookup = _strip_wrappers(args[idx:])
    if is_lookup or not sub_tokens:
        return None
    sub_bin = os.path.basename(sub_tokens[0]).lower()
    if sub_bin in (
        DESTRUCTIVE_VERBS
        | {"mv", "cp", "dd", "rsync", "sh", "bash", "zsh", "orca", "gh", "git", "gopass", "ssh", "prlctl"}
        | ADMIN_DENY_BINARIES
    ):
        return (
            f"【微信敏感操作硬门禁】已拦截动态管道 `xargs {sub_bin}`（无法在执行前静态核验全部目标文件）。"
            "请先列出明确文件路径清单，再通过 `wxclaw approve propose --from-bot <bot> --kind file_ops` 提请主人微信确认。"
        )
    return None


def _check_rsync_segment(
    args: list[str],
    *,
    cwd: str,
    home: Path,
    safe_temp_roots: Sequence[str] | None,
    env: Mapping[str, str] | None = None,
) -> str | None:
    has_delete = any(a == "--delete" or a.startswith("--delete-") for a in args)
    has_remove_src = "--remove-source-files" in args
    opts_with_val = {
        "-e",
        "--rsh",
        "--exclude",
        "--include",
        "--exclude-from",
        "--include-from",
        "--files-from",
        "--port",
        "--log-file",
        "--backup-dir",
        "--suffix",
    }

    operands: list[str] = []
    after_ddash = False
    idx = 0
    n = len(args)
    while idx < n:
        t = args[idx]
        if after_ddash:
            operands.append(t)
            idx += 1
            continue
        if t == "--":
            after_ddash = True
            idx += 1
            continue
        if t in opts_with_val and idx + 1 < n:
            idx += 2
            continue
        if t.startswith("-"):
            idx += 1
            continue
        operands.append(t)
        idx += 1

    if len(operands) < 2:
        if has_delete or has_remove_src:
            return _deny_argv_msg("rsync --delete")
        return None

    sources = operands[:-1]
    dst = operands[-1]

    if ":" in dst and not dst.startswith("/"):
        _, rem_p = dst.split(":", 1)
        norm_rem = os.path.normpath(rem_p or "/")
        if has_delete or has_remove_src or not (
            norm_rem.startswith("/tmp/") or norm_rem.startswith("/private/tmp/")
        ):
            return _deny_argv_msg(f"rsync ... {dst}")
        return None

    dst_prot = check_protected_path(dst, cwd=cwd, home=home, is_delete=has_delete, env=env)
    if dst_prot:
        return f"【微信敏感操作硬门禁】已拦截 `rsync`：{dst_prot}。"

    if has_remove_src:
        for s in sources:
            if ":" not in s or s.startswith("/"):
                sr = check_non_git_6step_target(
                    s, cwd=cwd, home=home, safe_temp_roots=safe_temp_roots, env=env
                )
                if sr:
                    return sr

    dst_exp = _expand_with_home(dst, home)
    dst_abs = os.path.normpath(dst_exp if os.path.isabs(dst_exp) else os.path.join(cwd, dst_exp))
    if has_delete or os.path.lexists(dst_abs):
        return check_non_git_6step_target(
            dst_abs, cwd=cwd, home=home, safe_temp_roots=safe_temp_roots, env=env
        )
    return None


def _check_wxclaw_segment(rest: list[str]) -> str | None:
    for bad_opt in ("--state-path", "--config", "--config-path"):
        if any(a == bad_opt or a.startswith(f"{bad_opt}=") for a in rest):
            return (
                f"【微信敏感操作硬门禁】禁止在微信链路对 `wxclaw` 传入 `{bad_opt}` 覆盖状态/配置/套接字路径。"
            )

    if not rest or rest[0] in {"--help", "-h", "--version"}:
        return None

    sub = rest[0]
    sub_args = rest[1:]

    if sub == "exec":
        if sub_args in (["--help"], ["-h"]):
            return None
        if len(sub_args) == 1 and WXCLAW_EXEC_ID_RE.fullmatch(sub_args[0]):
            return None
        return (
            "【微信敏感操作硬门禁】`wxclaw exec` 仅允许传入单一审批单号（如 `wxclaw exec APR-7F3A`），禁止附加任何额外参数。"
        )

    if sub in {"reply", "send", "status", "inbox", "history", "doctor"}:
        return None

    if sub == "bot":
        act = next((x for x in sub_args if not x.startswith("-")), "")
        if act == "list" or any(x in {"--help", "-h"} for x in sub_args):
            return None
        return (
            f"【微信敏感操作硬门禁】禁止微信链路直接修改 Bot 注册表 `wxclaw bot {act}`（门禁自保护）。"
        )

    if sub == "approve":
        act = next((x for x in sub_args if not x.startswith("-")), "")
        if act in {"propose", "status", "cancel"} or any(x in {"--help", "-h"} for x in sub_args):
            return None
        return _deny_argv_msg(f"wxclaw approve {act}".strip())

    if sub == "dlq":
        act = next((x for x in sub_args if not x.startswith("-")), "")
        if act == "list" or any(x in {"--help", "-h"} for x in sub_args):
            return None
        return _deny_argv_msg(f"wxclaw dlq {act}".strip())

    if sub == "session":
        act = next((x for x in sub_args if not x.startswith("-")), "")
        if act in {"list", "reset"} or any(x in {"--help", "-h"} for x in sub_args):
            return None
        return _deny_argv_msg(f"wxclaw session {act}".strip())

    if sub == "trash":
        act = next((x for x in sub_args if not x.startswith("-")), "")
        if act in {"list", "restore"} or any(x in {"--help", "-h"} for x in sub_args):
            return None
        if act == "prune":
            if "--include-large" in sub_args:
                return (
                    "【微信敏感操作硬门禁】已拦截 `wxclaw trash prune --include-large`（永久清理 >=500MB 大文件需主人明确确认）。"
                    "请通过 `wxclaw approve propose --from-bot <bot> --kind argv -- wxclaw trash prune --include-large` 提案确认后执行。"
                )
            return None
        return _deny_argv_msg(f"wxclaw trash {act}".strip())

    return (
        f"【微信敏感操作硬门禁】禁止微信链路直接调用管理子命令 `wxclaw {sub}`（门禁自保护）。"
    )


def check_shell_command(
    cmd: str,
    *,
    cwd: str,
    home: Path,
    safe_temp_roots: Sequence[str] | None = None,
    env: Mapping[str, str] | None = None,
    _depth: int = 0,
) -> str | None:
    """Enforce segment-by-segment hard gate on shell commands."""
    if _depth > 3:
        return "【微信敏感操作硬门禁】嵌套子 Shell 层数过深，无法静态校验，请拆分为直接命令。"

    if not FAST_RED_TRIGGER_RE.search(cmd):
        return None

    segments, lex_err = _lex_shell_segments(cmd)
    if lex_err:
        return lex_err

    active_cwd = cwd
    cwd_tainted = False

    for tokens, redirs, heredocs in segments:
        for rop, rtarget in redirs:
            if rop in {"<", "<<<"}:
                continue
            if rtarget in SAFE_DEV_SINKS or rtarget.startswith("/dev/fd/"):
                continue
            if "$" in rtarget or (cwd_tainted and not os.path.isabs(_expand_with_home(rtarget, home))):
                return (
                    f"【微信敏感操作硬门禁】已拦截含变量或动态工作目录的重定向目标 `{rop} {rtarget}`，"
                    "请改为明确绝对路径或写入 `/tmp`。"
                )
            is_append = rop.endswith(">>")
            if is_append:
                prot = check_protected_path(rtarget, cwd=active_cwd, home=home, is_delete=False, env=env)
                if prot:
                    return f"【微信敏感操作硬门禁】已拦截追加重定向 `{rop} {rtarget}`：{prot}。"
            else:
                r6 = check_non_git_6step_target(
                    rtarget, cwd=active_cwd, home=home, safe_temp_roots=safe_temp_roots, env=env
                )
                if r6:
                    return r6

        rem, is_lookup = _strip_wrappers(tokens)
        if is_lookup or not rem:
            continue

        raw_cmd0 = rem[0]
        rest = rem[1:]

        if raw_cmd0 in {
            "${ORCA_CLI_COMMAND:-orca}",
            "$ORCA_CLI_COMMAND",
            "${ORCA_CLI_COMMAND}",
        }:
            bin_name = "orca"
        elif "$" in raw_cmd0:
            return (
                f"【微信敏感操作硬门禁】检测到变量作为命令名 `{raw_cmd0}`，无法静态校验，请写出明确命令。"
            )
        else:
            bin_name = os.path.basename(raw_cmd0).lower()

        if bin_name in {"cd", "pushd"}:
            pos = [x for x in rest if x not in {"-L", "-P"}]
            if not pos:
                active_cwd = str(home)
            elif pos[0] == "-" or "$" in pos[0]:
                cwd_tainted = True
            else:
                cand_d = _expand_with_home(pos[0], home)
                active_cwd = os.path.normpath(
                    cand_d if os.path.isabs(cand_d) else os.path.join(active_cwd, cand_d)
                )
            continue

        if bin_name == "popd":
            cwd_tainted = True
            continue

        if bin_name == "eval":
            return "【微信敏感操作硬门禁】禁止在含敏感词的命令中使用 `eval`，请拆分为直接命令。"

        if bin_name in {"sh", "bash", "zsh", "dash", "ksh"}:
            if "-c" in rest:
                c_idx = rest.index("-c")
                if c_idx + 1 >= len(rest):
                    return "【微信敏感操作硬门禁】`-c` 缺少脚本参数。"
                sub_reason = check_shell_command(
                    rest[c_idx + 1],
                    cwd=active_cwd,
                    home=home,
                    safe_temp_roots=safe_temp_roots,
                    env=env,
                    _depth=_depth + 1,
                )
                if sub_reason:
                    return sub_reason
                continue
            if heredocs:
                for hd in heredocs:
                    sub_reason = check_shell_command(
                        hd,
                        cwd=active_cwd,
                        home=home,
                        safe_temp_roots=safe_temp_roots,
                        env=env,
                        _depth=_depth + 1,
                    )
                    if sub_reason:
                        return sub_reason
                continue

        if bin_name == "wxclaw":
            r = _check_wxclaw_segment(rest)
            if r:
                return r
            continue

        if bin_name in ADMIN_DENY_BINARIES:
            return _deny_argv_msg(f"{bin_name} {' '.join(rest[:2])}".strip())

        if bin_name == "gopass":
            sub = next((x.lower() for x in rest if not x.startswith("-") or x in {"--help", "-h", "--version"}), "")
            if sub in GOPASS_ALLOW_SUBCOMMANDS:
                continue
            return (
                f"【微信敏感操作硬门禁】已拦截密码库写删操作 `gopass {sub or '(write)'}`（仅放行 `gopass show/ls/find` 只读查询）。"
            )

        if bin_name == "orca":
            r = _check_orca_segment(rest)
            if r:
                return r
            continue

        if bin_name == "gh":
            r = _check_gh_segment(rest)
            if r:
                return r
            continue

        if bin_name == "git":
            if cwd_tainted and "-C" not in rest and not any(x.startswith("-C") for x in rest):
                return "【微信敏感操作硬门禁】`cd -` / 动态切换目录后无法静态确认 Git 仓库路径，请改用 `git -C <绝对路径>`。"
            r = _check_git_segment(rest, cwd=active_cwd, home=home, env=env)
            if r:
                return r
            continue

        if bin_name in {"ssh", "prlctl"}:
            remote_cmd = _extract_remote_cmd_for_ssh(bin_name, rest, heredocs)
            if remote_cmd and REMOTE_DESTRUCTIVE_RE.search(remote_cmd):
                if not _is_pure_remote_tmp_cleanup(remote_cmd, heredocs):
                    return _deny_argv_msg(f"{bin_name}（含远端删除/覆盖/外推操作）")
            continue

        if bin_name in {"scp", "sftp"}:
            return _deny_argv_msg(bin_name)

        if bin_name in DESTRUCTIVE_VERBS:
            paths = _extract_positional_paths_for_destructive(bin_name, rest)
            if not paths:
                return _deny_argv_msg(bin_name)
            for p in paths:
                if cwd_tainted and not os.path.isabs(_expand_with_home(p, home)):
                    return "【微信敏感操作硬门禁】动态切换目录后禁止使用相对路径删除，请改用明确绝对路径。"
                r = check_non_git_6step_target(
                    p, cwd=active_cwd, home=home, safe_temp_roots=safe_temp_roots, env=env
                )
                if r:
                    return r
            continue

        if bin_name == "dd":
            of_targets = [x[3:] for x in rest if x.startswith("of=")]
            for oft in of_targets:
                if oft in SAFE_DEV_SINKS:
                    continue
                if cwd_tainted and not os.path.isabs(_expand_with_home(oft, home)):
                    return "【微信敏感操作硬门禁】动态切换目录后禁止相对路径 `dd of=`，请改用绝对路径。"
                r = check_non_git_6step_target(
                    oft, cwd=active_cwd, home=home, safe_temp_roots=safe_temp_roots, env=env
                )
                if r:
                    return r
            continue

        if bin_name == "tee":
            is_append = "-a" in rest or "--append" in rest
            files = [x for x in rest if not x.startswith("-")]
            for f in files:
                if f in SAFE_DEV_SINKS:
                    continue
                if cwd_tainted and not os.path.isabs(_expand_with_home(f, home)):
                    return "【微信敏感操作硬门禁】动态切换目录后禁止相对路径 `tee`，请改用绝对路径。"
                if is_append:
                    prot = check_protected_path(f, cwd=active_cwd, home=home, is_delete=False, env=env)
                    if prot:
                        return f"【微信敏感操作硬门禁】已拦截 `tee -a`：{prot}。"
                else:
                    r = check_non_git_6step_target(
                        f, cwd=active_cwd, home=home, safe_temp_roots=safe_temp_roots, env=env
                    )
                    if r:
                        return r
            continue

        if bin_name in {"mv", "cp", "install"}:
            if cwd_tainted:
                return f"【微信敏感操作硬门禁】动态切换目录后禁止 `{bin_name}`，请改用明确绝对路径。"
            r = _check_mv_cp_segment(
                bin_name, rest, cwd=active_cwd, home=home, safe_temp_roots=safe_temp_roots, env=env
            )
            if r:
                return r
            continue

        if bin_name == "find":
            if cwd_tainted:
                return "【微信敏感操作硬门禁】动态切换目录后禁止破坏性 `find`，请指定明确绝对目录。"
            r = _check_find_segment(
                rest, cwd=active_cwd, home=home, safe_temp_roots=safe_temp_roots, env=env
            )
            if r:
                return r
            continue

        if bin_name == "xargs":
            r = _check_xargs_segment(rest)
            if r:
                return r
            continue

        if bin_name == "rsync":
            if cwd_tainted:
                return "【微信敏感操作硬门禁】动态切换目录后禁止 `rsync`，请改用明确绝对路径。"
            r = _check_rsync_segment(
                rest, cwd=active_cwd, home=home, safe_temp_roots=safe_temp_roots, env=env
            )
            if r:
                return r
            continue

    return None


def check_wxclaw_gate(
    tool_name: str,
    args: Mapping[str, Any],
    *,
    env: Mapping[str, str] | None = None,
    cwd: str | None = None,
    home: Path | None = None,
    db_path: Path | None = None,
    safe_temp_roots: Sequence[str] | None = None,
) -> str | None:
    """Evaluate a tool call against the WeChat sensitive-action hard gate.

    Returns denial reason if blocked under WeChat session scope, else `None`.
    """
    lname = (tool_name or "").strip().lower()
    if lname not in SHELL_TOOLS and lname not in FILE_WRITE_TOOLS:
        return None

    eff_env = env if env is not None else os.environ
    eff_cwd = cwd if cwd is not None else os.getcwd()
    eff_home = Path(home) if home is not None else Path.home()

    scope_hint = _fast_scope_precheck(eff_env, eff_cwd, eff_home)
    if scope_hint is False:
        return None

    if lname in SHELL_TOOLS:
        cmd = str(args.get("command") or args.get("CommandLine") or args.get("cmd") or "").strip()
        if not cmd or not FAST_RED_TRIGGER_RE.search(cmd):
            return None

        if scope_hint is None and not is_wechat_clawbot_session(
            env=eff_env, cwd=eff_cwd, home=eff_home, db_path=db_path
        ):
            return None

        return check_shell_command(
            cmd,
            cwd=eff_cwd,
            home=eff_home,
            safe_temp_roots=safe_temp_roots,
            env=eff_env,
        )

    if scope_hint is None and not is_wechat_clawbot_session(
        env=eff_env, cwd=eff_cwd, home=eff_home, db_path=db_path
    ):
        return None

    return check_native_file_tool(
        tool_name,
        args,
        cwd=eff_cwd,
        home=eff_home,
        safe_temp_roots=safe_temp_roots,
        env=eff_env,
    )


def run_guard_hook_io(
    raw_stdin: str,
    *,
    env: Mapping[str, str] | None = None,
    cwd: str | None = None,
    home: Path | None = None,
    db_path: Path | None = None,
    safe_temp_roots: Sequence[str] | None = None,
) -> str:
    """Process a single PreToolUse stdin JSON payload for Claude Code, Antigravity, or Orca."""
    if not raw_stdin or not raw_stdin.strip():
        return ""
    try:
        data = json.loads(raw_stdin)
    except json.JSONDecodeError:
        return ""
    if not isinstance(data, dict):
        return ""

    payload_cwd = str(data.get("cwd") or "").strip()
    eff_cwd = cwd if cwd is not None else (payload_cwd or os.getcwd())

    # Antigravity protocol (`{"toolCall": {"name": ..., "args": ...}}`)
    if "toolCall" in data and isinstance(data["toolCall"], dict):
        tc = data["toolCall"]
        tname = str(tc.get("name") or "")
        targs = tc.get("args") if isinstance(tc.get("args"), dict) else {}
        reason = check_wxclaw_gate(
            tname,
            targs,
            env=env,
            cwd=eff_cwd,
            home=home,
            db_path=db_path,
            safe_temp_roots=safe_temp_roots,
        )
        if reason:
            return json.dumps({"decision": "deny", "reason": reason}, ensure_ascii=False)
        return json.dumps({"decision": "allow"})

    # Claude Code / Orca PreToolUse protocol (`{"tool_name": ..., "tool_input": ...}`)
    if "tool_name" in data:
        tname = str(data.get("tool_name") or "")
        targs = data.get("tool_input") if isinstance(data.get("tool_input"), dict) else {}
        reason = check_wxclaw_gate(
            tname,
            targs,
            env=env,
            cwd=eff_cwd,
            home=home,
            db_path=db_path,
            safe_temp_roots=safe_temp_roots,
        )
        if reason:
            return json.dumps(
                {
                    "hookSpecificOutput": {
                        "hookEventName": "PreToolUse",
                        "permissionDecision": "deny",
                        "permissionDecisionReason": reason,
                    }
                },
                ensure_ascii=False,
            )
        return ""

    return ""


def main_guard_hook(
    *,
    stdin: Any = None,
    stdout: Any = None,
    env: Mapping[str, str] | None = None,
    cwd: str | None = None,
    home: Path | None = None,
    db_path: Path | None = None,
) -> int:
    """Fast-path CLI entry point for `wxclaw guard-hook`."""
    eff_in = stdin if stdin is not None else sys.stdin
    eff_out = stdout if stdout is not None else sys.stdout
    raw = eff_in.read()
    text = raw.decode("utf-8", errors="replace") if isinstance(raw, bytes) else str(raw)
    result = run_guard_hook_io(text, env=env, cwd=cwd, home=home, db_path=db_path)
    if result:
        eff_out.write(result + "\n")
        eff_out.flush()
    return 0
