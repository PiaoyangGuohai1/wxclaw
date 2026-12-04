"""Pure in-memory WYSIWYS approval engine, strict raw quote evaluator, audit log, and 7-day recycle bin."""

from __future__ import annotations

import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import subprocess
import tempfile
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from wxclaw.bots import BotProfile, sanitize_task_title
from wxclaw.protocol import MessageItemType
from wxclaw.state import DEFAULT_STATE_DIR, now_local_iso

DEFAULT_AUDIT_PATH = DEFAULT_STATE_DIR / "audit.jsonl"
DEFAULT_TRASH_ROOT = DEFAULT_STATE_DIR / "trash"

DEFAULT_PENDING_TTL_SEC = 7200.0
DEFAULT_GRANT_WINDOW_SEC = 600.0
EXECUTING_TIMEOUT_SEC = 180.0
MAX_APPROVAL_CARD_CHARS = 1600
DEFAULT_LARGE_FILE_THRESHOLD_MB = 500.0
DEFAULT_TRASH_RETENTION_DAYS = 7
MAX_IN_MEMORY_RECORDS = 1024

APPROVAL_KINDS = frozenset({"gmail_send", "file_ops", "argv"})
FILE_OP_KINDS = frozenset({"trash", "delete", "overwrite"})
APPROVAL_ID_RE = re.compile(r"^APR-[0-9A-F]{4,8}$")
SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")

APPROVE_WORDS = frozenset(
    {
        "确认",
        "同意",
        "批准",
        "执行",
        "可以",
        "好的",
        "好",
        "行",
        "嗯",
        "可",
        "确定",
        "ok",
        "yes",
        "approve",
        "confirm",
        "发吧",
        "删吧",
    }
)
REJECT_WORDS = frozenset(
    {"取消", "不用", "不用了", "拒绝", "算了", "不发了", "不删了", "no", "cancel", "reject"}
)
CANCEL_ALL_WORDS = frozenset({"全部取消", "cancel all"})

_VOICE_PREFIX = "[语音转文字]"
_STRIP_DECISION_PUNCT = " \t\r\n。，！？!?,.;；：:~～\"'“”‘’()（）[]【】「」『』"

CARD_FIXED_FOOTER = (
    "请长按引用本条消息并打字回复「确认」或「ok」放行"
    "（语音仅可取消；回复「取消」作废；免引用发「全部取消」作废全部待批）。"
)

DEFAULT_ORCA_BIN = Path("/Applications/Orca.app/Contents/Resources/bin/orca")
ORCA_GMAIL_UNAVAILABLE_MSG = (
    "gmail_send is an optional Orca extension and requires the 'orca' CLI, "
    "which is not installed or reachable on PATH (file_ops and argv work standalone without Orca)."
)


class ApprovalError(RuntimeError):
    """Base error for approval validation, verification, or state transition failures."""

    def __init__(self, message: str, *, error_kind: str = "approval") -> None:
        super().__init__(message)
        self.error_kind = error_kind


class ApprovalVerificationError(ApprovalError):
    """Raised when consume-time snapshot, staging hash, or draft verification fails."""

    def __init__(self, message: str) -> None:
        super().__init__(message, error_kind="verification_failed")


def canonical_json_sha256(payload: dict[str, Any]) -> str:
    encoded = json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")
    return hashlib.sha256(encoded).hexdigest()


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(1024 * 1024)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def format_human_bytes(num_bytes: int) -> str:
    n = max(0, int(num_bytes))
    if n < 1024:
        return f"{n} B"
    if n < 1024 * 1024:
        return f"{n / 1024.0:.1f} KB"
    if n < 1024 * 1024 * 1024:
        return f"{n / (1024.0 * 1024.0):.1f} MB"
    return f"{n / (1024.0 * 1024.0 * 1024.0):.2f} GB"


def _parse_iso_fallback(iso_str: str, fallback: float) -> float:
    cleaned = (iso_str or "").strip()
    if not cleaned:
        return fallback
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return fallback
    if dt.tzinfo is None:
        dt = dt.astimezone()
    return dt.timestamp()


def _epoch_to_local_iso(epoch: float) -> str:
    local_tz = datetime.now().astimezone().tzinfo
    return datetime.fromtimestamp(float(epoch), tz=local_tz).isoformat(timespec="seconds")


def _epoch_to_hhmm(epoch: float) -> str:
    local_tz = datetime.now().astimezone().tzinfo
    return datetime.fromtimestamp(float(epoch), tz=local_tz).strftime("%H:%M")


def _resolve_target_path_preserve_leaf_symlink(raw_path: str | Path) -> Path:
    p = Path(raw_path).expanduser()
    if not p.is_absolute():
        p = Path.cwd() / p
    parent_real = p.parent.resolve(strict=False)
    candidate = parent_real / p.name
    if os.path.islink(candidate):
        return candidate
    return candidate.resolve(strict=False)


def compute_path_snapshot(target: Path) -> dict[str, Any]:
    """Compute `{path, exists, is_dir, size_bytes, mtime_ns}` without following symlinks inside dirs."""
    p_str = str(target)
    try:
        st = os.lstat(target)
    except FileNotFoundError:
        return {
            "path": p_str,
            "exists": False,
            "is_dir": False,
            "size_bytes": 0,
            "mtime_ns": 0,
        }

    is_symlink = os.path.islink(target)
    is_dir = (not is_symlink) and os.path.isdir(target)
    if not is_dir:
        return {
            "path": p_str,
            "exists": True,
            "is_dir": False,
            "size_bytes": int(st.st_size),
            "mtime_ns": int(st.st_mtime_ns),
        }

    total_size = 0
    for root, dirs, files in os.walk(target, followlinks=False):
        root_p = Path(root)
        for name in files:
            fp = root_p / name
            try:
                total_size += int(os.lstat(fp).st_size)
            except OSError:
                pass
        for dname in dirs:
            dp = root_p / dname
            if os.path.islink(dp):
                try:
                    total_size += int(os.lstat(dp).st_size)
                except OSError:
                    pass
    return {
        "path": p_str,
        "exists": True,
        "is_dir": True,
        "size_bytes": total_size,
        "mtime_ns": int(st.st_mtime_ns),
    }


def resolve_orca_binary() -> str | None:
    env_cmd = os.environ.get("ORCA_CLI_COMMAND", "").strip()
    if env_cmd and Path(env_cmd).is_file() and os.access(env_cmd, os.X_OK):
        return env_cmd
    which_cmd = shutil.which("orca")
    if which_cmd:
        return which_cmd
    if DEFAULT_ORCA_BIN.is_file() and os.access(DEFAULT_ORCA_BIN, os.X_OK):
        return str(DEFAULT_ORCA_BIN)
    return None


@dataclass
class ApprovalRecord:
    approval_id: str
    kind: str
    spec: dict[str, Any]
    fingerprint: str
    card_text: str
    from_bot: str
    bot_display: str
    orca_target: str
    chat_id: str
    task_title: str
    created_at: float
    expires_at: float
    idempotent: bool
    max_attempts: int
    server_message_id: str = ""
    status: str = "pending"
    approved_at: float | None = None
    grant_expires_at: float | None = None
    approved_by_msg_id: str = ""
    attempts: int = 0
    executing_started_at: float | None = None
    last_error: str = ""
    last_summary: str = ""

    def to_status_dict(self) -> dict[str, Any]:
        return {
            "approval_id": self.approval_id,
            "kind": self.kind,
            "status": self.status,
            "from_bot": self.from_bot,
            "bot_display": self.bot_display,
            "orca_target": self.orca_target,
            "chat_id": self.chat_id,
            "task_title": self.task_title,
            "fingerprint": self.fingerprint,
            "server_message_id": self.server_message_id,
            "created_at": _epoch_to_local_iso(self.created_at),
            "expires_at": _epoch_to_local_iso(self.expires_at),
            "approved_at": _epoch_to_local_iso(self.approved_at) if self.approved_at else None,
            "grant_expires_at": (
                _epoch_to_local_iso(self.grant_expires_at) if self.grant_expires_at else None
            ),
            "attempts": self.attempts,
            "max_attempts": self.max_attempts,
            "idempotent": self.idempotent,
            "last_error": self.last_error,
            "last_summary": self.last_summary,
        }


DraftVerifier = Callable[[ApprovalRecord], tuple[bool, str]]


def default_draft_verifier(
    record: ApprovalRecord,
    *,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    orca_bin: str | None = None,
    timeout: float = 8.0,
) -> tuple[bool, str]:
    """Read-only `orca gmail search "in:drafts" --json` verifier for `gmail_send`."""
    spec = record.spec
    draft_id = str(spec.get("draft_id") or "").strip()
    subject = str(spec.get("subject") or "").strip()
    account = str(spec.get("account") or "").strip()
    message_id = str(spec.get("message_id") or "").strip()

    binary = orca_bin or resolve_orca_binary()
    if not binary:
        return False, ORCA_GMAIL_UNAVAILABLE_MSG

    cmd = [binary, "gmail", "search", "in:drafts", "--json"]
    if account:
        cmd.extend(["--account", account])

    try:
        proc = runner(
            cmd,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return False, "查询 Gmail 草稿箱超时，为安全起见拒绝发送"
    except OSError as exc:
        return False, f"调用 orca gmail search 失败: {exc}"

    if proc.returncode != 0:
        err_snip = (proc.stderr or proc.stdout or "").strip()[:160]
        return False, f"orca gmail search 返回非零状态 ({proc.returncode}): {err_snip}"

    try:
        envelope = json.loads(proc.stdout or "{}")
    except json.JSONDecodeError:
        return False, "orca gmail search 返回了非 JSON 输出"

    if not isinstance(envelope, dict) or envelope.get("ok") is False:
        return False, "orca gmail search 返回失败状态"

    result_obj = envelope.get("result") if isinstance(envelope.get("result"), dict) else envelope
    threads = result_obj.get("threads")
    if not isinstance(threads, list):
        return False, "orca gmail search 响应缺少 threads 列表"

    if len(threads) == 0:
        return False, f"Gmail 草稿箱为空，未找到草稿 {draft_id}（可能已发送或已删除）"

    matched_thread: dict[str, Any] | None = None
    for th in threads:
        if not isinstance(th, dict):
            continue
        raw_th = json.dumps(th, ensure_ascii=False)
        if draft_id and draft_id in raw_th:
            matched_thread = th
            break
        if message_id and message_id in raw_th:
            matched_thread = th
            break
        th_subj = str(th.get("subject") or "").strip()
        if subject and th_subj == subject:
            matched_thread = th
            break

    if matched_thread is None:
        return False, f"Gmail 草稿箱中未找到匹配主题或 ID 的草稿（draft_id={draft_id}）"

    th_subj = str(matched_thread.get("subject") or "").strip()
    if th_subj and subject and th_subj != subject:
        return False, f"Gmail 草稿主题已变化（提案时为 {subject!r}，当前为 {th_subj!r}）"

    return True, "verified_draft_present"


def append_audit_event(audit_path: Path, payload: dict[str, Any]) -> None:
    """Append one JSONL record to `<state_dir>/audit.jsonl` (`0600` in `0700` dir)."""
    parent = audit_path.parent
    parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(parent, 0o700)
    except OSError:
        pass

    record = {"ts": now_local_iso(), **payload}
    line = (json.dumps(record, ensure_ascii=False) + "\n").encode("utf-8")
    fd = os.open(str(audit_path), os.O_CREAT | os.O_APPEND | os.O_WRONLY, 0o600)
    try:
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        os.write(fd, line)
    finally:
        os.close(fd)


def _truncate_line(text: str, max_len: int) -> str:
    cleaned = re.sub(r"[\r\n]+", " ", text or "").strip()
    if len(cleaned) <= max_len:
        return cleaned
    return cleaned[: max(1, max_len - 3)] + "..."


def _truncate_path_middle(path_str: str, max_len: int = 110) -> str:
    cleaned = re.sub(r"[\r\n]+", " ", path_str or "").strip()
    if len(cleaned) <= max_len:
        return cleaned
    head_len = max(16, (max_len - 3) // 3)
    tail_len = max(24, max_len - 3 - head_len)
    return f"{cleaned[:head_len]}...{cleaned[-tail_len:]}"


def render_approval_card(
    *,
    approval_id: str,
    kind: str,
    spec: dict[str, Any],
    fingerprint: str,
    bot_profile: BotProfile,
    task_title: str = "",
    ttl_sec: float = DEFAULT_PENDING_TTL_SEC,
    expires_at: float | None = None,
    max_chars: int = MAX_APPROVAL_CARD_CHARS,
) -> str:
    """Render a WYSIWYS single-message approval card (`<= 1600` chars, never chunked)."""
    clean_title = sanitize_task_title(task_title)
    sender_line = (
        f"{bot_profile.display}（{clean_title}）" if clean_title else bot_profile.display
    )

    if kind == "gmail_send":
        action_label = "发送 Gmail 邮件"
    elif kind == "file_ops":
        fop = str(spec.get("file_op") or "trash")
        if fop == "delete":
            action_label = "⚠️ 永久彻底删除（不可恢复）"
        elif fop == "overwrite":
            action_label = "受控覆盖写入文件（旧版备份保留 7 天）"
        else:
            action_label = "移入本地回收目录（保留 7 天可恢复）"
    elif kind == "argv":
        idem = bool(spec.get("idempotent", False))
        action_label = "执行受控命令（幂等可重试）" if idem else "执行受控命令（单次执行）"
    else:
        raise ValueError(f"Unsupported approval kind: {kind!r}")

    ttl_int = max(1, int(round(ttl_sec)))
    if ttl_int % 3600 == 0:
        ttl_human = f"{ttl_int // 3600} 小时"
    elif ttl_int % 60 == 0:
        ttl_human = f"{ttl_int // 60} 分钟"
    else:
        ttl_human = f"{ttl_int} 秒"
    if expires_at is not None:
        ttl_line = f"有效期：{ttl_human}（至 {_epoch_to_hhmm(expires_at)}）｜指纹：{fingerprint[:12]}"
    else:
        ttl_line = f"有效期：{ttl_human}｜指纹：{fingerprint[:12]}"

    header_lines = [
        f"【敏感操作确认｜{approval_id}】",
        f"发起方：{sender_line}",
        f"动作类型：{action_label}",
    ]

    detail_lines: list[str] = []
    if kind == "gmail_send":
        to_list = [str(x) for x in (spec.get("to") or [])]
        cc_list = [str(x) for x in (spec.get("cc") or [])]
        account = str(spec.get("account") or "").strip()
        subject = str(spec.get("subject") or "")
        draft_id = str(spec.get("draft_id") or "")
        body_sha = str(spec.get("body_sha256") or "")
        preview = str(spec.get("body_preview") or "").strip()
        attachments = [str(x) for x in (spec.get("attachments") or [])]

        if account:
            detail_lines.append(f"发件账号：{_truncate_line(account, 100)}")
        detail_lines.append(f"收件人：{_truncate_line(', '.join(to_list), 200)}")
        if cc_list:
            detail_lines.append(f"抄送：{_truncate_line(', '.join(cc_list), 160)}")
        detail_lines.append(f"主题：{_truncate_line(subject, 160)}")
        detail_lines.append(f"草稿ID：{draft_id}")
        detail_lines.append(f"正文哈希：{body_sha[:16]}...")
        if preview:
            detail_lines.append(f"正文摘要：{_truncate_line(preview, 120)}")
        detail_lines.append(
            f"附件：{_truncate_line(', '.join(attachments), 160) if attachments else '无'}"
        )

    elif kind == "file_ops":
        fop = str(spec.get("file_op") or "trash")
        paths = [str(x) for x in (spec.get("paths") or [])]
        snapshots = list(spec.get("snapshot") or [])
        threshold_mb = float(spec.get("large_file_threshold_mb") or DEFAULT_LARGE_FILE_THRESHOLD_MB)
        threshold_bytes = int(threshold_mb * 1024 * 1024)

        if fop == "overwrite":
            snap0 = snapshots[0] if snapshots else {}
            target_p = paths[0] if paths else ""
            orig_desc = (
                f"原大小 {format_human_bytes(int(snap0.get('size_bytes') or 0))}"
                if snap0.get("exists")
                else "原文件不存在（新建）"
            )
            staging_f = str(spec.get("staging_file") or "")
            staging_sha = str(spec.get("staging_sha256") or "")
            staging_sz = int(spec.get("staging_size_bytes") or 0)
            detail_lines.append(f"目标路径：{_truncate_path_middle(target_p, 220)}（{orig_desc}）")
            detail_lines.append(
                f"新内容源：{_truncate_path_middle(staging_f, 180)}（{format_human_bytes(staging_sz)}，SHA256:{staging_sha[:12]}...）"
            )
        else:
            total_bytes = sum(int(s.get("size_bytes") or 0) for s in snapshots)
            large_snaps = [
                s for s in snapshots if int(s.get("size_bytes") or 0) >= threshold_bytes
            ]
            detail_lines.append(
                f"目标清单：共 {len(paths)} 项｜总大小：{format_human_bytes(total_bytes)}"
            )
            if large_snaps:
                detail_lines.append(
                    f"⚠️ 大文件告警：含 {len(large_snaps)} 项 >={int(threshold_mb)}MB 目标！"
                )
            show_limit = 10 if len(paths) <= 10 else 8
            for idx, p in enumerate(paths[:show_limit], start=1):
                snap = snapshots[idx - 1] if idx - 1 < len(snapshots) else {}
                sz = int(snap.get("size_bytes") or 0)
                kind_tag = "目录" if snap.get("is_dir") else "文件"
                large_flag = " ⚠️大文件" if sz >= threshold_bytes else ""
                detail_lines.append(
                    f"{idx}. {_truncate_path_middle(p, 115)} ({kind_tag}, {format_human_bytes(sz)}{large_flag})"
                )
            if len(paths) > 10:
                detail_lines.append(f"... 其余 {len(paths) - 8} 项（完整清单已锁定于指纹）")

    elif kind == "argv":
        argv = [str(x) for x in (spec.get("argv") or [])]
        cwd = str(spec.get("cwd") or "")
        summary = str(spec.get("summary") or "").strip()
        if summary:
            detail_lines.append(f"操作说明：{_truncate_line(summary, 80)}")
        detail_lines.append(f"工作目录：{_truncate_line(cwd, 220)}")
        detail_lines.append(f"精确命令：{shlex.join(argv)}")

    tail_lines = [
        ttl_line,
        CARD_FIXED_FOOTER,
    ]

    full_card = "\n".join([*header_lines, *detail_lines, "", *tail_lines])
    if len(full_card) <= max_chars:
        return full_card

    fixed_shell = "\n".join([*header_lines, "", *tail_lines])
    budget = max_chars - len(fixed_shell) - 40
    if budget <= 20:
        raise ValueError("Approval card metadata exceeds single-message size budget")

    raw_details = "\n".join(detail_lines)
    clipped_details = raw_details[:budget].rstrip() + "\n...（详情已截断，完整参数已锁定）"
    compact_card = "\n".join([*header_lines, clipped_details, "", *tail_lines])
    return compact_card[:max_chars]


def extract_strict_ref_msg_id(
    msg: dict[str, Any],
    item_list: list[dict[str, Any]],
) -> str:
    """Extract ONLY `ref_msg.message_item.msg_id` (item-level or top-level).

    Never matches `client_id`, `seq`, `svr_id`, `id`, or `text_fuzzy`.
    Returns empty string if absent or ambiguous.
    """
    candidates: list[str] = []

    def _inspect_ref_container(ref_obj: Any) -> None:
        if not isinstance(ref_obj, dict):
            return
        msg_item = ref_obj.get("message_item")
        if not isinstance(msg_item, dict):
            return
        raw_mid = msg_item.get("msg_id")
        if raw_mid is None or isinstance(raw_mid, bool):
            return
        cleaned = str(raw_mid).strip()
        if cleaned and cleaned != "0" and cleaned not in candidates:
            candidates.append(cleaned)

    for item in item_list:
        if isinstance(item, dict):
            _inspect_ref_container(item.get("ref_msg"))

    _inspect_ref_container(msg.get("ref_msg"))

    if len(candidates) == 1:
        return candidates[0]
    return ""


def extract_raw_inbound_decision_input(
    item_list: list[dict[str, Any]],
) -> tuple[str, bool, bool]:
    """Return `(normalized_text, is_voice, has_extra_media)` from raw `getupdates` items."""
    is_voice = False
    has_extra_media = False
    raw_texts: list[str] = []

    for item in item_list:
        if not isinstance(item, dict):
            continue
        itype = item.get("type")
        if itype == MessageItemType.TEXT:
            txt = str((item.get("text_item") or {}).get("text") or "")
            if txt:
                raw_texts.append(txt)
        elif itype == MessageItemType.VOICE:
            is_voice = True
            vtxt = str((item.get("voice_item") or {}).get("text") or "").strip()
            if vtxt:
                raw_texts.append(vtxt)
        else:
            has_extra_media = True

    combined = "\n".join(raw_texts).strip()
    if combined.startswith(_VOICE_PREFIX):
        is_voice = True
        combined = combined[len(_VOICE_PREFIX) :].strip()

    normalized = combined.strip(_STRIP_DECISION_PUNCT).strip().lower()
    return normalized, is_voice, has_extra_media


@dataclass
class InboundApprovalOutcome:
    approval_event: dict[str, Any] | None = None
    owner_notice: str = ""


class ApprovalManager:
    """Thread-safe, pure in-memory approval state machine (zero disk state for authorization)."""

    def __init__(
        self,
        *,
        audit_path: Path = DEFAULT_AUDIT_PATH,
        trash_root: Path = DEFAULT_TRASH_ROOT,
        protected_state_dir: Path | None = None,
        draft_verifier: DraftVerifier | None = default_draft_verifier,
        orca_resolver: Callable[[], str | None] = resolve_orca_binary,
        time_fn: Callable[[], float] = time.time,
        grant_window_sec: float = DEFAULT_GRANT_WINDOW_SEC,
        executing_timeout_sec: float = EXECUTING_TIMEOUT_SEC,
    ) -> None:
        self.audit_path = Path(audit_path).expanduser()
        self.trash_root = Path(trash_root).expanduser()
        self.protected_state_dir = (
            Path(protected_state_dir).expanduser()
            if protected_state_dir is not None
            else self.audit_path.parent
        )
        self.draft_verifier = draft_verifier
        self.orca_resolver = orca_resolver
        self._time_fn = time_fn
        self.grant_window_sec = max(1.0, float(grant_window_sec))
        self.executing_timeout_sec = max(1.0, float(executing_timeout_sec))
        self._lock = threading.RLock()
        self._records: dict[str, ApprovalRecord] = {}
        self._by_server_msg_id: dict[str, str] = {}

    def _audit(self, event: str, **fields: Any) -> None:
        append_audit_event(self.audit_path, {"event": event, **fields})

    def _generate_unique_id_locked(self) -> str:
        for _ in range(256):
            code = secrets.token_hex(2).upper()
            if code == "0000":
                continue
            cand = f"APR-{code}"
            if cand not in self._records:
                return cand
        for _ in range(256):
            cand = f"APR-{secrets.token_hex(3).upper()}"
            if cand not in self._records:
                return cand
        raise ApprovalError("Unable to allocate collision-free approval_id")

    def _sweep_expired_locked(self, now: float) -> None:
        for rec in self._records.values():
            if rec.status == "pending" and now >= rec.expires_at:
                rec.status = "expired"
                self._audit(
                    "expire",
                    approval_id=rec.approval_id,
                    kind=rec.kind,
                    from_bot=rec.from_bot,
                    status="expired",
                    phase="pending_ttl",
                )
            elif (
                rec.status in {"approved", "executing_retry"}
                and rec.grant_expires_at is not None
                and now >= rec.grant_expires_at
            ):
                rec.status = "expired"
                self._audit(
                    "expire",
                    approval_id=rec.approval_id,
                    kind=rec.kind,
                    from_bot=rec.from_bot,
                    status="expired",
                    phase="grant_window",
                )
            elif rec.status == "executing":
                started = (
                    rec.executing_started_at
                    if rec.executing_started_at is not None
                    else (rec.approved_at if rec.approved_at is not None else rec.created_at)
                )
                if now - started > self.executing_timeout_sec:
                    rec.status = "failed"
                    rec.last_error = "executing lease timed out"
                    rec.executing_started_at = None
                    self._audit(
                        "expire",
                        approval_id=rec.approval_id,
                        kind=rec.kind,
                        from_bot=rec.from_bot,
                        status="failed",
                        phase="executing_lease",
                        error="executing lease timed out",
                    )

    def _prune_bounded_memory_locked(self) -> None:
        if len(self._records) <= MAX_IN_MEMORY_RECORDS:
            return
        terminal = {
            "expired",
            "consumed",
            "rejected",
            "cancelled",
            "superseded",
            "failed",
            "outcome_unknown",
        }
        for aid in list(self._records.keys()):
            if len(self._records) <= MAX_IN_MEMORY_RECORDS:
                break
            rec = self._records[aid]
            if rec.status in terminal:
                self._records.pop(aid, None)
                if rec.server_message_id:
                    self._by_server_msg_id.pop(rec.server_message_id, None)

    def _normalize_and_validate_spec(
        self,
        kind: str,
        raw_spec: dict[str, Any],
    ) -> tuple[dict[str, Any], str, bool, int]:
        if kind not in APPROVAL_KINDS:
            raise ApprovalError(
                f"Unsupported approval kind {kind!r}; expected one of {sorted(APPROVAL_KINDS)}",
                error_kind="validation",
            )

        if kind == "gmail_send":
            if self.draft_verifier is default_draft_verifier and not self.orca_resolver():
                raise ApprovalError(
                    ORCA_GMAIL_UNAVAILABLE_MSG,
                    error_kind="orca_unavailable",
                )
            draft_id = str(raw_spec.get("draft_id") or "").strip()
            if not draft_id.startswith("gmail:draft:") or any(ch.isspace() for ch in draft_id):
                raise ApprovalError(
                    "gmail_send requires draft_id starting with 'gmail:draft:'",
                    error_kind="validation",
                )
            raw_to = raw_spec.get("to")
            if not isinstance(raw_to, list) or not raw_to:
                raise ApprovalError(
                    "gmail_send requires a non-empty 'to' recipient list",
                    error_kind="validation",
                )
            to_list = [str(x).strip() for x in raw_to if str(x).strip()]
            if not to_list:
                raise ApprovalError(
                    "gmail_send requires at least one non-empty 'to' recipient",
                    error_kind="validation",
                )
            raw_cc = raw_spec.get("cc") or []
            if not isinstance(raw_cc, list):
                raise ApprovalError("gmail_send 'cc' must be a list", error_kind="validation")
            cc_list = [str(x).strip() for x in raw_cc if str(x).strip()]

            subject = str(raw_spec.get("subject") or "").strip()
            if not subject:
                raise ApprovalError("gmail_send requires non-empty 'subject'", error_kind="validation")

            body_sha256 = str(raw_spec.get("body_sha256") or "").strip().lower()
            body_preview = str(raw_spec.get("body_preview") or "").strip()
            body_file_raw = str(raw_spec.get("body_file") or "").strip()
            if body_file_raw and not body_sha256:
                bf = Path(body_file_raw).expanduser().resolve(strict=False)
                if not bf.is_file():
                    raise ApprovalError(f"gmail_send body_file not found: {bf}", error_kind="validation")
                raw_bytes = bf.read_bytes()
                body_sha256 = hashlib.sha256(raw_bytes).hexdigest()
                if not body_preview:
                    body_preview = raw_bytes.decode("utf-8", errors="replace").strip()[:120]

            if not SHA256_HEX_RE.match(body_sha256):
                raise ApprovalError(
                    "gmail_send requires valid 64-hex 'body_sha256' (or existing --body-file)",
                    error_kind="validation",
                )
            body_preview = body_preview[:120]

            raw_att = raw_spec.get("attachments") or []
            if not isinstance(raw_att, list):
                raise ApprovalError("gmail_send 'attachments' must be a list", error_kind="validation")
            attachments = [str(x).strip() for x in raw_att if str(x).strip()]

            account = str(raw_spec.get("account") or "").strip()
            message_id = str(raw_spec.get("message_id") or "").strip()
            if message_id and not message_id.startswith("gmail:msg:"):
                raise ApprovalError(
                    "gmail_send optional 'message_id' must start with 'gmail:msg:'",
                    error_kind="validation",
                )

            locked_argv = ["orca", "gmail", "send", draft_id]
            if account:
                locked_argv.extend(["--account", account])

            spec = {
                "draft_id": draft_id,
                "to": to_list,
                "cc": cc_list,
                "subject": subject,
                "body_sha256": body_sha256,
                "body_preview": body_preview,
                "attachments": attachments,
                "account": account,
                "message_id": message_id,
                "argv": locked_argv,
            }
            fp = canonical_json_sha256(
                {
                    "kind": "gmail_send",
                    "draft_id": draft_id,
                    "account": account,
                    "to": to_list,
                    "cc": cc_list,
                    "subject": subject,
                    "body_sha256": body_sha256,
                    "attachments": attachments,
                }
            )
            return spec, fp, False, 1

        if kind == "file_ops":
            file_op = str(raw_spec.get("file_op") or "trash").strip().lower()
            if file_op not in FILE_OP_KINDS:
                raise ApprovalError(
                    f"Unsupported file_op {file_op!r}; expected trash|delete|overwrite",
                    error_kind="validation",
                )
            raw_paths = raw_spec.get("paths")
            if not isinstance(raw_paths, list) or not raw_paths:
                raise ApprovalError(
                    "file_ops requires a non-empty 'paths' list",
                    error_kind="validation",
                )

            protected_default_state = DEFAULT_STATE_DIR.resolve(strict=False)
            protected_custom_state = self.protected_state_dir.resolve(strict=False)
            protected_audit_file = self.audit_path.resolve(strict=False)
            protected_trash_dir = self.trash_root.resolve(strict=False)

            resolved_paths: list[str] = []
            for rp in raw_paths:
                rp_str = str(rp or "").strip()
                if not rp_str:
                    continue
                resolved_p = _resolve_target_path_preserve_leaf_symlink(rp_str)
                real_p = resolved_p.resolve(strict=False)
                if real_p == Path("/") or len(real_p.parts) <= 2:
                    raise ApprovalError(
                        f"Refusing top-level filesystem root in file_ops: {resolved_p}",
                        error_kind="validation",
                    )
                if (
                    real_p == protected_audit_file
                    or real_p.is_relative_to(protected_default_state)
                    or real_p.is_relative_to(protected_custom_state)
                    or real_p.is_relative_to(protected_trash_dir)
                ):
                    raise ApprovalError(
                        f"Refusing file_ops inside wxclaw protected state/trash directory: {resolved_p}",
                        error_kind="validation",
                    )
                s_p = str(resolved_p)
                if s_p not in resolved_paths:
                    resolved_paths.append(s_p)

            if not resolved_paths:
                raise ApprovalError("file_ops requires at least one valid target path", error_kind="validation")

            threshold_mb = float(
                raw_spec.get("large_file_threshold_mb") or DEFAULT_LARGE_FILE_THRESHOLD_MB
            )
            if threshold_mb <= 0:
                raise ApprovalError("large_file_threshold_mb must be positive", error_kind="validation")

            snapshots = [compute_path_snapshot(Path(p)) for p in resolved_paths]
            staging_file_str = ""
            staging_sha256 = ""
            staging_size_bytes = 0

            if file_op == "overwrite":
                if len(resolved_paths) != 1:
                    raise ApprovalError(
                        "file_ops 'overwrite' requires exactly 1 target path",
                        error_kind="validation",
                    )
                if snapshots[0]["is_dir"]:
                    raise ApprovalError(
                        f"file_ops 'overwrite' target cannot be a directory: {resolved_paths[0]}",
                        error_kind="validation",
                    )
                raw_staging = str(raw_spec.get("staging_file") or "").strip()
                if not raw_staging:
                    raise ApprovalError(
                        "file_ops 'overwrite' requires --staging-file",
                        error_kind="validation",
                    )
                staging_p = Path(raw_staging).expanduser().resolve(strict=False)
                if not staging_p.exists() or not staging_p.is_file():
                    raise ApprovalError(
                        f"file_ops staging_file not found: {staging_p}",
                        error_kind="validation",
                    )
                if str(staging_p) == resolved_paths[0]:
                    raise ApprovalError(
                        "file_ops staging_file must differ from target path",
                        error_kind="validation",
                    )
                staging_file_str = str(staging_p)
                staging_sha256 = sha256_file(staging_p)
                staging_size_bytes = int(staging_p.stat().st_size)
            else:
                missing = [s["path"] for s in snapshots if not s["exists"]]
                if missing:
                    raise ApprovalError(
                        f"file_ops '{file_op}' target does not exist: {missing[0]}",
                        error_kind="validation",
                    )

            spec = {
                "file_op": file_op,
                "paths": resolved_paths,
                "staging_file": staging_file_str,
                "staging_sha256": staging_sha256,
                "staging_size_bytes": staging_size_bytes,
                "large_file_threshold_mb": threshold_mb,
                "snapshot": snapshots,
            }
            fp = canonical_json_sha256(
                {
                    "kind": "file_ops",
                    "file_op": file_op,
                    "paths": resolved_paths,
                    "snapshot": snapshots,
                    "staging_sha256": staging_sha256,
                }
            )
            return spec, fp, True, 3

        raw_argv = raw_spec.get("argv")
        if not isinstance(raw_argv, list) or not raw_argv:
            raise ApprovalError("argv approval requires non-empty 'argv' list", error_kind="validation")
        argv = [str(x) for x in raw_argv]
        if not argv[0].strip():
            raise ApprovalError("argv[0] must be non-empty", error_kind="validation")

        raw_cwd = str(raw_spec.get("cwd") or "").strip() or os.getcwd()
        cwd_path = Path(raw_cwd).expanduser().resolve(strict=False)
        if not cwd_path.is_dir():
            raise ApprovalError(f"argv cwd directory does not exist: {cwd_path}", error_kind="validation")
        cwd_str = str(cwd_path)

        idempotent = bool(raw_spec.get("idempotent", False))
        summary = _truncate_line(str(raw_spec.get("summary") or ""), 80)

        spec = {
            "argv": argv,
            "cwd": cwd_str,
            "idempotent": idempotent,
            "summary": summary,
        }
        fp = canonical_json_sha256(
            {
                "kind": "argv",
                "argv": argv,
                "cwd": cwd_str,
            }
        )
        return spec, fp, idempotent, (3 if idempotent else 1)

    def prepare_proposal(
        self,
        *,
        kind: str,
        raw_spec: dict[str, Any],
        bot_profile: BotProfile,
        chat_id: str = "",
        task_title: str = "",
        ttl_sec: float = DEFAULT_PENDING_TTL_SEC,
    ) -> ApprovalRecord:
        """Validate spec, compute snapshot/fingerprint, and render card (not active until `commit_proposal`)."""
        eff_ttl = float(ttl_sec)
        if eff_ttl <= 0 or eff_ttl > 86400:
            raise ApprovalError("ttl_sec must be between 1 and 86400 seconds", error_kind="validation")

        spec, fp, idempotent, max_attempts = self._normalize_and_validate_spec(kind, raw_spec)
        now = self._time_fn()
        expires_at = now + eff_ttl

        with self._lock:
            self._sweep_expired_locked(now)
            approval_id = self._generate_unique_id_locked()

        card_text = render_approval_card(
            approval_id=approval_id,
            kind=kind,
            spec=spec,
            fingerprint=fp,
            bot_profile=bot_profile,
            task_title=task_title,
            ttl_sec=eff_ttl,
            expires_at=expires_at,
        )
        return ApprovalRecord(
            approval_id=approval_id,
            kind=kind,
            spec=spec,
            fingerprint=fp,
            card_text=card_text,
            from_bot=bot_profile.slug,
            bot_display=bot_profile.display,
            orca_target=bot_profile.orca_target,
            chat_id=chat_id.strip(),
            task_title=sanitize_task_title(task_title),
            created_at=now,
            expires_at=expires_at,
            idempotent=idempotent,
            max_attempts=max_attempts,
        )

    def commit_proposal(self, record: ApprovalRecord, *, server_message_id: str) -> ApprovalRecord:
        """Bind single `server_message_id` and store `pending` in memory + write audit entry."""
        clean_srv_id = (server_message_id or "").strip()
        if not clean_srv_id or clean_srv_id == "0":
            raise ApprovalError(
                "Refusing to commit approval without a valid WeChat server_message_id",
                error_kind="send",
            )

        with self._lock:
            if record.approval_id in self._records:
                record.approval_id = self._generate_unique_id_locked()
            record.server_message_id = clean_srv_id
            record.status = "pending"
            self._records[record.approval_id] = record
            self._by_server_msg_id[clean_srv_id] = record.approval_id
            self._prune_bounded_memory_locked()
            self._audit(
                "propose",
                approval_id=record.approval_id,
                kind=record.kind,
                from_bot=record.from_bot,
                chat_id=record.chat_id,
                status="pending",
                server_message_id=clean_srv_id,
                fingerprint=record.fingerprint,
                expires_at=_epoch_to_local_iso(record.expires_at),
            )
            return record

    def get_status(self, approval_id: str = "") -> dict[str, Any]:
        now = self._time_fn()
        with self._lock:
            self._sweep_expired_locked(now)
            target_id = (approval_id or "").strip().upper()
            if target_id:
                rec = self._records.get(target_id)
                if rec is None:
                    raise ApprovalError(
                        f"Approval ID not found in daemon memory: {target_id}",
                        error_kind="not_found",
                    )
                return rec.to_status_dict()

            items = [r.to_status_dict() for r in reversed(list(self._records.values()))]
            return {"approvals": items}

    def cancel(
        self,
        approval_id: str = "",
        *,
        cancel_all: bool = False,
    ) -> dict[str, Any]:
        """Cancel a specific pending/approved `APR-XXXX` or all active approvals (`cancel_all=True`)."""
        now = self._time_fn()
        with self._lock:
            self._sweep_expired_locked(now)
            if cancel_all:
                cancelled_ids: list[str] = []
                for rec in self._records.values():
                    if rec.status in {"pending", "approved", "executing_retry"}:
                        rec.status = "cancelled"
                        cancelled_ids.append(rec.approval_id)
                self._audit(
                    "cancel_all",
                    source="cli",
                    count=len(cancelled_ids),
                    cancelled_ids=cancelled_ids,
                )
                return {
                    "cancelled": True,
                    "cancel_all": True,
                    "count": len(cancelled_ids),
                    "cancelled_ids": cancelled_ids,
                }

            target_id = (approval_id or "").strip().upper()
            if not target_id:
                raise ApprovalError(
                    "Provide an approval_id (APR-XXXX) or pass --all",
                    error_kind="validation",
                )
            rec = self._records.get(target_id)
            if rec is None:
                raise ApprovalError(
                    f"Approval ID not found in daemon memory: {target_id}",
                    error_kind="not_found",
                )
            if rec.status not in {"pending", "approved", "executing_retry"}:
                raise ApprovalError(
                    f"Approval {target_id} cannot be cancelled (current status: {rec.status})",
                    error_kind="invalid_state",
                )
            rec.status = "cancelled"
            self._audit(
                "cancel",
                source="cli",
                approval_id=rec.approval_id,
                kind=rec.kind,
                from_bot=rec.from_bot,
                status="cancelled",
            )
            return rec.to_status_dict()

    def evaluate_raw_inbound(
        self,
        *,
        msg: dict[str, Any],
        item_list: list[dict[str, Any]],
        msg_id: str,
    ) -> InboundApprovalOutcome:
        """Evaluate raw owner `getupdates` message BEFORE state write or coalescing."""
        strict_ref_id = extract_strict_ref_msg_id(msg, item_list)
        norm_text, is_voice, has_extra_media = extract_raw_inbound_decision_input(item_list)
        has_any_ref = bool(
            strict_ref_id
            or msg.get("ref_msg") is not None
            or any(isinstance(it, dict) and it.get("ref_msg") is not None for it in item_list)
        )

        now = self._time_fn()
        with self._lock:
            self._sweep_expired_locked(now)

            # 1. Unquoted `全部取消` / `cancel all` (text OR voice) revokes all pending & approved entries
            if not has_any_ref and not has_extra_media and norm_text in CANCEL_ALL_WORDS:
                cancelled_ids: list[str] = []
                for rec in self._records.values():
                    if rec.status in {"pending", "approved", "executing_retry"}:
                        rec.status = "cancelled"
                        cancelled_ids.append(rec.approval_id)
                count = len(cancelled_ids)
                self._audit(
                    "cancel_all",
                    msg_id=msg_id,
                    is_voice=is_voice,
                    count=count,
                    cancelled_ids=cancelled_ids,
                )
                return InboundApprovalOutcome(
                    approval_event={"action": "cancel_all", "count": count},
                    owner_notice=f"已作废 {count} 条待批/待执行审批单。",
                )

            if not strict_ref_id:
                return InboundApprovalOutcome()

            matched_aid = self._by_server_msg_id.get(strict_ref_id)
            if not matched_aid:
                return InboundApprovalOutcome()

            rec = self._records.get(matched_aid)
            if rec is None:
                return InboundApprovalOutcome()

            # 2a. Already expired / consumed / rejected / superseded / cancelled / failed
            if rec.status != "pending":
                return InboundApprovalOutcome(
                    approval_event={
                        "approval_id": rec.approval_id,
                        "status": rec.status,
                        "kind": rec.kind,
                    },
                    owner_notice=(
                        f"审批单 {rec.approval_id} 已失效（状态：{rec.status}），如需执行请让 Bot 重新提案。"
                    ),
                )

            # 2b. Reject words (text OR voice)
            if not has_extra_media and norm_text in REJECT_WORDS:
                rec.status = "rejected"
                self._audit(
                    "reject",
                    approval_id=rec.approval_id,
                    kind=rec.kind,
                    from_bot=rec.from_bot,
                    status="rejected",
                    msg_id=msg_id,
                    is_voice=is_voice,
                )
                return InboundApprovalOutcome(
                    approval_event={
                        "approval_id": rec.approval_id,
                        "status": "rejected",
                        "kind": rec.kind,
                    },
                    owner_notice=f"已取消审批单 {rec.approval_id}。",
                )

            # 2c. Voice non-reject -> NEVER approve, keep pending & remind owner
            if is_voice:
                self._audit(
                    "voice_rejected",
                    approval_id=rec.approval_id,
                    kind=rec.kind,
                    from_bot=rec.from_bot,
                    status="pending",
                    msg_id=msg_id,
                )
                return InboundApprovalOutcome(
                    approval_event={
                        "approval_id": rec.approval_id,
                        "status": "voice_rejected_need_text",
                        "kind": rec.kind,
                    },
                    owner_notice=(
                        f"为防语音转写误差，审批单 {rec.approval_id} 放行请长按引用卡片并打字回复"
                        "「确认」或「ok」（语音仅支持取消）。"
                    ),
                )

            # 2d. Exact whole-sentence text approve
            if not has_extra_media and norm_text in APPROVE_WORDS:
                rec.status = "approved"
                rec.approved_at = now
                rec.grant_expires_at = now + self.grant_window_sec
                rec.approved_by_msg_id = msg_id
                self._audit(
                    "approve",
                    approval_id=rec.approval_id,
                    kind=rec.kind,
                    from_bot=rec.from_bot,
                    chat_id=rec.chat_id,
                    status="approved",
                    msg_id=msg_id,
                    grant_expires_at=_epoch_to_local_iso(rec.grant_expires_at),
                )
                return InboundApprovalOutcome(
                    approval_event={
                        "approval_id": rec.approval_id,
                        "status": "approved",
                        "kind": rec.kind,
                        "from_bot": rec.from_bot,
                        "chat_id": rec.chat_id,
                        "orca_target": rec.orca_target,
                    },
                    owner_notice="",
                )

            # 2e. Any conditional/modified text quoting a pending card -> revoke old card as superseded!
            rec.status = "superseded"
            self._audit(
                "modified",
                approval_id=rec.approval_id,
                kind=rec.kind,
                from_bot=rec.from_bot,
                status="modified_needs_repropose",
                msg_id=msg_id,
            )
            return InboundApprovalOutcome(
                approval_event={
                    "approval_id": rec.approval_id,
                    "status": "modified_needs_repropose",
                    "kind": rec.kind,
                },
                owner_notice=(
                    f"【审批单 {rec.approval_id} 已作废】收到补充意见，已通知后台按新要求重新提案。"
                ),
            )

    def _verify_before_consume(self, rec: ApprovalRecord) -> None:
        if rec.kind == "file_ops":
            fop = str(rec.spec.get("file_op") or "trash")
            paths = [str(x) for x in (rec.spec.get("paths") or [])]
            expected_snaps = list(rec.spec.get("snapshot") or [])
            staging_file = str(rec.spec.get("staging_file") or "")
            expected_staging_sha = str(rec.spec.get("staging_sha256") or "")

            already_trashed_originals: set[str] = set()
            if rec.attempts >= 1 and fop == "trash":
                for mf in self.trash_root.glob(f"*/{rec.approval_id}/manifest.json"):
                    try:
                        mdata = json.loads(mf.read_text(encoding="utf-8"))
                        for ent in mdata.get("entries") or []:
                            if isinstance(ent, dict) and ent.get("original_path"):
                                already_trashed_originals.add(str(ent["original_path"]))
                    except Exception:
                        pass

            for idx, p_str in enumerate(paths):
                if p_str in already_trashed_originals:
                    continue
                exp = expected_snaps[idx]
                cur = compute_path_snapshot(Path(p_str))
                if fop == "trash" and not cur["exists"]:
                    raise ApprovalVerificationError(
                        f"待移入回收站的目标文件已不存在：{p_str}"
                    )
                if (
                    cur["exists"] != exp["exists"]
                    or cur["is_dir"] != exp["is_dir"]
                    or cur["size_bytes"] != exp["size_bytes"]
                    or cur["mtime_ns"] != exp["mtime_ns"]
                ):
                    raise ApprovalVerificationError(
                        f"目标文件快照与提案时不一致（审批后发生变动，已拒绝执行）：{p_str}"
                    )

            if fop == "overwrite":
                st_path = Path(staging_file)
                if not st_path.is_file():
                    raise ApprovalVerificationError(f"覆盖写暂存源文件不存在：{staging_file}")
                cur_sha = sha256_file(st_path)
                if cur_sha != expected_staging_sha:
                    raise ApprovalVerificationError(
                        "覆盖写暂存源文件 SHA-256 与提案时不一致（疑似篡改，已拒绝执行）"
                    )

            recomputed_fp = canonical_json_sha256(
                {
                    "kind": "file_ops",
                    "file_op": fop,
                    "paths": paths,
                    "snapshot": expected_snaps,
                    "staging_sha256": expected_staging_sha,
                }
            )
            if recomputed_fp != rec.fingerprint:
                raise ApprovalVerificationError("file_ops 审批指纹校验失败")

        elif rec.kind == "gmail_send":
            recomputed_fp = canonical_json_sha256(
                {
                    "kind": "gmail_send",
                    "draft_id": rec.spec["draft_id"],
                    "account": rec.spec["account"],
                    "to": rec.spec["to"],
                    "cc": rec.spec["cc"],
                    "subject": rec.spec["subject"],
                    "body_sha256": rec.spec["body_sha256"],
                    "attachments": rec.spec["attachments"],
                }
            )
            if recomputed_fp != rec.fingerprint:
                raise ApprovalVerificationError("gmail_send 审批指纹校验失败")
            if self.draft_verifier is not None:
                ok, reason = self.draft_verifier(rec)
                if not ok:
                    raise ApprovalVerificationError(reason or "Gmail 草稿校验失败")

        elif rec.kind == "argv":
            cwd_p = Path(str(rec.spec.get("cwd") or ""))
            if not cwd_p.is_dir():
                raise ApprovalVerificationError(f"命令工作目录已不存在：{cwd_p}")
            recomputed_fp = canonical_json_sha256(
                {
                    "kind": "argv",
                    "argv": rec.spec["argv"],
                    "cwd": rec.spec["cwd"],
                }
            )
            if recomputed_fp != rec.fingerprint:
                raise ApprovalVerificationError("argv 审批指纹校验失败")

    def consume(self, approval_id: str) -> dict[str, Any]:
        """Atomically verify, re-check snapshot/draft, mark `executing`, and return locked spec."""
        clean_id = (approval_id or "").strip().upper()
        if not clean_id:
            raise ApprovalError("approval_id is required", error_kind="validation")

        now = self._time_fn()
        with self._lock:
            self._sweep_expired_locked(now)
            rec = self._records.get(clean_id)
            if rec is None:
                raise ApprovalError(
                    f"未找到审批单 {clean_id}（daemon 重启或未提案，已拒绝执行）",
                    error_kind="not_found",
                )

            if rec.status == "pending":
                raise ApprovalError(
                    f"审批单 {clean_id} 尚未获主人微信引用确认，禁止执行",
                    error_kind="not_approved",
                )

            if rec.status == "expired":
                raise ApprovalError(
                    f"审批单 {clean_id} 已过期，请重新提案",
                    error_kind="expired",
                )

            if rec.status not in {"approved", "executing_retry"}:
                raise ApprovalError(
                    f"审批单 {clean_id} 不可消费（当前状态：{rec.status}）",
                    error_kind="invalid_state",
                )

            if rec.grant_expires_at is None or now >= rec.grant_expires_at:
                rec.status = "expired"
                self._audit(
                    "expire",
                    approval_id=rec.approval_id,
                    kind=rec.kind,
                    from_bot=rec.from_bot,
                    status="expired",
                    phase="grant_window",
                )
                raise ApprovalError(
                    f"审批单 {clean_id} 10 分钟执行窗口已过期，请重新提案",
                    error_kind="expired",
                )

            if rec.attempts >= rec.max_attempts:
                rec.status = "failed" if rec.idempotent else "outcome_unknown"
                raise ApprovalError(
                    f"审批单 {clean_id} 已超过最大尝试次数 ({rec.max_attempts})",
                    error_kind="exhausted",
                )

            try:
                self._verify_before_consume(rec)
            except ApprovalVerificationError as exc:
                rec.status = "failed"
                rec.last_error = str(exc)
                self._audit(
                    "consume",
                    approval_id=rec.approval_id,
                    kind=rec.kind,
                    from_bot=rec.from_bot,
                    ok=False,
                    status="failed",
                    error=str(exc),
                )
                raise

            rec.attempts += 1
            rec.status = "executing"
            rec.executing_started_at = now
            self._audit(
                "consume",
                approval_id=rec.approval_id,
                kind=rec.kind,
                from_bot=rec.from_bot,
                ok=True,
                status="executing",
                attempt=rec.attempts,
                max_attempts=rec.max_attempts,
                fingerprint=rec.fingerprint,
            )
            return {
                "approval_id": rec.approval_id,
                "kind": rec.kind,
                "spec": json.loads(json.dumps(rec.spec)),
                "fingerprint": rec.fingerprint,
                "attempt": rec.attempts,
                "max_attempts": rec.max_attempts,
            }

    def record_receipt(
        self,
        *,
        approval_id: str,
        exec_ok: bool,
        exit_code: int = 0,
        summary: str = "",
        error: str = "",
    ) -> tuple[dict[str, Any], str]:
        """Finalize execution outcome in memory + `audit.jsonl` and render concise WeChat receipt."""
        clean_id = (approval_id or "").strip().upper()
        now = self._time_fn()
        with self._lock:
            rec = self._records.get(clean_id)
            if rec is None:
                raise ApprovalError(
                    f"未找到审批单 {clean_id}",
                    error_kind="not_found",
                )

            clean_summary = _truncate_line(summary, 200)
            clean_error = _truncate_line(error, 200)
            rec.last_summary = clean_summary
            rec.last_error = clean_error
            rec.executing_started_at = None

            if exec_ok:
                rec.status = "consumed"
            else:
                within_window = rec.grant_expires_at is not None and now < rec.grant_expires_at
                can_retry = False
                if within_window:
                    if rec.idempotent and rec.attempts < rec.max_attempts:
                        can_retry = True
                    elif rec.kind == "gmail_send" and self.draft_verifier is not None:
                        v_ok, v_detail = self.draft_verifier(rec)
                        if v_ok and v_detail not in {"unverified", "orca_cli_unavailable_unverified"}:
                            rec.max_attempts = max(rec.max_attempts, 3)
                            if rec.attempts < rec.max_attempts:
                                can_retry = True

                if can_retry:
                    rec.status = "executing_retry"
                else:
                    rec.status = "failed" if rec.idempotent else "outcome_unknown"

            self._audit(
                "exec_result",
                approval_id=rec.approval_id,
                kind=rec.kind,
                from_bot=rec.from_bot,
                ok=bool(exec_ok),
                exit_code=int(exit_code),
                attempt=rec.attempts,
                max_attempts=rec.max_attempts,
                status=rec.status,
                summary=clean_summary,
                error=clean_error,
            )

            action_desc = _describe_record_brief(rec)
            if exec_ok:
                detail_tail = f"（{clean_summary}）" if clean_summary else ""
                receipt_text = f"【执行回执｜{rec.approval_id}】成功：{action_desc}{detail_tail}"
            else:
                err_tail = clean_error or f"exit_code={exit_code}"
                receipt_text = (
                    f"【执行回执｜{rec.approval_id}】失败（状态：{rec.status}）：{action_desc} — {err_tail}"
                )

            return rec.to_status_dict(), receipt_text


def _describe_record_brief(rec: ApprovalRecord) -> str:
    if rec.kind == "gmail_send":
        to_str = ", ".join(str(x) for x in (rec.spec.get("to") or []))
        subj = str(rec.spec.get("subject") or "")
        return _truncate_line(f"发送邮件至 {to_str}《{subj}》", 120)
    if rec.kind == "file_ops":
        fop = str(rec.spec.get("file_op") or "trash")
        paths = list(rec.spec.get("paths") or [])
        if fop == "overwrite":
            return _truncate_line(f"覆盖写入 {paths[0] if paths else ''}", 120)
        if fop == "delete":
            return f"永久删除 {len(paths)} 项文件/目录"
        return f"移入回收站 {len(paths)} 项文件/目录（保留 7 天）"
    argv = [str(x) for x in (rec.spec.get("argv") or [])]
    return _truncate_line(f"执行命令 `{shlex.join(argv)}`", 120)


def _write_atomic_json_0600(dest: Path, data: dict[str, Any]) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(dest.parent, 0o700)
    except OSError:
        pass
    serialized = json.dumps(data, ensure_ascii=False, indent=2) + "\n"
    fd, tmp_name = tempfile.mkstemp(prefix=".mf.", suffix=".tmp", dir=str(dest.parent))
    tmp_p = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(serialized)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_p, dest)
        os.chmod(dest, 0o600)
    except Exception:
        tmp_p.unlink(missing_ok=True)
        raise


def execute_file_ops(
    spec: dict[str, Any],
    *,
    approval_id: str,
    trash_root: Path = DEFAULT_TRASH_ROOT,
) -> dict[str, Any]:
    """Execute guarded `trash`, `delete`, or `overwrite` after snapshot & hash re-verification."""
    fop = str(spec.get("file_op") or "trash").strip().lower()
    paths = [str(x) for x in (spec.get("paths") or [])]
    expected_snaps = list(spec.get("snapshot") or [])
    date_str = datetime.now().astimezone().strftime("%Y-%m-%d")
    apr_trash_dir = Path(trash_root).expanduser() / date_str / approval_id

    if fop == "trash":
        existing_manifest = apr_trash_dir / "manifest.json"
        entries: list[dict[str, Any]] = []
        done_originals: set[str] = set()
        if existing_manifest.is_file():
            try:
                old_m = json.loads(existing_manifest.read_text(encoding="utf-8"))
                for ent in old_m.get("entries") or []:
                    if isinstance(ent, dict) and ent.get("original_path"):
                        entries.append(ent)
                        done_originals.add(str(ent["original_path"]))
            except Exception:
                pass

        for idx, p_str in enumerate(paths):
            if p_str in done_originals:
                continue
            cur = compute_path_snapshot(Path(p_str))
            exp = expected_snaps[idx]
            if not cur["exists"]:
                raise ApprovalVerificationError(f"目标文件已不存在：{p_str}")
            if (
                cur["is_dir"] != exp["is_dir"]
                or cur["size_bytes"] != exp["size_bytes"]
                or cur["mtime_ns"] != exp["mtime_ns"]
            ):
                raise ApprovalVerificationError(f"目标快照在执行前已变化：{p_str}")

        apr_trash_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(apr_trash_dir.parent.parent, 0o700)
            os.chmod(apr_trash_dir.parent, 0o700)
            os.chmod(apr_trash_dir, 0o700)
        except OSError:
            pass

        for idx, p_str in enumerate(paths, start=1):
            if p_str in done_originals:
                continue
            src = Path(p_str)
            snap = expected_snaps[idx - 1]
            safe_leaf = re.sub(r"[/\x00]+", "_", src.name) or "item"
            trashed_name = f"{idx:03d}_{safe_leaf}"
            dest = apr_trash_dir / trashed_name
            suffix_n = 2
            while dest.exists():
                trashed_name = f"{idx:03d}_{suffix_n}_{safe_leaf}"
                dest = apr_trash_dir / trashed_name
                suffix_n += 1

            try:
                os.replace(src, dest)
            except OSError:
                shutil.move(str(src), str(dest))

            entries.append(
                {
                    "original_path": p_str,
                    "trashed_name": trashed_name,
                    "is_dir": bool(snap.get("is_dir")),
                    "size_bytes": int(snap.get("size_bytes") or 0),
                }
            )
            manifest = {
                "approval_id": approval_id,
                "file_op": "trash",
                "trashed_at": now_local_iso(),
                "trashed_at_epoch": time.time(),
                "retention_days": DEFAULT_TRASH_RETENTION_DAYS,
                "total_bytes": sum(int(e.get("size_bytes") or 0) for e in entries),
                "entries": entries,
            }
            _write_atomic_json_0600(apr_trash_dir / "manifest.json", manifest)

        total_b = sum(int(e.get("size_bytes") or 0) for e in entries)
        return {
            "file_op": "trash",
            "trashed_count": len(entries),
            "total_bytes": total_b,
            "trash_dir": str(apr_trash_dir),
            "manifest_path": str(apr_trash_dir / "manifest.json"),
        }

    if fop == "delete":
        for idx, p_str in enumerate(paths):
            cur = compute_path_snapshot(Path(p_str))
            exp = expected_snaps[idx]
            if not cur["exists"]:
                raise ApprovalVerificationError(f"待删除目标已不存在：{p_str}")
            if (
                cur["is_dir"] != exp["is_dir"]
                or cur["size_bytes"] != exp["size_bytes"]
                or cur["mtime_ns"] != exp["mtime_ns"]
            ):
                raise ApprovalVerificationError(f"待删除目标快照已变化：{p_str}")

        deleted_bytes = 0
        for idx, p_str in enumerate(paths):
            target = Path(p_str)
            snap = expected_snaps[idx]
            if snap.get("is_dir"):
                shutil.rmtree(target)
            else:
                target.unlink()
            deleted_bytes += int(snap.get("size_bytes") or 0)

        return {
            "file_op": "delete",
            "deleted_count": len(paths),
            "total_bytes": deleted_bytes,
            "deleted_paths": paths,
        }

    if fop == "overwrite":
        target = Path(paths[0])
        exp = expected_snaps[0]
        cur = compute_path_snapshot(target)
        if (
            cur["exists"] != exp["exists"]
            or cur["is_dir"] != exp["is_dir"]
            or cur["size_bytes"] != exp["size_bytes"]
            or cur["mtime_ns"] != exp["mtime_ns"]
        ):
            raise ApprovalVerificationError(f"覆盖目标文件快照已变化：{target}")

        staging_p = Path(str(spec.get("staging_file") or ""))
        expected_sha = str(spec.get("staging_sha256") or "")
        if not staging_p.is_file() or sha256_file(staging_p) != expected_sha:
            raise ApprovalVerificationError("覆盖暂存源文件哈希校验失败")

        backup_path_str = ""
        orig_mode: int | None = None
        if cur["exists"]:
            orig_mode = target.stat().st_mode & 0o777
            backup_dir = apr_trash_dir / "backup"
            backup_dir.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(apr_trash_dir.parent.parent, 0o700)
                os.chmod(apr_trash_dir.parent, 0o700)
                os.chmod(apr_trash_dir, 0o700)
                os.chmod(backup_dir, 0o700)
            except OSError:
                pass
            backup_rel = f"backup/{target.name}"
            backup_dest = apr_trash_dir / backup_rel
            shutil.copy2(target, backup_dest)
            backup_path_str = str(backup_dest)
            manifest = {
                "approval_id": approval_id,
                "file_op": "overwrite_backup",
                "trashed_at": now_local_iso(),
                "trashed_at_epoch": time.time(),
                "retention_days": DEFAULT_TRASH_RETENTION_DAYS,
                "total_bytes": int(exp.get("size_bytes") or 0),
                "entries": [
                    {
                        "original_path": str(target),
                        "trashed_name": backup_rel,
                        "is_dir": False,
                        "size_bytes": int(exp.get("size_bytes") or 0),
                    }
                ],
            }
            _write_atomic_json_0600(apr_trash_dir / "manifest.json", manifest)

        target.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(prefix=".ovw.", suffix=".tmp", dir=str(target.parent))
        tmp_p = Path(tmp_name)
        try:
            os.close(fd)
            shutil.copyfile(staging_p, tmp_p)
            if orig_mode is not None:
                os.chmod(tmp_p, orig_mode)
            os.replace(tmp_p, target)
        except Exception:
            tmp_p.unlink(missing_ok=True)
            raise

        return {
            "file_op": "overwrite",
            "target_path": str(target),
            "staging_sha256": expected_sha,
            "backup_path": backup_path_str,
        }

    raise ApprovalError(f"Unsupported file_op: {fop!r}", error_kind="validation")


def list_trash_entries(
    trash_root: Path = DEFAULT_TRASH_ROOT,
    *,
    large_threshold_mb: float = DEFAULT_LARGE_FILE_THRESHOLD_MB,
) -> list[dict[str, Any]]:
    root = Path(trash_root).expanduser()
    if not root.is_dir():
        return []

    threshold_bytes = int(large_threshold_mb * 1024 * 1024)
    results: list[dict[str, Any]] = []
    for mf in sorted(root.glob("*/*/manifest.json"), reverse=True):
        try:
            data = json.loads(mf.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        entries = [e for e in (data.get("entries") or []) if isinstance(e, dict)]
        total_bytes = int(
            data.get("total_bytes")
            if data.get("total_bytes") is not None
            else sum(int(e.get("size_bytes") or 0) for e in entries)
        )
        has_large = total_bytes >= threshold_bytes or any(
            int(e.get("size_bytes") or 0) >= threshold_bytes for e in entries
        )
        results.append(
            {
                "approval_id": str(data.get("approval_id") or mf.parent.name),
                "file_op": str(data.get("file_op") or "trash"),
                "trashed_at": str(data.get("trashed_at") or ""),
                "trashed_at_epoch": float(
                    data.get("trashed_at_epoch")
                    or _parse_iso_fallback(str(data.get("trashed_at") or ""), mf.stat().st_mtime)
                ),
                "retention_days": int(data.get("retention_days") or DEFAULT_TRASH_RETENTION_DAYS),
                "total_bytes": total_bytes,
                "has_large_files": has_large,
                "trash_dir": str(mf.parent),
                "entries": entries,
            }
        )
    results.sort(key=lambda r: float(r.get("trashed_at_epoch") or 0.0), reverse=True)
    return results


def restore_trash_entry(
    approval_id: str,
    *,
    trash_root: Path = DEFAULT_TRASH_ROOT,
) -> dict[str, Any]:
    clean_id = (approval_id or "").strip().upper()
    if not clean_id:
        raise ApprovalError("approval_id is required for trash restore", error_kind="validation")

    root = Path(trash_root).expanduser()
    matches = sorted(root.glob(f"*/{clean_id}/manifest.json"), reverse=True)
    if not matches:
        raise FileNotFoundError(f"Trash entry not found for {clean_id}")

    mf = matches[0]
    apr_dir = mf.parent
    data = json.loads(mf.read_text(encoding="utf-8"))
    fop = str(data.get("file_op") or "trash")
    entries = [e for e in (data.get("entries") or []) if isinstance(e, dict)]
    if not entries:
        raise ApprovalError(f"Trash manifest for {clean_id} contains no entries")

    for ent in entries:
        trashed_p = apr_dir / str(ent.get("trashed_name") or "")
        orig_p = Path(str(ent.get("original_path") or ""))
        if not trashed_p.exists() and not os.path.islink(trashed_p):
            raise FileNotFoundError(f"Trashed payload missing: {trashed_p}")
        if fop != "overwrite_backup" and (orig_p.exists() or os.path.islink(orig_p)):
            raise FileExistsError(
                f"Cannot restore {clean_id}: destination already exists ({orig_p})"
            )

    restored_paths: list[str] = []
    for ent in entries:
        trashed_p = apr_dir / str(ent["trashed_name"])
        orig_p = Path(str(ent["original_path"]))
        orig_p.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.replace(trashed_p, orig_p)
        except OSError:
            if fop == "overwrite_backup" and orig_p.exists():
                orig_p.unlink()
            shutil.move(str(trashed_p), str(orig_p))
        restored_paths.append(str(orig_p))

    shutil.rmtree(apr_dir, ignore_errors=True)
    date_parent = apr_dir.parent
    try:
        if date_parent.is_dir() and not any(date_parent.iterdir()):
            date_parent.rmdir()
    except OSError:
        pass

    return {
        "restored": True,
        "approval_id": clean_id,
        "restored_paths": restored_paths,
    }


def prune_trash_entries(
    *,
    trash_root: Path = DEFAULT_TRASH_ROOT,
    days: float = DEFAULT_TRASH_RETENTION_DAYS,
    include_large: bool = False,
    large_threshold_mb: float = DEFAULT_LARGE_FILE_THRESHOLD_MB,
    now_epoch: float | None = None,
) -> dict[str, Any]:
    ref_now = time.time() if now_epoch is None else float(now_epoch)
    cutoff = ref_now - (float(days) * 86400.0)
    all_entries = list_trash_entries(trash_root, large_threshold_mb=large_threshold_mb)

    pruned: list[dict[str, Any]] = []
    skipped_large: list[dict[str, Any]] = []
    kept_recent = 0

    for item in all_entries:
        ts_ep = float(item.get("trashed_at_epoch") or ref_now)
        if ts_ep > cutoff:
            kept_recent += 1
            continue

        if item["has_large_files"] and not include_large:
            skipped_large.append(
                {
                    "approval_id": item["approval_id"],
                    "total_bytes": item["total_bytes"],
                    "paths": [str(e.get("original_path") or "") for e in item["entries"]],
                    "reason": (
                        f"Contains >={int(large_threshold_mb)}MB data; permanent deletion requires "
                        "explicit owner confirmation (--include-large)"
                    ),
                }
            )
            continue

        apr_dir = Path(item["trash_dir"])
        shutil.rmtree(apr_dir, ignore_errors=True)
        date_parent = apr_dir.parent
        try:
            if date_parent.is_dir() and not any(date_parent.iterdir()):
                date_parent.rmdir()
        except OSError:
            pass
        pruned.append(
            {
                "approval_id": item["approval_id"],
                "total_bytes": item["total_bytes"],
                "paths": [str(e.get("original_path") or "") for e in item["entries"]],
            }
        )

    return {
        "pruned": pruned,
        "pruned_count": len(pruned),
        "skipped_large": skipped_large,
        "skipped_large_count": len(skipped_large),
        "kept_recent_count": kept_recent,
    }
