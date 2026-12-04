"""Inbound long-poll -> attachment decrypt -> Orca webhook dispatch, and guarded outbound send/reply."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import subprocess
import tempfile
import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

from wxclaw.adapters import (
    WEBHOOK_DEAD_LETTER_NOTICE,
    InboundAdapter,
    InboxAdapter,
    WebhookAdapter,
)
from wxclaw.approvals import (
    DEFAULT_PENDING_TTL_SEC,
    ApprovalError,
    ApprovalManager,
    _epoch_to_local_iso,
)
from wxclaw.bots import apply_auto_header, load_bot_registry, resolve_bot, sanitize_task_title
from wxclaw.config import (
    DEFAULT_MAX_UPLOAD_MB,
    DEFAULT_UNSUPPORTED_MSG_NOTICE,
    SENSITIVE_DOT_SEGMENTS,
    builtin_denied_dirs,
    default_allowed_upload_dirs,
    load_config,
)
from wxclaw.outbox import OutboxServer
from wxclaw.protocol import (
    HttpTransport,
    ILinkApiError,
    ILinkClient,
    MessageItemType,
    MessageType,
    SessionExpiredError,
    TransportNetworkError,
    TypingStatus,
    UrllibTransport,
    detect_image_extension,
    generate_client_id,
)
from wxclaw.secrets import Credentials, redact_text
from wxclaw.state import (
    DEFAULT_INBOX_ROOT,
    DEFAULT_STATE_DIR,
    BridgeState,
    StateStore,
    now_local_iso,
    sanitize_filename,
    write_dead_letter,
)

DEFAULT_CHUNK_MAX_CHARS = 1800
MAX_OUTBOUND_TEXT_CHUNKS = 4
MAX_COMPLETED_OUTBOX_REQUESTS = 256
DEFAULT_COALESCE_WINDOW_SEC = 1.5
DEFAULT_SHORT_COALESCE_WINDOW_SEC = 0.4
MAX_COALESCE_POLLS = 8
MAX_COALESCE_TOTAL_SEC = 8.0
DEFAULT_TYPING_TIMEOUT_SEC = 3.0
SESSION_EXPIRED_PAUSE_SEC = 3600.0
TYPING_TICKET_TTL_SEC = 12 * 3600.0
TYPING_WARN_INTERVAL_SEC = 300.0
NETWORK_ALERT_THRESHOLD_SEC = 120.0
WEBHOOK_MAX_RETRIES = 5
WEBHOOK_BACKOFF_SCHEDULE_SEC: tuple[float, ...] = (0.5, 1.0, 2.0, 4.0)
NETWORK_BACKOFF_SCHEDULE_SEC: tuple[float, ...] = (0.5, 1.0, 2.0, 4.0, 8.0, 16.0, 30.0)

CONTINUATION_PUNCTUATION_SUFFIXES: tuple[str, ...] = (
    "...",
    "，",
    ",",
    "、",
    "：",
    ":",
    "…",
    "—",
    "-",
)

DEFAULT_MAX_TEXT_FILE_BYTES = 1 * 1024 * 1024
DEFAULT_DENIED_UPLOAD_DIRS: tuple[Path, ...] = builtin_denied_dirs(DEFAULT_STATE_DIR)
DEFAULT_ALLOWED_UPLOAD_DIRS: tuple[Path, ...] = default_allowed_upload_dirs(
    inbox_dir=DEFAULT_INBOX_ROOT,
    state_dir=DEFAULT_STATE_DIR,
)
DEFAULT_DENIED_TEXT_DIRS: tuple[Path, ...] = DEFAULT_DENIED_UPLOAD_DIRS
DEFAULT_ALLOWED_TEXT_DIRS: tuple[Path, ...] = DEFAULT_ALLOWED_UPLOAD_DIRS

WORK_ROUTE_PREFIXES: tuple[str, ...] = ()

DEAD_LETTER_OWNER_NOTICE = (
    "⚠️ Mac 端 Orca 暂时未响应，这条消息已暂存本地死信队列，稍后可查看或重发。"
)
UNSUPPORTED_MSG_NOTICE = DEFAULT_UNSUPPORTED_MSG_NOTICE

_SENTENCE_BREAKS = ("。", "！", "？", "；", ". ", "! ", "? ", "; ", " ")

SecretReloader = Callable[[], tuple[Credentials, str, str | None]]
SleepFn = Callable[[float], None]


class RedactingFormatter(logging.Formatter):
    """Logging formatter that guarantees no registered secret or token is emitted."""

    def __init__(self, fmt: str, *, secrets: Iterable[str] = ()) -> None:
        super().__init__(fmt)
        self._secrets: tuple[str, ...] = tuple(s for s in secrets if s)

    def update_secrets(self, secrets: Iterable[str]) -> None:
        self._secrets = tuple(s for s in secrets if s)

    def format(self, record: logging.LogRecord) -> str:
        rendered = super().format(record)
        return redact_text(rendered, self._secrets)


def build_bridge_logger(
    *,
    secrets: Iterable[str] = (),
    log_path: Path | None = None,
    stream: Any = None,
) -> logging.Logger:
    logger = logging.getLogger(f"wxclaw.bridge.{id(secrets)}.{time.monotonic_ns()}")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    logger.handlers.clear()

    formatter = RedactingFormatter(
        "%(asctime)s [%(levelname)s] %(message)s",
        secrets=secrets,
    )
    if stream is not None:
        sh = logging.StreamHandler(stream)
        sh.setFormatter(formatter)
        logger.addHandler(sh)
    if log_path is not None:
        log_path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(log_path.parent, 0o700)
        except OSError:
            pass
        fh = logging.FileHandler(log_path, encoding="utf-8")
        fh.setFormatter(formatter)
        logger.addHandler(fh)
    if not logger.handlers:
        sh = logging.StreamHandler()
        sh.setFormatter(formatter)
        logger.addHandler(sh)
    return logger


def notify_macos(
    title: str,
    message: str,
    *,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> None:
    """Best-effort local macOS notification via osascript."""
    safe_title = title.replace("\\", "\\\\").replace('"', '\\"')
    safe_msg = message.replace("\\", "\\\\").replace('"', '\\"')
    script = f'display notification "{safe_msg}" with title "{safe_title}"'
    try:
        runner(
            ["/usr/bin/osascript", "-e", script],
            check=False,
            capture_output=True,
            text=True,
            timeout=5,
        )
    except Exception:
        pass


def notify_session_expired_macos(
    *,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
) -> None:
    """Best-effort local macOS notification alerting the owner to re-run `wxclaw login`."""
    notify_macos(
        "wxclaw 需要重新登录",
        "微信 ClawBot 登录态已过期（errcode=-14），请在终端运行 wxclaw login 重新扫码。",
        runner=runner,
    )


def parse_iso_epoch(iso_ts: str) -> float | None:
    cleaned = (iso_ts or "").strip()
    if not cleaned:
        return None
    try:
        dt = datetime.fromisoformat(cleaned)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.astimezone()
    return dt.timestamp()


def compute_poll_stale_sec(iso_ts: str, *, now_epoch: float | None = None) -> float | None:
    ep = parse_iso_epoch(iso_ts)
    if ep is None:
        return None
    ref = time.time() if now_epoch is None else float(now_epoch)
    return round(max(0.0, ref - ep), 3)


class PartialOutboundDeliveryError(RuntimeError):
    """Raised when `dispatch_outbound` fails after delivering >= 1 text chunks or files."""

    def __init__(
        self,
        message: str,
        *,
        sent_text_chunks: int,
        sent_files: int,
        client_ids: list[str],
        server_message_ids: list[str],
        delivered_text: str,
        delivered_file_names: list[str],
    ) -> None:
        super().__init__(message)
        self.sent_text_chunks = sent_text_chunks
        self.sent_files = sent_files
        self.client_ids = list(client_ids)
        self.server_message_ids = list(server_message_ids)
        self.delivered_text = delivered_text
        self.delivered_file_names = list(delivered_file_names)


def _enrich_matched_outbound(
    entry: dict[str, Any],
    *,
    match_kind: str,
    bots_config_path: Path | None = None,
) -> dict[str, Any]:
    enriched = dict(entry)
    raw_bot = str(enriched.get("from_bot") or "").strip()
    orca_target = ""
    if raw_bot:
        try:
            orca_target = resolve_bot(raw_bot, config_path=bots_config_path).orca_target
        except ValueError:
            orca_target = ""
    enriched["orca_target"] = orca_target
    enriched["match_kind"] = match_kind
    return enriched


def select_webhook_url(
    text: str,
    *,
    default_webhook_url: str,
    work_webhook_url: str | None = None,
    work_route_prefixes: Sequence[str] = WORK_ROUTE_PREFIXES,
) -> tuple[str, str]:
    """Optional prefix helper; single front-desk routing (`default`) is the recommended model."""
    prefixes = tuple(p for p in work_route_prefixes if p)
    stripped = (text or "").lstrip()
    body_after_quote = stripped
    if stripped.startswith("[引用:") and "\n" in stripped:
        body_after_quote = stripped.split("\n", 1)[1].lstrip()
    if (
        prefixes
        and work_webhook_url
        and work_webhook_url.strip()
        and (stripped.startswith(prefixes) or body_after_quote.startswith(prefixes))
    ):
        return work_webhook_url.strip(), "work"
    return default_webhook_url, "default"


def resolve_max_upload_bytes(max_upload_mb: float | None = None) -> int:
    if max_upload_mb is not None:
        mb = float(max_upload_mb)
    else:
        mb = load_config().max_upload_mb
    if mb <= 0:
        raise ValueError("Max upload size MB must be positive")
    return int(mb * 1024 * 1024)


def validate_outbound_file(
    file_path: Path,
    *,
    allowed_roots: Sequence[Path] | None = None,
    denied_roots: Sequence[Path] | None = None,
    max_upload_mb: float | None = None,
) -> Path:
    """Resolve symlinks first, enforce dot-segment + directory allow/deny boundaries, and enforce size cap."""
    resolved = Path(file_path).expanduser().resolve(strict=False)
    if not resolved.exists() or not resolved.is_file():
        raise FileNotFoundError(f"Attachment file not found: {resolved}")

    if any(part in SENSITIVE_DOT_SEGMENTS for part in resolved.parts):
        raise PermissionError(
            f"Outbound file blocked by sensitive dot-segment policy: {resolved}"
        )

    cfg = load_config() if (denied_roots is None or allowed_roots is None) else None
    raw_denied = denied_roots if denied_roots is not None else cfg.denied_upload_dirs  # type: ignore[union-attr]
    raw_allowed = allowed_roots if allowed_roots is not None else cfg.allowed_upload_dirs  # type: ignore[union-attr]

    effective_denied = tuple(Path(p).expanduser().resolve(strict=False) for p in raw_denied)
    effective_allowed = tuple(Path(p).expanduser().resolve(strict=False) for p in raw_allowed)

    if any(resolved.is_relative_to(d) for d in effective_denied):
        raise PermissionError(
            f"Outbound file blocked by restricted directory policy: {resolved}"
        )
    if not any(resolved.is_relative_to(a) for a in effective_allowed):
        raise PermissionError(
            f"Outbound file outside allowed directories: {resolved}"
        )

    max_bytes = resolve_max_upload_bytes(max_upload_mb)
    size_bytes = resolved.stat().st_size
    if size_bytes > max_bytes:
        raise ValueError(
            f"Outbound file exceeds upload size limit ({size_bytes} bytes > {max_bytes} bytes): {resolved}"
        )
    return resolved


def validate_outbound_text_file(
    file_path: Path,
    *,
    allowed_roots: Sequence[Path] | None = None,
    denied_roots: Sequence[Path] | None = None,
    max_bytes: int = DEFAULT_MAX_TEXT_FILE_BYTES,
) -> Path:
    """Validate `--text-file` path: resolve symlinks, block sensitive dirs & dot-segments, cap at 1 MB."""
    resolved = Path(file_path).expanduser().resolve(strict=False)
    if not resolved.exists() or not resolved.is_file():
        raise FileNotFoundError(f"Outbound text file not found: {resolved}")

    if any(part in SENSITIVE_DOT_SEGMENTS for part in resolved.parts):
        raise PermissionError(
            f"Outbound text file blocked by sensitive dot-segment policy: {resolved}"
        )

    cfg = load_config() if (denied_roots is None or allowed_roots is None) else None
    raw_denied = denied_roots if denied_roots is not None else cfg.denied_text_dirs  # type: ignore[union-attr]
    raw_allowed = allowed_roots if allowed_roots is not None else cfg.allowed_text_dirs  # type: ignore[union-attr]

    effective_denied = tuple(Path(p).expanduser().resolve(strict=False) for p in raw_denied)
    effective_allowed = tuple(Path(p).expanduser().resolve(strict=False) for p in raw_allowed)

    if any(resolved.is_relative_to(d) for d in effective_denied):
        raise PermissionError(
            f"Outbound text file blocked by restricted directory policy: {resolved}"
        )
    if not any(resolved.is_relative_to(a) for a in effective_allowed):
        raise PermissionError(
            f"Outbound text file outside allowed directories: {resolved}"
        )

    size_bytes = resolved.stat().st_size
    if size_bytes > max_bytes:
        raise ValueError(
            f"Outbound text file exceeds size limit ({size_bytes} bytes > {max_bytes} bytes): {resolved}"
        )
    return resolved


def chunk_text(text: str, max_chars: int = DEFAULT_CHUNK_MAX_CHARS) -> list[str]:
    """Split outbound text into chunks <= `max_chars` along natural paragraph/line/sentence boundaries."""
    if max_chars <= 0:
        raise ValueError("max_chars must be positive")
    if not text:
        return []
    if len(text) <= max_chars:
        return [text]

    chunks: list[str] = []
    remaining = text
    min_split = max(1, max_chars // 3)

    while len(remaining) > max_chars:
        window = remaining[:max_chars]
        split_at = -1

        for sep in ("\n\n", "\n"):
            idx = window.rfind(sep)
            if idx >= min_split:
                split_at = idx + len(sep)
                break

        if split_at == -1:
            for sep in _SENTENCE_BREAKS:
                idx = window.rfind(sep)
                if idx >= min_split:
                    split_at = idx + len(sep)
                    break

        if split_at <= 0:
            split_at = max_chars

        chunk = remaining[:split_at]
        chunks.append(chunk)
        remaining = remaining[split_at:]

    if remaining:
        chunks.append(remaining)
    return chunks


def _format_msg_timestamps(create_time_ms: Any) -> tuple[str, str]:
    local_tz = datetime.now().astimezone().tzinfo
    if isinstance(create_time_ms, (int, float)) and create_time_ms > 0:
        dt = datetime.fromtimestamp(float(create_time_ms) / 1000.0, tz=local_tz)
    else:
        dt = datetime.now().astimezone()
    return dt.isoformat(timespec="seconds"), dt.strftime("%Y-%m-%d")


def _derive_msg_id(msg: dict[str, Any]) -> str:
    for key in ("message_id", "client_id", "seq"):
        val = msg.get(key)
        if val is not None and str(val).strip():
            return str(val).strip()
    fallback_seed = json.dumps(
        {
            "from": msg.get("from_user_id", ""),
            "ts": msg.get("create_time_ms", 0),
            "items": len(msg.get("item_list") or []),
        },
        sort_keys=True,
    )
    return "msg_" + hashlib.sha256(fallback_seed.encode("utf-8")).hexdigest()[:16]


_KNOWN_ITEM_TYPES = frozenset(
    {
        MessageItemType.TEXT,
        MessageItemType.IMAGE,
        MessageItemType.VOICE,
        MessageItemType.FILE,
        MessageItemType.VIDEO,
    }
)
_INBOUND_MSG_ID_KEYS = ("message_id", "svr_id", "msg_id", "new_msg_id", "seq", "client_id")
_REF_ID_KEYS = (
    "message_id",
    "svr_id",
    "msg_id",
    "seq",
    "client_id",
    "ref_msg_id",
    "new_msg_id",
    "refer_msg_id",
    "id",
)
_REF_TEXT_KEYS = ("title", "content", "text", "ref_content", "quote_text")


def _extract_all_msg_ids(msg: dict[str, Any]) -> list[str]:
    ids: list[str] = []
    for key in _INBOUND_MSG_ID_KEYS:
        val = msg.get(key)
        if val is None or isinstance(val, bool):
            continue
        cleaned = str(val).strip()
        if cleaned and cleaned != "0" and cleaned not in ids:
            ids.append(cleaned)
    return ids


@dataclass
class _QuoteInspection:
    ref_text: str
    ref_ids: list[str]
    has_ref_signal: bool
    msg_keys: list[str]
    ref_msg_keys: list[str]
    nested_keys: list[str]
    extra_ref_keys: list[str]
    unrecognized_items: list[str]


def _inspect_inbound_quotes(
    msg: dict[str, Any],
    item_list: list[dict[str, Any]],
) -> _QuoteInspection:
    """Extract quoted text/IDs and schema-only diagnostic metadata (zero message text in key lists)."""
    ref_ids: list[str] = []
    ref_texts: list[str] = []
    ref_msg_keys: set[str] = set()
    nested_keys: set[str] = set()
    extra_ref_keys: set[str] = set()
    unrecognized_items: list[str] = []
    has_ref_signal = False

    def _add_id(val: Any) -> None:
        if val is None or isinstance(val, bool):
            return
        cleaned = str(val).strip()
        if cleaned and cleaned != "0" and cleaned not in ref_ids:
            ref_ids.append(cleaned)

    def _add_text(val: Any) -> None:
        if isinstance(val, str) and val.strip():
            cleaned = val.strip()
            if cleaned not in ref_texts:
                ref_texts.append(cleaned)

    def _scan_ref_dict(d: dict[str, Any]) -> None:
        nonlocal has_ref_signal
        has_ref_signal = True
        ref_msg_keys.update(str(k) for k in d.keys())
        for id_key in _REF_ID_KEYS:
            _add_id(d.get(id_key))

        for sub_name in ("message_item", "msg", "refer_msg", "quote_msg"):
            sub = d.get(sub_name)
            if not isinstance(sub, dict):
                continue
            nested_keys.update(f"{sub_name}.{k}" for k in sub.keys())
            if "type" in sub and not isinstance(sub.get("type"), bool):
                nested_keys.add(f"{sub_name}.type={sub.get('type')}")
            for id_key in _REF_ID_KEYS:
                _add_id(sub.get(id_key))
            t_item = sub.get("text_item")
            if isinstance(t_item, dict):
                nested_keys.update(f"{sub_name}.text_item.{k}" for k in t_item.keys())
                _add_text(t_item.get("text"))
            v_item = sub.get("voice_item")
            if isinstance(v_item, dict):
                _add_text(v_item.get("text"))
            f_item = sub.get("file_item")
            if isinstance(f_item, dict):
                _add_text(f_item.get("file_name"))
            for t_key in _REF_TEXT_KEYS:
                _add_text(sub.get(t_key))

        for t_key in _REF_TEXT_KEYS:
            _add_text(d.get(t_key))

    top_ref = msg.get("ref_msg")
    if isinstance(top_ref, dict):
        _scan_ref_dict(top_ref)
    elif top_ref is not None:
        has_ref_signal = True
        extra_ref_keys.add(f"msg.ref_msg({type(top_ref).__name__})")

    for k, v in msg.items():
        kl = str(k).lower()
        if k != "ref_msg" and ("ref" in kl or "quote" in kl):
            has_ref_signal = True
            extra_ref_keys.add(f"msg.{k}")
            if isinstance(v, dict):
                _scan_ref_dict(v)
            elif kl.endswith(("id", "seq")) or kl in _REF_ID_KEYS:
                _add_id(v)
            elif isinstance(v, str):
                _add_text(v)

    for item in item_list:
        if not isinstance(item, dict):
            continue
        itype = item.get("type")
        if itype not in _KNOWN_ITEM_TYPES:
            unrecognized_items.append(
                f"type={itype}:keys={sorted(str(k) for k in item.keys())}"
            )

        item_ref = item.get("ref_msg")
        if isinstance(item_ref, dict):
            _scan_ref_dict(item_ref)
        elif item_ref is not None:
            has_ref_signal = True
            extra_ref_keys.add(f"item.ref_msg({type(item_ref).__name__})")

        for k, v in item.items():
            kl = str(k).lower()
            if k != "ref_msg" and ("ref" in kl or "quote" in kl):
                has_ref_signal = True
                extra_ref_keys.add(f"item.{k}")
                if isinstance(v, dict):
                    _scan_ref_dict(v)
                elif kl.endswith(("id", "seq")) or kl in _REF_ID_KEYS:
                    _add_id(v)
                elif isinstance(v, str):
                    _add_text(v)

        ti = item.get("text_item")
        if isinstance(ti, dict):
            for k, v in ti.items():
                kl = str(k).lower()
                if "ref" in kl or "quote" in kl:
                    has_ref_signal = True
                    extra_ref_keys.add(f"item.text_item.{k}")
                    if isinstance(v, dict):
                        _scan_ref_dict(v)
                    elif kl.endswith(("id", "seq")) or kl in _REF_ID_KEYS:
                        _add_id(v)
                    elif isinstance(v, str):
                        _add_text(v)

    return _QuoteInspection(
        ref_text=ref_texts[0] if ref_texts else "",
        ref_ids=ref_ids,
        has_ref_signal=has_ref_signal,
        msg_keys=sorted(str(k) for k in msg.keys()),
        ref_msg_keys=sorted(ref_msg_keys),
        nested_keys=sorted(nested_keys),
        extra_ref_keys=sorted(extra_ref_keys),
        unrecognized_items=unrecognized_items,
    )


def _write_inbox_attachment(inbox_dir: Path, msg_id: str, raw_filename: str, data: bytes) -> Path:
    inbox_dir.mkdir(parents=True, exist_ok=True)
    safe_msg_id = sanitize_filename(msg_id, default="msg")
    safe_name = sanitize_filename(raw_filename, default="attachment.bin")

    dest = inbox_dir / f"{safe_msg_id}_{safe_name}"
    counter = 2
    while dest.exists():
        dest = inbox_dir / f"{safe_msg_id}_{counter}_{safe_name}"
        counter += 1

    # Enforce strict containment inside inbox_dir
    resolved_dir = inbox_dir.resolve()
    resolved_dest = dest.resolve()
    if resolved_dir not in resolved_dest.parents:
        raise RuntimeError("Refusing to write attachment outside configured inbox directory")

    fd, tmp_name = tempfile.mkstemp(prefix=".att.", suffix=".tmp", dir=str(inbox_dir))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, dest)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return dest


def _is_retryable_webhook_status(status: int) -> bool:
    return status in {408, 429} or status >= 500


@dataclass
class _PreparedMsg:
    msg_id: str
    sender_id: str
    context_token: str
    timestamp: str
    inbox_dir: str
    text: str
    media_paths: list[str]
    attachment_errors: list[str]
    ref_text: str = ""
    ref_ids: list[str] = field(default_factory=list)
    has_ref_signal: bool = False
    approval_event: dict[str, Any] | None = None
    arrived_mono: float = field(default_factory=time.monotonic)


def _clone_dedicated_client(source: ILinkClient) -> ILinkClient:
    """Build a dedicated `ILinkClient` that never shares the long-poll client object."""
    transport: HttpTransport = (
        UrllibTransport(
            bypass_proxy=source.transport.bypass_proxy,
            connect_timeout=source.transport.connect_timeout,
        )
        if isinstance(source.transport, UrllibTransport)
        else source.transport
    )
    return ILinkClient(
        base_url=source.base_url,
        cdn_base_url=source.cdn_base_url,
        bot_token=source.bot_token,
        transport=transport,
    )


def is_short_coalesce_eligible(msg: _PreparedMsg) -> bool:
    """Return True for pure text >= 5 chars without trailing continuation punctuation."""
    if msg.media_paths or msg.attachment_errors:
        return False
    stripped = (msg.text or "").strip()
    if len(stripped) < 5:
        return False
    if stripped.endswith(CONTINUATION_PUNCTUATION_SUFFIXES):
        return False
    return True


def select_initial_coalesce_window(
    group: Sequence[_PreparedMsg],
    coalesce_window_sec: float,
    *,
    short_window_sec: float = DEFAULT_SHORT_COALESCE_WINDOW_SEC,
) -> float:
    """Choose 0.4s short coalesce window for complete standalone text, else full 1.5s window."""
    max_win = max(0.0, float(coalesce_window_sec))
    if max_win <= 0.0 or not group:
        return 0.0
    if any(m.approval_event is not None for m in group):
        return 0.0
    if len(group) >= 2:
        return max_win
    if is_short_coalesce_eligible(group[0]):
        return min(max_win, max(0.0, float(short_window_sec)))
    return max_win


def _partition_dispatch_groups(msgs: Sequence[_PreparedMsg]) -> list[list[_PreparedMsg]]:
    """Ensure any message carrying an `approval_event` dispatches immediately as an unmerged singleton."""
    groups: list[list[_PreparedMsg]] = []
    cur: list[_PreparedMsg] = []
    for m in msgs:
        if m.approval_event is not None:
            if cur:
                groups.append(cur)
                cur = []
            groups.append([m])
        else:
            cur.append(m)
    if cur:
        groups.append(cur)
    return groups


class BridgeDaemon:
    """Thin stateless-brain transport between iLink `getupdates` and Orca Webhook."""

    def __init__(
        self,
        *,
        client: ILinkClient,
        state_store: StateStore,
        owner_user_id: str,
        webhook_url: str = "",
        work_webhook_url: str | None = None,
        inbound_backend: str = "webhook",
        inbound_adapter: InboundAdapter | None = None,
        webhook_auth_header: str = "",
        webhook_hmac: bool = False,
        webhook_auth_token_getter: Callable[[], str | None] | None = None,
        webhook_hmac_secret_getter: Callable[[], str | None] | None = None,
        outbox_client: ILinkClient | None = None,
        typing_client: ILinkClient | None = None,
        inbox_root: Path = DEFAULT_INBOX_ROOT,
        webhook_transport: HttpTransport | None = None,
        logger: logging.Logger | None = None,
        coalesce_window_sec: float = 0.0,
        typing_timeout_sec: float = DEFAULT_TYPING_TIMEOUT_SEC,
        session_expired_pause_sec: float = SESSION_EXPIRED_PAUSE_SEC,
        secret_reloader: SecretReloader | None = None,
        secret_backend: str = "unknown",
        bots_config_path: Path | None = None,
        unsupported_msg_notice: str = UNSUPPORTED_MSG_NOTICE,
        session_expired_notifier: Callable[[], None] | None = None,
        network_alert_notifier: Callable[[str, str], None] | None = None,
        allowed_upload_roots: Sequence[Path] | None = None,
        denied_upload_roots: Sequence[Path] | None = None,
        max_upload_mb: float | None = None,
        approval_manager: ApprovalManager | None = None,
        sleep_fn: SleepFn = time.sleep,
        mono_fn: Callable[[], float] = time.monotonic,
    ) -> None:
        cleaned_owner = (owner_user_id or "").strip()
        if not cleaned_owner:
            raise ValueError(
                "Refusing to start BridgeDaemon with empty owner_user_id (fail-closed policy)"
            )
        self.client = client
        self.outbox_client = (
            outbox_client
            if outbox_client is not None and outbox_client is not client
            else _clone_dedicated_client(client)
        )
        self.typing_client = (
            typing_client
            if typing_client is not None and typing_client is not client
            else _clone_dedicated_client(client)
        )
        self.state_store = state_store
        self.webhook_url = webhook_url
        self.work_webhook_url = (work_webhook_url or "").strip() or None
        self.owner_user_id = cleaned_owner
        self.inbox_root = inbox_root
        self.webhook_transport: HttpTransport = webhook_transport or UrllibTransport(bypass_proxy=False)
        self.coalesce_window_sec = max(0.0, float(coalesce_window_sec))
        self.typing_timeout_sec = max(0.1, float(typing_timeout_sec))
        self.session_expired_pause_sec = max(0.1, float(session_expired_pause_sec))
        self.secret_reloader = secret_reloader
        self.secret_backend = (secret_backend or "unknown").strip() or "unknown"
        self.bots_config_path = bots_config_path
        self.unsupported_msg_notice = unsupported_msg_notice
        self.session_expired_notifier = session_expired_notifier or notify_session_expired_macos
        self.network_alert_notifier = network_alert_notifier or notify_macos
        self.allowed_upload_roots = allowed_upload_roots
        self.denied_upload_roots = denied_upload_roots
        self.max_upload_mb = max_upload_mb
        self.approval_manager = approval_manager or ApprovalManager(
            audit_path=self.state_store.state_path.parent / "audit.jsonl",
            trash_root=self.state_store.state_path.parent / "trash",
            protected_state_dir=self.state_store.state_path.parent,
        )
        self.sleep_fn = sleep_fn
        self._mono_fn = mono_fn
        self._creds_lock = threading.RLock()
        self._send_lock = threading.Lock()
        self._completed_requests_lock = threading.Lock()
        self._completed_requests: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._typing_lock = threading.Lock()
        self._last_typing_warn_mono: float | None = None
        self._webhook_auth_token_getter = webhook_auth_token_getter
        self._webhook_hmac_secret_getter = webhook_hmac_secret_getter
        self._secrets: tuple[str, ...] = self._collect_secrets()
        self.logger = logger or build_bridge_logger(secrets=self._secrets)
        self._sync_logger_secrets()
        self._typing_cache: dict[str, tuple[str, float]] = {}
        init_state = self.state_store.load()
        self._last_poll_ok_epoch: float | None = parse_iso_epoch(init_state.last_poll_ok_at)
        self._last_error: str = ""
        self._status_flags: tuple[bool, bool, bool] = self._compute_status_flags()
        if inbound_adapter is not None:
            self.inbound_adapter: InboundAdapter = inbound_adapter
            self.inbound_backend = inbound_adapter.backend_name
        else:
            clean_backend = (inbound_backend or "webhook").strip().lower() or "webhook"
            self.inbound_backend = clean_backend
            if clean_backend == "inbox":
                self.inbound_adapter = InboxAdapter(
                    state_store=self.state_store,
                    logger=self.logger,
                )
            else:
                self.inbound_adapter = WebhookAdapter(
                    state_store=self.state_store,
                    url_getter=self._current_webhook_url,
                    secrets_getter=self._current_secrets,
                    transport=self.webhook_transport,
                    auth_header=webhook_auth_header,
                    auth_token_getter=webhook_auth_token_getter,
                    require_hmac=webhook_hmac,
                    hmac_secret_getter=webhook_hmac_secret_getter,
                    owner_notice_fn=lambda msg, ctx: self._best_effort_owner_notice(
                        msg,
                        context_token=ctx,
                        state=self.state_store.load(),
                    ),
                    error_recorder=self._set_last_error,
                    logger=self.logger,
                    sleep_fn=self.sleep_fn,
                )

    def _current_webhook_url(self) -> str:
        with self._creds_lock:
            return self.webhook_url

    def _current_secrets(self) -> tuple[str, ...]:
        with self._creds_lock:
            return self._secrets

    def _set_last_error(self, err_msg: str) -> None:
        self._last_error = err_msg

    def _compute_status_flags(self) -> tuple[bool, bool, bool]:
        creds_ok = bool(
            self.outbox_client.bot_token
            and self.outbox_client.bot_token.strip()
            and self.owner_user_id
        )
        webhook_ok = bool(self.webhook_url and self.webhook_url.strip())
        work_webhook_ok = bool(self.work_webhook_url and self.work_webhook_url.strip())
        return (creds_ok, webhook_ok, work_webhook_ok)

    def _collect_secrets(self) -> tuple[str, ...]:
        auth_tok = None
        hmac_sec = None
        if self._webhook_auth_token_getter is not None:
            try:
                auth_tok = self._webhook_auth_token_getter()
            except Exception:
                auth_tok = None
        if self._webhook_hmac_secret_getter is not None:
            try:
                hmac_sec = self._webhook_hmac_secret_getter()
            except Exception:
                hmac_sec = None
        return tuple(
            s
            for s in (
                self.client.bot_token,
                self.outbox_client.bot_token,
                self.typing_client.bot_token,
                self.webhook_url,
                self.work_webhook_url,
                auth_tok,
                hmac_sec,
            )
            if s
        )

    def _sync_logger_secrets(self) -> None:
        self._secrets = self._collect_secrets()
        for handler in self.logger.handlers:
            fmt = handler.formatter
            if isinstance(fmt, RedactingFormatter):
                fmt.update_secrets(self._secrets)

    def _effective_bots_config_path(self) -> Path | None:
        if self.bots_config_path is not None:
            return self.bots_config_path
        candidate = self.state_store.state_path.parent / "bots.json"
        if candidate.is_file():
            return candidate
        try:
            resolved = load_config().resolve_bots_path()
            if resolved.is_file():
                return resolved
        except Exception:
            pass
        return None

    def _default_front_bot_slug(self) -> str:
        try:
            reg = load_bot_registry(self._effective_bots_config_path())
            for slug, prof in reg.items():
                if getattr(prof, "role", "") == "front" or not prof.auto_header:
                    return slug
            if reg:
                return next(iter(reg.keys()))
        except Exception:
            pass
        return "front"

    def reload_secrets_if_available(self) -> bool:
        """Reload credentials & webhooks from the configured secret store; atomically updates clients."""
        if self.secret_reloader is None:
            return False
        try:
            creds, webhook_url, work_webhook_url = self.secret_reloader()
        except Exception as exc:
            self.logger.warning(
                "Reloading credentials from secret store failed: %s",
                redact_text(str(exc), self._secrets),
            )
            return False

        with self._creds_lock:
            old_token = self.client.bot_token
            new_base = creds.baseurl.rstrip("/")
            for target_client in (self.client, self.outbox_client, self.typing_client):
                target_client.bot_token = creds.bot_token
                target_client.base_url = new_base
            self.owner_user_id = creds.user_id.strip()
            self.webhook_url = webhook_url
            self.work_webhook_url = (work_webhook_url or "").strip() or None
            with self._typing_lock:
                self._typing_cache.clear()
            self._sync_logger_secrets()
            self._status_flags = self._compute_status_flags()
        return bool(creds.bot_token and creds.bot_token != old_token)

    def _run_typing_sync(self, sender_id: str, context_token: str) -> None:
        with self._creds_lock:
            secrets = self._secrets
            typing_client = (
                ILinkClient(
                    base_url=self.typing_client.base_url,
                    cdn_base_url=self.typing_client.cdn_base_url,
                    bot_token=self.typing_client.bot_token,
                    transport=self.typing_client.transport,
                )
                if type(self.typing_client) is ILinkClient
                else self.typing_client
            )

        with self._typing_lock:
            now = time.monotonic()
            cached = self._typing_cache.get(sender_id)
            ticket = cached[0] if cached and now < cached[1] else ""
            try:
                if not ticket:
                    cfg = typing_client.get_config(
                        sender_id,
                        context_token=context_token or None,
                        timeout=self.typing_timeout_sec,
                    )
                    ticket = str(cfg.get("typing_ticket") or "").strip()
                    if ticket:
                        self._typing_cache[sender_id] = (
                            ticket,
                            time.monotonic() + TYPING_TICKET_TTL_SEC,
                        )
                if ticket:
                    typing_client.send_typing(
                        sender_id,
                        ticket,
                        status=TypingStatus.TYPING,
                        timeout=self.typing_timeout_sec,
                    )
            except Exception as exc:
                self._typing_cache.pop(sender_id, None)
                try:
                    redacted_exc = redact_text(str(exc), secrets)
                    err_mono = self._mono_fn()
                    if (
                        self._last_typing_warn_mono is None
                        or (err_mono - self._last_typing_warn_mono) >= TYPING_WARN_INTERVAL_SEC
                    ):
                        self._last_typing_warn_mono = err_mono
                        self.logger.warning(
                            "Best-effort sendtyping failed for sender=%s: %s",
                            sender_id,
                            redacted_exc,
                        )
                    else:
                        self.logger.debug(
                            "Best-effort sendtyping skipped for sender=%s: %s",
                            sender_id,
                            redacted_exc,
                        )
                except Exception:
                    pass

    def send_typing_safe(self, sender_id: str, context_token: str) -> threading.Thread:
        """Fire-and-forget async typing indicator on a dedicated short-timeout client."""
        worker = threading.Thread(
            target=self._run_typing_sync,
            args=(sender_id, context_token),
            name="wxclaw-typing",
            daemon=True,
        )
        worker.start()
        return worker

    def _best_effort_typing(self, sender_id: str, context_token: str) -> None:
        self.send_typing_safe(sender_id, context_token)

    def _get_cached_outbox_response(self, request_id: str) -> dict[str, Any] | None:
        with self._completed_requests_lock:
            cached = self._completed_requests.get(request_id)
            if cached is None:
                return None
            self._completed_requests.move_to_end(request_id)
            return dict(cached)

    def _store_cached_outbox_response(self, request_id: str, resp: dict[str, Any]) -> None:
        if not request_id:
            return
        with self._completed_requests_lock:
            self._completed_requests[request_id] = dict(resp)
            self._completed_requests.move_to_end(request_id)
            while len(self._completed_requests) > MAX_COMPLETED_OUTBOX_REQUESTS:
                self._completed_requests.popitem(last=False)

    def handle_outbox_request(self, req: dict[str, Any]) -> dict[str, Any]:
        """Serve lock-free `status` and serialized/deduped `reply`/`send` RPCs."""
        op = str(req.get("op") or "").strip()
        if op == "status":
            creds_ok, webhook_ok, work_webhook_ok = self._status_flags
            last_ok_ep = self._last_poll_ok_epoch
            stale_sec = (
                round(max(0.0, time.time() - last_ok_ep), 3)
                if last_ok_ep is not None
                else None
            )
            return {
                "ok": True,
                "result": {
                    "inbound_backend": self.inbound_backend,
                    "secret_backend": self.secret_backend,
                    "credentials_ready": creds_ok,
                    "webhook_ready": webhook_ok,
                    "work_webhook_ready": work_webhook_ok,
                    "outbox_socket_ready": True,
                    "poll_stale_sec": stale_sec,
                    "last_error": self._last_error,
                },
            }

        if op in {
            "approve_propose",
            "approve_status",
            "approve_cancel",
            "approve_consume",
            "approve_receipt",
        }:
            return self._handle_approval_outbox_request(op, req)

        if op not in {"reply", "send"}:
            return {
                "ok": False,
                "error_kind": "protocol",
                "error": f"Unsupported outbox operation: {op!r}",
            }

        request_id = str(req.get("request_id") or "").strip()
        raw_deadline = req.get("deadline_epoch")
        deadline_epoch: float | None = None
        if raw_deadline is not None:
            try:
                deadline_epoch = float(raw_deadline)
            except (TypeError, ValueError):
                return {
                    "ok": False,
                    "error_kind": "protocol",
                    "error": "Outbox 'deadline_epoch' must be a number",
                }

        if request_id:
            cached = self._get_cached_outbox_response(request_id)
            if cached is not None:
                return cached

        text = str(req.get("text") or "")
        raw_files = req.get("files") or []
        if not isinstance(raw_files, list) or not all(isinstance(p, str) for p in raw_files):
            return {
                "ok": False,
                "error_kind": "protocol",
                "error": "Outbox 'files' field must be a list of path strings",
            }
        file_paths = [Path(p) for p in raw_files]
        if not text and not file_paths:
            return {
                "ok": False,
                "error_kind": "validation",
                "error": "Provide --text, --text-file, --text-stdin, or at least one --file.",
            }

        raw_from_bot = str(req.get("from_bot") or "").strip()
        raw_task_title = str(req.get("task_title") or "")
        clean_task_title = sanitize_task_title(raw_task_title)
        no_header = bool(req.get("no_header", False))
        normalized_bot_slug = ""
        if raw_from_bot:
            try:
                bot_profile = resolve_bot(
                    raw_from_bot,
                    config_path=self._effective_bots_config_path(),
                )
            except ValueError as exc:
                return {
                    "ok": False,
                    "error_kind": "validation",
                    "error": str(exc),
                }
            normalized_bot_slug = bot_profile.slug
            text = apply_auto_header(
                text,
                bot_profile,
                clean_task_title,
                no_header=no_header,
            )

        chat_id = str(req.get("chat_id") or "").strip()
        thread_key = str(req.get("thread_key") or "").strip()

        if deadline_epoch is not None and time.time() >= deadline_epoch:
            return {
                "ok": False,
                "error_kind": "timeout",
                "error": "Outbox request expired before send",
            }

        with self._creds_lock:
            owner_user_id = self.owner_user_id
            secrets = self._secrets
            outbox_client = (
                ILinkClient(
                    base_url=self.outbox_client.base_url,
                    cdn_base_url=self.outbox_client.cdn_base_url,
                    bot_token=self.outbox_client.bot_token,
                    transport=self.outbox_client.transport,
                )
                if type(self.outbox_client) is ILinkClient
                else self.outbox_client
            )

        with self._send_lock:
            if request_id:
                cached = self._get_cached_outbox_response(request_id)
                if cached is not None:
                    return cached

            if deadline_epoch is not None and time.time() >= deadline_epoch:
                return {
                    "ok": False,
                    "error_kind": "timeout",
                    "error": "Outbox request expired before send",
                }

            # Fresh atomic state read so pending records persisted before webhook dispatch are visible.
            state = self.state_store.load()
            msg_id = ""
            try:
                if op == "reply":
                    msg_id = str(req.get("msg_id") or "").strip()
                    if not msg_id:
                        raise LookupError("Missing msg_id for reply")
                    to_user_id, context_token = StateStore.resolve_reply_target(state, msg_id)
                else:
                    explicit_to = str(req.get("to") or "").strip()
                    if explicit_to and explicit_to != owner_user_id:
                        resp = {
                            "ok": False,
                            "error_kind": "routing",
                            "error": (
                                f"outbound recipient is locked to owner ({owner_user_id}); "
                                f"refusing --to '{explicit_to}'"
                            ),
                        }
                        self._store_cached_outbox_response(request_id, resp)
                        return resp
                    to_user_id, context_token = StateStore.resolve_send_target(
                        state,
                        sender_id=explicit_to or owner_user_id,
                        fallback_user_id=owner_user_id,
                    )
            except LookupError as exc:
                resp = {
                    "ok": False,
                    "error_kind": "routing",
                    "error": redact_text(str(exc), secrets),
                }
                self._store_cached_outbox_response(request_id, resp)
                return resp

            latest_ctx = StateStore.latest_context_token(state, owner_user_id)
            t0 = time.monotonic()
            try:
                summary = dispatch_outbound(
                    client=outbox_client,
                    to_user_id=to_user_id,
                    owner_user_id=owner_user_id,
                    context_token=context_token,
                    fallback_context_token=latest_ctx,
                    text=text,
                    files=file_paths,
                    allowed_upload_roots=self.allowed_upload_roots,
                    denied_upload_roots=self.denied_upload_roots,
                    max_upload_mb=self.max_upload_mb,
                )
            except PartialOutboundDeliveryError as partial_exc:
                outbox_send_ms = (time.monotonic() - t0) * 1000.0
                self.state_store.append_outbound(
                    in_reply_to_msg_id=msg_id if op == "reply" else "",
                    client_ids=partial_exc.client_ids,
                    server_message_ids=partial_exc.server_message_ids,
                    from_bot=normalized_bot_slug or raw_from_bot,
                    chat_id=chat_id,
                    task_title=clean_task_title,
                    text=partial_exc.delivered_text or text,
                    file_names=partial_exc.delivered_file_names,
                    thread_key=thread_key,
                )
                redacted = redact_text(str(partial_exc), secrets)
                self.logger.warning(
                    "Outbox %s partial failure: outbox_send_ms=%.1f sent_chunks=%d sent_files=%d err=%s",
                    op,
                    outbox_send_ms,
                    partial_exc.sent_text_chunks,
                    partial_exc.sent_files,
                    redacted,
                )
                resp = {
                    "ok": False,
                    "error_kind": "send",
                    "error": redacted,
                    "sent_text_chunks": partial_exc.sent_text_chunks,
                    "sent_files": partial_exc.sent_files,
                }
                self._store_cached_outbox_response(request_id, resp)
                return resp
            except Exception as exc:
                outbox_send_ms = (time.monotonic() - t0) * 1000.0
                redacted = redact_text(str(exc), secrets)
                self.logger.warning(
                    "Outbox %s failed: outbox_send_ms=%.1f err=%s",
                    op,
                    outbox_send_ms,
                    redacted,
                )
                resp = {
                    "ok": False,
                    "error_kind": "send",
                    "error": redacted,
                }
                self._store_cached_outbox_response(request_id, resp)
                return resp

            outbox_send_ms = (time.monotonic() - t0) * 1000.0
            self.state_store.append_outbound(
                in_reply_to_msg_id=msg_id if op == "reply" else "",
                client_ids=summary.get("client_ids") or [],
                server_message_ids=summary.get("server_message_ids") or [],
                from_bot=normalized_bot_slug or raw_from_bot,
                chat_id=chat_id,
                task_title=clean_task_title,
                text=text,
                file_names=[p.name for p in file_paths],
                thread_key=thread_key,
            )

            self.logger.info(
                "Outbox %s ok: outbox_send_ms=%.1f text_chunks=%d files=%d server_ids=%s send_resp_keys=%s",
                op,
                outbox_send_ms,
                summary["sent_text_chunks"],
                summary["sent_files"],
                summary.get("server_message_ids", []),
                summary.get("send_response_keys", []),
            )
            resp = {"ok": True, "result": summary}
            self._store_cached_outbox_response(request_id, resp)
            return resp

    def send_adapter_reply(
        self,
        *,
        msg_id: str,
        text: str,
        context_token: str = "",
        thread_key: str = "",
    ) -> dict[str, Any]:
        """Deliver an `auto_stdout` or `/reset` reply from `CommandAdapter` under `_send_lock`."""
        with self._creds_lock:
            owner_id = self.owner_user_id
            secrets = self._secrets
            outbox_client = (
                _clone_dedicated_client(self.outbox_client)
                if type(self.outbox_client) is ILinkClient
                else self.outbox_client
            )
        front_slug = self._default_front_bot_slug()
        chat_tag = f"thread:{thread_key}" if thread_key else ""
        with self._send_lock:
            state = self.state_store.load()
            eff_ctx = context_token.strip()
            if not eff_ctx and msg_id:
                try:
                    _, eff_ctx = StateStore.resolve_reply_target(state, msg_id)
                except LookupError:
                    eff_ctx = ""
            latest_ctx = StateStore.latest_context_token(state, owner_id)
            try:
                summary = dispatch_outbound(
                    client=outbox_client,
                    to_user_id=owner_id,
                    owner_user_id=owner_id,
                    context_token=eff_ctx or latest_ctx,
                    fallback_context_token=latest_ctx,
                    text=text,
                    files=(),
                    allowed_upload_roots=self.allowed_upload_roots,
                    denied_upload_roots=self.denied_upload_roots,
                    max_upload_mb=self.max_upload_mb,
                )
            except PartialOutboundDeliveryError as partial_exc:
                self.state_store.append_outbound(
                    in_reply_to_msg_id=msg_id,
                    client_ids=partial_exc.client_ids,
                    server_message_ids=partial_exc.server_message_ids,
                    from_bot=front_slug,
                    chat_id=chat_tag,
                    text=partial_exc.delivered_text or text,
                    thread_key=thread_key,
                )
                self.logger.warning(
                    "CommandAdapter reply partial failure: %s",
                    redact_text(str(partial_exc), secrets),
                )
                raise
            self.state_store.append_outbound(
                in_reply_to_msg_id=msg_id,
                client_ids=summary.get("client_ids") or [],
                server_message_ids=summary.get("server_message_ids") or [],
                from_bot=front_slug,
                chat_id=chat_tag,
                text=text,
                thread_key=thread_key,
            )
            return summary

    def _send_owner_receipt_sync(
        self,
        text: str,
        *,
        context_token: str = "",
        from_bot: str = "",
        chat_id: str = "",
        task_title: str = "",
    ) -> None:
        """Best-effort synchronous owner WeChat notice/receipt (serialized under `_send_lock`)."""
        if not (text or "").strip():
            return
        with self._creds_lock:
            owner_id = self.owner_user_id
            secrets = self._secrets
            outbox_client = (
                _clone_dedicated_client(self.outbox_client)
                if type(self.outbox_client) is ILinkClient
                else self.outbox_client
            )
        with self._send_lock:
            try:
                state = self.state_store.load()
                eff_ctx = context_token.strip() or StateStore.latest_context_token(state, owner_id)
                cid = generate_client_id()
                res = outbox_client.send_text(
                    to_user_id=owner_id,
                    text=text,
                    context_token=eff_ctx or None,
                    client_id=cid,
                )
                srv_ids = [
                    str(s).strip()
                    for s in (res.get("server_message_ids") or [])
                    if str(s).strip() and str(s).strip() != "0" and str(s).strip() != cid
                ]
                primary = str(res.get("server_message_id") or "").strip()
                if primary and primary != "0" and primary != cid and primary not in srv_ids:
                    srv_ids.insert(0, primary)
                self.state_store.append_outbound(
                    client_ids=[cid],
                    server_message_ids=srv_ids,
                    from_bot=from_bot or self._default_front_bot_slug(),
                    chat_id=chat_id,
                    task_title=task_title,
                    text=text,
                )
            except Exception as exc:
                self.logger.warning(
                    "Best-effort owner receipt failed: %s",
                    redact_text(str(exc), secrets),
                )

    def _handle_approval_outbox_request(self, op: str, req: dict[str, Any]) -> dict[str, Any]:
        """Handle `approve_propose`, `approve_status`, `approve_cancel`, `approve_consume`, and `approve_receipt`."""
        with self._creds_lock:
            owner_user_id = self.owner_user_id
            secrets = self._secrets
            outbox_client = (
                ILinkClient(
                    base_url=self.outbox_client.base_url,
                    cdn_base_url=self.outbox_client.cdn_base_url,
                    bot_token=self.outbox_client.bot_token,
                    transport=self.outbox_client.transport,
                )
                if type(self.outbox_client) is ILinkClient
                else self.outbox_client
            )

        if op == "approve_status":
            raw_aid = str(req.get("approval_id") or "")
            try:
                res = self.approval_manager.get_status(raw_aid)
                return {"ok": True, "result": res}
            except ApprovalError as exc:
                return {
                    "ok": False,
                    "error_kind": exc.error_kind,
                    "error": redact_text(str(exc), secrets),
                }

        if op == "approve_cancel":
            raw_aid = str(req.get("approval_id") or "")
            cancel_all = bool(req.get("cancel_all", False))
            try:
                res = self.approval_manager.cancel(raw_aid, cancel_all=cancel_all)
                return {"ok": True, "result": res}
            except ApprovalError as exc:
                return {
                    "ok": False,
                    "error_kind": exc.error_kind,
                    "error": redact_text(str(exc), secrets),
                }

        if op == "approve_consume":
            raw_aid = str(req.get("approval_id") or "")
            try:
                consumed = self.approval_manager.consume(raw_aid)
                return {"ok": True, "result": consumed}
            except ApprovalError as exc:
                return {
                    "ok": False,
                    "error_kind": exc.error_kind,
                    "error": redact_text(str(exc), secrets),
                }

        if op == "approve_receipt":
            raw_aid = str(req.get("approval_id") or "")
            exec_ok = bool(req.get("exec_ok", False))
            try:
                exit_code = int(req.get("exit_code") or 0)
            except (TypeError, ValueError):
                exit_code = 1
            summary = str(req.get("summary") or "")
            err_msg = str(req.get("error") or "")
            try:
                status_dict, receipt_text = self.approval_manager.record_receipt(
                    approval_id=raw_aid,
                    exec_ok=exec_ok,
                    exit_code=exit_code,
                    summary=summary,
                    error=err_msg,
                )
            except ApprovalError as exc:
                return {
                    "ok": False,
                    "error_kind": exc.error_kind,
                    "error": redact_text(str(exc), secrets),
                }

            self._send_owner_receipt_sync(
                receipt_text,
                from_bot=str(status_dict.get("from_bot") or self._default_front_bot_slug()),
                chat_id=str(status_dict.get("chat_id") or ""),
                task_title=f"回执{status_dict.get('approval_id', '')}",
            )
            return {"ok": True, "result": status_dict}

        request_id = str(req.get("request_id") or "").strip()
        if request_id:
            cached = self._get_cached_outbox_response(request_id)
            if cached is not None:
                return cached

        raw_from_bot = str(req.get("from_bot") or "").strip()
        try:
            bot_profile = resolve_bot(
                raw_from_bot,
                config_path=self._effective_bots_config_path(),
            )
        except ValueError as exc:
            return {
                "ok": False,
                "error_kind": "validation",
                "error": str(exc),
            }

        kind = str(req.get("kind") or "").strip()
        raw_spec = req.get("spec")
        if not isinstance(raw_spec, dict):
            return {
                "ok": False,
                "error_kind": "validation",
                "error": "approve_propose 'spec' must be an object",
            }
        chat_id = str(req.get("chat_id") or "").strip()
        thread_key = str(req.get("thread_key") or "").strip()
        task_title = str(req.get("task_title") or "")
        reply_to_msg_id = str(req.get("reply_to_msg_id") or "").strip()
        try:
            ttl_sec = float(
                req.get("ttl_sec") if req.get("ttl_sec") is not None else DEFAULT_PENDING_TTL_SEC
            )
        except (TypeError, ValueError):
            return {
                "ok": False,
                "error_kind": "validation",
                "error": "approve_propose 'ttl_sec' must be a number",
            }

        try:
            proposal = self.approval_manager.prepare_proposal(
                kind=kind,
                raw_spec=raw_spec,
                bot_profile=bot_profile,
                chat_id=chat_id,
                task_title=task_title,
                ttl_sec=ttl_sec,
            )
        except ApprovalError as exc:
            return {
                "ok": False,
                "error_kind": exc.error_kind,
                "error": redact_text(str(exc), secrets),
            }

        with self._send_lock:
            if request_id:
                cached = self._get_cached_outbox_response(request_id)
                if cached is not None:
                    return cached

            state = self.state_store.load()
            try:
                if reply_to_msg_id:
                    to_user_id, context_token = StateStore.resolve_reply_target(
                        state, reply_to_msg_id
                    )
                    if to_user_id != owner_user_id:
                        raise LookupError(
                            f"Reply target '{to_user_id}' does not match bound owner_user_id"
                        )
                else:
                    to_user_id, context_token = StateStore.resolve_send_target(
                        state,
                        sender_id=owner_user_id,
                        fallback_user_id=owner_user_id,
                    )
            except LookupError as exc:
                resp = {
                    "ok": False,
                    "error_kind": "routing",
                    "error": redact_text(str(exc), secrets),
                }
                self._store_cached_outbox_response(request_id, resp)
                return resp

            latest_ctx = StateStore.latest_context_token(state, owner_user_id)
            active_ctx = (context_token or "").strip() or None
            fallback_ctx = (latest_ctx or "").strip() or None
            fixed_cid = generate_client_id()

            try:
                try:
                    send_res = outbox_client.send_text(
                        to_user_id=owner_user_id,
                        text=proposal.card_text,
                        context_token=active_ctx,
                        client_id=fixed_cid,
                    )
                except SessionExpiredError:
                    raise
                except ILinkApiError:
                    if fallback_ctx and fallback_ctx != active_ctx:
                        send_res = outbox_client.send_text(
                            to_user_id=owner_user_id,
                            text=proposal.card_text,
                            context_token=fallback_ctx,
                            client_id=fixed_cid,
                        )
                    else:
                        raise
            except Exception as exc:
                redacted = redact_text(str(exc), secrets)
                resp = {
                    "ok": False,
                    "error_kind": "send",
                    "error": redacted,
                }
                self._store_cached_outbox_response(request_id, resp)
                return resp

            primary_sid = str(send_res.get("server_message_id") or "").strip()
            non_client_sids = [
                str(s).strip()
                for s in (send_res.get("server_message_ids") or [])
                if str(s).strip() and str(s).strip() != "0" and str(s).strip() != fixed_cid
            ]
            if not primary_sid or primary_sid == "0" or primary_sid == fixed_cid:
                primary_sid = non_client_sids[0] if non_client_sids else ""

            if not primary_sid:
                resp = {
                    "ok": False,
                    "error_kind": "send",
                    "error": (
                        "WeChat sendmessage returned no server_message_id; "
                        "refusing to register approval card (fail-closed)"
                    ),
                }
                self._store_cached_outbox_response(request_id, resp)
                return resp

            committed = self.approval_manager.commit_proposal(
                proposal,
                server_message_id=primary_sid,
            )
            self.state_store.append_outbound(
                in_reply_to_msg_id=reply_to_msg_id,
                client_ids=[fixed_cid],
                server_message_ids=[primary_sid],
                from_bot=committed.from_bot,
                chat_id=committed.chat_id,
                task_title=committed.task_title or f"审批{committed.approval_id}",
                text=committed.card_text,
            )

            resp = {
                "ok": True,
                "result": {
                    "approval_id": committed.approval_id,
                    "server_message_id": committed.server_message_id,
                    "expires_at": _epoch_to_local_iso(committed.expires_at),
                    "kind": committed.kind,
                    "fingerprint": committed.fingerprint,
                },
            }
            self._store_cached_outbox_response(request_id, resp)
            return resp

    def _best_effort_owner_notice(
        self,
        notice_text: str,
        *,
        context_token: str = "",
        state: BridgeState | None = None,
    ) -> threading.Thread:
        eff_ctx = context_token.strip()
        if not eff_ctx and state is not None:
            eff_ctx = StateStore.latest_context_token(state, self.owner_user_id)
        with self._creds_lock:
            owner_id = self.owner_user_id
            secrets = self._secrets
            notice_client = (
                _clone_dedicated_client(self.outbox_client)
                if type(self.outbox_client) is ILinkClient
                else self.outbox_client
            )

        def _send_notice() -> None:
            try:
                notice_client.send_text(
                    to_user_id=owner_id,
                    text=notice_text,
                    context_token=eff_ctx or None,
                )
            except Exception as exc:
                self.logger.warning(
                    "Best-effort owner notice failed: %s",
                    redact_text(str(exc), secrets),
                )

        worker = threading.Thread(
            target=_send_notice,
            name="wxclaw-owner-notice",
            daemon=True,
        )
        worker.start()
        worker.join(timeout=0.01)
        return worker

    def _extract_inbound_content(
        self,
        *,
        msg_id: str,
        item_list: list[dict[str, Any]],
        inbox_dir: Path,
    ) -> tuple[str, list[str], list[str]]:
        text_parts: list[str] = []
        media_paths: list[str] = []
        attachment_errors: list[str] = []

        for idx, item in enumerate(item_list, start=1):
            if not isinstance(item, dict):
                continue

            itype = item.get("type")
            try:
                if itype == MessageItemType.TEXT:
                    txt = str((item.get("text_item") or {}).get("text") or "")
                    if txt:
                        text_parts.append(txt)

                elif itype == MessageItemType.IMAGE:
                    img = item.get("image_item") or {}
                    media = img.get("media") or {}
                    if media.get("full_url") or media.get("encrypt_query_param"):
                        raw_bytes = self.client.download_media(
                            encrypt_query_param=str(media.get("encrypt_query_param") or ""),
                            full_url=str(media.get("full_url") or "") or None,
                            hex_key=str(img.get("aeskey") or "") or None,
                            media_aes_key_b64=str(media.get("aes_key") or "") or None,
                            allow_plaintext=True,
                        )
                        ext = detect_image_extension(raw_bytes)
                        saved = _write_inbox_attachment(inbox_dir, msg_id, f"image_{idx}{ext}", raw_bytes)
                        media_paths.append(str(saved))

                elif itype == MessageItemType.FILE:
                    fitem = item.get("file_item") or {}
                    media = fitem.get("media") or {}
                    if (media.get("full_url") or media.get("encrypt_query_param")) and media.get("aes_key"):
                        raw_bytes = self.client.download_media(
                            encrypt_query_param=str(media.get("encrypt_query_param") or ""),
                            full_url=str(media.get("full_url") or "") or None,
                            media_aes_key_b64=str(media.get("aes_key") or ""),
                        )
                        fname = str(fitem.get("file_name") or f"file_{idx}.bin")
                        saved = _write_inbox_attachment(inbox_dir, msg_id, fname, raw_bytes)
                        media_paths.append(str(saved))

                elif itype == MessageItemType.VOICE:
                    vitem = item.get("voice_item") or {}
                    transcript = str(vitem.get("text") or "").strip()
                    media = vitem.get("media") or {}
                    has_audio_media = bool(
                        (media.get("full_url") or media.get("encrypt_query_param"))
                        and media.get("aes_key")
                    )
                    want_audio = (not transcript) or (
                        os.environ.get("WXCLAW_DOWNLOAD_VOICE_AUDIO", "").strip() == "1"
                    )
                    if transcript:
                        text_parts.append(f"[语音转文字] {transcript}")
                    if want_audio and has_audio_media:
                        raw_bytes = self.client.download_media(
                            encrypt_query_param=str(media.get("encrypt_query_param") or ""),
                            full_url=str(media.get("full_url") or "") or None,
                            media_aes_key_b64=str(media.get("aes_key") or ""),
                        )
                        saved = _write_inbox_attachment(inbox_dir, msg_id, f"voice_{idx}.silk", raw_bytes)
                        media_paths.append(str(saved))
                    elif not transcript:
                        text_parts.append("[语音消息：微信未提供转写文本]")

                elif itype == MessageItemType.VIDEO:
                    vid = item.get("video_item") or {}
                    media = vid.get("media") or {}
                    if (media.get("full_url") or media.get("encrypt_query_param")) and media.get("aes_key"):
                        raw_bytes = self.client.download_media(
                            encrypt_query_param=str(media.get("encrypt_query_param") or ""),
                            full_url=str(media.get("full_url") or "") or None,
                            media_aes_key_b64=str(media.get("aes_key") or ""),
                        )
                        saved = _write_inbox_attachment(inbox_dir, msg_id, f"video_{idx}.mp4", raw_bytes)
                        media_paths.append(str(saved))
            except Exception as exc:
                err_note = f"item#{idx}(type={itype}): {redact_text(str(exc), self._secrets)}"
                attachment_errors.append(err_note)
                self.logger.warning(
                    "Attachment extraction failed for msg_id=%s %s",
                    msg_id,
                    err_note,
                )

        return "\n".join(text_parts).strip(), media_paths, attachment_errors

    def _post_orca_webhook(self, payload: dict[str, Any], *, target_url: str) -> None:
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        headers = {"Content-Type": "application/json; charset=utf-8"}
        last_err: Exception | None = None

        for attempt in range(1, WEBHOOK_MAX_RETRIES + 1):
            try:
                resp = self.webhook_transport.request(
                    "POST",
                    target_url,
                    headers=headers,
                    body=body,
                    timeout=15.0,
                )
                if 200 <= resp.status < 300:
                    return
                if _is_retryable_webhook_status(resp.status):
                    raise RuntimeError(f"Orca webhook transient error HTTP {resp.status}")
                raise ValueError(f"Orca webhook rejected payload with HTTP {resp.status}")
            except ValueError as exc:
                last_err = exc
                break
            except Exception as exc:
                last_err = exc
                if attempt < WEBHOOK_MAX_RETRIES:
                    backoff_idx = min(attempt - 1, len(WEBHOOK_BACKOFF_SCHEDULE_SEC) - 1)
                    self.sleep_fn(WEBHOOK_BACKOFF_SCHEDULE_SEC[backoff_idx])

        err_msg = redact_text(str(last_err or "unknown error"), self._secrets)
        raise RuntimeError(f"Orca webhook delivery failed: {err_msg}")

    def _recover_pending_messages(self, state: BridgeState) -> list[_PreparedMsg]:
        recovered: list[_PreparedMsg] = []
        for msg_id, rec in state.messages.items():
            if not isinstance(rec, dict) or rec.get("status") not in {"pending", "processing"}:
                continue
            clean_mid = str(rec.get("msg_id") or msg_id)
            if self.inbound_adapter.is_in_flight(clean_mid):
                continue
            sender_id = str(rec.get("sender_id") or "").strip()
            if sender_id != self.owner_user_id:
                continue
            ref_ids = [str(x) for x in (rec.get("ref_ids") or []) if str(x)]
            ref_text = str(rec.get("ref_text") or "")
            recovered.append(
                _PreparedMsg(
                    msg_id=clean_mid,
                    sender_id=sender_id,
                    context_token=str(rec.get("context_token") or ""),
                    timestamp=str(rec.get("timestamp") or now_local_iso()),
                    inbox_dir=str(rec.get("inbox_dir") or self.inbox_root),
                    text=str(rec.get("text") if "text" in rec else rec.get("text_preview") or ""),
                    media_paths=list(rec.get("media_paths") or []),
                    attachment_errors=list(rec.get("attachment_errors") or []),
                    ref_text=ref_text,
                    ref_ids=ref_ids,
                    has_ref_signal=bool(rec.get("has_ref_signal", False) or ref_ids or ref_text),
                )
            )
        return recovered

    def _ingest_response_msgs(
        self,
        msgs: Any,
        seen_ids: set[str],
    ) -> list[_PreparedMsg]:
        prepared_list: list[_PreparedMsg] = []
        if not isinstance(msgs, list):
            return prepared_list

        for msg in msgs:
            if not isinstance(msg, dict):
                continue
            try:
                if msg.get("delete_time_ms"):
                    continue
                mtype = msg.get("message_type")
                if mtype == MessageType.BOT:
                    continue
                if mtype not in (None, MessageType.NONE, MessageType.USER):
                    continue

                sender_id = str(msg.get("from_user_id") or "").strip()
                if not sender_id:
                    continue
                if sender_id != self.owner_user_id:
                    self.logger.warning(
                        "Ignoring inbound message from non-owner sender_id=%s",
                        sender_id,
                    )
                    continue

                msg_id = _derive_msg_id(msg)
                state_snap = self.state_store.load()
                if (
                    msg_id in seen_ids
                    or self.inbound_adapter.is_in_flight(msg_id)
                    or StateStore.is_processed(state_snap, msg_id)
                ):
                    self.logger.info("Skipping duplicate msg_id=%s", msg_id)
                    continue

                existing_pending = StateStore.get_pending_record(state_snap, msg_id)
                if existing_pending is not None:
                    # Reuse already-downloaded attachments without touching CDN again!
                    seen_ids.add(msg_id)
                    pend_ref_ids = [str(x) for x in (existing_pending.get("ref_ids") or []) if str(x)]
                    pend_ref_text = str(existing_pending.get("ref_text") or "")
                    prepared_list.append(
                        _PreparedMsg(
                            msg_id=msg_id,
                            sender_id=sender_id,
                            context_token=str(existing_pending.get("context_token") or ""),
                            timestamp=str(existing_pending.get("timestamp") or now_local_iso()),
                            inbox_dir=str(existing_pending.get("inbox_dir") or self.inbox_root),
                            text=str(
                                existing_pending.get("text")
                                if "text" in existing_pending
                                else existing_pending.get("text_preview") or ""
                            ),
                            media_paths=list(existing_pending.get("media_paths") or []),
                            attachment_errors=list(existing_pending.get("attachment_errors") or []),
                            ref_text=pend_ref_text,
                            ref_ids=pend_ref_ids,
                            has_ref_signal=bool(
                                existing_pending.get("has_ref_signal", False)
                                or pend_ref_ids
                                or pend_ref_text
                            ),
                        )
                    )
                    continue

                context_token = str(msg.get("context_token") or "").strip()
                ts_iso, date_str = _format_msg_timestamps(msg.get("create_time_ms"))
                inbox_dir = self.inbox_root / date_str

                self.send_typing_safe(sender_id, context_token)

                raw_items = msg.get("item_list")
                item_list = raw_items if isinstance(raw_items, list) else []

                # Evaluate raw owner message against in-memory approvals BEFORE state write & coalescing
                approval_outcome = self.approval_manager.evaluate_raw_inbound(
                    msg=msg,
                    item_list=item_list,
                    msg_id=msg_id,
                )
                if approval_outcome.owner_notice:
                    self._send_owner_receipt_sync(
                        approval_outcome.owner_notice,
                        context_token=context_token,
                    )

                qinfo = _inspect_inbound_quotes(msg, item_list)
                if qinfo.has_ref_signal or qinfo.unrecognized_items:
                    self.logger.info(
                        "Inbound quote/schema inspect msg_id=%s ref_msg_keys=%s nested_keys=%s "
                        "extra_ref_keys=%s ref_ids=%s has_ref_text=%s unrecognized_items=%s msg_keys=%s",
                        msg_id,
                        qinfo.ref_msg_keys,
                        qinfo.nested_keys,
                        qinfo.extra_ref_keys,
                        qinfo.ref_ids,
                        bool(qinfo.ref_text),
                        qinfo.unrecognized_items,
                        qinfo.msg_keys,
                    )

                body_text, media_paths, attachment_errors = self._extract_inbound_content(
                    msg_id=msg_id,
                    item_list=item_list,
                    inbox_dir=inbox_dir,
                )

                latest_snap = self.state_store.load()
                effective_ref_text = qinfo.ref_text
                if not effective_ref_text and qinfo.ref_ids:
                    matched_out = self.state_store.resolve_outbound_by_ref(latest_snap, qinfo.ref_ids, "")
                    if matched_out and matched_out.get("text_preview"):
                        effective_ref_text = str(matched_out["text_preview"]).strip()
                    else:
                        matched_in = StateStore.find_inbound_by_id(latest_snap, qinfo.ref_ids)
                        if matched_in and matched_in.get("text_preview"):
                            effective_ref_text = str(matched_in["text_preview"]).strip()

                if effective_ref_text:
                    quote_header = f"[引用: {effective_ref_text}]"
                    text = f"{quote_header}\n{body_text}".strip() if body_text else quote_header
                else:
                    text = body_text

                extra_ids = _extract_all_msg_ids(msg)

                if not text and not media_paths and not attachment_errors:
                    has_items = len(item_list) > 0
                    self.state_store.upsert_inbound(
                        msg_id=msg_id,
                        sender_id=sender_id,
                        context_token=context_token,
                        timestamp=ts_iso,
                        text="",
                        media_paths=[],
                        inbox_dir=str(inbox_dir),
                        status="unsupported" if has_items else "empty",
                        extra_msg_ids=extra_ids,
                        has_ref_signal=qinfo.has_ref_signal,
                    )
                    seen_ids.add(msg_id)
                    if has_items:
                        self.logger.info(
                            "Inbound msg_id=%s had unsupported/unforwardable items; notifying owner.",
                            msg_id,
                        )
                        self._best_effort_owner_notice(
                            self.unsupported_msg_notice,
                            context_token=context_token,
                            state=self.state_store.load(),
                        )
                    continue

                # Persist pending record + media_paths atomically via SQLite WAL BEFORE webhook call
                self.state_store.upsert_inbound(
                    msg_id=msg_id,
                    sender_id=sender_id,
                    context_token=context_token,
                    timestamp=ts_iso,
                    text=text,
                    media_paths=media_paths,
                    inbox_dir=str(inbox_dir),
                    attachment_errors=attachment_errors,
                    status="pending",
                    extra_msg_ids=extra_ids,
                    ref_text=effective_ref_text,
                    ref_ids=qinfo.ref_ids,
                    has_ref_signal=qinfo.has_ref_signal,
                )
                seen_ids.add(msg_id)

                prepared_list.append(
                    _PreparedMsg(
                        msg_id=msg_id,
                        sender_id=sender_id,
                        context_token=context_token,
                        timestamp=ts_iso,
                        inbox_dir=str(inbox_dir),
                        text=text,
                        media_paths=media_paths,
                        attachment_errors=attachment_errors,
                        ref_text=effective_ref_text,
                        ref_ids=qinfo.ref_ids,
                        has_ref_signal=qinfo.has_ref_signal,
                        approval_event=approval_outcome.approval_event,
                    )
                )
            except Exception as exc:
                self.logger.error(
                    "Isolated error preparing inbound message (skipping item to protect batch): %s",
                    redact_text(str(exc), self._secrets),
                )

        return prepared_list

    def _dispatch_coalesced_group(
        self,
        group: list[_PreparedMsg],
        *,
        coalesce_ms: float = 0.0,
        initial_window_sec: float = 0.0,
        final_window_sec: float = 0.0,
    ) -> bool:
        latest = group[-1]
        combined_text = "\n".join(m.text for m in group if m.text).strip()
        combined_media = [p for m in group for p in m.media_paths]
        combined_errors = [e for m in group for e in m.attachment_errors]
        merged_ids = [m.msg_id for m in group]
        latest_ctx = next((m.context_token for m in reversed(group) if m.context_token), "")
        combined_ref_text = next((m.ref_text for m in group if m.ref_text), "")
        combined_ref_ids: list[str] = []
        for m in group:
            for rid in m.ref_ids:
                if rid and rid not in combined_ref_ids:
                    combined_ref_ids.append(rid)

        snap = self.state_store.load()
        matched_outbound: dict[str, Any] | None = None
        matched_inbound: dict[str, Any] | None = None

        bots_cfg = self._effective_bots_config_path()
        if combined_ref_ids:
            exact_out = self.state_store.resolve_outbound_by_ref(snap, combined_ref_ids, "")
            if exact_out is not None:
                matched_outbound = _enrich_matched_outbound(
                    exact_out,
                    match_kind="id_exact",
                    bots_config_path=bots_cfg,
                )
            else:
                exact_in = StateStore.find_inbound_by_id(snap, combined_ref_ids)
                if exact_in is not None:
                    matched_inbound = {
                        "msg_id": str(exact_in.get("msg_id") or ""),
                        "timestamp": str(exact_in.get("timestamp") or ""),
                        "text_preview": str(exact_in.get("text_preview") or ""),
                    }
                    if "text" in exact_in:
                        matched_inbound["text"] = str(exact_in.get("text") or "")

        if matched_outbound is None and matched_inbound is None and combined_ref_text:
            fuzzy_out = StateStore.match_outbound_by_quote(snap, combined_ref_text)
            if fuzzy_out is not None:
                matched_outbound = _enrich_matched_outbound(
                    fuzzy_out,
                    match_kind="text_fuzzy",
                    bots_config_path=bots_cfg,
                )

        ref_unresolved = bool(
            any(m.has_ref_signal for m in group)
            and matched_outbound is None
            and matched_inbound is None
            and not combined_ref_text
        )
        recent_outbound = StateStore.recent_outbound_summaries(snap, limit=5)

        payload: dict[str, Any] = {
            "msg_id": latest.msg_id,
            "sender_id": latest.sender_id,
            "timestamp": latest.timestamp,
            "text": combined_text,
            "media_paths": combined_media,
            "inbox_dir": latest.inbox_dir,
            "ref_text": combined_ref_text,
            "matched_outbound": matched_outbound,
            "matched_inbound": matched_inbound,
            "ref_unresolved": ref_unresolved,
            "recent_outbound": recent_outbound,
            "attachment_errors": combined_errors,
        }
        if len(merged_ids) > 1:
            payload["merged_msg_ids"] = merged_ids
        if len(group) == 1 and latest.approval_event is not None:
            payload["approval_event"] = latest.approval_event

        route_name = self.inbound_backend if self.inbound_backend != "webhook" else "default"
        wh_t0 = time.monotonic()
        ok = self.inbound_adapter.dispatch(
            payload,
            msg_ids=merged_ids,
            context_token=latest_ctx,
        )
        webhook_post_ms = (time.monotonic() - wh_t0) * 1000.0
        if not ok:
            return False

        if len(group) > 1:
            intervals_str = ",".join(
                f"{max(0.0, (group[i].arrived_mono - group[i - 1].arrived_mono) * 1000.0):.1f}"
                for i in range(1, len(group))
            )
            self.logger.info(
                "Dispatched msg_id=%s route=%s merged=%d text_len=%d attachments=%d errors=%d "
                "coalesce_window_s=%.2f final_window_s=%.2f inter_msg_ms=[%s] "
                "coalesce_ms=%.1f webhook_post_ms=%.1f",
                latest.msg_id,
                route_name,
                len(group),
                len(combined_text),
                len(combined_media),
                len(combined_errors),
                initial_window_sec,
                final_window_sec,
                intervals_str,
                coalesce_ms,
                webhook_post_ms,
            )
        else:
            self.logger.info(
                "Dispatched msg_id=%s route=%s merged=%d text_len=%d attachments=%d errors=%d "
                "coalesce_window_s=%.2f coalesce_ms=%.1f webhook_post_ms=%.1f",
                latest.msg_id,
                route_name,
                len(group),
                len(combined_text),
                len(combined_media),
                len(combined_errors),
                initial_window_sec,
                coalesce_ms,
                webhook_post_ms,
            )
        return True

    def poll_once(
        self,
        *,
        poll_timeout: float = 35.0,
        coalesce_window_sec: float | None = None,
    ) -> tuple[int, float]:
        """Run one `getupdates` cycle (plus adaptive 0.4s/1.5s burst coalescing)."""
        window = self.coalesce_window_sec if coalesce_window_sec is None else max(0.0, float(coalesce_window_sec))
        initial_state = self.state_store.load()
        cur_buf = initial_state.get_updates_buf

        pending_group = self._recover_pending_messages(initial_state)
        seen_ids = {m.msg_id for m in pending_group}

        resp = self.client.get_updates(cur_buf, timeout=poll_timeout)

        suggested_ms = resp.get("longpolling_timeout_ms")
        next_timeout = (
            float(suggested_ms) / 1000.0
            if isinstance(suggested_ms, (int, float)) and suggested_ms > 0
            else poll_timeout
        )

        pending_group.extend(self._ingest_response_msgs(resp.get("msgs"), seen_ids))
        new_buf = str(resp.get("get_updates_buf") or "")
        if new_buf:
            cur_buf = new_buf
        poll_ok_iso = now_local_iso()
        self.state_store.update_poll_cursor(
            last_poll_ok_at=poll_ok_iso,
            get_updates_buf=new_buf,
        )
        self._last_poll_ok_epoch = parse_iso_epoch(poll_ok_iso) or time.time()
        self._last_error = ""

        initial_window = select_initial_coalesce_window(pending_group, window)
        active_window = initial_window
        coalesce_t0 = time.monotonic()

        # Adaptive burst quiet-window coalescing when one or more messages arrived
        if pending_group and active_window > 0.0:
            max_total_sec = max(window * 4.0, MAX_COALESCE_TOTAL_SEC)
            for _ in range(MAX_COALESCE_POLLS):
                elapsed = time.monotonic() - coalesce_t0
                remaining_budget = max_total_sec - elapsed
                if remaining_budget <= 0.0:
                    break
                poll_wait = active_window if remaining_budget >= active_window else remaining_budget
                try:
                    follow_resp = self.client.get_updates(cur_buf, timeout=poll_wait)
                except Exception as exc:
                    self.logger.warning(
                        "Ending coalesce window early after poll error: %s",
                        redact_text(str(exc), self._secrets),
                    )
                    break

                added = self._ingest_response_msgs(follow_resp.get("msgs"), seen_ids)
                follow_buf = str(follow_resp.get("get_updates_buf") or "")
                if follow_buf:
                    cur_buf = follow_buf
                follow_ok_iso = now_local_iso()
                self.state_store.update_poll_cursor(
                    last_poll_ok_at=follow_ok_iso,
                    get_updates_buf=follow_buf,
                )
                self._last_poll_ok_epoch = parse_iso_epoch(follow_ok_iso) or time.time()

                if not added:
                    break
                pending_group.extend(added)
                if any(m.approval_event is not None for m in added):
                    break
                # Extend to full coalesce window once a 2nd+ message arrives inside the burst.
                active_window = window

        coalesce_ms = (time.monotonic() - coalesce_t0) * 1000.0 if pending_group else 0.0

        dispatched = 0
        if pending_group:
            for sub_group in _partition_dispatch_groups(pending_group):
                if self._dispatch_coalesced_group(
                    sub_group,
                    coalesce_ms=coalesce_ms,
                    initial_window_sec=initial_window,
                    final_window_sec=active_window,
                ):
                    dispatched += 1

        return dispatched, next_timeout

    def run_forever(
        self,
        *,
        poll_timeout: float = 35.0,
        coalesce_window_sec: float | None = None,
        stop_event: threading.Event | None = None,
    ) -> int:
        """Start the 0600 outbox Unix socket listener and long-poll `getupdates` until stopped."""
        stopper = stop_event or threading.Event()
        eff_window = (
            self.coalesce_window_sec
            if coalesce_window_sec is None and self.coalesce_window_sec > 0
            else (DEFAULT_COALESCE_WINDOW_SEC if coalesce_window_sec is None else coalesce_window_sec)
        )
        outbox_path = self.state_store.outbox_socket_path

        try:
            with OutboxServer(
                socket_path=outbox_path,
                handler=self.handle_outbox_request,
                logger=self.logger,
            ):
                ilink_route = (
                    self.client.transport.route_label
                    if isinstance(self.client.transport, UrllibTransport)
                    else type(self.client.transport).__name__
                )
                webhook_route = (
                    self.webhook_transport.route_label
                    if isinstance(self.webhook_transport, UrllibTransport)
                    else type(self.webhook_transport).__name__
                )
                self.logger.info(
                    "wxclaw daemon started (backend=%s, poll_timeout=%.1fs, coalesce=%.2f/%.1fs, ilink=%s, webhook=%s, outbox=%s, inbox_root=%s)",
                    self.inbound_backend,
                    poll_timeout,
                    min(eff_window, DEFAULT_SHORT_COALESCE_WINDOW_SEC) if eff_window > 0 else 0.0,
                    eff_window,
                    ilink_route,
                    webhook_route,
                    outbox_path,
                    self.inbox_root,
                )
                current_timeout = poll_timeout
                consecutive_failures = 0
                failure_started_mono: float | None = None
                network_alert_sent = False

                def _record_poll_failure(attempt_start_m: float, err_msg: str) -> None:
                    nonlocal consecutive_failures, failure_started_mono, network_alert_sent
                    consecutive_failures += 1
                    self._last_error = err_msg
                    now_m = self._mono_fn()
                    if failure_started_mono is None:
                        failure_started_mono = attempt_start_m
                    if (
                        not network_alert_sent
                        and (now_m - failure_started_mono) > NETWORK_ALERT_THRESHOLD_SEC
                    ):
                        network_alert_sent = True
                        elapsed_s = int(now_m - failure_started_mono)
                        self.network_alert_notifier(
                            "wxclaw 网络连接持续异常",
                            f"微信 ClawBot 轮询已持续失败 {elapsed_s}s（连续 {consecutive_failures} 次）：{err_msg[:120]}",
                        )

                while not stopper.is_set():
                    attempt_start_mono = self._mono_fn()
                    try:
                        _, current_timeout = self.poll_once(
                            poll_timeout=current_timeout,
                            coalesce_window_sec=eff_window,
                        )
                        if network_alert_sent:
                            network_alert_sent = False
                            self.network_alert_notifier(
                                "wxclaw 网络已恢复",
                                "微信 ClawBot 长轮询连接已恢复正常。",
                            )
                        consecutive_failures = 0
                        failure_started_mono = None
                    except SessionExpiredError as exc:
                        consecutive_failures = 0
                        failure_started_mono = None
                        if self.reload_secrets_if_available():
                            self.logger.info(
                                "Reloaded refreshed credentials after errcode=-14; retrying immediately."
                            )
                            continue
                        redacted_exp = redact_text(str(exc), self._secrets)
                        self._last_error = redacted_exp
                        self.logger.critical(
                            "ALERT: %s — pausing polling for %ds to avoid token spam.",
                            redacted_exp,
                            int(self.session_expired_pause_sec),
                        )
                        self.session_expired_notifier()
                        stopper.wait(self.session_expired_pause_sec)
                        if not stopper.is_set():
                            self.reload_secrets_if_available()
                    except ILinkApiError as exc:
                        redacted_err = redact_text(str(exc), self._secrets)
                        _record_poll_failure(attempt_start_mono, redacted_err)
                        delay = min(30.0, float(2 ** min(consecutive_failures, 5)))
                        self.logger.error(
                            "iLink API error (failure #%d, backoff %.1fs): %s",
                            consecutive_failures,
                            delay,
                            redacted_err,
                        )
                        stopper.wait(delay)
                    except TransportNetworkError as exc:
                        redacted_err = redact_text(str(exc), self._secrets)
                        _record_poll_failure(attempt_start_mono, redacted_err)
                        delay = NETWORK_BACKOFF_SCHEDULE_SEC[
                            min(consecutive_failures - 1, len(NETWORK_BACKOFF_SCHEDULE_SEC) - 1)
                        ]
                        self.logger.error(
                            "Transient network error (failure #%d, backoff %.1fs): %s",
                            consecutive_failures,
                            delay,
                            redacted_err,
                        )
                        stopper.wait(delay)
                    except Exception as exc:
                        redacted_err = redact_text(str(exc), self._secrets)
                        _record_poll_failure(attempt_start_mono, redacted_err)
                        delay = min(30.0, float(2 ** min(consecutive_failures, 5)))
                        self.logger.error(
                            "Transient bridge error (failure #%d, backoff %.1fs): %s",
                            consecutive_failures,
                            delay,
                            redacted_err,
                        )
                        stopper.wait(delay)
        finally:
            self.inbound_adapter.close()

        self.logger.info("wxclaw daemon stopped cleanly.")
        return 0

    def run(
        self,
        *,
        poll_timeout: float = 35.0,
        once: bool = False,
        coalesce_window_sec: float | None = None,
        stop_event: threading.Event | None = None,
    ) -> int:
        if once:
            eff_window = 0.0 if coalesce_window_sec is None else coalesce_window_sec
            try:
                dispatched, _ = self.poll_once(
                    poll_timeout=poll_timeout,
                    coalesce_window_sec=eff_window,
                )
                self.inbound_adapter.wait_idle()
                self.logger.info("Poll cycle complete (--once): dispatched=%d", dispatched)
                return 0
            except SessionExpiredError as exc:
                if self.reload_secrets_if_available():
                    try:
                        dispatched, _ = self.poll_once(
                            poll_timeout=poll_timeout,
                            coalesce_window_sec=eff_window,
                        )
                        self.inbound_adapter.wait_idle()
                        self.logger.info(
                            "Poll cycle recovered with reloaded credentials (--once): dispatched=%d",
                            dispatched,
                        )
                        return 0
                    except SessionExpiredError as retry_exc:
                        exc = retry_exc
                redacted_exp = redact_text(str(exc), self._secrets)
                self._last_error = redacted_exp
                self.session_expired_notifier()
                self.logger.error("%s", redacted_exp)
                return 2
            except Exception as exc:
                redacted_err = redact_text(str(exc), self._secrets)
                self._last_error = redacted_err
                self.logger.error("Poll cycle failed: %s", redacted_err)
                return 1
            finally:
                self.inbound_adapter.close()

        try:
            return self.run_forever(
                poll_timeout=poll_timeout,
                coalesce_window_sec=coalesce_window_sec,
                stop_event=stop_event,
            )
        finally:
            self.inbound_adapter.close()


def dispatch_outbound(
    *,
    client: ILinkClient,
    to_user_id: str,
    owner_user_id: str,
    context_token: str | None = None,
    fallback_context_token: str | None = None,
    text: str = "",
    files: Iterable[Path] = (),
    max_chars: int = DEFAULT_CHUNK_MAX_CHARS,
    allowed_upload_roots: Sequence[Path] | None = None,
    denied_upload_roots: Sequence[Path] | None = None,
    max_upload_mb: float | None = None,
) -> dict[str, Any]:
    """Send auto-chunked text and/or guarded AES-128-ECB encrypted attachments to the owner."""
    owner = (owner_user_id or "").strip()
    if not owner:
        raise PermissionError("Outbound send refused: missing owner_user_id")
    recipient = (to_user_id or "").strip()
    if recipient != owner:
        raise PermissionError(
            f"Outbound recipient is locked to owner ({owner}); refusing third-party recipient '{recipient}'"
        )

    validated_files = [
        validate_outbound_file(
            Path(fpath),
            allowed_roots=allowed_upload_roots,
            denied_roots=denied_upload_roots,
            max_upload_mb=max_upload_mb,
        )
        for fpath in files
    ]

    chunks = chunk_text(text, max_chars=max_chars)
    if len(chunks) > MAX_OUTBOUND_TEXT_CHUNKS:
        raise ValueError(
            f"Outbound text splits into {len(chunks)} chunks (limit: {MAX_OUTBOUND_TEXT_CHUNKS}). "
            "Please send a concise summary and attach the full report via --file instead."
        )

    active_ctx = (context_token or "").strip() or None
    fallback_ctx = (fallback_context_token or "").strip() or None

    def _send_with_ctx_fallback(op: Callable[[str | None], dict[str, Any]]) -> dict[str, Any]:
        nonlocal active_ctx
        try:
            return op(active_ctx)
        except SessionExpiredError:
            raise
        except ILinkApiError:
            if fallback_ctx and fallback_ctx != active_ctx:
                active_ctx = fallback_ctx
                return op(active_ctx)
            raise

    sent_chunks = 0
    sent_files = 0
    client_ids: list[str] = []
    server_message_ids: list[str] = []
    seen_resp_keys: set[str] = set()
    delivered_chunks: list[str] = []
    delivered_file_names: list[str] = []

    def _collect_send_meta(res: dict[str, Any]) -> None:
        cid = str(res.get("client_id") or "").strip()
        if cid:
            client_ids.append(cid)
        for sid in res.get("server_message_ids") or ():
            s = str(sid).strip()
            if s and s != "0" and s not in server_message_ids:
                server_message_ids.append(s)
        legacy_sid = str(res.get("server_message_id") or "").strip()
        if legacy_sid and legacy_sid != "0" and legacy_sid not in server_message_ids:
            server_message_ids.append(legacy_sid)
        for k in res.get("response_keys") or ():
            if k:
                seen_resp_keys.add(str(k))

    try:
        for chunk in chunks:
            fixed_cid = generate_client_id()
            res = _send_with_ctx_fallback(
                lambda ctx, c=chunk, cid=fixed_cid: client.send_text(
                    to_user_id=recipient,
                    text=c,
                    context_token=ctx,
                    client_id=cid,
                )
            )
            _collect_send_meta(res)
            delivered_chunks.append(chunk)
            sent_chunks += 1

        for resolved in validated_files:
            media_item = client.upload_file_as_item(file_path=resolved, to_user_id=recipient)
            fixed_cid = generate_client_id()
            res = _send_with_ctx_fallback(
                lambda ctx, item=media_item, cid=fixed_cid: client.send_message_item(
                    to_user_id=recipient,
                    item=item,
                    context_token=ctx,
                    client_id=cid,
                )
            )
            _collect_send_meta(res)
            delivered_file_names.append(resolved.name)
            sent_files += 1
    except Exception as exc:
        if sent_chunks >= 1 or sent_files >= 1:
            raise PartialOutboundDeliveryError(
                f"Outbound failed after partial delivery "
                f"(sent_text_chunks={sent_chunks}, sent_files={sent_files}; "
                f"do not resend from chunk 1): {exc}",
                sent_text_chunks=sent_chunks,
                sent_files=sent_files,
                client_ids=client_ids,
                server_message_ids=server_message_ids,
                delivered_text="\n".join(delivered_chunks),
                delivered_file_names=delivered_file_names,
            ) from exc
        raise

    return {
        "to_user_id": recipient,
        "sent_text_chunks": sent_chunks,
        "sent_files": sent_files,
        "client_ids": client_ids,
        "server_message_ids": server_message_ids,
        "send_response_keys": sorted(seen_resp_keys),
    }
