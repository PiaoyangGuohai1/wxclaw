"""Local chmod-600 runtime state, single-instance flock, and dead-letter storage (`~/.local/share/wxclaw/`)."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import os
import re
import tempfile
import threading
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

DEFAULT_STATE_DIR = Path.home() / ".local" / "share" / "wxclaw"
DEFAULT_STATE_PATH = DEFAULT_STATE_DIR / "state.json"
DEFAULT_STATE_LOCK_PATH = DEFAULT_STATE_DIR / "state.lock"
DEFAULT_LOCK_PATH = DEFAULT_STATE_DIR / "daemon.lock"
DEFAULT_OUTBOX_SOCKET_PATH = DEFAULT_STATE_DIR / "outbox.sock"
DEFAULT_DEAD_LETTER_DIR = DEFAULT_STATE_DIR / "dead_letter"
DEFAULT_LOG_PATH = DEFAULT_STATE_DIR / "daemon.log"
DEFAULT_INBOX_ROOT = DEFAULT_STATE_DIR / "inbox"

MAX_PROCESSED_IDS = 2000
MAX_STORED_MESSAGES = 500
MAX_OUTBOUND_HISTORY = 100
OUTBOUND_PREVIEW_MAX_CHARS = 300

TERMINAL_MESSAGE_STATUSES = frozenset({"delivered", "dead_letter", "unsupported", "empty"})

_UNSAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._\-\u4e00-\u9fff]+")


class DaemonAlreadyRunningError(RuntimeError):
    """Raised when another `wxclaw daemon` process holds the exclusive flock."""


def now_local_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def sanitize_filename(raw_name: str | None, default: str = "attachment.bin") -> str:
    """Produce a safe single-component filename (blocks traversal and control chars)."""
    candidate = Path(raw_name or "").name.strip()
    candidate = _UNSAFE_FILENAME_RE.sub("_", candidate).strip("._")
    if not candidate:
        return default
    if len(candidate) > 120:
        stem = Path(candidate).stem[:96].rstrip("._") or "file"
        suffix = Path(candidate).suffix[:20]
        candidate = f"{stem}{suffix}"
    return candidate


@contextlib.contextmanager
def acquire_daemon_lock(lock_path: Path = DEFAULT_LOCK_PATH) -> Iterator[Path]:
    """Acquire non-blocking exclusive `flock` on `daemon.lock` (`0600`)."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(lock_path.parent, 0o700)
    except OSError:
        pass

    fd = os.open(str(lock_path), os.O_CREAT | os.O_RDWR, 0o600)
    try:
        os.fchmod(fd, 0o600)
    except OSError:
        pass

    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        os.close(fd)
        if exc.errno in {errno.EACCES, errno.EAGAIN, errno.EWOULDBLOCK}:
            raise DaemonAlreadyRunningError(
                f"Another wxclaw daemon instance is already running (lock held: {lock_path})"
            ) from exc
        raise

    try:
        os.ftruncate(fd, 0)
        os.lseek(fd, 0, os.SEEK_SET)
        os.write(fd, f"{os.getpid()}\n".encode("ascii"))
        yield lock_path
    finally:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        except OSError:
            pass
        os.close(fd)


def write_dead_letter(
    dead_letter_dir: Path,
    *,
    msg_id: str,
    payload: dict[str, Any],
    error: str,
) -> Path:
    """Atomically persist a failed webhook payload to `<dead_letter_dir>/<msg_id>.json` (`0600`)."""
    dead_letter_dir.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(dead_letter_dir, 0o700)
    except OSError:
        pass

    safe_id = sanitize_filename(msg_id, default="msg")
    dest = dead_letter_dir / f"{safe_id}.json"
    record = {
        "failed_at": now_local_iso(),
        "error": error,
        "payload": payload,
    }
    serialized = json.dumps(record, ensure_ascii=False, indent=2) + "\n"

    fd, tmp_name = tempfile.mkstemp(prefix=".dlq.", suffix=".tmp", dir=str(dead_letter_dir))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(serialized)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, dest)
        os.chmod(dest, 0o600)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return dest


def _normalize_quote_ws(text: str) -> str:
    return re.sub(r"\s+", " ", (text or "").strip())


def _extract_hhmm(iso_ts: str) -> str:
    cleaned = (iso_ts or "").strip()
    if len(cleaned) >= 16 and cleaned[10] in {"T", " "}:
        return cleaned[11:16]
    return cleaned[:16] or "--:--"


@dataclass
class BridgeState:
    version: int = 1
    get_updates_buf: str = ""
    latest_sender_id: str = ""
    last_poll_ok_at: str = ""
    updated_at: str = ""
    processed_ids: list[str] = field(default_factory=list)
    messages: dict[str, dict[str, Any]] = field(default_factory=dict)
    sender_contexts: dict[str, dict[str, Any]] = field(default_factory=dict)
    outbound_history: list[dict[str, Any]] = field(default_factory=list)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> BridgeState:
        processed = [str(x) for x in (raw.get("processed_ids") or []) if str(x)]
        messages_raw = raw.get("messages")
        messages = dict(messages_raw) if isinstance(messages_raw, dict) else {}
        contexts_raw = raw.get("sender_contexts")
        sender_contexts = dict(contexts_raw) if isinstance(contexts_raw, dict) else {}
        outbound_raw = raw.get("outbound_history")
        outbound_history = (
            [dict(x) for x in outbound_raw if isinstance(x, dict)][-MAX_OUTBOUND_HISTORY:]
            if isinstance(outbound_raw, list)
            else []
        )
        return cls(
            version=int(raw.get("version") or 1),
            get_updates_buf=str(raw.get("get_updates_buf") or ""),
            latest_sender_id=str(raw.get("latest_sender_id") or ""),
            last_poll_ok_at=str(raw.get("last_poll_ok_at") or ""),
            updated_at=str(raw.get("updated_at") or ""),
            processed_ids=processed[-MAX_PROCESSED_IDS:],
            messages=messages,
            sender_contexts=sender_contexts,
            outbound_history=outbound_history,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "get_updates_buf": self.get_updates_buf,
            "latest_sender_id": self.latest_sender_id,
            "last_poll_ok_at": self.last_poll_ok_at,
            "updated_at": self.updated_at,
            "processed_ids": self.processed_ids[-MAX_PROCESSED_IDS:],
            "messages": self.messages,
            "sender_contexts": self.sender_contexts,
            "outbound_history": self.outbound_history[-MAX_OUTBOUND_HISTORY:],
        }

    def match_outbound_by_quote(self, ref_text: str) -> dict[str, Any] | None:
        return StateStore.match_outbound_by_quote(self, ref_text)

    def match_outbound_by_ref(
        self,
        ref_ids: Sequence[str],
        ref_text: str = "",
    ) -> dict[str, Any] | None:
        return StateStore.match_outbound_by_ref(self, ref_ids, ref_text)

    def find_inbound_by_id(self, ref_ids: Sequence[str]) -> dict[str, Any] | None:
        return StateStore.find_inbound_by_id(self, ref_ids)

    def recent_outbound_summaries(self, limit: int = 5) -> list[str]:
        return StateStore.recent_outbound_summaries(self, limit=limit)


class StateStore:
    """Atomic, chmod-600 JSON state store for cursor, deduplication, and reply routing."""

    def __init__(self, state_path: Path = DEFAULT_STATE_PATH) -> None:
        self.state_path = state_path
        self._lock = threading.RLock()
        self._flock_depth = 0
        self._flock_fd: int | None = None

    @property
    def lock(self) -> threading.RLock:
        return self._lock

    @property
    def state_lock_path(self) -> Path:
        return self.state_path.parent / "state.lock"

    @contextlib.contextmanager
    def transaction(self) -> Iterator[BridgeState]:
        """Thread-safe and cross-process (`state.lock` flock) atomic load -> mutate -> save."""
        with self._lock:
            acquired_flock = False
            if self._flock_depth == 0:
                lock_file = self.state_lock_path
                lock_file.parent.mkdir(parents=True, exist_ok=True)
                try:
                    os.chmod(lock_file.parent, 0o700)
                except OSError:
                    pass
                fd = os.open(str(lock_file), os.O_CREAT | os.O_RDWR, 0o600)
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    pass
                try:
                    fcntl.flock(fd, fcntl.LOCK_EX)
                except Exception:
                    os.close(fd)
                    raise
                self._flock_fd = fd
                acquired_flock = True

            self._flock_depth += 1
            try:
                state = self.load()
                yield state
                self.save(state)
            finally:
                self._flock_depth -= 1
                if acquired_flock and self._flock_fd is not None:
                    fd_to_close = self._flock_fd
                    self._flock_fd = None
                    try:
                        fcntl.flock(fd_to_close, fcntl.LOCK_UN)
                    except OSError:
                        pass
                    os.close(fd_to_close)

    @property
    def dead_letter_dir(self) -> Path:
        return self.state_path.parent / "dead_letter"

    @property
    def lock_path(self) -> Path:
        return self.state_path.parent / "daemon.lock"

    @property
    def outbox_socket_path(self) -> Path:
        return self.state_path.parent / "outbox.sock"

    def count_dead_letters(self) -> int:
        dlq = self.dead_letter_dir
        if not dlq.is_dir():
            return 0
        return sum(1 for p in dlq.glob("*.json") if p.is_file())

    def load(self) -> BridgeState:
        with self._lock:
            if not self.state_path.is_file():
                return BridgeState()
            raw_text = self.state_path.read_text(encoding="utf-8")
            if not raw_text.strip():
                return BridgeState()
            data = json.loads(raw_text)
            if not isinstance(data, dict):
                return BridgeState()
            return BridgeState.from_dict(data)

    def save(self, state: BridgeState) -> None:
        with self._lock:
            parent = self.state_path.parent
            parent.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(parent, 0o700)
            except OSError:
                pass

            state.updated_at = now_local_iso()
            serialized = json.dumps(state.to_dict(), ensure_ascii=False, indent=2) + "\n"

            fd, tmp_name = tempfile.mkstemp(prefix=".state.", suffix=".tmp", dir=str(parent))
            tmp_path = Path(tmp_name)
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(serialized)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp_path, self.state_path)
                os.chmod(self.state_path, 0o600)
            except Exception:
                tmp_path.unlink(missing_ok=True)
                raise

    @staticmethod
    def is_processed(state: BridgeState, msg_id: str) -> bool:
        """Return True when `msg_id` has already reached a terminal state."""
        rec = state.messages.get(msg_id)
        if isinstance(rec, dict):
            # Pre-existing entries without a `status` key are already delivered.
            status = str(rec.get("status") or "delivered")
            return status in TERMINAL_MESSAGE_STATUSES
        return msg_id in set(state.processed_ids)

    @staticmethod
    def get_pending_record(state: BridgeState, msg_id: str) -> dict[str, Any] | None:
        rec = state.messages.get(msg_id)
        if isinstance(rec, dict) and rec.get("status") == "pending":
            return rec
        return None

    @staticmethod
    def record_inbound(
        state: BridgeState,
        *,
        msg_id: str,
        sender_id: str,
        context_token: str,
        timestamp: str,
        text: str,
        media_paths: list[str],
        inbox_dir: str = "",
        attachment_errors: list[str] | None = None,
        status: str = "delivered",
        dead_letter_path: str = "",
        extra_msg_ids: Sequence[str] | None = None,
        ref_text: str = "",
        ref_ids: Sequence[str] | None = None,
        has_ref_signal: bool = False,
    ) -> None:
        preview = text.strip().replace("\n", " ")
        if len(preview) > 200:
            preview = preview[:197] + "..."

        all_ids: list[str] = [msg_id]
        for eid in extra_msg_ids or ():
            cleaned_eid = str(eid).strip()
            if cleaned_eid and cleaned_eid != "0" and cleaned_eid not in all_ids:
                all_ids.append(cleaned_eid)

        entry: dict[str, Any] = {
            "msg_id": msg_id,
            "sender_id": sender_id,
            "context_token": context_token,
            "timestamp": timestamp,
            "text_preview": preview,
            "media_paths": list(media_paths),
            "status": status,
        }
        if len(all_ids) > 1:
            entry["msg_ids"] = all_ids
        if inbox_dir:
            entry["inbox_dir"] = inbox_dir
        if attachment_errors:
            entry["attachment_errors"] = list(attachment_errors)
        if dead_letter_path:
            entry["dead_letter_path"] = dead_letter_path
        if ref_text:
            entry["ref_text"] = ref_text
        if ref_ids:
            entry["ref_ids"] = [str(x).strip() for x in ref_ids if str(x).strip()]
        if has_ref_signal:
            entry["has_ref_signal"] = True
        if status == "pending":
            # Retain full text while pending so webhook retries never lose text.
            entry["text"] = text

        state.messages[msg_id] = entry
        if len(state.messages) > MAX_STORED_MESSAGES:
            excess = len(state.messages) - MAX_STORED_MESSAGES
            for old_key in list(state.messages.keys())[:excess]:
                state.messages.pop(old_key, None)

        if status in TERMINAL_MESSAGE_STATUSES and msg_id not in state.processed_ids:
            state.processed_ids.append(msg_id)
        if len(state.processed_ids) > MAX_PROCESSED_IDS:
            state.processed_ids = state.processed_ids[-MAX_PROCESSED_IDS:]

        if sender_id:
            prev_ctx = state.sender_contexts.get(sender_id) or {}
            effective_token = context_token or str(prev_ctx.get("context_token") or "")
            state.sender_contexts[sender_id] = {
                "sender_id": sender_id,
                "context_token": effective_token,
                "last_msg_id": msg_id,
                "updated_at": timestamp,
            }
            state.latest_sender_id = sender_id

    @staticmethod
    def update_delivery_status(
        state: BridgeState,
        msg_id: str,
        *,
        status: str,
        dead_letter_path: str = "",
    ) -> None:
        rec = state.messages.get(msg_id)
        if isinstance(rec, dict):
            rec["status"] = status
            if status != "pending":
                rec.pop("text", None)
            if dead_letter_path:
                rec["dead_letter_path"] = dead_letter_path
            elif status == "delivered":
                rec.pop("dead_letter_path", None)
        if status in TERMINAL_MESSAGE_STATUSES and msg_id not in state.processed_ids:
            state.processed_ids.append(msg_id)
            if len(state.processed_ids) > MAX_PROCESSED_IDS:
                state.processed_ids = state.processed_ids[-MAX_PROCESSED_IDS:]

    @staticmethod
    def latest_context_token(state: BridgeState, sender_id: str) -> str:
        ctx = state.sender_contexts.get(sender_id.strip()) or {}
        return str(ctx.get("context_token") or "").strip()

    @staticmethod
    def resolve_reply_target(state: BridgeState, msg_id: str) -> tuple[str, str]:
        rec = state.messages.get(msg_id)
        if not rec:
            raise LookupError(f"Message ID '{msg_id}' not found in local state")
        sender_id = str(rec.get("sender_id") or "").strip()
        if not sender_id:
            raise LookupError(f"Message ID '{msg_id}' has no sender_id recorded")
        context_token = str(rec.get("context_token") or "").strip()
        if not context_token:
            context_token = StateStore.latest_context_token(state, sender_id)
        return sender_id, context_token

    @staticmethod
    def resolve_send_target(
        state: BridgeState,
        *,
        sender_id: str | None = None,
        fallback_user_id: str = "",
    ) -> tuple[str, str]:
        target = (sender_id or "").strip() or state.latest_sender_id.strip()
        if target:
            return target, StateStore.latest_context_token(state, target)
        if fallback_user_id.strip():
            uid = fallback_user_id.strip()
            return uid, StateStore.latest_context_token(state, uid)
        raise LookupError(
            "No active WeChat sender in state yet; send a message from WeChat first or specify --to"
        )

    @staticmethod
    def record_outbound(
        state: BridgeState,
        *,
        in_reply_to_msg_id: str = "",
        client_ids: Sequence[str] = (),
        server_message_ids: Sequence[str] = (),
        from_bot: str = "",
        chat_id: str = "",
        task_title: str = "",
        text: str = "",
        file_names: Sequence[str] = (),
        sent_at: str = "",
    ) -> dict[str, Any]:
        """Append a bounded (cap 100) outbound ledger entry for quote-routing & anti-crosstalk."""
        raw_preview = _normalize_quote_ws(text)
        if not raw_preview and file_names:
            clean_names = [str(n).strip() for n in file_names if str(n).strip()]
            if clean_names:
                raw_preview = f"[附件: {', '.join(clean_names)}]"
        if len(raw_preview) > OUTBOUND_PREVIEW_MAX_CHARS:
            preview = raw_preview[: OUTBOUND_PREVIEW_MAX_CHARS - 3] + "..."
        else:
            preview = raw_preview

        clean_client_ids: list[str] = []
        for cid in client_ids:
            s = str(cid).strip()
            if s and s not in clean_client_ids:
                clean_client_ids.append(s)

        clean_server_ids: list[str] = []
        for sid in server_message_ids:
            s = str(sid).strip()
            if s and s != "0" and s not in clean_server_ids:
                clean_server_ids.append(s)

        record: dict[str, Any] = {
            "sent_at": sent_at or now_local_iso(),
            "in_reply_to_msg_id": str(in_reply_to_msg_id or "").strip(),
            "client_ids": clean_client_ids,
            "server_message_ids": clean_server_ids,
            "from_bot": str(from_bot or "").strip(),
            "chat_id": str(chat_id or "").strip(),
            "task_title": str(task_title or "").strip(),
            "text_preview": preview,
        }
        state.outbound_history.append(record)
        if len(state.outbound_history) > MAX_OUTBOUND_HISTORY:
            state.outbound_history = state.outbound_history[-MAX_OUTBOUND_HISTORY:]
        return dict(record)

    @staticmethod
    def match_outbound_by_quote(state: BridgeState, ref_text: str) -> dict[str, Any] | None:
        """Match normalized quoted text against `outbound_history` (requires >=12 compact chars, prefix, unique)."""
        norm_ref = _normalize_quote_ws(ref_text)
        if not norm_ref:
            return None
        compact_ref = re.sub(r"\s+", "", norm_ref)
        if len(compact_ref) < 12:
            return None

        stem = (
            compact_ref[:-3]
            if compact_ref.endswith("...")
            else (compact_ref[:-1] if compact_ref.endswith("…") else compact_ref)
        )
        if len(stem) < 9:
            return None

        matches: list[dict[str, Any]] = []
        for entry in reversed(state.outbound_history):
            norm_prev = _normalize_quote_ws(str(entry.get("text_preview") or ""))
            if not norm_prev:
                continue
            compact_prev = re.sub(r"\s+", "", norm_prev)
            if len(compact_prev) < 12:
                continue

            prev_stem = (
                compact_prev[:-3]
                if compact_prev.endswith("...")
                else (compact_prev[:-1] if compact_prev.endswith("…") else compact_prev)
            )
            if len(prev_stem) < 9:
                continue

            if compact_prev.startswith(stem) or compact_ref.startswith(prev_stem):
                matches.append(entry)
                if len(matches) > 1:
                    return None

        if len(matches) == 1:
            return dict(matches[0])
        return None

    @staticmethod
    def match_outbound_by_ref(
        state: BridgeState,
        ref_ids: Sequence[str],
        ref_text: str = "",
    ) -> dict[str, Any] | None:
        """Resolve quoted outbound message by exact server/client ID first, then text fallback."""
        clean_ids = {
            str(x).strip()
            for x in (ref_ids or ())
            if str(x).strip() and str(x).strip() != "0"
        }
        if clean_ids:
            for entry in reversed(state.outbound_history):
                srv_ids = {
                    str(x).strip()
                    for x in (entry.get("server_message_ids") or [])
                    if str(x).strip()
                }
                cli_ids = {
                    str(x).strip()
                    for x in (entry.get("client_ids") or [])
                    if str(x).strip()
                }
                if clean_ids & (srv_ids | cli_ids):
                    return dict(entry)

        if ref_text and ref_text.strip():
            return StateStore.match_outbound_by_quote(state, ref_text)
        return None

    @staticmethod
    def find_inbound_by_id(
        state: BridgeState,
        ref_ids: Sequence[str],
    ) -> dict[str, Any] | None:
        """Look up an earlier inbound message by `msg_id` or auxiliary `msg_ids`."""
        clean_list = [
            str(x).strip()
            for x in (ref_ids or ())
            if str(x).strip() and str(x).strip() != "0"
        ]
        if not clean_list:
            return None

        for rid in clean_list:
            direct = state.messages.get(rid)
            if isinstance(direct, dict):
                return dict(direct)

        clean_set = set(clean_list)
        for rec in reversed(list(state.messages.values())):
            if not isinstance(rec, dict):
                continue
            rec_ids = {str(x).strip() for x in (rec.get("msg_ids") or []) if str(x).strip()}
            if clean_set & rec_ids:
                return dict(rec)
        return None

    @staticmethod
    def recent_outbound_summaries(state: BridgeState, limit: int = 5) -> list[str]:
        """Return up to `limit` metadata-only tags (`[HH:MM|from_bot|chat:<id>|task_title]`, zero body text)."""
        if limit <= 0 or not state.outbound_history:
            return []
        selected = list(reversed(state.outbound_history[-limit:]))
        summaries: list[str] = []
        for entry in selected:
            hhmm = _extract_hhmm(str(entry.get("sent_at") or ""))
            bot_name = re.sub(r"[\r\n|\[\]]+", " ", str(entry.get("from_bot") or "")).strip() or "wxclaw"
            chat_id = re.sub(r"[\r\n|\[\]]+", " ", str(entry.get("chat_id") or "")).strip()
            task_title = re.sub(r"[\r\n|\[\]]+", " ", str(entry.get("task_title") or "")).strip()

            tags = [hhmm, bot_name]
            if chat_id:
                tags.append(chat_id if chat_id.startswith("chat:") else f"chat:{chat_id}")
            if task_title:
                tags.append(task_title)

            summaries.append("[" + "|".join(tags) + "]")
        return summaries

    @staticmethod
    def list_inbox(state: BridgeState, limit: int = 20) -> list[dict[str, Any]]:
        """Return recent inbound message summaries (newest first, omitting context_token)."""
        items = list(state.messages.values())
        items.reverse()
        out: list[dict[str, Any]] = []
        for rec in items[: max(0, limit)]:
            out.append(
                {
                    "msg_id": rec.get("msg_id", ""),
                    "sender_id": rec.get("sender_id", ""),
                    "timestamp": rec.get("timestamp", ""),
                    "status": rec.get("status", "delivered"),
                    "text_preview": rec.get("text_preview", ""),
                    "media_paths": list(rec.get("media_paths") or []),
                }
            )
        return out
