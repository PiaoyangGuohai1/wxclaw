"""SQLite WAL runtime state store with indexed tables and automatic lossless `state.json` migration."""

from __future__ import annotations

import contextlib
import errno
import fcntl
import json
import os
import re
import sqlite3
import tempfile
import threading
import time
from collections.abc import Iterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

DEFAULT_STATE_DIR = Path.home() / ".local" / "share" / "wxclaw"
DEFAULT_STATE_PATH = DEFAULT_STATE_DIR / "state.db"
DEFAULT_LEGACY_STATE_JSON_PATH = DEFAULT_STATE_DIR / "state.json"
DEFAULT_STATE_LOCK_PATH = DEFAULT_STATE_DIR / "state.lock"
DEFAULT_LOCK_PATH = DEFAULT_STATE_DIR / "daemon.lock"
DEFAULT_OUTBOX_SOCKET_PATH = DEFAULT_STATE_DIR / "outbox.sock"
DEFAULT_DEAD_LETTER_DIR = DEFAULT_STATE_DIR / "dead_letter"
DEFAULT_LOG_PATH = DEFAULT_STATE_DIR / "daemon.log"
DEFAULT_INBOX_ROOT = DEFAULT_STATE_DIR / "inbox"

MAX_PROCESSED_IDS = 2000
MAX_STORED_MESSAGES = 500
# Hot-path memory window: `load()` hydrates only the newest N rows (see MAX_OUTBOUND_RETENTION
# for the separate durable on-disk cap — the two MUST stay distinct).
MAX_OUTBOUND_HISTORY = 100
# Durable on-disk ledger: keep up to 50,000 rows AND a 90-day window so quoted replies
# older than the 100-row hot window still resolve by ID. Pruned by seq lower-bound, never wiped.
MAX_OUTBOUND_RETENTION = 50000
OUTBOUND_RETENTION_DAYS = 90
OUTBOUND_PREVIEW_MAX_CHARS = 300
MAX_OUTBOUND_TEXT_CHARS = 16000
SQLITE_BUSY_TIMEOUT_MS = 5000

TERMINAL_MESSAGE_STATUSES = frozenset(
    {"delivered", "queued", "dead_letter", "unsupported", "empty"}
)
FULL_TEXT_RETENTION_STATUSES = frozenset({"pending", "processing", "queued"})

_SQLITE_MAGIC = b"SQLite format 3\x00"
_UNSAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._\-\u4e00-\u9fff]+")

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS processed_ids (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    msg_id TEXT NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS messages (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    msg_id TEXT NOT NULL UNIQUE,
    sender_id TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL DEFAULT 'delivered',
    timestamp TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_messages_status ON messages(status);
CREATE INDEX IF NOT EXISTS idx_messages_sender ON messages(sender_id);
CREATE INDEX IF NOT EXISTS idx_messages_timestamp ON messages(timestamp);

CREATE TABLE IF NOT EXISTS message_alt_ids (
    alt_id TEXT PRIMARY KEY,
    msg_id TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_message_alt_ids_msg ON message_alt_ids(msg_id);

CREATE TABLE IF NOT EXISTS sender_contexts (
    sender_id TEXT PRIMARY KEY,
    context_token TEXT NOT NULL DEFAULT '',
    last_msg_id TEXT NOT NULL DEFAULT '',
    updated_at TEXT NOT NULL DEFAULT '',
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sender_contexts_updated ON sender_contexts(updated_at);

CREATE TABLE IF NOT EXISTS outbound_history (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    sent_at TEXT NOT NULL DEFAULT '',
    in_reply_to_msg_id TEXT NOT NULL DEFAULT '',
    from_bot TEXT NOT NULL DEFAULT '',
    chat_id TEXT NOT NULL DEFAULT '',
    task_title TEXT NOT NULL DEFAULT '',
    text_preview TEXT NOT NULL DEFAULT '',
    client_ids_json TEXT NOT NULL DEFAULT '[]',
    server_message_ids_json TEXT NOT NULL DEFAULT '[]',
    payload_json TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_outbound_sent_at ON outbound_history(sent_at);
CREATE INDEX IF NOT EXISTS idx_outbound_from_bot ON outbound_history(from_bot);
CREATE INDEX IF NOT EXISTS idx_outbound_reply_to ON outbound_history(in_reply_to_msg_id);
CREATE INDEX IF NOT EXISTS idx_outbound_chat_id ON outbound_history(chat_id);

CREATE TABLE IF NOT EXISTS outbound_ref_ids (
    ref_id TEXT PRIMARY KEY,
    outbound_seq INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_outbound_ref_seq ON outbound_ref_ids(outbound_seq);

CREATE TABLE IF NOT EXISTS agent_sessions (
    thread_key TEXT PRIMARY KEY,
    backend TEXT NOT NULL,
    preset TEXT NOT NULL DEFAULT '',
    session_id TEXT NOT NULL DEFAULT '',
    cwd TEXT NOT NULL DEFAULT '',
    last_msg_id TEXT NOT NULL DEFAULT '',
    turn_count INTEGER NOT NULL DEFAULT 0,
    updated_at TEXT NOT NULL,
    meta_json TEXT NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS idx_agent_sessions_updated ON agent_sessions(updated_at DESC);
"""


class DaemonAlreadyRunningError(RuntimeError):
    """Raised when another `wxclaw daemon` process holds the exclusive flock."""


def now_local_iso() -> str:
    return datetime.now().astimezone().isoformat(timespec="seconds")


def _epoch_to_local_iso(epoch: float) -> str:
    local_tz = datetime.now().astimezone().tzinfo
    return datetime.fromtimestamp(float(epoch), tz=local_tz).isoformat(timespec="seconds")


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


def _is_sqlite_file(path: Path) -> bool:
    try:
        with path.open("rb") as fh:
            head = fh.read(16)
        return head == _SQLITE_MAGIC
    except OSError:
        return False


def _enforce_db_permissions(db_path: Path) -> None:
    parent = db_path.parent
    parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(parent, 0o700)
    except OSError:
        pass
    for p in (db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm")):
        if p.exists():
            try:
                os.chmod(p, 0o600)
            except OSError:
                pass


def _write_backup_0600(src: Path, bak_dest: Path) -> None:
    raw = src.read_bytes()
    fd, tmp_name = tempfile.mkstemp(prefix=".bak.", suffix=".tmp", dir=str(bak_dest.parent))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(raw)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, bak_dest)
        os.chmod(bak_dest, 0o600)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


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
    """SQLite WAL (`0600`) state store with indexed tables and one-time `state.json` migration."""

    def __init__(self, state_path: Path = DEFAULT_STATE_PATH) -> None:
        self.state_path = Path(state_path).expanduser()
        self._lock = threading.RLock()
        self._flock_depth = 0
        self._flock_fd: int | None = None

    @property
    def lock(self) -> threading.RLock:
        return self._lock

    @property
    def state_lock_path(self) -> Path:
        return self.state_path.parent / "state.lock"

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

    @contextlib.contextmanager
    def _file_lock(self) -> Iterator[None]:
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
                yield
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

    def _open_sqlite_conn(self) -> sqlite3.Connection:
        parent = self.state_path.parent
        parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass
        if not self.state_path.exists():
            fd = os.open(str(self.state_path), os.O_CREAT | os.O_RDWR, 0o600)
            try:
                os.fchmod(fd, 0o600)
            except OSError:
                pass
            os.close(fd)

        conn = sqlite3.connect(
            str(self.state_path),
            timeout=SQLITE_BUSY_TIMEOUT_MS / 1000.0,
            isolation_level=None,
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute(f"PRAGMA busy_timeout={SQLITE_BUSY_TIMEOUT_MS};")
        conn.executescript(_SCHEMA_SQL)
        _enforce_db_permissions(self.state_path)
        return conn

    def _legacy_json_candidate(self) -> Path | None:
        """Return legacy JSON path requiring one-time migration, or None."""
        if self.state_path.is_file():
            if _is_sqlite_file(self.state_path):
                return None
            # `self.state_path` itself is an unmigrated JSON file (or empty text file)
            if self.state_path.stat().st_size == 0:
                self.state_path.unlink(missing_ok=True)
                return None
            return self.state_path

        if self.state_path.name != "state.json":
            sibling = self.state_path.parent / "state.json"
            if sibling.is_file() and not _is_sqlite_file(sibling):
                return sibling
        return None

    def _maybe_migrate_legacy_json(self) -> bool:
        """Perform automatic lossless one-time migration from `state.json` -> SQLite WAL + `state.json.bak`."""
        cand = self._legacy_json_candidate()
        if cand is None:
            return False

        with self._file_lock():
            cand = self._legacy_json_candidate()
            if cand is None:
                return False

            raw_text = cand.read_text(encoding="utf-8")
            parsed_state = BridgeState()
            if raw_text.strip():
                data = json.loads(raw_text)
                if isinstance(data, dict):
                    parsed_state = BridgeState.from_dict(data)

            bak_path = cand.with_name(f"{cand.name}.bak")
            _write_backup_0600(cand, bak_path)
            cand.unlink(missing_ok=True)

            conn = self._open_sqlite_conn()
            try:
                self._write_full_state_conn(
                    conn,
                    parsed_state,
                    preserve_updated_at=bool(parsed_state.updated_at),
                )
            finally:
                conn.close()
            _enforce_db_permissions(self.state_path)
            return True

    def inspect_pragmas(self) -> dict[str, Any]:
        """Return active SQLite WAL / synchronous / busy_timeout / table diagnostics."""
        self._maybe_migrate_legacy_json()
        conn = self._open_sqlite_conn()
        try:
            jmode = str(conn.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
            sync = int(conn.execute("PRAGMA synchronous;").fetchone()[0])
            btimeout = int(conn.execute("PRAGMA busy_timeout;").fetchone()[0])
            tables = [
                str(r[0])
                for r in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name"
                ).fetchall()
            ]
            return {
                "journal_mode": jmode,
                "synchronous": sync,
                "busy_timeout": btimeout,
                "tables": tables,
            }
        finally:
            conn.close()

    @staticmethod
    def _read_full_state_conn(conn: sqlite3.Connection) -> BridgeState:
        meta_rows = conn.execute("SELECT key, value FROM meta").fetchall()
        meta = {str(r["key"]): str(r["value"]) for r in meta_rows}

        proc_rows = conn.execute(
            "SELECT msg_id FROM processed_ids ORDER BY seq ASC"
        ).fetchall()
        processed_ids = [str(r["msg_id"]) for r in proc_rows][-MAX_PROCESSED_IDS:]

        msg_rows = conn.execute(
            "SELECT msg_id, payload_json FROM messages ORDER BY seq ASC"
        ).fetchall()
        messages: dict[str, dict[str, Any]] = {}
        for r in msg_rows:
            try:
                parsed = json.loads(str(r["payload_json"]))
                if isinstance(parsed, dict):
                    messages[str(r["msg_id"])] = parsed
            except json.JSONDecodeError:
                pass

        ctx_rows = conn.execute("SELECT sender_id, payload_json FROM sender_contexts").fetchall()
        sender_contexts: dict[str, dict[str, Any]] = {}
        for r in ctx_rows:
            try:
                parsed = json.loads(str(r["payload_json"]))
                if isinstance(parsed, dict):
                    sender_contexts[str(r["sender_id"])] = parsed
            except json.JSONDecodeError:
                pass

        out_rows = conn.execute(
            "SELECT payload_json FROM outbound_history ORDER BY seq DESC LIMIT ?",
            (MAX_OUTBOUND_HISTORY,),
        ).fetchall()
        outbound_history: list[dict[str, Any]] = []
        for r in reversed(out_rows):
            try:
                parsed = json.loads(str(r["payload_json"]))
                if isinstance(parsed, dict):
                    outbound_history.append(parsed)
            except json.JSONDecodeError:
                pass

        version_val = 1
        try:
            version_val = int(meta.get("version") or 1)
        except ValueError:
            version_val = 1

        return BridgeState(
            version=version_val,
            get_updates_buf=meta.get("get_updates_buf", ""),
            latest_sender_id=meta.get("latest_sender_id", ""),
            last_poll_ok_at=meta.get("last_poll_ok_at", ""),
            updated_at=meta.get("updated_at", ""),
            processed_ids=processed_ids,
            messages=messages,
            sender_contexts=sender_contexts,
            outbound_history=outbound_history[-MAX_OUTBOUND_HISTORY:],
        )

    @staticmethod
    def _merge_outbound_history_conn(
        conn: sqlite3.Connection,
        outbound_history: Sequence[dict[str, Any]],
    ) -> None:
        """Append in-memory outbound rows that are not already on disk (deduped by ref_id).

        The hot-path `load()` only hydrates the newest 100 rows, so a later full `save()`
        must not treat the in-memory list as the complete ledger. Rows whose server/client
        IDs already exist in `outbound_ref_ids` are skipped; genuinely new rows are inserted
        in order, preserving the durable 90-day table.
        """
        for entry in outbound_history:
            if not isinstance(entry, dict):
                continue
            cids = [str(x).strip() for x in (entry.get("client_ids") or []) if str(x).strip()]
            sids = [
                str(x).strip()
                for x in (entry.get("server_message_ids") or [])
                if str(x).strip() and str(x).strip() != "0"
            ]
            ref_ids = [*sids, *cids]
            if ref_ids:
                placeholders = ",".join("?" for _ in ref_ids)
                existing = conn.execute(
                    f"SELECT 1 FROM outbound_ref_ids WHERE ref_id IN ({placeholders}) LIMIT 1",
                    tuple(ref_ids),
                ).fetchone()
                if existing is not None:
                    continue
            else:
                existing_no_id = conn.execute(
                    """
                    SELECT 1 FROM outbound_history
                    WHERE sent_at = ? AND from_bot = ? AND chat_id = ? AND text_preview = ?
                    LIMIT 1
                    """,
                    (
                        str(entry.get("sent_at") or ""),
                        str(entry.get("from_bot") or ""),
                        str(entry.get("chat_id") or ""),
                        str(entry.get("text_preview") or ""),
                    ),
                ).fetchone()
                if existing_no_id is not None:
                    continue
            cur = conn.execute(
                """
                INSERT INTO outbound_history(
                    sent_at, in_reply_to_msg_id, from_bot, chat_id, task_title, text_preview,
                    client_ids_json, server_message_ids_json, payload_json
                ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    str(entry.get("sent_at") or ""),
                    str(entry.get("in_reply_to_msg_id") or ""),
                    str(entry.get("from_bot") or ""),
                    str(entry.get("chat_id") or ""),
                    str(entry.get("task_title") or ""),
                    str(entry.get("text_preview") or ""),
                    json.dumps(cids, ensure_ascii=False),
                    json.dumps(sids, ensure_ascii=False),
                    json.dumps(entry, ensure_ascii=False),
                ),
            )
            seq_id = int(cur.lastrowid or 0)
            for ref_id in ref_ids:
                conn.execute(
                    "INSERT OR REPLACE INTO outbound_ref_ids(ref_id, outbound_seq) VALUES(?, ?)",
                    (ref_id, seq_id),
                )

    @staticmethod
    def _prune_outbound_history_conn(
        conn: sqlite3.Connection,
        *,
        now_epoch: float | None = None,
    ) -> None:
        """Incrementally prune the durable ledger by a `seq < lower_bound` delete.

        Retention keeps whichever is more restrictive of the 50,000-row count cap and the
        90-day time window, then deletes `outbound_ref_ids` and `outbound_history` below the
        retained lower-bound seq. This replaces the old full-table `NOT IN` scans.
        """
        row = conn.execute("SELECT MAX(seq) AS mx, COUNT(*) AS cnt FROM outbound_history").fetchone()
        if row is None or row["mx"] is None:
            return
        count = int(row["cnt"] or 0)

        count_bound_seq = 0
        if count > MAX_OUTBOUND_RETENTION:
            cutoff_row = conn.execute(
                "SELECT seq FROM outbound_history ORDER BY seq DESC LIMIT 1 OFFSET ?",
                (MAX_OUTBOUND_RETENTION - 1,),
            ).fetchone()
            if cutoff_row is not None:
                count_bound_seq = int(cutoff_row["seq"])

        ref_now = time.time() if now_epoch is None else float(now_epoch)
        cutoff_iso = _epoch_to_local_iso(ref_now - OUTBOUND_RETENTION_DAYS * 86400.0)
        time_row = conn.execute(
            "SELECT MIN(seq) AS min_seq FROM outbound_history WHERE sent_at = '' OR sent_at >= ?",
            (cutoff_iso,),
        ).fetchone()
        if time_row and time_row["min_seq"] is not None:
            time_bound_seq = int(time_row["min_seq"])
        else:
            time_bound_seq = int(row["mx"]) + 1

        lower_bound = max(count_bound_seq, time_bound_seq)
        if lower_bound <= 0:
            return
        conn.execute("DELETE FROM outbound_ref_ids WHERE outbound_seq < ?", (lower_bound,))
        conn.execute("DELETE FROM outbound_history WHERE seq < ?", (lower_bound,))

    @staticmethod
    def _write_full_state_conn(
        conn: sqlite3.Connection,
        state: BridgeState,
        *,
        preserve_updated_at: bool = False,
    ) -> None:
        if not preserve_updated_at or not state.updated_at:
            state.updated_at = now_local_iso()

        conn.execute("BEGIN IMMEDIATE;")
        try:
            meta_pairs = [
                ("version", str(int(state.version or 1))),
                ("get_updates_buf", str(state.get_updates_buf or "")),
                ("latest_sender_id", str(state.latest_sender_id or "")),
                ("last_poll_ok_at", str(state.last_poll_ok_at or "")),
                ("updated_at", str(state.updated_at or "")),
            ]
            conn.executemany(
                "INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                meta_pairs,
            )

            conn.execute("DELETE FROM processed_ids;")
            bounded_proc: list[str] = []
            seen_proc: set[str] = set()
            for pid in state.processed_ids[-MAX_PROCESSED_IDS:]:
                s = str(pid).strip()
                if s and s not in seen_proc:
                    seen_proc.add(s)
                    bounded_proc.append(s)
            conn.executemany(
                "INSERT INTO processed_ids(msg_id) VALUES(?)",
                [(p,) for p in bounded_proc],
            )

            conn.execute("DELETE FROM messages;")
            conn.execute("DELETE FROM message_alt_ids;")
            msg_items = list(state.messages.items())[-MAX_STORED_MESSAGES:]
            for mid, rec in msg_items:
                if not isinstance(rec, dict):
                    continue
                clean_mid = str(mid)
                sender_id = str(rec.get("sender_id") or "")
                status = str(rec.get("status") or "delivered")
                ts = str(rec.get("timestamp") or "")
                p_json = json.dumps(rec, ensure_ascii=False)
                conn.execute(
                    "INSERT INTO messages(msg_id, sender_id, status, timestamp, payload_json) VALUES(?, ?, ?, ?, ?)",
                    (clean_mid, sender_id, status, ts, p_json),
                )
                for aid in rec.get("msg_ids") or ():
                    caid = str(aid).strip()
                    if caid and caid != "0":
                        conn.execute(
                            "INSERT OR REPLACE INTO message_alt_ids(alt_id, msg_id) VALUES(?, ?)",
                            (caid, clean_mid),
                        )

            conn.execute("DELETE FROM sender_contexts;")
            for sid, ctx in state.sender_contexts.items():
                if not isinstance(ctx, dict):
                    continue
                clean_sid = str(sid)
                conn.execute(
                    "INSERT INTO sender_contexts(sender_id, context_token, last_msg_id, updated_at, payload_json) VALUES(?, ?, ?, ?, ?)",
                    (
                        clean_sid,
                        str(ctx.get("context_token") or ""),
                        str(ctx.get("last_msg_id") or ""),
                        str(ctx.get("updated_at") or ""),
                        json.dumps(ctx, ensure_ascii=False),
                    ),
                )

            # NEVER wipe outbound_history / outbound_ref_ids here: a full save() must preserve
            # the 90-day durable ledger. Merge only genuinely new in-memory rows (deduped by
            # ref_id against what is already on disk), then prune by seq lower-bound.
            StateStore._merge_outbound_history_conn(conn, state.outbound_history)
            StateStore._prune_outbound_history_conn(conn)
            conn.execute("COMMIT;")
        except Exception:
            conn.execute("ROLLBACK;")
            raise

    @contextlib.contextmanager
    def transaction(self) -> Iterator[BridgeState]:
        """Thread-safe and cross-process (`state.lock` + SQLite WAL) atomic load -> mutate -> save."""
        with self._file_lock():
            state = self.load()
            yield state
            self.save(state)

    def load(self) -> BridgeState:
        with self._lock:
            self._maybe_migrate_legacy_json()
            if not self.state_path.is_file():
                return BridgeState()
            if self.state_path.stat().st_size == 0:
                return BridgeState()
            conn = self._open_sqlite_conn()
            try:
                return self._read_full_state_conn(conn)
            finally:
                conn.close()

    def save(self, state: BridgeState) -> None:
        with self._file_lock():
            self._maybe_migrate_legacy_json()
            conn = self._open_sqlite_conn()
            try:
                self._write_full_state_conn(conn, state)
            finally:
                conn.close()
            _enforce_db_permissions(self.state_path)

    # ------------------------------------------------------------------
    # Incremental single-row SQLite WAL mutations (no full-DB rewrite!)
    # ------------------------------------------------------------------

    def update_poll_cursor(self, *, last_poll_ok_at: str, get_updates_buf: str = "") -> None:
        """Single-statement WAL update of `last_poll_ok_at` and optional `get_updates_buf`."""
        with self._file_lock():
            self._maybe_migrate_legacy_json()
            conn = self._open_sqlite_conn()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    ts = now_local_iso()
                    rows = [("last_poll_ok_at", last_poll_ok_at), ("updated_at", ts)]
                    if get_updates_buf:
                        rows.append(("get_updates_buf", get_updates_buf))
                    conn.executemany(
                        "INSERT INTO meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        rows,
                    )
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()
            _enforce_db_permissions(self.state_path)

    def upsert_inbound(
        self,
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
    ) -> dict[str, Any]:
        """Incremental single-row WAL insert/update for an inbound message + sender context."""
        entry = self._build_inbound_entry(
            msg_id=msg_id,
            sender_id=sender_id,
            context_token=context_token,
            timestamp=timestamp,
            text=text,
            media_paths=media_paths,
            inbox_dir=inbox_dir,
            attachment_errors=attachment_errors,
            status=status,
            dead_letter_path=dead_letter_path,
            extra_msg_ids=extra_msg_ids,
            ref_text=ref_text,
            ref_ids=ref_ids,
            has_ref_signal=has_ref_signal,
        )
        with self._file_lock():
            self._maybe_migrate_legacy_json()
            conn = self._open_sqlite_conn()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    conn.execute("DELETE FROM messages WHERE msg_id = ?", (msg_id,))
                    conn.execute("DELETE FROM message_alt_ids WHERE msg_id = ?", (msg_id,))
                    conn.execute(
                        "INSERT INTO messages(msg_id, sender_id, status, timestamp, payload_json) VALUES(?, ?, ?, ?, ?)",
                        (msg_id, sender_id, status, timestamp, json.dumps(entry, ensure_ascii=False)),
                    )
                    for aid in entry.get("msg_ids") or [msg_id]:
                        caid = str(aid).strip()
                        if caid and caid != "0":
                            conn.execute(
                                "INSERT OR REPLACE INTO message_alt_ids(alt_id, msg_id) VALUES(?, ?)",
                                (caid, msg_id),
                            )

                    # Enforce rolling MAX_STORED_MESSAGES cap
                    conn.execute(
                        """
                        DELETE FROM message_alt_ids WHERE msg_id IN (
                            SELECT msg_id FROM messages
                            WHERE seq NOT IN (SELECT seq FROM messages ORDER BY seq DESC LIMIT ?)
                        )
                        """,
                        (MAX_STORED_MESSAGES,),
                    )
                    conn.execute(
                        """
                        DELETE FROM messages
                        WHERE seq NOT IN (SELECT seq FROM messages ORDER BY seq DESC LIMIT ?)
                        """,
                        (MAX_STORED_MESSAGES,),
                    )

                    if status in TERMINAL_MESSAGE_STATUSES:
                        conn.execute(
                            "INSERT OR IGNORE INTO processed_ids(msg_id) VALUES(?)",
                            (msg_id,),
                        )
                        conn.execute(
                            """
                            DELETE FROM processed_ids
                            WHERE seq NOT IN (SELECT seq FROM processed_ids ORDER BY seq DESC LIMIT ?)
                            """,
                            (MAX_PROCESSED_IDS,),
                        )

                    if sender_id:
                        prev_row = conn.execute(
                            "SELECT context_token FROM sender_contexts WHERE sender_id = ?",
                            (sender_id,),
                        ).fetchone()
                        prev_tok = str(prev_row["context_token"]) if prev_row else ""
                        eff_tok = context_token or prev_tok
                        ctx_obj = {
                            "sender_id": sender_id,
                            "context_token": eff_tok,
                            "last_msg_id": msg_id,
                            "updated_at": timestamp,
                        }
                        conn.execute(
                            """
                            INSERT INTO sender_contexts(sender_id, context_token, last_msg_id, updated_at, payload_json)
                            VALUES(?, ?, ?, ?, ?)
                            ON CONFLICT(sender_id) DO UPDATE SET
                                context_token=excluded.context_token,
                                last_msg_id=excluded.last_msg_id,
                                updated_at=excluded.updated_at,
                                payload_json=excluded.payload_json
                            """,
                            (sender_id, eff_tok, msg_id, timestamp, json.dumps(ctx_obj, ensure_ascii=False)),
                        )
                        conn.execute(
                            "INSERT INTO meta(key, value) VALUES('latest_sender_id', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                            (sender_id,),
                        )

                    conn.execute(
                        "INSERT INTO meta(key, value) VALUES('updated_at', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (now_local_iso(),),
                    )
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()
            _enforce_db_permissions(self.state_path)
        return entry

    def set_delivery_status(
        self,
        msg_ids: Sequence[str],
        *,
        status: str,
        dead_letter_path: str = "",
        text: str | None = None,
        inbox_dir: str = "",
    ) -> None:
        """Incremental WAL status update for one or more inbound message IDs."""
        clean_ids = [str(m).strip() for m in msg_ids if str(m).strip()]
        if not clean_ids:
            return
        with self._file_lock():
            self._maybe_migrate_legacy_json()
            conn = self._open_sqlite_conn()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    for mid in clean_ids:
                        row = conn.execute(
                            "SELECT payload_json FROM messages WHERE msg_id = ?",
                            (mid,),
                        ).fetchone()
                        if row:
                            rec = json.loads(str(row["payload_json"]))
                            if isinstance(rec, dict):
                                rec["status"] = status
                                if text is not None:
                                    rec["text"] = text
                                if inbox_dir:
                                    rec["inbox_dir"] = inbox_dir
                                if dead_letter_path:
                                    rec["dead_letter_path"] = dead_letter_path
                                elif status in {"delivered", "queued"}:
                                    rec.pop("dead_letter_path", None)
                                conn.execute(
                                    "UPDATE messages SET status = ?, payload_json = ? WHERE msg_id = ?",
                                    (status, json.dumps(rec, ensure_ascii=False), mid),
                                )
                        if status in TERMINAL_MESSAGE_STATUSES:
                            conn.execute(
                                "INSERT OR IGNORE INTO processed_ids(msg_id) VALUES(?)",
                                (mid,),
                            )
                    if status in TERMINAL_MESSAGE_STATUSES:
                        conn.execute(
                            """
                            DELETE FROM processed_ids
                            WHERE seq NOT IN (SELECT seq FROM processed_ids ORDER BY seq DESC LIMIT ?)
                            """,
                            (MAX_PROCESSED_IDS,),
                        )
                    conn.execute(
                        "INSERT INTO meta(key, value) VALUES('updated_at', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (now_local_iso(),),
                    )
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()
            _enforce_db_permissions(self.state_path)

    def append_outbound(
        self,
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
        thread_key: str = "",
    ) -> dict[str, Any]:
        """Incremental single-row WAL append into durable 90-day `outbound_history` + `outbound_ref_ids`."""
        record = self._build_outbound_entry(
            in_reply_to_msg_id=in_reply_to_msg_id,
            client_ids=client_ids,
            server_message_ids=server_message_ids,
            from_bot=from_bot,
            chat_id=chat_id,
            task_title=task_title,
            text=text,
            file_names=file_names,
            sent_at=sent_at,
            thread_key=thread_key,
        )
        cids = list(record["client_ids"])
        sids = list(record["server_message_ids"])
        reply_mid = str(record["in_reply_to_msg_id"] or "").strip()
        with self._file_lock():
            self._maybe_migrate_legacy_json()
            conn = self._open_sqlite_conn()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    cur = conn.execute(
                        """
                        INSERT INTO outbound_history(
                            sent_at, in_reply_to_msg_id, from_bot, chat_id, task_title, text_preview,
                            client_ids_json, server_message_ids_json, payload_json
                        ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            record["sent_at"],
                            record["in_reply_to_msg_id"],
                            record["from_bot"],
                            record["chat_id"],
                            record["task_title"],
                            record["text_preview"],
                            json.dumps(cids, ensure_ascii=False),
                            json.dumps(sids, ensure_ascii=False),
                            json.dumps(record, ensure_ascii=False),
                        ),
                    )
                    seq_id = int(cur.lastrowid or 0)
                    for ref_id in (*sids, *cids):
                        conn.execute(
                            "INSERT OR REPLACE INTO outbound_ref_ids(ref_id, outbound_seq) VALUES(?, ?)",
                            (ref_id, seq_id),
                        )

                    if reply_mid:
                        target_mid = reply_mid
                        msg_row = conn.execute(
                            "SELECT msg_id, status, payload_json FROM messages WHERE msg_id = ?",
                            (reply_mid,),
                        ).fetchone()
                        if msg_row is None:
                            alt_row = conn.execute(
                                "SELECT msg_id FROM message_alt_ids WHERE alt_id = ?",
                                (reply_mid,),
                            ).fetchone()
                            if alt_row is not None:
                                target_mid = str(alt_row["msg_id"])
                                msg_row = conn.execute(
                                    "SELECT msg_id, status, payload_json FROM messages WHERE msg_id = ?",
                                    (target_mid,),
                                ).fetchone()
                        if msg_row is not None:
                            try:
                                mrec = json.loads(str(msg_row["payload_json"]))
                            except json.JSONDecodeError:
                                mrec = None
                            if isinstance(mrec, dict):
                                mrec["replied"] = True
                                mrec["replied_at"] = record["sent_at"]
                                new_status = str(msg_row["status"] or "delivered")
                                if new_status == "queued":
                                    new_status = "delivered"
                                    mrec["status"] = "delivered"
                                conn.execute(
                                    "UPDATE messages SET status = ?, payload_json = ? WHERE msg_id = ?",
                                    (new_status, json.dumps(mrec, ensure_ascii=False), target_mid),
                                )
                                if new_status in TERMINAL_MESSAGE_STATUSES:
                                    conn.execute(
                                        "INSERT OR IGNORE INTO processed_ids(msg_id) VALUES(?)",
                                        (target_mid,),
                                    )

                    self._prune_outbound_history_conn(conn)
                    conn.execute(
                        "INSERT INTO meta(key, value) VALUES('updated_at', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                        (now_local_iso(),),
                    )
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()
            _enforce_db_permissions(self.state_path)
        return record

    def replied_msg_ids(self, msg_ids: Sequence[str]) -> set[str]:
        """Return subset of `msg_ids` that already have an outbound reply recorded in `state.db`."""
        clean_ids = [str(m).strip() for m in msg_ids if str(m).strip()]
        if not clean_ids:
            return set()
        found: set[str] = set()
        with self._lock:
            self._maybe_migrate_legacy_json()
            if not self.state_path.is_file() or self.state_path.stat().st_size == 0:
                return set()
            conn = self._open_sqlite_conn()
            try:
                placeholders = ",".join("?" for _ in clean_ids)
                out_rows = conn.execute(
                    f"SELECT DISTINCT in_reply_to_msg_id FROM outbound_history WHERE in_reply_to_msg_id IN ({placeholders})",
                    tuple(clean_ids),
                ).fetchall()
                for r in out_rows:
                    val = str(r["in_reply_to_msg_id"]).strip()
                    if val:
                        found.add(val)

                msg_rows = conn.execute(
                    f"SELECT msg_id, payload_json FROM messages WHERE msg_id IN ({placeholders})",
                    tuple(clean_ids),
                ).fetchall()
                for r in msg_rows:
                    try:
                        parsed = json.loads(str(r["payload_json"]))
                    except json.JSONDecodeError:
                        continue
                    if isinstance(parsed, dict) and parsed.get("replied") is True:
                        found.add(str(r["msg_id"]))
            finally:
                conn.close()
        return found

    def has_reply_for_msg(self, msg_id: str, extra_msg_ids: Sequence[str] = ()) -> bool:
        """Return True if `msg_id` (or any merged `extra_msg_ids`) has already been replied to."""
        candidates = [str(x).strip() for x in (msg_id, *extra_msg_ids) if str(x).strip()]
        return bool(self.replied_msg_ids(candidates))

    def resolve_outbound_by_ref(
        self,
        state: BridgeState,
        ref_ids: Sequence[str],
        ref_text: str = "",
    ) -> dict[str, Any] | None:
        """Resolve a quoted outbound reply, falling back to the indexed DB on a hot-window miss.

        First tries the in-memory 100-row window (fast path). If the quoted ID is older than
        that window, query the indexed `outbound_ref_ids` + `outbound_history` tables directly
        for millisecond-accurate routing across the full 90-day ledger. Text-only fuzzy quotes
        stay in-memory (DB rows carry no additional fuzzy signal beyond the hot window).
        """
        in_mem = StateStore.match_outbound_by_ref(state, ref_ids, ref_text)
        if in_mem is not None:
            return in_mem

        clean_ids = [
            str(x).strip()
            for x in (ref_ids or ())
            if str(x).strip() and str(x).strip() != "0"
        ]
        if not clean_ids:
            return None

        with self._lock:
            self._maybe_migrate_legacy_json()
            if not self.state_path.is_file() or self.state_path.stat().st_size == 0:
                return None
            conn = self._open_sqlite_conn()
            try:
                placeholders = ",".join("?" for _ in clean_ids)
                row = conn.execute(
                    f"""
                    SELECT h.payload_json AS payload_json
                    FROM outbound_ref_ids r
                    JOIN outbound_history h ON h.seq = r.outbound_seq
                    WHERE r.ref_id IN ({placeholders})
                    ORDER BY h.seq DESC
                    LIMIT 1
                    """,
                    tuple(clean_ids),
                ).fetchone()
            finally:
                conn.close()
        if row is None or not row["payload_json"]:
            return None
        try:
            parsed = json.loads(str(row["payload_json"]))
        except json.JSONDecodeError:
            return None
        return parsed if isinstance(parsed, dict) else None

    @staticmethod
    def _normalize_chat_id(raw: str | None) -> str:
        s = (raw or "").strip()
        for pfx in ("orca_session_id:", "chat:"):
            if s.lower().startswith(pfx):
                s = s[len(pfx) :].strip()
        return s

    @staticmethod
    def _inbound_to_history_item(irec: Mapping[str, Any], *, default_chat_id: str = "") -> dict[str, Any]:
        return {
            "direction": "inbound",
            "timestamp": str(irec.get("timestamp") or ""),
            "msg_id": str(irec.get("msg_id") or ""),
            "in_reply_to_msg_id": "",
            "from_bot": "",
            "chat_id": str(irec.get("chat_id") or default_chat_id or ""),
            "task_title": "",
            "text": str(irec.get("text") if "text" in irec else irec.get("text_preview") or ""),
            "media_paths": list(irec.get("media_paths") or []),
        }

    @staticmethod
    def _outbound_to_history_item(orec: Mapping[str, Any]) -> dict[str, Any]:
        sids = [str(x) for x in (orec.get("server_message_ids") or []) if str(x)]
        cids = [str(x) for x in (orec.get("client_ids") or []) if str(x)]
        out_id = sids[0] if sids else (cids[0] if cids else "")
        return {
            "direction": "outbound",
            "timestamp": str(orec.get("sent_at") or ""),
            "msg_id": out_id,
            "in_reply_to_msg_id": str(orec.get("in_reply_to_msg_id") or ""),
            "from_bot": str(orec.get("from_bot") or ""),
            "chat_id": str(orec.get("chat_id") or ""),
            "task_title": str(orec.get("task_title") or ""),
            "text": str(orec.get("text") if "text" in orec else orec.get("text_preview") or ""),
            "media_paths": [],
        }

    def query_chat_history(
        self,
        chat_id: str | None = None,
        limit: int = 20,
    ) -> list[dict[str, Any]]:
        """Read-only chronological query combining inbound `messages` + `outbound_history`."""
        cap = max(0, int(limit))
        if cap == 0:
            return []
        raw_chat = (chat_id or "").strip()
        want_chat = self._normalize_chat_id(raw_chat)

        with self._lock:
            self._maybe_migrate_legacy_json()
            if not self.state_path.is_file() or self.state_path.stat().st_size == 0:
                return []
            conn = self._open_sqlite_conn()
            try:
                ranked: list[tuple[str, int, int, dict[str, Any]]] = []
                if want_chat:
                    chat_variants = tuple(
                        dict.fromkeys(
                            [raw_chat, want_chat, f"chat:{want_chat}", f"orca_session_id:{want_chat}"]
                        )
                    )
                    ph = ",".join("?" for _ in chat_variants)
                    out_rows = conn.execute(
                        f"""
                        SELECT seq, in_reply_to_msg_id, payload_json
                        FROM outbound_history
                        WHERE chat_id IN ({ph})
                        ORDER BY seq DESC
                        """,
                        chat_variants,
                    ).fetchall()

                    reply_targets: set[str] = set()
                    out_seqs_for_chat: set[int] = set()
                    for idx, r in enumerate(out_rows):
                        oseq = int(r["seq"])
                        out_seqs_for_chat.add(oseq)
                        rt = str(r["in_reply_to_msg_id"] or "").strip()
                        if rt:
                            reply_targets.add(rt)
                        if idx < cap:
                            try:
                                orec = json.loads(str(r["payload_json"]))
                            except json.JSONDecodeError:
                                continue
                            if isinstance(orec, dict):
                                item_o = self._outbound_to_history_item(orec)
                                ranked.append((item_o["timestamp"], 1, oseq, item_o))

                    if reply_targets:
                        r_ph = ",".join("?" for _ in reply_targets)
                        alt_rows = conn.execute(
                            f"SELECT msg_id FROM message_alt_ids WHERE alt_id IN ({r_ph})",
                            tuple(reply_targets),
                        ).fetchall()
                        for ar in alt_rows:
                            reply_targets.add(str(ar["msg_id"]))

                    in_rows = conn.execute(
                        "SELECT seq, msg_id, payload_json FROM messages ORDER BY seq DESC"
                    ).fetchall()
                    for r in in_rows:
                        mid = str(r["msg_id"])
                        try:
                            irec = json.loads(str(r["payload_json"]))
                        except json.JSONDecodeError:
                            continue
                        if not isinstance(irec, dict):
                            continue
                        all_mids = {mid, *(str(x).strip() for x in (irec.get("msg_ids") or []) if str(x).strip())}
                        matched = bool(all_mids & reply_targets)
                        if not matched and self._normalize_chat_id(str(irec.get("chat_id") or "")) == want_chat:
                            matched = True
                        if not matched:
                            ref_ids = [
                                str(x).strip()
                                for x in (irec.get("ref_ids") or [])
                                if str(x).strip() and str(x).strip() != "0"
                            ]
                            if ref_ids:
                                rf_ph = ",".join("?" for _ in ref_ids)
                                ref_hit = conn.execute(
                                    f"SELECT outbound_seq FROM outbound_ref_ids WHERE ref_id IN ({rf_ph})",
                                    tuple(ref_ids),
                                ).fetchall()
                                if any(int(rh["outbound_seq"]) in out_seqs_for_chat for rh in ref_hit):
                                    matched = True
                        if matched:
                            item_i = self._inbound_to_history_item(irec, default_chat_id=want_chat)
                            ranked.append((item_i["timestamp"], 0, int(r["seq"]), item_i))
                else:
                    out_rows = conn.execute(
                        "SELECT seq, payload_json FROM outbound_history ORDER BY seq DESC LIMIT ?",
                        (cap,),
                    ).fetchall()
                    for r in out_rows:
                        try:
                            orec = json.loads(str(r["payload_json"]))
                        except json.JSONDecodeError:
                            continue
                        if isinstance(orec, dict):
                            item_o = self._outbound_to_history_item(orec)
                            ranked.append((item_o["timestamp"], 1, int(r["seq"]), item_o))

                    in_rows = conn.execute(
                        "SELECT seq, msg_id, payload_json FROM messages ORDER BY seq DESC LIMIT ?",
                        (cap,),
                    ).fetchall()
                    in_mids = [str(r["msg_id"]) for r in in_rows]
                    reply_chat_map: dict[str, str] = {}
                    if in_mids:
                        im_ph = ",".join("?" for _ in in_mids)
                        rc_rows = conn.execute(
                            f"""
                            SELECT in_reply_to_msg_id, chat_id
                            FROM outbound_history
                            WHERE in_reply_to_msg_id IN ({im_ph}) AND chat_id != ''
                            ORDER BY seq DESC
                            """,
                            tuple(in_mids),
                        ).fetchall()
                        for rcr in rc_rows:
                            rmid = str(rcr["in_reply_to_msg_id"])
                            if rmid not in reply_chat_map:
                                reply_chat_map[rmid] = str(rcr["chat_id"])

                    for r in in_rows:
                        mid = str(r["msg_id"])
                        try:
                            irec = json.loads(str(r["payload_json"]))
                        except json.JSONDecodeError:
                            continue
                        if isinstance(irec, dict):
                            item_i = self._inbound_to_history_item(
                                irec, default_chat_id=reply_chat_map.get(mid, "")
                            )
                            ranked.append((item_i["timestamp"], 0, int(r["seq"]), item_i))
            finally:
                conn.close()

        ranked.sort(key=lambda t: (t[0], t[1], t[2]))
        return [t[3] for t in ranked[-cap:]]

    # ------------------------------------------------------------------
    # Phase 2: Multi-turn CLI `agent_sessions` CRUD helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _row_to_agent_session(row: sqlite3.Row) -> dict[str, Any]:
        raw_meta = str(row["meta_json"] or "{}")
        try:
            parsed_meta = json.loads(raw_meta)
            meta = parsed_meta if isinstance(parsed_meta, dict) else {}
        except json.JSONDecodeError:
            meta = {}
        return {
            "thread_key": str(row["thread_key"]),
            "backend": str(row["backend"]),
            "preset": str(row["preset"] or ""),
            "session_id": str(row["session_id"] or ""),
            "cwd": str(row["cwd"] or ""),
            "last_msg_id": str(row["last_msg_id"] or ""),
            "turn_count": int(row["turn_count"] or 0),
            "updated_at": str(row["updated_at"] or ""),
            "meta": meta,
            "meta_json": raw_meta,
        }

    def get_agent_session(self, thread_key: str = "default") -> dict[str, Any] | None:
        """Return stored `agent_sessions` record for `thread_key`, or `None`."""
        clean_key = (thread_key or "default").strip() or "default"
        with self._lock:
            self._maybe_migrate_legacy_json()
            if not self.state_path.is_file() or self.state_path.stat().st_size == 0:
                return None
            conn = self._open_sqlite_conn()
            try:
                row = conn.execute(
                    "SELECT * FROM agent_sessions WHERE thread_key = ?",
                    (clean_key,),
                ).fetchone()
                return self._row_to_agent_session(row) if row is not None else None
            finally:
                conn.close()

    def upsert_agent_session(
        self,
        *,
        thread_key: str = "default",
        backend: str = "command",
        preset: str = "",
        session_id: str | None = None,
        cwd: str | None = None,
        last_msg_id: str | None = None,
        turn_count: int | None = None,
        updated_at: str = "",
        meta: Mapping[str, Any] | None = None,
    ) -> dict[str, Any]:
        """Insert or update a multi-turn CLI session record in `agent_sessions`."""
        clean_key = (thread_key or "default").strip() or "default"
        clean_backend = (backend or "command").strip() or "command"
        clean_preset = (preset or "").strip()
        ts = (updated_at or "").strip() or now_local_iso()

        with self._file_lock():
            self._maybe_migrate_legacy_json()
            conn = self._open_sqlite_conn()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    existing_row = conn.execute(
                        "SELECT * FROM agent_sessions WHERE thread_key = ?",
                        (clean_key,),
                    ).fetchone()
                    existing = (
                        self._row_to_agent_session(existing_row)
                        if existing_row is not None
                        else None
                    )

                    eff_session_id = (
                        str(session_id).strip()
                        if session_id is not None
                        else (existing["session_id"] if existing else "")
                    )
                    eff_cwd = (
                        str(cwd).strip()
                        if cwd is not None
                        else (existing["cwd"] if existing else "")
                    )
                    eff_last_msg = (
                        str(last_msg_id).strip()
                        if last_msg_id is not None
                        else (existing["last_msg_id"] if existing else "")
                    )
                    if turn_count is not None:
                        eff_turns = max(0, int(turn_count))
                    else:
                        eff_turns = (existing["turn_count"] if existing else 0) + 1

                    if meta is not None:
                        eff_meta_dict = dict(meta)
                    elif existing is not None:
                        eff_meta_dict = dict(existing["meta"])
                    else:
                        eff_meta_dict = {}
                    eff_meta_json = json.dumps(eff_meta_dict, ensure_ascii=False)

                    conn.execute(
                        """
                        INSERT INTO agent_sessions(
                            thread_key, backend, preset, session_id, cwd, last_msg_id, turn_count, updated_at, meta_json
                        ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(thread_key) DO UPDATE SET
                            backend=excluded.backend,
                            preset=excluded.preset,
                            session_id=excluded.session_id,
                            cwd=excluded.cwd,
                            last_msg_id=excluded.last_msg_id,
                            turn_count=excluded.turn_count,
                            updated_at=excluded.updated_at,
                            meta_json=excluded.meta_json
                        """,
                        (
                            clean_key,
                            clean_backend,
                            clean_preset,
                            eff_session_id,
                            eff_cwd,
                            eff_last_msg,
                            eff_turns,
                            ts,
                            eff_meta_json,
                        ),
                    )
                    row = conn.execute(
                        "SELECT * FROM agent_sessions WHERE thread_key = ?",
                        (clean_key,),
                    ).fetchone()
                    conn.execute("COMMIT;")
                    assert row is not None
                    out = self._row_to_agent_session(row)
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()
            _enforce_db_permissions(self.state_path)
        return out

    def list_agent_sessions(self, *, limit: int = 100) -> list[dict[str, Any]]:
        """List stored multi-turn `agent_sessions` ordered by `updated_at DESC`."""
        with self._lock:
            self._maybe_migrate_legacy_json()
            if not self.state_path.is_file() or self.state_path.stat().st_size == 0:
                return []
            conn = self._open_sqlite_conn()
            try:
                rows = conn.execute(
                    "SELECT * FROM agent_sessions ORDER BY updated_at DESC, thread_key ASC LIMIT ?",
                    (max(0, int(limit)),),
                ).fetchall()
                return [self._row_to_agent_session(r) for r in rows]
            finally:
                conn.close()

    def reset_agent_session(
        self,
        thread_key: str = "default",
        *,
        reset_all: bool = False,
    ) -> int:
        """Delete `thread_key` (or all rows if `reset_all=True`) from `agent_sessions`; returns deleted row count."""
        clean_key = (thread_key or "default").strip() or "default"
        with self._file_lock():
            self._maybe_migrate_legacy_json()
            if not self.state_path.is_file() or self.state_path.stat().st_size == 0:
                return 0
            conn = self._open_sqlite_conn()
            try:
                conn.execute("BEGIN IMMEDIATE;")
                try:
                    if reset_all:
                        cur = conn.execute("DELETE FROM agent_sessions;")
                    else:
                        cur = conn.execute(
                            "DELETE FROM agent_sessions WHERE thread_key = ?",
                            (clean_key,),
                        )
                    removed = int(cur.rowcount or 0)
                    conn.execute("COMMIT;")
                except Exception:
                    conn.execute("ROLLBACK;")
                    raise
            finally:
                conn.close()
            _enforce_db_permissions(self.state_path)
        return removed

    # ------------------------------------------------------------------
    # Static helpers on BridgeState (100% backward-compatible API)
    # ------------------------------------------------------------------

    @staticmethod
    def _build_inbound_entry(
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
    ) -> dict[str, Any]:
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
        if text or status in FULL_TEXT_RETENTION_STATUSES:
            entry["text"] = text
        return entry

    @staticmethod
    def _build_outbound_entry(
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
        thread_key: str = "",
    ) -> dict[str, Any]:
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

        full_text = str(text or "")[:MAX_OUTBOUND_TEXT_CHARS]
        if not full_text and preview:
            full_text = preview

        entry_out: dict[str, Any] = {
            "sent_at": sent_at or now_local_iso(),
            "in_reply_to_msg_id": str(in_reply_to_msg_id or "").strip(),
            "client_ids": clean_client_ids,
            "server_message_ids": clean_server_ids,
            "from_bot": str(from_bot or "").strip(),
            "chat_id": str(chat_id or "").strip(),
            "task_title": str(task_title or "").strip(),
            "text_preview": preview,
            "text": full_text,
        }
        clean_thread_key = str(thread_key or "").strip()
        if clean_thread_key:
            entry_out["thread_key"] = clean_thread_key
        return entry_out

    @staticmethod
    def is_processed(state: BridgeState, msg_id: str) -> bool:
        """Return True when `msg_id` has already reached a terminal state."""
        rec = state.messages.get(msg_id)
        if isinstance(rec, dict):
            status = str(rec.get("status") or "delivered")
            return status in TERMINAL_MESSAGE_STATUSES
        return msg_id in set(state.processed_ids)

    @staticmethod
    def get_pending_record(state: BridgeState, msg_id: str) -> dict[str, Any] | None:
        rec = state.messages.get(msg_id)
        if isinstance(rec, dict) and rec.get("status") in {"pending", "processing"}:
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
        entry = StateStore._build_inbound_entry(
            msg_id=msg_id,
            sender_id=sender_id,
            context_token=context_token,
            timestamp=timestamp,
            text=text,
            media_paths=media_paths,
            inbox_dir=inbox_dir,
            attachment_errors=attachment_errors,
            status=status,
            dead_letter_path=dead_letter_path,
            extra_msg_ids=extra_msg_ids,
            ref_text=ref_text,
            ref_ids=ref_ids,
            has_ref_signal=has_ref_signal,
        )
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
            if dead_letter_path:
                rec["dead_letter_path"] = dead_letter_path
            elif status in {"delivered", "queued"}:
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
        thread_key: str = "",
    ) -> dict[str, Any]:
        """Append an outbound entry to the 100-row in-memory hot window (SQLite retains 90 days)."""
        record = StateStore._build_outbound_entry(
            in_reply_to_msg_id=in_reply_to_msg_id,
            client_ids=client_ids,
            server_message_ids=server_message_ids,
            from_bot=from_bot,
            chat_id=chat_id,
            task_title=task_title,
            text=text,
            file_names=file_names,
            sent_at=sent_at,
            thread_key=thread_key,
        )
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
    def list_inbox(
        state: BridgeState,
        limit: int = 20,
        *,
        status: str | None = None,
    ) -> list[dict[str, Any]]:
        """Return recent inbound message summaries (newest first, omitting context_token)."""
        want_status = (status or "").strip().lower()
        items = list(state.messages.values())
        items.reverse()
        out: list[dict[str, Any]] = []
        for rec in items:
            rec_status = str(rec.get("status", "delivered"))
            if want_status and rec_status.lower() != want_status:
                continue
            item: dict[str, Any] = {
                "msg_id": rec.get("msg_id", ""),
                "sender_id": rec.get("sender_id", ""),
                "timestamp": rec.get("timestamp", ""),
                "status": rec_status,
                "text_preview": rec.get("text_preview", ""),
                "media_paths": list(rec.get("media_paths") or []),
            }
            if rec.get("inbox_dir"):
                item["inbox_dir"] = rec["inbox_dir"]
            if "text" in rec and rec_status in FULL_TEXT_RETENTION_STATUSES:
                item["text"] = rec["text"]
            out.append(item)
            if len(out) >= max(0, limit):
                break
        return out


SQLiteStateStore = StateStore
