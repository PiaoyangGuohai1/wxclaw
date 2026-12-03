"""Local chmod-600 Unix Domain Socket outbox server and client (`~/.local/share/wxclaw/outbox.sock`)."""

from __future__ import annotations

import json
import logging
import os
import select
import socket
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

MAX_OUTBOX_REQUEST_BYTES = 2 * 1024 * 1024
MAX_OUTBOX_RESPONSE_BYTES = 2 * 1024 * 1024
DEFAULT_CONNECT_TIMEOUT_SEC = 2.0
DEFAULT_OUTBOX_READ_TIMEOUT_SEC = 180.0
DEFAULT_STATUS_TIMEOUT_SEC = 1.0
DEFAULT_MAX_CONCURRENT_CONNECTIONS = 16

# macOS sun_path is 104 bytes including NUL; keep a safety margin for direct bind/connect.
_MAX_DIRECT_AF_UNIX_BYTES = 100
_UNIX_PATH_LOCK = threading.Lock()

OUTBOX_OUTCOME_UNKNOWN_MSG = (
    "outbox delivery outcome unknown; did not retry to avoid duplicate WeChat message"
)

OutboxHandler = Callable[[dict[str, Any]], dict[str, Any]]


class OutboxError(RuntimeError):
    """Base error for local Unix Domain Socket outbox operations."""


class OutboxConnectError(OutboxError):
    """Raised ONLY before any request bytes are written when outbox.sock is missing or refused."""


class OutboxProtocolError(OutboxError):
    """Raised on read/protocol failures for idempotent read-only operations (such as `status`)."""


class OutboxOutcomeUnknownError(OutboxError):
    """Raised when a mutating outbox request fails after connect, forbidding fallback/retry."""


def _bind_unix_socket(sock: socket.socket, socket_path: Path) -> None:
    raw = str(socket_path)
    if len(os.fsencode(raw)) < _MAX_DIRECT_AF_UNIX_BYTES:
        sock.bind(raw)
        return
    with _UNIX_PATH_LOCK:
        prev_cwd = os.getcwd()
        try:
            os.chdir(socket_path.parent)
            sock.bind(socket_path.name)
        finally:
            os.chdir(prev_cwd)


def _connect_unix_socket(sock: socket.socket, socket_path: Path) -> None:
    raw = str(socket_path)
    if len(os.fsencode(raw)) < _MAX_DIRECT_AF_UNIX_BYTES:
        sock.connect(raw)
        return
    with _UNIX_PATH_LOCK:
        prev_cwd = os.getcwd()
        try:
            os.chdir(socket_path.parent)
            sock.connect(socket_path.name)
        finally:
            os.chdir(prev_cwd)


class OutboxServer:
    """Bounded-concurrent Unix Domain Socket server (`0600`) inside `0700` state dir."""

    def __init__(
        self,
        *,
        socket_path: Path,
        handler: OutboxHandler,
        logger: logging.Logger | None = None,
        client_read_timeout: float = 10.0,
        client_write_timeout: float = 30.0,
        max_concurrency: int = DEFAULT_MAX_CONCURRENT_CONNECTIONS,
    ) -> None:
        self.socket_path = Path(socket_path).expanduser()
        self._handler = handler
        self._logger = logger
        self._client_read_timeout = float(client_read_timeout)
        self._client_write_timeout = float(client_write_timeout)
        self._conn_sem = threading.Semaphore(max(1, int(max_concurrency)))
        self._workers_lock = threading.Lock()
        self._workers: set[threading.Thread] = set()
        self._stop_event = threading.Event()
        self._server_sock: socket.socket | None = None
        self._wake_r: socket.socket | None = None
        self._wake_w: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._closed = False

    def start(self) -> None:
        if self._thread is not None:
            return

        parent = self.socket_path.parent
        parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(parent, 0o700)
        except OSError:
            pass

        # Safe to unlink stale socket file before bind because daemon holds daemon.lock.
        self.socket_path.unlink(missing_ok=True)

        srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        wake_r: socket.socket | None = None
        wake_w: socket.socket | None = None
        try:
            _bind_unix_socket(srv, self.socket_path)
            os.chmod(self.socket_path, 0o600)
            srv.listen(16)
            srv.setblocking(False)

            wake_r, wake_w = socket.socketpair()
            wake_r.setblocking(False)
            wake_w.setblocking(False)
        except Exception:
            srv.close()
            if wake_r is not None:
                wake_r.close()
            if wake_w is not None:
                wake_w.close()
            self.socket_path.unlink(missing_ok=True)
            raise

        self._server_sock = srv
        self._wake_r = wake_r
        self._wake_w = wake_w
        self._stop_event.clear()
        self._closed = False

        thread = threading.Thread(
            target=self._serve_loop,
            name="wxclaw-outbox",
            daemon=True,
        )
        self._thread = thread
        thread.start()

    def _serve_loop(self) -> None:
        srv = self._server_sock
        wake_r = self._wake_r
        if srv is None or wake_r is None:
            return

        while not self._stop_event.is_set():
            try:
                readable, _, _ = select.select([srv, wake_r], [], [], 1.0)
            except (OSError, ValueError):
                break

            if self._stop_event.is_set():
                break

            if wake_r in readable:
                try:
                    wake_r.recv(64)
                except OSError:
                    pass
                if self._stop_event.is_set():
                    break

            if srv in readable:
                try:
                    conn, _ = srv.accept()
                except BlockingIOError:
                    continue
                except OSError:
                    if self._stop_event.is_set():
                        break
                    continue

                if not self._conn_sem.acquire(timeout=2.0):
                    with conn:
                        self._send_json(
                            conn,
                            {
                                "ok": False,
                                "error_kind": "busy",
                                "error": "Outbox server concurrency limit reached",
                            },
                        )
                    continue

                worker = threading.Thread(
                    target=self._connection_worker,
                    args=(conn,),
                    name="wxclaw-outbox-conn",
                    daemon=True,
                )
                with self._workers_lock:
                    self._workers.add(worker)
                try:
                    worker.start()
                except Exception:
                    with self._workers_lock:
                        self._workers.discard(worker)
                    self._conn_sem.release()
                    conn.close()

    def _connection_worker(self, conn: socket.socket) -> None:
        try:
            with conn:
                self._handle_connection(conn)
        finally:
            self._conn_sem.release()
            with self._workers_lock:
                self._workers.discard(threading.current_thread())

    def _handle_connection(self, conn: socket.socket) -> None:
        try:
            conn.settimeout(self._client_read_timeout)
            buf = bytearray()
            while True:
                chunk = conn.recv(65536)
                if not chunk:
                    break
                buf.extend(chunk)
                if b"\n" in chunk:
                    break
                if len(buf) > MAX_OUTBOX_REQUEST_BYTES:
                    self._send_json(
                        conn,
                        {
                            "ok": False,
                            "error_kind": "protocol",
                            "error": "Outbox request exceeds maximum size limit",
                        },
                    )
                    return

            if not buf:
                return
            if b"\n" not in buf:
                self._send_json(
                    conn,
                    {
                        "ok": False,
                        "error_kind": "protocol",
                        "error": "Truncated outbox request (missing newline)",
                    },
                )
                return

            raw_line = bytes(buf).split(b"\n", 1)[0].decode("utf-8")
            req = json.loads(raw_line)
            if not isinstance(req, dict):
                self._send_json(
                    conn,
                    {
                        "ok": False,
                        "error_kind": "protocol",
                        "error": "Outbox request must be a JSON object",
                    },
                )
                return
        except (OSError, TimeoutError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            self._send_json(
                conn,
                {
                    "ok": False,
                    "error_kind": "protocol",
                    "error": f"Invalid outbox request: {type(exc).__name__}",
                },
            )
            return

        try:
            response = self._handler(req)
        except Exception as exc:
            if self._logger is not None:
                self._logger.error("Unhandled outbox handler error: %s", type(exc).__name__)
            response = {
                "ok": False,
                "error_kind": "internal",
                "error": f"Internal outbox error: {type(exc).__name__}",
            }

        self._send_json(conn, response)

    def _send_json(self, conn: socket.socket, payload: dict[str, Any]) -> None:
        try:
            conn.settimeout(self._client_write_timeout)
            encoded = (json.dumps(payload, ensure_ascii=False) + "\n").encode("utf-8")
            conn.sendall(encoded)
        except OSError:
            pass

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._stop_event.set()

        if self._wake_w is not None:
            try:
                self._wake_w.send(b"\x01")
            except OSError:
                pass

        if (
            self._thread is not None
            and self._thread.is_alive()
            and threading.current_thread() is not self._thread
        ):
            self._thread.join(timeout=5.0)

        with self._workers_lock:
            active_workers = list(self._workers)
        deadline = threading.current_thread()
        for w in active_workers:
            if w is not deadline and w.is_alive():
                w.join(timeout=0.5)

        for sock_obj in (self._server_sock, self._wake_r, self._wake_w):
            if sock_obj is not None:
                try:
                    sock_obj.close()
                except OSError:
                    pass

        self._server_sock = None
        self._wake_r = None
        self._wake_w = None
        self._thread = None

        try:
            self.socket_path.unlink(missing_ok=True)
        except OSError:
            pass

    def __enter__(self) -> OutboxServer:
        self.start()
        return self

    def __exit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        self.close()


def _open_connected_socket(socket_path: Path, *, connect_timeout: float) -> socket.socket:
    target = Path(socket_path).expanduser()
    if not target.exists():
        raise OutboxConnectError(f"Outbox socket does not exist: {target}")

    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.settimeout(connect_timeout)
        _connect_unix_socket(sock, target)
        return sock
    except (FileNotFoundError, ConnectionRefusedError) as exc:
        sock.close()
        raise OutboxConnectError(f"Outbox socket unavailable ({target}): {exc}") from exc
    except Exception:
        sock.close()
        raise


def send_outbox_command(
    socket_path: Path,
    request: dict[str, Any],
    *,
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT_SEC,
    read_timeout: float = DEFAULT_OUTBOX_READ_TIMEOUT_SEC,
) -> dict[str, Any]:
    """Send a mutating `reply` or `send` command over `outbox.sock` with strict no-retry safety."""
    sock = _open_connected_socket(socket_path, connect_timeout=connect_timeout)
    with sock:
        try:
            sock.settimeout(read_timeout)
            req_bytes = (json.dumps(request, ensure_ascii=False) + "\n").encode("utf-8")
            sock.sendall(req_bytes)

            buf = bytearray()
            while True:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                buf.extend(chunk)
                if b"\n" in chunk:
                    break
                if len(buf) > MAX_OUTBOX_RESPONSE_BYTES:
                    raise OutboxOutcomeUnknownError(OUTBOX_OUTCOME_UNKNOWN_MSG)

            if b"\n" not in buf:
                raise OutboxOutcomeUnknownError(OUTBOX_OUTCOME_UNKNOWN_MSG)

            raw_line = bytes(buf).split(b"\n", 1)[0].decode("utf-8")
            parsed = json.loads(raw_line)
            if not isinstance(parsed, dict) or not isinstance(parsed.get("ok"), bool):
                raise OutboxOutcomeUnknownError(OUTBOX_OUTCOME_UNKNOWN_MSG)
            return parsed
        except OutboxOutcomeUnknownError:
            raise
        except (OSError, TimeoutError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise OutboxOutcomeUnknownError(OUTBOX_OUTCOME_UNKNOWN_MSG) from exc


def query_outbox_status(
    socket_path: Path,
    *,
    timeout: float = DEFAULT_STATUS_TIMEOUT_SEC,
) -> dict[str, Any]:
    """Query fast in-memory daemon readiness via `{"op": "status"}` over `outbox.sock`."""
    sock = _open_connected_socket(socket_path, connect_timeout=timeout)
    with sock:
        try:
            sock.settimeout(timeout)
            sock.sendall(b'{"op":"status"}\n')
            buf = bytearray()
            while True:
                chunk = sock.recv(16384)
                if not chunk:
                    break
                buf.extend(chunk)
                if b"\n" in chunk:
                    break
                if len(buf) > MAX_OUTBOX_RESPONSE_BYTES:
                    raise OutboxProtocolError("Outbox status response too large")

            if b"\n" not in buf:
                raise OutboxProtocolError("Truncated outbox status response")
            parsed = json.loads(bytes(buf).split(b"\n", 1)[0].decode("utf-8"))
            if (
                not isinstance(parsed, dict)
                or parsed.get("ok") is not True
                or not isinstance(parsed.get("result"), dict)
            ):
                raise OutboxProtocolError("Malformed outbox status response")
            return dict(parsed["result"])
        except OutboxProtocolError:
            raise
        except (OSError, TimeoutError, UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise OutboxProtocolError(f"Outbox status query failed: {exc}") from exc
