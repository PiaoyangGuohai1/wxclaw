"""Tests for process-local iLink direct transport, timeout classification, and backoff."""

from __future__ import annotations

import http.client
import http.server
import socket
import threading
import urllib.error
import urllib.request
from pathlib import Path

import pytest

from wxclaw.bridge import BridgeDaemon, NETWORK_BACKOFF_SCHEDULE_SEC, _clone_dedicated_client
from wxclaw.protocol import (
    DEFAULT_CONNECT_TIMEOUT_SEC,
    ILinkApiError,
    ILinkClient,
    TransportNetworkError,
    TransportTimeoutError,
    UrllibTransport,
    _DirectHTTPConnection,
    _DirectHTTPSConnection,
    _DirectHTTPSHandler,
    _direct_create_connection,
    _interleave_addrinfos,
)
from wxclaw.state import StateStore


def test_stdlib_private_attrs_exist_for_direct_dialer() -> None:
    """Guard against CPython upgrades renaming _create_connection or _context."""
    http_conn = http.client.HTTPConnection("example.com")
    https_conn = http.client.HTTPSConnection("example.com")
    https_handler = urllib.request.HTTPSHandler()
    assert hasattr(http_conn, "_create_connection")
    assert hasattr(https_conn, "_create_connection")
    assert hasattr(https_handler, "_context")

    direct_http = _DirectHTTPConnection("example.com", connect_timeout=2.5)
    direct_https = _DirectHTTPSConnection("example.com", connect_timeout=2.5)
    direct_handler = _DirectHTTPSHandler(connect_timeout=2.5)
    assert callable(direct_http._create_connection)
    assert callable(direct_https._create_connection)
    assert hasattr(direct_handler, "_context")


def test_ilink_client_defaults_direct_while_webhook_stays_system_proxy(tmp_path: Path) -> None:
    client = ILinkClient(bot_token="tok-123")
    assert isinstance(client.transport, UrllibTransport)
    assert client.transport.bypass_proxy is True
    assert client.transport.route_label == "direct"
    assert client.transport.connect_timeout == DEFAULT_CONNECT_TIMEOUT_SEC

    cloned = _clone_dedicated_client(client)
    assert isinstance(cloned.transport, UrllibTransport)
    assert cloned.transport is not client.transport
    assert cloned.transport.bypass_proxy is True
    assert cloned.transport.connect_timeout == client.transport.connect_timeout

    daemon = BridgeDaemon(
        client=client,
        state_store=StateStore(tmp_path),
        webhook_url="https://hooks.orca.dev/hooks/test",
        owner_user_id="owner@im.wechat",
    )
    assert isinstance(daemon.webhook_transport, UrllibTransport)
    assert daemon.webhook_transport.bypass_proxy is False
    assert daemon.webhook_transport.route_label == "system-proxy"
    assert isinstance(daemon.outbox_client.transport, UrllibTransport)
    assert daemon.outbox_client.transport.bypass_proxy is True
    assert isinstance(daemon.typing_client.transport, UrllibTransport)
    assert daemon.typing_client.transport.bypass_proxy is True


def test_direct_transport_ignores_env_proxy_and_never_installs_global_opener(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    class _OkHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            body = b'{"ok":true}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _OkHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()

    orig_global_opener = urllib.request._opener
    # Point all proxy env vars at a closed port to prove bypass_proxy=True ignores them.
    monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:1")
    monkeypatch.setenv("http_proxy", "http://127.0.0.1:1")
    monkeypatch.setenv("https_proxy", "http://127.0.0.1:1")
    monkeypatch.delenv("NO_PROXY", raising=False)
    monkeypatch.delenv("no_proxy", raising=False)

    try:
        transport = UrllibTransport(bypass_proxy=True, connect_timeout=2.0)
        resp = transport.request("GET", f"http://127.0.0.1:{port}/ping", timeout=5.0)
        assert resp.status == 200
        assert resp.body == b'{"ok":true}'
        assert urllib.request._opener is orig_global_opener
    finally:
        server.shutdown()
        server.server_close()


def test_urlerror_timeout_is_network_error_while_raw_timeout_is_idle_timeout(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    transport = UrllibTransport(bypass_proxy=True)
    assert transport._opener is not None

    def _raise_connect_timeout(*_args: object, **_kwargs: object) -> object:
        raise urllib.error.URLError(TimeoutError("timed out"))

    monkeypatch.setattr(transport._opener, "open", _raise_connect_timeout)
    with pytest.raises(TransportNetworkError, match="Network request failed"):
        transport.request("POST", "https://ilinkai.weixin.qq.com/ilink/bot/getupdates", timeout=35.0)

    def _raise_read_timeout(*_args: object, **_kwargs: object) -> object:
        raise TimeoutError("The read operation timed out")

    monkeypatch.setattr(transport._opener, "open", _raise_read_timeout)
    with pytest.raises(TransportTimeoutError):
        transport.request("POST", "https://ilinkai.weixin.qq.com/ilink/bot/getupdates", timeout=35.0)


def test_interleave_addrinfos_alternates_ipv6_and_ipv4() -> None:
    infos = [
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2409::1", 443, 0, 0)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2409::2", 443, 0, 0)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2409::3", 443, 0, 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("120.204.0.108", 443)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("36.155.189.158", 443)),
    ]
    ordered = _interleave_addrinfos(infos)
    assert [entry[4][0] for entry in ordered] == [
        "2409::1",
        "120.204.0.108",
        "2409::2",
        "36.155.189.158",
        "2409::3",
    ]


def test_direct_create_connection_applies_connect_timeout_and_fails_over(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    attempts: list[tuple[str, float | None]] = []
    restored_timeouts: list[float | None] = []

    class _FakeSocket:
        def __init__(self, af: int, kind: int, proto: int) -> None:
            self.af = af
            self.timeout: float | None = None
            self.closed = False

        def settimeout(self, t: float | None) -> None:
            self.timeout = t

        def connect(self, sa: tuple[object, ...]) -> None:
            ip = str(sa[0])
            attempts.append((ip, self.timeout))
            if self.af == socket.AF_INET6:
                raise TimeoutError("ipv6 blackhole")

        def close(self) -> None:
            self.closed = True

    fake_infos = [
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2409::1", 443, 0, 0)),
        (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("2409::2", 443, 0, 0)),
        (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("120.204.0.108", 443)),
    ]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_a, **_kw: fake_infos)
    monkeypatch.setattr(socket, "socket", _FakeSocket)

    sock = _direct_create_connection(("ilinkai.weixin.qq.com", 443), timeout=35.0, connect_timeout=4.0)
    restored_timeouts.append(sock.timeout)

    # First tries IPv6 with 4.0s dial timeout, then immediately interleaves to IPv4 with 4.0s dial timeout.
    assert attempts == [("2409::1", 4.0), ("120.204.0.108", 4.0)]
    # After connect succeeds, socket timeout is restored to full 35.0s for long-poll response wait.
    assert restored_timeouts == [35.0]


def test_bridge_daemon_fast_backoff_for_network_error_only(tmp_path: Path) -> None:
    waits: list[float] = []

    class _StopAfterN(threading.Event):
        def __init__(self, limit: int) -> None:
            super().__init__()
            self._limit = limit

        def wait(self, timeout: float | None = None) -> bool:
            if timeout is not None:
                waits.append(timeout)
            if len(waits) >= self._limit:
                self.set()
            return self.is_set()

    class _FailingClient(ILinkClient):
        def __init__(self, exc: Exception) -> None:
            super().__init__(bot_token="tok-123")
            self._exc = exc

        def get_updates(self, get_updates_buf: str = "", *, timeout: float = 35.0) -> dict[str, object]:
            raise self._exc

    net_daemon = BridgeDaemon(
        client=_FailingClient(TransportNetworkError("connect timed out")),
        state_store=StateStore(tmp_path / "net"),
        webhook_url="https://hooks.orca.dev/hooks/test",
        owner_user_id="owner@im.wechat",
    )
    net_daemon.run_forever(stop_event=_StopAfterN(len(NETWORK_BACKOFF_SCHEDULE_SEC) + 1))
    assert waits == [*NETWORK_BACKOFF_SCHEDULE_SEC, 30.0]

    waits.clear()
    api_daemon = BridgeDaemon(
        client=_FailingClient(ILinkApiError("server rejected")),
        state_store=StateStore(tmp_path / "api"),
        webhook_url="https://hooks.orca.dev/hooks/test",
        owner_user_id="owner@im.wechat",
    )
    api_daemon.run_forever(stop_event=_StopAfterN(3))
    assert waits == [2.0, 4.0, 8.0]
