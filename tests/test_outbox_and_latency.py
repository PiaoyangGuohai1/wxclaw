"""Offline unit tests for Unix Domain Socket outbox, adaptive coalescing, async typing, and stage timing logs."""

from __future__ import annotations

import argparse
import io
import json
import os
import socket
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from wxclaw.bridge import (
    DEFAULT_COALESCE_WINDOW_SEC,
    DEFAULT_SHORT_COALESCE_WINDOW_SEC,
    DEFAULT_TYPING_TIMEOUT_SEC,
    BridgeDaemon,
    _PreparedMsg,
    build_bridge_logger,
    select_initial_coalesce_window,
)
from wxclaw.cli import _run_outbound_command, build_parser, cmd_status
from wxclaw.outbox import (
    OUTBOX_OUTCOME_UNKNOWN_MSG,
    OutboxServer,
    _bind_unix_socket,
    query_outbox_status,
)
from wxclaw.protocol import HttpResponse, ILinkClient
from wxclaw.secrets import Credentials, GopassStore
from wxclaw.state import BridgeState, StateStore


class FnTransport:
    def __init__(self, fn: Any) -> None:
        self._fn = fn

    def request(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        return self._fn(method, url, **kwargs)


def _forbid_gopass(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
    raise AssertionError(f"gopass must NOT be invoked when outbox.sock handles request: {cmd}")


# ---------------------------------------------------------------------------
# 1. Outbox socket reply, send, and status with 0 gopass calls & 0600 perms
# ---------------------------------------------------------------------------


def test_outbox_socket_reply_send_status_zero_gopass_and_permissions(tmp_path: Path) -> None:
    state_dir = tmp_path / "wxclaw_state"
    state_path = state_dir / "state.json"
    sstore = StateStore(state_path)

    # Seed an inbound message + create a stale socket placeholder before daemon starts
    st = BridgeState(last_poll_ok_at="2026-12-03T20:50:00+08:00")
    StateStore.record_inbound(
        st,
        msg_id="m_in_1",
        sender_id="owner@im.wechat",
        context_token="ctx_in_1",
        timestamp="2026-12-03T20:50:00+08:00",
        text="收到请回复",
        media_paths=[],
    )
    sstore.save(st)
    sstore.outbox_socket_path.write_text("stale_leftover", encoding="utf-8")

    poll_entered = threading.Event()
    poll_release = threading.Event()
    stop_event = threading.Event()
    sent_payloads: list[dict[str, Any]] = []

    def poll_http(method: str, url: str, **kw: Any) -> HttpResponse:
        # Simulate the long-poll client blocked inside a 35s getupdates call!
        poll_entered.set()
        poll_release.wait(timeout=5.0)
        return HttpResponse(200, {}, json.dumps({"ret": 0, "msgs": [], "get_updates_buf": "b1"}).encode())

    def outbox_http(method: str, url: str, *, body: bytes | None = None, **kw: Any) -> HttpResponse:
        if url.endswith("/ilink/bot/sendmessage"):
            req = json.loads((body or b"{}").decode("utf-8"))
            sent_payloads.append(req)
            return HttpResponse(200, {}, json.dumps({"ret": 0, "message_id": f"srv_{len(sent_payloads)}"}).encode())
        raise AssertionError(f"Unexpected outbox URL: {url}")

    secret_token = "bot_tok_ram_only_secret"
    secret_wh = "https://orca.example.org/hooks/ram_wh_secret"
    log_stream = io.StringIO()

    poll_client = ILinkClient(bot_token=secret_token, transport=FnTransport(poll_http))
    outbox_client = ILinkClient(bot_token=secret_token, transport=FnTransport(outbox_http))

    daemon = BridgeDaemon(
        client=poll_client,
        outbox_client=outbox_client,
        state_store=sstore,
        webhook_url=secret_wh,
        owner_user_id="owner@im.wechat",
        inbox_root=tmp_path / "inbox",
        logger=build_bridge_logger(secrets=(secret_token, secret_wh), stream=log_stream),
    )
    assert daemon.outbox_client is not daemon.client
    assert daemon.typing_client is not daemon.client

    daemon_thread = threading.Thread(
        target=daemon.run_forever,
        kwargs={"poll_timeout": 35.0, "stop_event": stop_event},
        daemon=True,
    )
    daemon_thread.start()
    try:
        assert poll_entered.wait(timeout=2.0)

        # Verify state dir is 0700 and outbox.sock is 0600 (stale file unlinked cleanly)
        assert sstore.outbox_socket_path.exists()
        assert (state_dir.stat().st_mode & 0o777) == 0o700
        assert (sstore.outbox_socket_path.stat().st_mode & 0o777) == 0o600

        no_gopass_store = GopassStore(runner=_forbid_gopass)

        # 1a. Fast status via outbox.sock (zero gopass calls; relaxed wall-clock budget on CI VMs)
        status_budget_ms = 500.0 if os.environ.get("CI") else 200.0
        t0 = time.monotonic()
        status_out = io.StringIO()
        rc_status = cmd_status(
            argparse.Namespace(state_path=str(state_path), json=True),
            secret_store=no_gopass_store,
            state_store=sstore,
            plist_path=tmp_path / "io.wxclaw.daemon.plist",
            service_checker=lambda: True,
            out=status_out,
        )
        elapsed_status_ms = (time.monotonic() - t0) * 1000.0
        assert rc_status == 0
        assert elapsed_status_ms < status_budget_ms
        st_data = json.loads(status_out.getvalue())
        assert st_data["outbox_socket_ready"] is True
        assert st_data["credentials_ready"] is True
        assert st_data["webhook_ready"] is True
        assert st_data["work_webhook_ready"] is False

        # Simulate a new pending record written to state.json BEFORE webhook finishes,
        # verifying handle_outbox_request performs a fresh atomic state_store.load()!
        st_updated = sstore.load()
        StateStore.record_inbound(
            st_updated,
            msg_id="m_pending_2",
            sender_id="owner@im.wechat",
            context_token="ctx_pending_2",
            timestamp="2026-12-03T20:51:00+08:00",
            text="刚落盘待投递",
            media_paths=[],
            status="pending",
        )
        sstore.save(st_updated)

        # 1b. Reply via outbox.sock while poll_client is blocked in getupdates (0 gopass calls)
        reply_out = io.StringIO()
        reply_err = io.StringIO()
        parser = build_parser()
        reply_args = parser.parse_args(
            [
                "--state-path",
                str(state_path),
                "reply",
                "m_pending_2",
                "--from-bot",
                "front",
                "--text",
                "快速回复成功",
            ]
        )
        assert reply_args.direct is False
        rc_reply = _run_outbound_command(
            reply_args,
            is_reply=True,
            secret_store=no_gopass_store,
            state_store=sstore,
            out=reply_out,
            err=reply_err,
        )
        assert rc_reply == 0, reply_err.getvalue()
        assert json.loads(reply_out.getvalue())["sent_text_chunks"] == 1

        # 1c. Proactive send via outbox.sock (0 gopass calls)
        send_out = io.StringIO()
        send_args = parser.parse_args(
            ["--state-path", str(state_path), "send", "--from-bot", "front", "--text", "主动通知成功"]
        )
        rc_send = _run_outbound_command(
            send_args,
            is_reply=False,
            secret_store=no_gopass_store,
            state_store=sstore,
            out=send_out,
            err=io.StringIO(),
        )
        assert rc_send == 0
        assert [p["msg"]["item_list"][0]["text_item"]["text"] for p in sent_payloads] == [
            "快速回复成功",
            "主动通知成功",
        ]
        assert sent_payloads[0]["msg"]["context_token"] == "ctx_pending_2"

        # 1d. Explicit --direct bypasses outbox.sock and uses gopass
        gopass_direct_calls = 0

        def direct_gopass(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
            nonlocal gopass_direct_calls
            gopass_direct_calls += 1
            raw = Credentials(
                bot_token="direct_tok",
                ilink_bot_id="bot_d",
                user_id="owner@im.wechat",
            ).to_json()
            return subprocess.CompletedProcess(cmd, 0, stdout=raw, stderr="")

        direct_args = parser.parse_args(
            [
                "--state-path",
                str(state_path),
                "send",
                "--direct",
                "--from-bot",
                "front",
                "--text",
                "直连调试",
            ]
        )
        assert direct_args.direct is True
        rc_direct = _run_outbound_command(
            direct_args,
            is_reply=False,
            secret_store=GopassStore(runner=direct_gopass),
            state_store=sstore,
            client_factory=lambda c: ILinkClient(bot_token=c.bot_token, transport=FnTransport(outbox_http)),
            out=io.StringIO(),
            err=io.StringIO(),
        )
        assert rc_direct == 0
        assert gopass_direct_calls == 1
    finally:
        stop_event.set()
        poll_release.set()
        daemon_thread.join(timeout=3.0)

    # Socket must be cleanly unlinked on daemon shutdown
    assert not sstore.outbox_socket_path.exists()

    logs = log_stream.getvalue()
    assert "outbox_send_ms=" in logs
    assert "text_chunks=1 files=0" in logs
    assert secret_token not in logs
    assert secret_wh not in logs


# ---------------------------------------------------------------------------
# 2. Connect failure (FileNotFoundError / ConnectionRefusedError) fallback
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("failure_mode", ["missing_socket", "stale_refused_socket"])
def test_outbox_connect_failure_falls_back_to_direct_gopass(
    tmp_path: Path,
    failure_mode: str,
) -> None:
    state_path = tmp_path / "state" / "state.json"
    sstore = StateStore(state_path)
    st = BridgeState()
    StateStore.record_inbound(
        st,
        msg_id="m_fb_1",
        sender_id="owner@im.wechat",
        context_token="ctx_fb_1",
        timestamp="2026-12-03T20:00:00+08:00",
        text="测试回退",
        media_paths=[],
    )
    sstore.save(st)

    if failure_mode == "stale_refused_socket":
        # Create a real AF_UNIX socket inode and close it without unlinking -> ECONNREFUSED
        stale_srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        _bind_unix_socket(stale_srv, sstore.outbox_socket_path)
        stale_srv.close()
        assert sstore.outbox_socket_path.exists()
    else:
        assert not sstore.outbox_socket_path.exists()

    gopass_calls = 0

    def fake_gopass(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        nonlocal gopass_calls
        gopass_calls += 1
        entry = cmd[3]
        if entry.endswith("credentials-json"):
            c = Credentials("tok_fb", "bot_fb", user_id="owner@im.wechat").to_json()
            return subprocess.CompletedProcess(cmd, 0, stdout=c, stderr="")
        if entry.endswith("orca-webhook-url"):
            return subprocess.CompletedProcess(cmd, 0, stdout="https://orca.example.org/h\n", stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

    gstore = GopassStore(runner=fake_gopass)
    sent: list[dict[str, Any]] = []

    def send_http(method: str, url: str, *, body: bytes | None = None, **kw: Any) -> HttpResponse:
        sent.append(json.loads((body or b"{}").decode("utf-8")))
        return HttpResponse(200, {}, b'{"ret":0,"message_id":"m1"}')

    # Status falls back cleanly and reports outbox_socket_ready: False
    st_out = io.StringIO()
    cmd_status(
        argparse.Namespace(state_path=str(state_path), json=True),
        secret_store=gstore,
        state_store=sstore,
        plist_path=tmp_path / "missing.plist",
        service_checker=lambda: False,
        out=st_out,
    )
    st_json = json.loads(st_out.getvalue())
    assert st_json["outbox_socket_ready"] is False
    assert st_json["credentials_ready"] is True
    assert gopass_calls == 3

    # Reply falls back cleanly to gopass
    rc_reply = _run_outbound_command(
        argparse.Namespace(
            state_path=str(state_path),
            msg_id="m_fb_1",
            text="回退发送成功",
            text_file=None,
            file=None,
            direct=False,
            from_bot="front",
        ),
        is_reply=True,
        secret_store=gstore,
        state_store=sstore,
        client_factory=lambda c: ILinkClient(bot_token=c.bot_token, transport=FnTransport(send_http)),
        out=io.StringIO(),
        err=io.StringIO(),
    )
    assert rc_reply == 0
    assert gopass_calls == 4
    assert len(sent) == 1


# ---------------------------------------------------------------------------
# 3. Post-write failure NEVER falls back to gopass (prevents duplicate sends)
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("fault", ["eof_after_read", "malformed_json", "read_timeout"])
def test_outbox_post_write_failure_does_not_fallback_to_gopass(
    tmp_path: Path,
    fault: str,
) -> None:
    state_path = tmp_path / "state.json"
    sstore = StateStore(state_path)
    st = BridgeState()
    StateStore.record_inbound(
        st,
        msg_id="m_pw_1",
        sender_id="owner@im.wechat",
        context_token="ctx_pw_1",
        timestamp="2026-12-03T20:10:00+08:00",
        text="防重发测试",
        media_paths=[],
    )
    sstore.save(st)

    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    _bind_unix_socket(srv, sstore.outbox_socket_path)
    srv.listen(4)
    hold_open = threading.Event()

    def faulty_peer() -> None:
        conn, _ = srv.accept()
        with conn:
            # Read the request bytes so the client's sendall() completes!
            _ = conn.recv(65536)
            if fault == "eof_after_read":
                return  # Close immediately -> EOF without newline
            if fault == "malformed_json":
                conn.sendall(b'{"ok": broken_json\n')
                return
            if fault == "read_timeout":
                hold_open.wait(timeout=2.0)

    peer = threading.Thread(target=faulty_peer, daemon=True)
    peer.start()
    try:
        out_buf = io.StringIO()
        err_buf = io.StringIO()
        rc = _run_outbound_command(
            argparse.Namespace(
                state_path=str(state_path),
                msg_id="m_pw_1",
                text="绝不能重试第二遍",
                text_file=None,
                file=None,
                direct=False,
                from_bot="front",
            ),
            is_reply=True,
            secret_store=GopassStore(runner=_forbid_gopass),
            state_store=sstore,
            outbox_read_timeout=0.05,
            out=out_buf,
            err=err_buf,
        )
        assert rc == 1
        assert out_buf.getvalue() == ""
        assert OUTBOX_OUTCOME_UNKNOWN_MSG in err_buf.getvalue()
        assert "outcome unknown" in err_buf.getvalue()
    finally:
        hold_open.set()
        peer.join(timeout=1.0)
        srv.close()
        sstore.outbox_socket_path.unlink(missing_ok=True)


# ---------------------------------------------------------------------------
# 4. Relative --file resolution on CLI side + daemon allowlist/denylist guards
# ---------------------------------------------------------------------------


def test_outbox_resolves_relative_files_on_cli_and_rejects_sensitive_paths(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    fake_home = tmp_path / "home"
    fake_ws = fake_home / "Workspace"
    proj_dir = fake_ws / "projects" / "demo"
    work_dir = fake_ws / "corp_restricted"
    personal_dir = fake_ws / "personal_private"
    ssh_dir = fake_home / ".ssh"
    daemon_cwd = tmp_path / "daemon_elsewhere"
    for d in (proj_dir, work_dir, personal_dir, ssh_dir, daemon_cwd):
        d.mkdir(parents=True)

    good_doc = proj_dir / "report.txt"
    good_doc.write_bytes(b"clean report payload")
    corp_doc = work_dir / "confidential.pdf"
    corp_doc.write_bytes(b"corp secret")
    ssh_key = ssh_dir / "id_ed25519"
    ssh_key.write_bytes(b"PRIVATE KEY")
    symlink_to_corp = proj_dir / "sneaky_link.pdf"
    symlink_to_corp.symlink_to(corp_doc)

    state_path = tmp_path / "state" / "state.json"
    sstore = StateStore(state_path)
    st = BridgeState()
    StateStore.record_inbound(
        st,
        msg_id="m_file_1",
        sender_id="owner@im.wechat",
        context_token="ctx_file_1",
        timestamp="2026-12-03T20:20:00+08:00",
        text="发文件",
        media_paths=[],
    )
    sstore.save(st)

    http_uploads = 0

    def outbox_http(method: str, url: str, **kw: Any) -> HttpResponse:
        nonlocal http_uploads
        if url.endswith("/ilink/bot/getuploadurl"):
            return HttpResponse(200, {}, b'{"ret":0,"upload_param":"up_1"}')
        if "/upload?" in url:
            http_uploads += 1
            return HttpResponse(200, {"X-Encrypted-Param": "dl_1"}, b"")
        if url.endswith("/ilink/bot/sendmessage"):
            return HttpResponse(200, {}, b'{"ret":0,"message_id":"s_1"}')
        raise AssertionError(f"Unexpected URL: {url}")

    daemon = BridgeDaemon(
        client=ILinkClient(bot_token="tok", transport=FnTransport(outbox_http)),
        state_store=sstore,
        webhook_url="https://orca.example.org/h",
        owner_user_id="owner@im.wechat",
        allowed_upload_roots=(fake_ws,),
        denied_upload_roots=(work_dir, personal_dir),
        logger=build_bridge_logger(stream=io.StringIO()),
    )

    observed_wire_files: list[list[str]] = []

    def recording_handler(req: dict[str, Any]) -> dict[str, Any]:
        if "files" in req:
            observed_wire_files.append(list(req["files"]))
        return daemon.handle_outbox_request(req)

    with OutboxServer(socket_path=sstore.outbox_socket_path, handler=recording_handler):
        # CLI runs in proj_dir and passes a relative path "./report.txt"
        monkeypatch.chdir(proj_dir)
        rc_ok = _run_outbound_command(
            argparse.Namespace(
                state_path=str(state_path),
                text="附上报告",
                text_file=None,
                file=["./report.txt"],
                to=None,
                direct=False,
                from_bot="front",
            ),
            is_reply=False,
            secret_store=GopassStore(runner=_forbid_gopass),
            state_store=sstore,
            out=io.StringIO(),
            err=io.StringIO(),
        )
        assert rc_ok == 0
        assert http_uploads == 1
        assert observed_wire_files[0] == [str(good_doc.resolve())]

        # Sensitive paths (~/.ssh, restricted corp dir, relative symlink) MUST fail inside daemon!
        for bad_arg in (str(ssh_key), "./sneaky_link.pdf", str(corp_doc)):
            err_buf = io.StringIO()
            rc_bad = _run_outbound_command(
                argparse.Namespace(
                    state_path=str(state_path),
                    text="",
                    text_file=None,
                    file=[bad_arg],
                    to=None,
                    direct=False,
                    from_bot="front",
                ),
                is_reply=False,
                secret_store=GopassStore(runner=_forbid_gopass),
                state_store=sstore,
                out=io.StringIO(),
                err=err_buf,
            )
            assert rc_bad == 1
            assert "Outbound file" in err_buf.getvalue()
        assert http_uploads == 1  # Zero blocked files ever uploaded!


# ---------------------------------------------------------------------------
# 5. reload_secrets_if_available() updates BOTH long-poll and outbox clients
# ---------------------------------------------------------------------------


def test_reload_secrets_updates_both_long_poll_and_outbox_clients(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    sstore = StateStore(state_path)
    st = BridgeState()
    StateStore.record_inbound(
        st,
        msg_id="m_rel_1",
        sender_id="owner@im.wechat",
        context_token="ctx_rel_1",
        timestamp="2026-12-03T20:30:00+08:00",
        text="测试热重载",
        media_paths=[],
    )
    sstore.save(st)

    seen_outbox_calls: list[tuple[str, str]] = []

    def transport_fn(
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        **kw: Any,
    ) -> HttpResponse:
        seen_outbox_calls.append((url, (headers or {}).get("Authorization", "")))
        return HttpResponse(200, {}, b'{"ret":0,"message_id":"m_ok"}')

    def reloader() -> tuple[Credentials, str, str | None]:
        return (
            Credentials(
                bot_token="refreshed_tok_v2",
                ilink_bot_id="bot_1",
                baseurl="https://ilink-v2.weixin.qq.com/",
                user_id="owner@im.wechat",
            ),
            "https://orca.example.org/wh_v2",
            "https://orca.example.org/work_wh_v2",
        )

    log_stream = io.StringIO()
    daemon = BridgeDaemon(
        client=ILinkClient(
            base_url="https://ilink-v1.weixin.qq.com",
            bot_token="stale_tok_v1",
            transport=FnTransport(transport_fn),
        ),
        state_store=sstore,
        webhook_url="https://orca.example.org/wh_v1",
        owner_user_id="owner@im.wechat",
        secret_reloader=reloader,
        logger=build_bridge_logger(secrets=("stale_tok_v1",), stream=log_stream),
    )

    assert daemon.client is not daemon.outbox_client
    assert daemon.client.bot_token == "stale_tok_v1"
    assert daemon.outbox_client.bot_token == "stale_tok_v1"

    assert daemon.reload_secrets_if_available() is True
    assert daemon.client.bot_token == "refreshed_tok_v2"
    assert daemon.outbox_client.bot_token == "refreshed_tok_v2"
    assert daemon.typing_client.bot_token == "refreshed_tok_v2"
    assert daemon.client.base_url == "https://ilink-v2.weixin.qq.com"
    assert daemon.outbox_client.base_url == "https://ilink-v2.weixin.qq.com"

    with OutboxServer(socket_path=sstore.outbox_socket_path, handler=daemon.handle_outbox_request):
        st_info = query_outbox_status(sstore.outbox_socket_path)
        assert st_info["work_webhook_ready"] is True

        rc = _run_outbound_command(
            argparse.Namespace(
                state_path=str(state_path),
                msg_id="m_rel_1",
                text="用新凭据发消息",
                text_file=None,
                file=None,
                direct=False,
                from_bot="front",
            ),
            is_reply=True,
            secret_store=GopassStore(runner=_forbid_gopass),
            state_store=sstore,
            out=io.StringIO(),
            err=io.StringIO(),
        )
        assert rc == 0

    assert seen_outbox_calls == [
        ("https://ilink-v2.weixin.qq.com/ilink/bot/sendmessage", "Bearer refreshed_tok_v2")
    ]
    assert "refreshed_tok_v2" not in log_stream.getvalue()


# ---------------------------------------------------------------------------
# 6. Adaptive coalesce: 0.4s short window vs 1.5s long window & burst upgrade
# ---------------------------------------------------------------------------


def _mk_prepared(
    text: str,
    *,
    media_paths: list[str] | None = None,
    attachment_errors: list[str] | None = None,
) -> _PreparedMsg:
    return _PreparedMsg(
        msg_id="m1",
        sender_id="owner@im.wechat",
        context_token="ctx",
        timestamp="2026-12-03T20:40:00+08:00",
        inbox_dir="/tmp",
        text=text,
        media_paths=list(media_paths or []),
        attachment_errors=list(attachment_errors or []),
    )


@pytest.mark.parametrize(
    ("msg", "expected_sec"),
    [
        (_mk_prepared("帮我查一下今天的日程"), DEFAULT_SHORT_COALESCE_WINDOW_SEC),  # >=5 pure text -> 0.4s
        (_mk_prepared("Check status"), DEFAULT_SHORT_COALESCE_WINDOW_SEC),  # >=5 English text -> 0.4s
        (_mk_prepared("在吗"), DEFAULT_COALESCE_WINDOW_SEC),  # <5 chars -> 1.5s
        (_mk_prepared("   好   "), DEFAULT_COALESCE_WINDOW_SEC),  # stripped <5 chars -> 1.5s
        (_mk_prepared("帮我看看这个，"), DEFAULT_COALESCE_WINDOW_SEC),  # trailing ， -> 1.5s
        (_mk_prepared("请看下面内容："), DEFAULT_COALESCE_WINDOW_SEC),  # trailing ： -> 1.5s
        (_mk_prepared("Wait a sec..."), DEFAULT_COALESCE_WINDOW_SEC),  # trailing ... -> 1.5s
        (_mk_prepared("还有一件事…"), DEFAULT_COALESCE_WINDOW_SEC),  # trailing … -> 1.5s
        (_mk_prepared("第一部分说明—"), DEFAULT_COALESCE_WINDOW_SEC),  # trailing — -> 1.5s
        (_mk_prepared("先看这三项、"), DEFAULT_COALESCE_WINDOW_SEC),  # trailing 、 -> 1.5s
        (
            _mk_prepared("这是一段很完整的说明文字", media_paths=["/tmp/a.png"]),
            DEFAULT_COALESCE_WINDOW_SEC,
        ),  # has attachment -> 1.5s
    ],
)
def test_select_initial_coalesce_window_rules(msg: _PreparedMsg, expected_sec: float) -> None:
    assert select_initial_coalesce_window([msg], DEFAULT_COALESCE_WINDOW_SEC) == expected_sec


def test_adaptive_coalesce_short_single_msg_and_burst_upgrade_to_1_5s(tmp_path: Path) -> None:
    recorded_timeouts: list[float] = []
    batches = iter(
        [
            # Cycle 1: single complete >=5-char text -> 0.4s follow-up poll -> empty -> dispatch!
            {
                "ret": 0,
                "get_updates_buf": "c1",
                "msgs": [
                    {
                        "message_id": "m_fast_1",
                        "from_user_id": "owner@im.wechat",
                        "message_type": 1,
                        "context_token": "ctx_1",
                        "item_list": [{"type": 1, "text_item": {"text": "帮我看看今天有什么安排"}}],
                    }
                ],
            },
            {"ret": 0, "get_updates_buf": "c2", "msgs": []},
            # Cycle 2: 1st msg starts at 0.4s, 2nd msg arrives inside window -> upgrades to 1.5s!
            {
                "ret": 0,
                "get_updates_buf": "c3",
                "msgs": [
                    {
                        "message_id": "m_burst_1",
                        "from_user_id": "owner@im.wechat",
                        "message_type": 1,
                        "context_token": "ctx_2",
                        "item_list": [{"type": 1, "text_item": {"text": "第一条完整消息先发出来"}}],
                    }
                ],
            },
            {
                "ret": 0,
                "get_updates_buf": "c4",
                "msgs": [
                    {
                        "message_id": "m_burst_2",
                        "from_user_id": "owner@im.wechat",
                        "message_type": 1,
                        "context_token": "ctx_3",
                        "item_list": [{"type": 1, "text_item": {"text": "紧接着补充第二条说明"}}],
                    }
                ],
            },
            {"ret": 0, "get_updates_buf": "c5", "msgs": []},
        ]
    )

    def ilink_http(method: str, url: str, *, timeout: float = 15.0, **kw: Any) -> HttpResponse:
        if url.endswith("/ilink/bot/getupdates"):
            recorded_timeouts.append(timeout)
            return HttpResponse(200, {}, json.dumps(next(batches)).encode())
        return HttpResponse(200, {}, b'{"ret":0}')

    webhooks: list[dict[str, Any]] = []
    log_stream = io.StringIO()
    daemon = BridgeDaemon(
        client=ILinkClient(bot_token="tok_sec", transport=FnTransport(ilink_http)),
        state_store=StateStore(tmp_path / "state.json"),
        webhook_url="https://orca.example.org/wh_sec",
        owner_user_id="owner@im.wechat",
        inbox_root=tmp_path / "inbox",
        webhook_transport=FnTransport(
            lambda _m, _u, *, body=None, **_k: (
                webhooks.append(json.loads((body or b"{}").decode())) or HttpResponse(200, {}, b"{}")
            )
        ),
        logger=build_bridge_logger(secrets=("tok_sec", "https://orca.example.org/wh_sec"), stream=log_stream),
        coalesce_window_sec=DEFAULT_COALESCE_WINDOW_SEC,
    )

    # Cycle 1: [35.0, 0.4]
    d1, _ = daemon.poll_once(poll_timeout=35.0)
    assert d1 == 1
    assert recorded_timeouts == [35.0, 0.4]

    # Cycle 2: [35.0, 0.4, 1.5]
    recorded_timeouts.clear()
    d2, _ = daemon.poll_once(poll_timeout=35.0)
    assert d2 == 1
    assert recorded_timeouts == [35.0, 0.4, 1.5]
    assert webhooks[1]["merged_msg_ids"] == ["m_burst_1", "m_burst_2"]

    logs = log_stream.getvalue()
    assert "coalesce_window_s=0.40" in logs
    assert "final_window_s=1.50" in logs
    assert "inter_msg_ms=[" in logs
    assert "coalesce_ms=" in logs
    assert "webhook_post_ms=" in logs
    assert "tok_sec" not in logs
    assert "wh_sec" not in logs


# ---------------------------------------------------------------------------
# 7. Async typing executes off the hot path without delaying inbound dispatch
# ---------------------------------------------------------------------------


def test_async_typing_executes_off_hot_path_with_short_timeout_client(tmp_path: Path) -> None:
    typing_started = threading.Event()
    typing_release = threading.Event()
    typing_completed = threading.Event()
    typing_timeouts: list[float] = []

    def poll_http(method: str, url: str, **kw: Any) -> HttpResponse:
        if url.endswith("/ilink/bot/getupdates"):
            return HttpResponse(
                200,
                {},
                json.dumps(
                    {
                        "ret": 0,
                        "get_updates_buf": "cur_async",
                        "msgs": [
                            {
                                "message_id": "m_async_1",
                                "from_user_id": "owner@im.wechat",
                                "message_type": 1,
                                "context_token": "ctx_async_1",
                                "item_list": [{"type": 1, "text_item": {"text": "测试异步输入状态不阻塞"}}],
                            }
                        ],
                    }
                ).encode(),
            )
        raise AssertionError(f"Long-poll client must NOT be used for typing: {url}")

    def slow_typing_http(method: str, url: str, *, timeout: float = 15.0, **kw: Any) -> HttpResponse:
        typing_timeouts.append(timeout)
        if url.endswith("/ilink/bot/getconfig"):
            typing_started.set()
            # Block until AFTER webhook dispatch has already completed!
            typing_release.wait(timeout=3.0)
            return HttpResponse(200, {}, b'{"ret":0,"typing_ticket":"tk_async"}')
        if url.endswith("/ilink/bot/sendtyping"):
            typing_completed.set()
            return HttpResponse(200, {}, b'{"ret":0}')
        raise AssertionError(f"Unexpected typing URL: {url}")

    webhook_dispatched = False

    def webhook_http(*a: Any, **kw: Any) -> HttpResponse:
        nonlocal webhook_dispatched
        webhook_dispatched = True
        return HttpResponse(200, {}, b'{"ok":true}')

    daemon = BridgeDaemon(
        client=ILinkClient(bot_token="tok", transport=FnTransport(poll_http)),
        typing_client=ILinkClient(bot_token="tok", transport=FnTransport(slow_typing_http)),
        state_store=StateStore(tmp_path / "state.json"),
        webhook_url="https://orca.example.org/h",
        owner_user_id="owner@im.wechat",
        inbox_root=tmp_path / "inbox",
        webhook_transport=FnTransport(webhook_http),
        logger=build_bridge_logger(stream=io.StringIO()),
        coalesce_window_sec=0.0,
    )

    try:
        dispatched, _ = daemon.poll_once(poll_timeout=5.0)
        # Inbound webhook dispatch finished BEFORE slow getconfig was even released!
        assert dispatched == 1
        assert webhook_dispatched is True
        assert not typing_completed.is_set()

        assert typing_started.wait(timeout=1.0)
        typing_release.set()
        assert typing_completed.wait(timeout=1.0)
        assert typing_timeouts == [DEFAULT_TYPING_TIMEOUT_SEC, DEFAULT_TYPING_TIMEOUT_SEC]
    finally:
        typing_release.set()


# ---------------------------------------------------------------------------
# 8. Long (>104-byte) AF_UNIX socket path support on macOS
# ---------------------------------------------------------------------------


def test_outbox_long_unix_socket_path_exceeding_macos_sun_path_limit(tmp_path: Path) -> None:
    deep_dir = tmp_path / ("nested_" + "x" * 110)
    sock_path = deep_dir / "outbox.sock"
    assert len(str(sock_path)) > 120

    with OutboxServer(
        socket_path=sock_path,
        handler=lambda _req: {
            "ok": True,
            "result": {
                "secret_backend": "keychain",
                "credentials_ready": True,
                "webhook_ready": True,
                "work_webhook_ready": False,
                "outbox_socket_ready": True,
            },
        },
    ):
        assert (sock_path.stat().st_mode & 0o777) == 0o600
        res = query_outbox_status(sock_path)
        assert res["outbox_socket_ready"] is True
    assert not sock_path.exists()
