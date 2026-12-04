"""Unit tests for P0/P1 hardening: Bot enum, auto-header, concurrent outbox, voice fast-path, quote precision, DLQ & security."""

from __future__ import annotations

import argparse
import io
import json
import multiprocessing
import os
import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from wxclaw.bots import (
    apply_auto_header,
    load_bot_registry,
    resolve_bot,
    sanitize_task_title,
)
from wxclaw.bridge import (
    DEFAULT_ALLOWED_UPLOAD_DIRS,
    DEFAULT_COALESCE_WINDOW_SEC,
    DEFAULT_DENIED_UPLOAD_DIRS,
    DEFAULT_SHORT_COALESCE_WINDOW_SEC,
    BridgeDaemon,
    build_bridge_logger,
    chunk_text,
    dispatch_outbound,
    select_initial_coalesce_window,
    validate_outbound_file,
    validate_outbound_text_file,
)
from wxclaw.cli import (
    _run_outbound_command,
    build_parser,
    cmd_dlq,
    cmd_status,
)
from wxclaw.crypto import encode_outbound_aes_key, encrypt_aes_128_ecb
from wxclaw.outbox import OutboxServer, query_outbox_status, send_outbox_command
from wxclaw.protocol import (
    HttpResponse,
    ILinkClient,
    ILinkError,
    SessionExpiredError,
    TransportNetworkError,
)
from wxclaw.secrets import (
    CREDENTIALS_GOPASS_ENTRY,
    FALLBACK_GOPASS_BIN,
    FALLBACK_GOPASS_BINS,
    WEBHOOK_GOPASS_ENTRY,
    Credentials,
    GopassStore,
    SecretStoreError,
    resolve_gopass_bin,
)
from wxclaw.state import DEFAULT_STATE_DIR, BridgeState, StateStore, write_dead_letter


class FnTransport:
    def __init__(self, fn: Any) -> None:
        self._fn = fn

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        timeout: float = 15.0,
    ) -> HttpResponse:
        return self._fn(method, url, headers=headers, body=body, timeout=timeout)


def _forbid_gopass(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
    raise AssertionError(f"Unexpected gopass invocation: {cmd}")


# ---------------------------------------------------------------------------
# Step 1: Bot Enum Registry, Auto-Header, ORCA_AGENT_SESSION_ID & --text-stdin
# ---------------------------------------------------------------------------


def test_bot_registry_aliases_override_and_auto_header_rules(tmp_path: Path) -> None:
    assert resolve_bot("front").orca_target == "bot:front-desk"
    assert resolve_bot("Front").slug == "front"
    assert resolve_bot("front-desk").auto_header is False
    assert resolve_bot("bot:front-desk").slug == "front"

    asst = resolve_bot("bot:assistant")
    assert asst.slug == "assistant"
    assert asst.display == "Assistant"
    assert asst.auto_header is True

    wk = resolve_bot("bot:work-assistant")
    assert wk.slug == "work"
    assert wk.display == "Work"
    assert wk.orca_target == "bot:work-assistant"
    assert wk.auto_header is True

    with pytest.raises(ValueError, match="front\\|assistant\\|work"):
        resolve_bot("unknown_bot")
    with pytest.raises(ValueError, match="front\\|assistant\\|work"):
        resolve_bot("  ")

    # Custom bots.json override
    bots_json = tmp_path / "bots.json"
    bots_json.write_text(
        json.dumps(
            {
                "assistant": {
                    "display": "管家",
                    "orca_target": "bot:assistant",
                    "auto_header": True,
                    "aliases": ["管家"],
                }
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    reg = load_bot_registry(bots_json)
    assert reg["assistant"].display == "管家"
    assert resolve_bot("管家", config_path=bots_json).slug == "assistant"
    assert resolve_bot("Front", config_path=bots_json).slug == "front"

    # Task title sanitization & 16-char cap
    dirty_title = " 【单细胞\n\t课题   进展汇报超长标题测试ABC】 "
    clean_title = sanitize_task_title(dirty_title)
    assert "【" not in clean_title and "】" not in clean_title and "\n" not in clean_title
    assert len(clean_title) == 16
    assert clean_title == "单细胞 课题 进展汇报超长标题测"

    # Auto-header: front never gets header; no_header skips; existing header deduplicated
    fr = resolve_bot("front")
    assert apply_auto_header("收到，已转交后台处理", fr, "前台分流") == "收到，已转交后台处理"
    assert apply_auto_header("正文", asst, "课题", no_header=True) == "正文"
    already = "【Assistant｜课题】\n已有头部不重复添加"
    assert apply_auto_header(already, asst, "课题") == already

    # Multi-chunk text only gets header on chunk 1!
    body = "这是一段长分析结论。" * 250  # ~2500 chars -> 2 chunks
    headed = apply_auto_header(body, asst, "单细胞分析")
    chunks = chunk_text(headed)
    assert len(chunks) == 2
    assert chunks[0].startswith("【Assistant｜单细胞分析】\n")
    assert not chunks[1].lstrip().startswith("【Assistant")


def test_cli_required_from_bot_task_title_session_env_and_text_stdin(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    state_path = tmp_path / "state.json"
    sstore = StateStore(state_path)
    st = BridgeState()
    StateStore.record_inbound(
        st,
        msg_id="m_cli_1",
        sender_id="owner@im.wechat",
        context_token="ctx_cli_1",
        timestamp="2026-12-03T21:10:00+08:00",
        text="测试输入",
        media_paths=[],
    )
    sstore.save(st)

    sent_wire_texts: list[str] = []

    def outbox_http(method: str, url: str, *, body: bytes | None = None, **kw: Any) -> HttpResponse:
        req = json.loads((body or b"{}").decode("utf-8"))
        sent_wire_texts.append(req["msg"]["item_list"][0]["text_item"]["text"])
        return HttpResponse(200, {}, b'{"ret":0,"message_id":"srv_cli_1"}')

    daemon = BridgeDaemon(
        client=ILinkClient(bot_token="tok", transport=FnTransport(outbox_http)),
        state_store=sstore,
        webhook_url="https://orca.example.org/wh",
        owner_user_id="owner@im.wechat",
        logger=build_bridge_logger(stream=io.StringIO()),
    )

    parser = build_parser()

    # Missing --from-bot fails argparse immediately
    with pytest.raises(SystemExit):
        parser.parse_args(["reply", "m_cli_1", "--text", "hi"])

    # assistant text without --task-title (and without --no-header) fails with clear error
    err_missing_title = io.StringIO()
    args_no_title = parser.parse_args(
        ["--state-path", str(state_path), "reply", "m_cli_1", "--from-bot", "assistant", "--text", "结论"]
    )
    rc_no_title = _run_outbound_command(
        args_no_title,
        is_reply=True,
        secret_store=GopassStore(runner=_forbid_gopass),
        state_store=sstore,
        out=io.StringIO(),
        err=err_missing_title,
    )
    assert rc_no_title == 2
    assert "--task-title is required" in err_missing_title.getvalue()

    # ORCA_AGENT_SESSION_ID auto-populates chat_id + --text-stdin handles quotes & metacharacters safely
    monkeypatch.setenv("ORCA_AGENT_SESSION_ID", "orca_session_id:auto-8899")
    tricky_stdin_text = "包含 '单引号'、\"双引号\"、`反引号`、$(whoami) 与 $HOME 的安全正文\n第二行"

    with OutboxServer(socket_path=sstore.outbox_socket_path, handler=daemon.handle_outbox_request):
        args_stdin = parser.parse_args(
            [
                "--state-path",
                str(state_path),
                "reply",
                "m_cli_1",
                "--from-bot",
                "assistant",
                "--task-title",
                "安全输入测试",
                "--text-stdin",
            ]
        )
        rc_ok = _run_outbound_command(
            args_stdin,
            is_reply=True,
            secret_store=GopassStore(runner=_forbid_gopass),
            state_store=sstore,
            stdin=io.StringIO(tricky_stdin_text),
            out=io.StringIO(),
            err=io.StringIO(),
        )
        assert rc_ok == 0

        # --no-header allows work text without --task-title and omits header
        args_no_hdr = parser.parse_args(
            [
                "--state-path",
                str(state_path),
                "send",
                "--from-bot",
                "work",
                "--no-header",
                "--text",
                "纯正文无头部",
            ]
        )
        rc_no_hdr = _run_outbound_command(
            args_no_hdr,
            is_reply=False,
            secret_store=GopassStore(runner=_forbid_gopass),
            state_store=sstore,
            out=io.StringIO(),
            err=io.StringIO(),
        )
        assert rc_no_hdr == 0

    assert sent_wire_texts[0] == f"【Assistant｜安全输入测试】\n{tricky_stdin_text}"
    assert sent_wire_texts[1] == "纯正文无头部"
    reloaded = sstore.load()
    assert reloaded.outbound_history[0]["chat_id"] == "orca_session_id:auto-8899"
    assert reloaded.outbound_history[0]["from_bot"] == "assistant"


# ---------------------------------------------------------------------------
# Step 2: Concurrent outbox, lock-free status, deadline/dedup & safe chunking
# ---------------------------------------------------------------------------


def test_concurrent_outbox_lock_free_status_deadline_and_request_dedup(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    sstore = StateStore(state_path)
    st = BridgeState(last_poll_ok_at="2026-12-03T22:00:00+08:00")
    StateStore.record_inbound(
        st,
        msg_id="m_conc_1",
        sender_id="owner@im.wechat",
        context_token="ctx_conc_1",
        timestamp="2026-12-03T22:00:00+08:00",
        text="并发测试",
        media_paths=[],
    )
    sstore.save(st)

    send_entered = threading.Event()
    release_send = threading.Event()
    send_calls = 0

    def slow_http(method: str, url: str, *, body: bytes | None = None, **kw: Any) -> HttpResponse:
        nonlocal send_calls
        send_calls += 1
        req = json.loads((body or b"{}").decode("utf-8"))
        txt = req["msg"]["item_list"][0]["text_item"]["text"]
        if "阻塞发送" in txt:
            send_entered.set()
            release_send.wait(timeout=3.0)
        return HttpResponse(200, {}, json.dumps({"ret": 0, "message_id": f"srv_{send_calls}"}).encode())

    daemon = BridgeDaemon(
        client=ILinkClient(bot_token="tok", transport=FnTransport(slow_http)),
        state_store=sstore,
        webhook_url="https://orca.example.org/wh",
        owner_user_id="owner@im.wechat",
        logger=build_bridge_logger(stream=io.StringIO()),
    )

    with OutboxServer(socket_path=sstore.outbox_socket_path, handler=daemon.handle_outbox_request):
        bg_result: dict[str, Any] = {}

        def _slow_sender() -> None:
            bg_result["resp"] = send_outbox_command(
                sstore.outbox_socket_path,
                {
                    "op": "reply",
                    "msg_id": "m_conc_1",
                    "text": "阻塞发送",
                    "from_bot": "front",
                    "request_id": "req_slow_1",
                },
            )

        t = threading.Thread(target=_slow_sender)
        t.start()
        assert send_entered.wait(timeout=2.0)

        # While _send_lock is held by slow send, status MUST return lock-free without waiting on release_send!
        status_budget_ms = 500.0 if os.environ.get("CI") else 100.0
        t0 = time.monotonic()
        st_resp = query_outbox_status(
            sstore.outbox_socket_path,
            timeout=1.0 if os.environ.get("CI") else 0.5,
        )
        elapsed_ms = (time.monotonic() - t0) * 1000.0
        assert elapsed_ms < status_budget_ms
        assert st_resp["outbox_socket_ready"] is True
        assert isinstance(st_resp["poll_stale_sec"], float)
        assert st_resp["last_error"] == ""

        release_send.set()
        t.join(timeout=2.0)
        assert bg_result["resp"]["ok"] is True
        assert send_calls == 1

        # Duplicate request_id returns cached result WITHOUT double-sending!
        dup_resp = send_outbox_command(
            sstore.outbox_socket_path,
            {
                "op": "reply",
                "msg_id": "m_conc_1",
                "text": "阻塞发送",
                "from_bot": "front",
                "request_id": "req_slow_1",
            },
        )
        assert dup_resp == bg_result["resp"]
        assert send_calls == 1

        # Expired deadline_epoch is rejected BEFORE sending (prevents ghost send!)
        exp_resp = send_outbox_command(
            sstore.outbox_socket_path,
            {
                "op": "send",
                "text": "超时不该发出",
                "from_bot": "front",
                "request_id": "req_expired_2",
                "deadline_epoch": time.time() - 1.0,
            },
        )
        assert exp_resp == {
            "ok": False,
            "error_kind": "timeout",
            "error": "Outbox request expired before send",
        }
        assert send_calls == 1


def test_fixed_client_id_no_minus14_fallback_max_chunks_and_partial_delivery(tmp_path: Path) -> None:
    # 1. > 4 chunks rejected before sending anything
    zero_calls = 0

    def never_called(*a: Any, **kw: Any) -> HttpResponse:
        nonlocal zero_calls
        zero_calls += 1
        return HttpResponse(200, {}, b'{"ret":0}')

    client_noop = ILinkClient(bot_token="tok", transport=FnTransport(never_called))
    with pytest.raises(ValueError, match="limit: 4"):
        dispatch_outbound(
            client=client_noop,
            to_user_id="owner@im.wechat",
            owner_user_id="owner@im.wechat",
            text="超长分片测试。" * 1300,  # > 7200 chars -> 5 chunks
        )
    assert zero_calls == 0

    # 2. Fixed client_id preserved across context_token fallback
    observed_attempts: list[tuple[str, str]] = []

    def fallback_http(method: str, url: str, *, body: bytes | None = None, **kw: Any) -> HttpResponse:
        req = json.loads((body or b"{}").decode("utf-8"))
        cid = req["msg"]["client_id"]
        ctx = req["msg"].get("context_token", "")
        observed_attempts.append((ctx, cid))
        if ctx == "ctx_stale":
            return HttpResponse(200, {}, b'{"ret":40001,"errmsg":"expired ctx"}')
        return HttpResponse(200, {}, b'{"ret":0,"message_id":"srv_ok"}')

    res = dispatch_outbound(
        client=ILinkClient(bot_token="tok", transport=FnTransport(fallback_http)),
        to_user_id="owner@im.wechat",
        owner_user_id="owner@im.wechat",
        context_token="ctx_stale",
        fallback_context_token="ctx_fresh",
        text="重试保持相同 client_id",
    )
    assert len(observed_attempts) == 2
    assert observed_attempts[0][0] == "ctx_stale"
    assert observed_attempts[1][0] == "ctx_fresh"
    assert observed_attempts[0][1] == observed_attempts[1][1]
    assert res["client_ids"] == [observed_attempts[0][1]]

    # 3. SessionExpiredError (-14) NEVER falls back to fallback_context_token
    exp_calls = 0

    def minus14_http(*a: Any, **kw: Any) -> HttpResponse:
        nonlocal exp_calls
        exp_calls += 1
        return HttpResponse(200, {}, b'{"ret":-14,"errcode":-14}')

    with pytest.raises(SessionExpiredError):
        dispatch_outbound(
            client=ILinkClient(bot_token="tok", transport=FnTransport(minus14_http)),
            to_user_id="owner@im.wechat",
            owner_user_id="owner@im.wechat",
            context_token="ctx_a",
            fallback_context_token="ctx_b",
            text="登录过期不回退",
        )
    assert exp_calls == 1

    # 4. Partial chunk failure records chunk 1 into outbound_history and reports sent_text_chunks=1
    state_path = tmp_path / "state.json"
    sstore = StateStore(state_path)
    st = BridgeState()
    StateStore.record_inbound(
        st,
        msg_id="m_part_1",
        sender_id="owner@im.wechat",
        context_token="ctx_part",
        timestamp="2026-12-03T22:10:00+08:00",
        text="长回复",
        media_paths=[],
    )
    sstore.save(st)

    chunk_calls = 0

    def partial_http(method: str, url: str, *, body: bytes | None = None, **kw: Any) -> HttpResponse:
        nonlocal chunk_calls
        chunk_calls += 1
        if chunk_calls == 1:
            return HttpResponse(200, {}, b'{"ret":0,"message_id":"srv_chunk_1"}')
        return HttpResponse(502, {}, b"bad gateway on chunk 2")

    daemon = BridgeDaemon(
        client=ILinkClient(bot_token="tok", transport=FnTransport(partial_http)),
        state_store=sstore,
        webhook_url="https://orca.example.org/wh",
        owner_user_id="owner@im.wechat",
        logger=build_bridge_logger(stream=io.StringIO()),
    )
    two_chunk_text = ("第一片有效内容。" * 260)  # > 1800 chars -> 2 chunks
    outbox_resp = daemon.handle_outbox_request(
        {
            "op": "reply",
            "msg_id": "m_part_1",
            "text": two_chunk_text,
            "from_bot": "assistant",
            "task_title": "分片部分送达",
        }
    )
    assert outbox_resp["ok"] is False
    assert outbox_resp["sent_text_chunks"] == 1
    assert outbox_resp["sent_files"] == 0
    assert "sent_text_chunks=1" in outbox_resp["error"]

    saved_hist = sstore.load().outbound_history
    assert len(saved_hist) == 1
    assert saved_hist[0]["server_message_ids"] == ["srv_chunk_1"]
    assert saved_hist[0]["from_bot"] == "assistant"


# ---------------------------------------------------------------------------
# Step 3: Voice Fast-Path (0.4s coalesce window, skip .silk by default)
# ---------------------------------------------------------------------------


def test_voice_fast_path_skips_silk_and_uses_short_coalesce_window(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("WXCLAW_DOWNLOAD_VOICE_AUDIO", raising=False)
    aes_key = bytes(range(16))
    _, aes_key_b64 = encode_outbound_aes_key(aes_key)
    silk_cipher = encrypt_aes_128_ecb(b"SILK_V3_AUDIO_BYTES", aes_key)

    cdn_downloads = 0
    poll_timeouts: list[float] = []
    webhooks: list[dict[str, Any]] = []

    polls = iter(
        [
            {
                "ret": 0,
                "get_updates_buf": "v_buf_1",
                "msgs": [
                    {
                        "message_id": "m_voice_1",
                        "from_user_id": "owner@im.wechat",
                        "message_type": 1,
                        "context_token": "ctx_v1",
                        "item_list": [
                            {
                                "type": 3,
                                "voice_item": {
                                    "text": "帮我查一下明天的实验排期",
                                    "media": {
                                        "encrypt_query_param": "voice_dl_1",
                                        "aes_key": aes_key_b64,
                                    },
                                },
                            }
                        ],
                    }
                ],
            },
            {"ret": 0, "get_updates_buf": "v_buf_1", "msgs": []},
        ]
    )

    def ilink_http(method: str, url: str, *, timeout: float = 15.0, **kw: Any) -> HttpResponse:
        nonlocal cdn_downloads
        if url.endswith("/ilink/bot/getupdates"):
            poll_timeouts.append(timeout)
            return HttpResponse(200, {}, json.dumps(next(polls)).encode("utf-8"))
        if "voice_dl_1" in url:
            cdn_downloads += 1
            return HttpResponse(200, {}, silk_cipher)
        return HttpResponse(200, {}, b'{"ret":0}')

    daemon = BridgeDaemon(
        client=ILinkClient(bot_token="tok", transport=FnTransport(ilink_http)),
        state_store=StateStore(tmp_path / "state.json"),
        webhook_url="https://orca.example.org/wh",
        owner_user_id="owner@im.wechat",
        inbox_root=tmp_path / "inbox",
        webhook_transport=FnTransport(
            lambda _m, _u, *, body=None, **_k: (
                webhooks.append(json.loads((body or b"{}").decode("utf-8")))
                or HttpResponse(200, {}, b'{"ok":true}')
            )
        ),
        logger=build_bridge_logger(stream=io.StringIO()),
        coalesce_window_sec=DEFAULT_COALESCE_WINDOW_SEC,
    )

    dispatched, _ = daemon.poll_once()
    assert dispatched == 1
    assert cdn_downloads == 0  # Skipped .silk download!
    assert poll_timeouts[1] == pytest.approx(DEFAULT_SHORT_COALESCE_WINDOW_SEC)  # 0.4s fast-path!
    assert webhooks[0]["text"] == "[语音转文字] 帮我查一下明天的实验排期"
    assert webhooks[0]["media_paths"] == []

    # Opt-in env var downloads .silk alongside transcript
    monkeypatch.setenv("WXCLAW_DOWNLOAD_VOICE_AUDIO", "1")
    txt_optin, media_optin, errs_optin = daemon._extract_inbound_content(
        msg_id="m_voice_optin",
        item_list=[
            {
                "type": 3,
                "voice_item": {
                    "text": "保留音频原件",
                    "media": {"encrypt_query_param": "voice_dl_1", "aes_key": aes_key_b64},
                },
            }
        ],
        inbox_dir=tmp_path / "inbox" / "2026-12-03",
    )
    assert cdn_downloads == 1
    assert txt_optin == "[语音转文字] 保留音频原件"
    assert len(media_optin) == 1 and media_optin[0].endswith(".silk")
    assert errs_optin == []
    monkeypatch.delenv("WXCLAW_DOWNLOAD_VOICE_AUDIO", raising=False)

    # Voice with neither transcript nor audio media emits placeholder instead of dropping
    txt_empty, media_empty, errs_empty = daemon._extract_inbound_content(
        msg_id="m_voice_no_trans",
        item_list=[{"type": 3, "voice_item": {"text": ""}}],
        inbox_dir=tmp_path / "inbox" / "2026-12-03",
    )
    assert txt_empty == "[语音消息：微信未提供转写文本]"
    assert media_empty == []
    assert errs_empty == []
    _ = select_initial_coalesce_window


# ---------------------------------------------------------------------------
# Step 4: Quote Cache Precision (matched_inbound priority, uniqueness, ref_unresolved)
# ---------------------------------------------------------------------------


def test_quote_cache_inbound_priority_unique_fuzzy_and_ref_unresolved(tmp_path: Path) -> None:
    sstore = StateStore(tmp_path / "state.json")
    st = BridgeState()
    shared_text = "请帮我核对单细胞聚类注释结果表里的第三列数值"

    # Owner sent an inbound message with shared_text, AND a bot also echoed shared_text
    StateStore.record_inbound(
        st,
        msg_id="in_owner_500",
        sender_id="owner@im.wechat",
        context_token="ctx_500",
        timestamp="2026-12-03T21:00:00+08:00",
        text=shared_text,
        media_paths=[],
        extra_msg_ids=["7500000000500"],
    )
    StateStore.record_outbound(
        st,
        client_ids=["cid_bot_1"],
        server_message_ids=["7500000000601"],
        from_bot="assistant",
        chat_id="chat_1",
        task_title="课题A",
        text=shared_text + "（已完成核对）",
        sent_at="2026-12-03T21:01:00+08:00",
    )
    # Two ambiguous outbound messages sharing the same >=12-char prefix
    ambiguous_prefix = "【Work｜项目跟进】本周进度更新如下："
    StateStore.record_outbound(
        st,
        client_ids=["cid_amb_1"],
        server_message_ids=["svr_amb_1"],
        from_bot="work",
        chat_id="chat_amb_1",
        task_title="项目一",
        text=ambiguous_prefix + "模块 A 已上线。",
        sent_at="2026-12-03T21:02:00+08:00",
    )
    StateStore.record_outbound(
        st,
        client_ids=["cid_amb_2"],
        server_message_ids=["svr_amb_2"],
        from_bot="work",
        chat_id="chat_amb_2",
        task_title="项目二",
        text=ambiguous_prefix + "模块 B 测试中。",
        sent_at="2026-12-03T21:03:00+08:00",
    )
    sstore.save(st)

    # Ambiguous fuzzy quote (>1 match) MUST return None instead of guessing!
    snap = sstore.load()
    assert StateStore.match_outbound_by_quote(snap, ambiguous_prefix) is None
    # Mid-string non-prefix substring MUST return None!
    assert StateStore.match_outbound_by_quote(snap, "聚类注释结果表里的第三列数值（已完成核对）") is None

    polls = iter(
        [
            # Msg 1: Owner quotes their own inbound message (ID 7500000000500) -> matched_inbound ONLY!
            {
                "ret": 0,
                "get_updates_buf": "q_1",
                "msgs": [
                    {
                        "message_id": "m_self_quote",
                        "from_user_id": "owner@im.wechat",
                        "message_type": 1,
                        "context_token": "ctx_q1",
                        "ref_msg": {"svr_id": "7500000000500", "title": shared_text},
                        "item_list": [{"type": 1, "text_item": {"text": "补充一下是第四列"}}],
                    }
                ],
            },
            # Msg 2: Opaque quote signal with unresolvable ID and no ref_text -> ref_unresolved=True!
            {
                "ret": 0,
                "get_updates_buf": "q_2",
                "msgs": [
                    {
                        "message_id": "m_unresolved_quote",
                        "from_user_id": "owner@im.wechat",
                        "message_type": 1,
                        "context_token": "ctx_q2",
                        "ref_msg": {"svr_id": "9999999999999"},
                        "item_list": [{"type": 1, "text_item": {"text": "这个怎么处理"}}],
                    }
                ],
            },
        ]
    )

    webhooks: list[dict[str, Any]] = []
    daemon = BridgeDaemon(
        client=ILinkClient(
            bot_token="tok",
            transport=FnTransport(
                lambda _m, url, **_k: (
                    HttpResponse(200, {}, json.dumps(next(polls)).encode("utf-8"))
                    if url.endswith("/ilink/bot/getupdates")
                    else HttpResponse(200, {}, b'{"ret":0}')
                )
            ),
        ),
        state_store=sstore,
        webhook_url="https://orca.example.org/wh",
        owner_user_id="owner@im.wechat",
        inbox_root=tmp_path / "inbox",
        webhook_transport=FnTransport(
            lambda _m, _u, *, body=None, **_k: (
                webhooks.append(json.loads((body or b"{}").decode("utf-8")))
                or HttpResponse(200, {}, b'{"ok":true}')
            )
        ),
        logger=build_bridge_logger(stream=io.StringIO()),
    )

    daemon.poll_once()
    daemon.poll_once()
    assert len(webhooks) == 2

    # Self-quote did NOT fuzzy-match assistant!
    assert webhooks[0]["matched_outbound"] is None
    assert webhooks[0]["matched_inbound"] is not None
    assert webhooks[0]["matched_inbound"]["msg_id"] == "in_owner_500"
    assert webhooks[0]["ref_unresolved"] is False

    # Opaque unresolved ref signal flagged ref_unresolved=True
    assert webhooks[1]["matched_outbound"] is None
    assert webhooks[1]["matched_inbound"] is None
    assert webhooks[1]["ref_unresolved"] is True


# ---------------------------------------------------------------------------
# Step 5: Webhook 5-retry schedule, dlq list/replay, security & operational polish
# ---------------------------------------------------------------------------


def test_webhook_five_retries_and_dlq_list_replay(tmp_path: Path) -> None:
    state_path = tmp_path / "state" / "state.json"
    sstore = StateStore(state_path)
    sleeps: list[float] = []
    wh_attempts = 0

    def failing_wh(*a: Any, **kw: Any) -> HttpResponse:
        nonlocal wh_attempts
        wh_attempts += 1
        return HttpResponse(503, {}, b"temporarily unavailable")

    daemon = BridgeDaemon(
        client=ILinkClient(
            bot_token="tok",
            transport=FnTransport(
                lambda _m, url, **_k: (
                    HttpResponse(
                        200,
                        {},
                        json.dumps(
                            {
                                "ret": 0,
                                "get_updates_buf": "dlq_b1",
                                "msgs": [
                                    {
                                        "message_id": "m_dlq_500",
                                        "from_user_id": "owner@im.wechat",
                                        "message_type": 1,
                                        "context_token": "ctx_500",
                                        "item_list": [{"type": 1, "text_item": {"text": "待重放消息"}}],
                                    }
                                ],
                            }
                        ).encode("utf-8"),
                    )
                    if url.endswith("/ilink/bot/getupdates")
                    else HttpResponse(200, {}, b'{"ret":0}')
                )
            ),
        ),
        state_store=sstore,
        webhook_url="https://orca.example.org/default_wh",
        owner_user_id="owner@im.wechat",
        inbox_root=tmp_path / "inbox",
        webhook_transport=FnTransport(failing_wh),
        logger=build_bridge_logger(stream=io.StringIO()),
        sleep_fn=lambda s: sleeps.append(s),
    )

    dispatched, _ = daemon.poll_once()
    assert dispatched == 0
    assert wh_attempts == 5
    assert sleeps == [0.5, 1.0, 2.0, 4.0]
    assert sstore.load().messages["m_dlq_500"]["status"] == "dead_letter"

    # `wxclaw dlq list --json`
    parser = build_parser()
    list_out = io.StringIO()
    rc_list = cmd_dlq(
        parser.parse_args(["--state-path", str(state_path), "dlq", "list", "--json"]),
        state_store=sstore,
        out=list_out,
    )
    assert rc_list == 0
    listed = json.loads(list_out.getvalue())
    assert len(listed) == 1
    assert listed[0]["msg_id"] == "m_dlq_500"

    # `wxclaw dlq replay m_dlq_500`
    replayed_bodies: list[dict[str, Any]] = []

    def fake_gopass(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        if cmd[3] == WEBHOOK_GOPASS_ENTRY:
            return subprocess.CompletedProcess(cmd, 0, stdout="https://orca.example.org/default_wh\n", stderr="")
        if cmd[3] == CREDENTIALS_GOPASS_ENTRY:
            c = Credentials("tok", "bot", user_id="owner@im.wechat").to_json()
            return subprocess.CompletedProcess(cmd, 0, stdout=c, stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

    replay_out = io.StringIO()
    rc_replay = cmd_dlq(
        parser.parse_args(["--state-path", str(state_path), "dlq", "replay", "m_dlq_500"]),
        secret_store=GopassStore(runner=fake_gopass),
        state_store=sstore,
        webhook_transport=FnTransport(
            lambda _m, url, *, body=None, **_k: (
                replayed_bodies.append(json.loads((body or b"{}").decode("utf-8")))
                or HttpResponse(200, {}, b'{"ok":true}')
            )
        ),
        out=replay_out,
        err=io.StringIO(),
    )
    assert rc_replay == 0
    assert len(replayed_bodies) == 1
    assert replayed_bodies[0]["msg_id"] == "m_dlq_500"
    assert sstore.count_dead_letters() == 0
    rec_after = sstore.load().messages["m_dlq_500"]
    assert rec_after["status"] == "delivered"
    assert "dead_letter_path" not in rec_after
    _ = write_dead_letter


def _child_increment_outbound(state_path_str: str, worker_idx: int) -> None:
    store = StateStore(Path(state_path_str))
    for step in range(5):
        with store.transaction() as st:
            StateStore.record_outbound(
                st,
                client_ids=[f"c_{worker_idx}_{step}"],
                server_message_ids=[f"s_{worker_idx}_{step}"],
                from_bot="front",
                text=f"worker-{worker_idx}-{step}",
            )


def test_text_file_validation_https_enforcement_and_cross_process_state_lock(tmp_path: Path) -> None:
    # 1. validate_outbound_text_file allow/deny/symlink/dot-segment/1MB cap
    fake_ws = tmp_path / "Workspace"
    fake_scratch = tmp_path / "scratch_notes" / "conv1"
    fake_corp = fake_ws / "corp_restricted"
    fake_personal = fake_ws / "personal_private"
    fake_state = tmp_path / "wxclaw_state"
    for d in (fake_ws / "projects" / "ok", fake_scratch, fake_corp, fake_personal, fake_state):
        d.mkdir(parents=True)

    allowed_t = (fake_ws, fake_scratch)
    denied_t = (fake_corp, fake_personal, fake_state)

    scratch_md = fake_scratch / "reply_draft.md"
    scratch_md.write_text("草稿回复正文", encoding="utf-8")
    assert (
        validate_outbound_text_file(scratch_md, allowed_roots=allowed_t, denied_roots=denied_t)
        == scratch_md.resolve()
    )

    # Dot-segment blocked (.git, .env, .agents)
    dot_env = fake_ws / "projects" / "ok" / ".env"
    dot_env.write_text("SECRET=1", encoding="utf-8")
    with pytest.raises(PermissionError, match="sensitive dot-segment"):
        validate_outbound_text_file(dot_env, allowed_roots=allowed_t, denied_roots=denied_t)

    # Symlink to restricted corp dir blocked
    corp_secret = fake_corp / "plan.md"
    corp_secret.write_text("corp", encoding="utf-8")
    sym = fake_scratch / "link.md"
    sym.symlink_to(corp_secret)
    with pytest.raises(PermissionError, match="restricted directory"):
        validate_outbound_text_file(sym, allowed_roots=allowed_t, denied_roots=denied_t)

    # > 1 MB text file blocked
    big_txt = fake_scratch / "huge.txt"
    big_txt.write_bytes(b"a" * (1024 * 1024 + 10))
    with pytest.raises(ValueError, match="exceeds size limit"):
        validate_outbound_text_file(big_txt, allowed_roots=allowed_t, denied_roots=denied_t)

    # Also ensure DEFAULT_STATE_DIR is removed from DEFAULT_ALLOWED_UPLOAD_DIRS and explicitly denied
    assert DEFAULT_STATE_DIR not in DEFAULT_ALLOWED_UPLOAD_DIRS
    assert DEFAULT_STATE_DIR in DEFAULT_DENIED_UPLOAD_DIRS
    fake_state_json = fake_state / "state.json"
    fake_state_json.write_text("{}", encoding="utf-8")
    with pytest.raises(PermissionError, match="restricted directory"):
        validate_outbound_file(fake_state_json, allowed_roots=(tmp_path,), denied_roots=(fake_state,))

    # 2. HTTPS enforcement on Credentials.baseurl and ILinkClient.download_media(full_url=...)
    with pytest.raises(SecretStoreError, match="https"):
        Credentials.from_dict(
            {
                "bot_token": "tok",
                "ilink_bot_id": "b1",
                "baseurl": "http://ilinkai.weixin.qq.com",
                "user_id": "owner@im.wechat",
            }
        )

    net_called = False

    def should_not_call(*a: Any, **kw: Any) -> HttpResponse:
        nonlocal net_called
        net_called = True
        return HttpResponse(200, {}, b"")

    c = ILinkClient(bot_token="tok", transport=FnTransport(should_not_call))
    for bad_url in ("file:///etc/passwd", "http://cdn.weixin.qq.com/a"):
        with pytest.raises(ILinkError, match="non-HTTPS"):
            c.download_media(encrypt_query_param="", full_url=bad_url, allow_plaintext=True)
    assert net_called is False

    # 3. Cross-process state.lock flock safety + reentrant transaction()
    mp_state_path = tmp_path / "mp_state" / "state.json"
    mp_store = StateStore(mp_state_path)
    with mp_store.transaction() as outer_st:
        outer_st.get_updates_buf = "reentrant_ok"
        with mp_store.transaction() as inner_st:
            inner_st.last_poll_ok_at = "2026-12-03T22:20:00+08:00"
    assert mp_store.state_lock_path.is_file()
    assert mp_store.load().get_updates_buf == "reentrant_ok"

    ctx = multiprocessing.get_context("spawn")
    procs = [
        ctx.Process(target=_child_increment_outbound, args=(str(mp_state_path), idx))
        for idx in range(3)
    ]
    for p in procs:
        p.start()
    for p in procs:
        p.join(timeout=10.0)
        assert p.exitcode == 0

    assert len(mp_store.load().outbound_history) == 15


def test_typing_cache_eviction_rate_limit_async_notice_and_network_alerts(tmp_path: Path) -> None:
    fake_mono = 1000.0

    def mono_fn() -> float:
        return fake_mono

    typing_getconfig_calls = 0

    def typing_http(method: str, url: str, **kw: Any) -> HttpResponse:
        nonlocal typing_getconfig_calls
        if url.endswith("/ilink/bot/getconfig"):
            typing_getconfig_calls += 1
            return HttpResponse(200, {}, json.dumps({"ret": 0, "typing_ticket": f"tk_{typing_getconfig_calls}"}).encode())
        if url.endswith("/ilink/bot/sendtyping"):
            return HttpResponse(500, {}, b"typing failure")
        return HttpResponse(200, {}, b'{"ret":0}')

    log_buf = io.StringIO()
    alerts: list[tuple[str, str]] = []
    stop_event = threading.Event()
    poll_seq = 0

    def poll_http(method: str, url: str, **kw: Any) -> HttpResponse:
        nonlocal fake_mono, poll_seq
        if url.endswith("/ilink/bot/sendmessage"):
            # Simulate slow owner notice (0.25s) to prove poll_once doesn't block!
            time.sleep(0.25)
            return HttpResponse(200, {}, b'{"ret":0}')
        poll_seq += 1
        if poll_seq == 1:
            fake_mono += 50.0
            raise TransportNetworkError("network down #1")
        if poll_seq == 2:
            fake_mono += 80.0  # Total 130s > 120s -> triggers alert once!
            raise TransportNetworkError("network down #2")
        if poll_seq == 3:
            fake_mono += 40.0  # Still down -> must NOT duplicate alert!
            raise TransportNetworkError("network down #3")
        # Poll 4 succeeds -> triggers recovery notification once and stops!
        stop_event.set()
        return HttpResponse(200, {}, b'{"ret":0,"get_updates_buf":"recovered","msgs":[]}')

    sstore = StateStore(tmp_path / "state.json")
    daemon = BridgeDaemon(
        client=ILinkClient(bot_token="tok", transport=FnTransport(poll_http)),
        typing_client=ILinkClient(bot_token="tok", transport=FnTransport(typing_http)),
        state_store=sstore,
        webhook_url="https://orca.example.org/wh",
        owner_user_id="owner@im.wechat",
        logger=build_bridge_logger(stream=log_buf),
        network_alert_notifier=lambda title, msg: alerts.append((title, msg)),
        sleep_fn=lambda _s: None,
        mono_fn=mono_fn,
    )
    # Shorten stopper.wait during daemon backoff by pre-checking via custom stop_event wrapper
    orig_wait = stop_event.wait
    stop_event.wait = lambda timeout=None: orig_wait(0.001)  # type: ignore[method-assign]

    # 1. Typing failure evicts cached ticket and rate-limits WARNING to once per 300s
    daemon._run_typing_sync("owner@im.wechat", "ctx_1")
    assert "owner@im.wechat" not in daemon._typing_cache
    daemon._run_typing_sync("owner@im.wechat", "ctx_1")
    assert typing_getconfig_calls == 2  # Evicted ticket caused fresh getconfig!
    assert log_buf.getvalue().count("Best-effort sendtyping failed") == 1  # Rate-limited!
    fake_mono += 305.0
    daemon._run_typing_sync("owner@im.wechat", "ctx_1")
    assert log_buf.getvalue().count("Best-effort sendtyping failed") == 2

    # 2. Async _best_effort_owner_notice returns without blocking on the 0.25s HTTP send
    notice_budget_sec = 0.5 if os.environ.get("CI") else 0.15
    t0 = time.monotonic()
    notice_thread = daemon._best_effort_owner_notice("异步通知不阻塞")
    assert (time.monotonic() - t0) < notice_budget_sec
    notice_thread.join(timeout=2.0)

    # Portable gopass fallback search order (`PATH` -> `/opt/homebrew` -> `/usr/local` -> `/usr/bin`)
    assert FALLBACK_GOPASS_BIN == "/opt/homebrew/bin/gopass"
    assert FALLBACK_GOPASS_BINS == (
        "/opt/homebrew/bin/gopass",
        "/usr/local/bin/gopass",
        "/usr/bin/gopass",
    )
    assert (
        resolve_gopass_bin(
            which_fn=lambda _: None,
            is_exe_fn=lambda p: p == "/usr/bin/gopass",
        )
        == "/usr/bin/gopass"
    )
    assert (
        GopassStore(
            which_fn=lambda _: None,
            is_exe_fn=lambda p: p == "/usr/local/bin/gopass",
            runner=_forbid_gopass,
        ).gopass_bin
        == "/usr/local/bin/gopass"
    )

    # 3. >120s consecutive poll failures emit 1 outage alert + 1 recovery alert, and status shows fields
    rc = daemon.run_forever(poll_timeout=5.0, coalesce_window_sec=0.0, stop_event=stop_event)
    assert rc == 0
    assert [a[0] for a in alerts] == ["wxclaw 网络连接持续异常", "wxclaw 网络已恢复"]

    st_out = io.StringIO()
    cmd_status(
        argparse.Namespace(state_path=str(sstore.state_path), json=True),
        secret_store=GopassStore(
            runner=lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout="https://a.example/b\n", stderr="")
        ),
        state_store=sstore,
        plist_path=tmp_path / "missing.plist",
        service_checker=lambda: True,
        out=st_out,
    )
    st_report = json.loads(st_out.getvalue())
    assert "poll_stale_sec" in st_report
    assert st_report["last_error"] == ""
