"""Offline unit tests for multi-bot outbound_history, ID-based quote cache, thread-safe state, and ref_msg webhook fields."""

from __future__ import annotations

import io
import json
import subprocess
import threading
from pathlib import Path
from typing import Any

from wxclaw.bridge import BridgeDaemon, build_bridge_logger
from wxclaw.cli import _run_outbound_command, build_parser
from wxclaw.outbox import OutboxServer
from wxclaw.protocol import HttpResponse, ILinkClient
from wxclaw.secrets import Credentials, GopassStore
from wxclaw.state import MAX_OUTBOUND_HISTORY, BridgeState, StateStore


class FnTransport:
    def __init__(self, fn: Any) -> None:
        self._fn = fn

    def request(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        return self._fn(method, url, **kwargs)


def _forbid_gopass(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
    raise AssertionError(f"gopass must NOT be called: {cmd}")


# ---------------------------------------------------------------------------
# 1. StateStore outbound_history cap 100, backward compat, quote & ID matching,
#    and recent_outbound_summaries formatting
# ---------------------------------------------------------------------------


def test_state_outbound_history_backward_compat_cap_and_summaries(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    # Legacy state.json without `outbound_history` loads cleanly with default []
    state_path.write_text(
        json.dumps({"version": 1, "get_updates_buf": "legacy_buf", "messages": {}}),
        encoding="utf-8",
    )
    store = StateStore(state_path)
    st = store.load()
    assert st.get_updates_buf == "legacy_buf"
    assert st.outbound_history == []

    # Rolling cap 100 drops oldest beyond 100, and text_preview caps at 300 chars
    for idx in range(MAX_OUTBOUND_HISTORY + 15):
        StateStore.record_outbound(
            st,
            client_ids=[f"cid_{idx}"],
            server_message_ids=[f"svr_{idx}"],
            from_bot="assistant" if idx % 2 == 0 else "work",
            chat_id=f"c_{idx}" if idx == MAX_OUTBOUND_HISTORY + 14 else "",
            task_title=f"任务{idx}",
            text=f"第{idx}条回复正文：" + ("详细分析内容" * 60),
            sent_at="2026-12-03T21:03:45+08:00",
        )
    store.save(st)
    reloaded = store.load()
    assert len(reloaded.outbound_history) == MAX_OUTBOUND_HISTORY
    assert reloaded.outbound_history[0]["server_message_ids"] == ["svr_15"]
    assert reloaded.outbound_history[-1]["server_message_ids"] == ["svr_114"]
    assert len(reloaded.outbound_history[-1]["text_preview"]) == 300

    # Summaries format (metadata-only tags with and without chat_id — zero body text!)
    summaries = reloaded.recent_outbound_summaries(limit=2)
    assert summaries == [
        "[21:03|assistant|chat:c_114|任务114]",
        "[21:03|work|任务113]",
    ]

    # Quote text matching: requires >= 12 compact chars, prefix match, and unique match
    StateStore.record_outbound(
        reloaded,
        client_ids=["cid_short"],
        server_message_ids=["svr_short"],
        from_bot="front",
        task_title="短确认",
        text="好的",
        sent_at="2026-12-03T21:04:00+08:00",
    )
    assert reloaded.match_outbound_by_quote("第") is None
    assert reloaded.match_outbound_by_quote("  好的 \n ") is None  # <12 compact chars rejected!

    norm_match = reloaded.match_outbound_by_quote("第113条回复正文：\n  详细分析内容详细分析内容")
    assert norm_match is not None
    assert norm_match["task_title"] == "任务113"
    assert norm_match["from_bot"] == "work"


# ---------------------------------------------------------------------------
# 2. Metadata flags (--from-bot, --chat-id, --task-title) + server_message_ids
#    via BOTH outbox.sock and --direct path
# ---------------------------------------------------------------------------


def test_outbound_metadata_and_server_ids_persisted_via_outbox_and_direct(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    sstore = StateStore(state_path)
    st = BridgeState(get_updates_buf="buf_keep")
    StateStore.record_inbound(
        st,
        msg_id="m_q_1",
        sender_id="owner@im.wechat",
        context_token="ctx_q_1",
        timestamp="2026-12-03T21:00:00+08:00",
        text="两个课题怎么样了",
        media_paths=[],
    )
    sstore.save(st)

    def send_http(method: str, url: str, *, body: bytes | None = None, **kw: Any) -> HttpResponse:
        req = json.loads((body or b"{}").decode("utf-8"))
        txt = req["msg"]["item_list"][0]["text_item"]["text"]
        if "单细胞课题" in txt:
            return HttpResponse(
                200,
                {},
                json.dumps(
                    {
                        "ret": 0,
                        "message_id": "srv_msg_xt_1001",
                        "svr_id": 753424999000111,
                        "seq": 88,
                    }
                ).encode("utf-8"),
            )
        return HttpResponse(
            200,
            {},
            json.dumps(
                {
                    "ret": 0,
                    "msg": {"svr_id": "753424999000222", "message_id": "srv_msg_xj_2002"},
                }
            ).encode("utf-8"),
        )

    log_stream = io.StringIO()
    daemon = BridgeDaemon(
        client=ILinkClient(bot_token="secret_tok_q", transport=FnTransport(send_http)),
        state_store=sstore,
        webhook_url="https://orca.example.org/wh",
        owner_user_id="owner@im.wechat",
        logger=build_bridge_logger(secrets=("secret_tok_q",), stream=log_stream),
    )

    parser = build_parser()
    with OutboxServer(socket_path=sstore.outbox_socket_path, handler=daemon.handle_outbox_request):
        # 2a. Outbox socket reply with --from-bot / --chat-id / --task-title (0 gopass calls)
        args_outbox = parser.parse_args(
            [
                "--state-path",
                str(state_path),
                "reply",
                "m_q_1",
                "--from-bot",
                "Assistant",
                "--chat-id",
                "chat_sc_01",
                "--task-title",
                "单细胞课题",
                "--text",
                "单细胞课题已完成差异表达分析，共检出 312 个显著基因。",
            ]
        )
        rc1 = _run_outbound_command(
            args_outbox,
            is_reply=True,
            secret_store=GopassStore(runner=_forbid_gopass),
            state_store=sstore,
            out=io.StringIO(),
            err=io.StringIO(),
        )
        assert rc1 == 0

    # 2b. Direct path send with --direct + metadata flags
    def fake_gopass(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        raw = Credentials("secret_tok_q", "bot_1", user_id="owner@im.wechat").to_json()
        return subprocess.CompletedProcess(cmd, 0, stdout=raw, stderr="")

    args_direct = parser.parse_args(
        [
            "--state-path",
            str(state_path),
            "send",
            "--direct",
            "--from-bot",
            "Work",
            "--chat-id",
            "chat_work_02",
            "--task-title",
            "工程周报",
            "--text",
            "工程团队本周项目里程碑已全部同步完毕。",
        ]
    )
    rc2 = _run_outbound_command(
        args_direct,
        is_reply=False,
        secret_store=GopassStore(runner=fake_gopass),
        state_store=sstore,
        client_factory=lambda c: ILinkClient(bot_token=c.bot_token, transport=FnTransport(send_http)),
        out=io.StringIO(),
        err=io.StringIO(),
    )
    assert rc2 == 0

    final_state = sstore.load()
    assert final_state.get_updates_buf == "buf_keep"
    assert len(final_state.outbound_history) == 2

    rec1, rec2 = final_state.outbound_history
    assert rec1["in_reply_to_msg_id"] == "m_q_1"
    assert rec1["from_bot"] == "assistant"
    assert rec1["chat_id"] == "chat_sc_01"
    assert rec1["task_title"] == "单细胞课题"
    assert rec1["text_preview"].startswith("【Assistant｜单细胞课题】 单细胞课题已完成")
    assert "srv_msg_xt_1001" in rec1["server_message_ids"]
    assert "753424999000111" in rec1["server_message_ids"]
    assert "88" in rec1["server_message_ids"]

    assert rec2["in_reply_to_msg_id"] == ""
    assert rec2["from_bot"] == "work"
    assert rec2["chat_id"] == "chat_work_02"
    assert rec2["task_title"] == "工程周报"
    assert rec2["text_preview"].startswith("【Work｜工程周报】 工程团队本周项目里程碑")
    assert "753424999000222" in rec2["server_message_ids"]
    assert "srv_msg_xj_2002" in rec2["server_message_ids"]

    logs = log_stream.getvalue()
    assert "send_resp_keys=['message_id', 'ret', 'seq', 'svr_id']" in logs
    assert "secret_tok_q" not in logs


# ---------------------------------------------------------------------------
# 3. Thread-safe concurrent poll_once + outbox send NEVER clobber state.json
# ---------------------------------------------------------------------------


def test_concurrent_poll_and_outbox_never_clobber_cursor_or_outbound_history(
    tmp_path: Path,
) -> None:
    state_path = tmp_path / "state.json"
    sstore = StateStore(state_path)
    st = BridgeState(get_updates_buf="cursor_initial")
    StateStore.record_inbound(
        st,
        msg_id="m_seed",
        sender_id="owner@im.wechat",
        context_token="ctx_seed",
        timestamp="2026-12-03T21:00:00+08:00",
        text="初始消息",
        media_paths=[],
    )
    sstore.save(st)

    poll_in_flight = threading.Event()
    allow_poll_finish = threading.Event()
    send2_in_flight = threading.Event()
    allow_send2_finish = threading.Event()

    def poll_http(method: str, url: str, **kw: Any) -> HttpResponse:
        poll_in_flight.set()
        allow_poll_finish.wait(timeout=5.0)
        return HttpResponse(
            200,
            {},
            json.dumps({"ret": 0, "msgs": [], "get_updates_buf": "cursor_from_poll_v99"}).encode(),
        )

    send_call_num = 0

    def outbox_http(method: str, url: str, **kw: Any) -> HttpResponse:
        nonlocal send_call_num
        send_call_num += 1
        if send_call_num == 2:
            send2_in_flight.set()
            allow_send2_finish.wait(timeout=5.0)
        return HttpResponse(
            200,
            {},
            json.dumps({"ret": 0, "message_id": f"srv_conc_{send_call_num}"}).encode(),
        )

    daemon = BridgeDaemon(
        client=ILinkClient(bot_token="tok", transport=FnTransport(poll_http)),
        outbox_client=ILinkClient(bot_token="tok", transport=FnTransport(outbox_http)),
        state_store=sstore,
        webhook_url="https://orca.example.org/h",
        owner_user_id="owner@im.wechat",
        logger=build_bridge_logger(stream=io.StringIO()),
    )

    parser = build_parser()
    with OutboxServer(socket_path=sstore.outbox_socket_path, handler=daemon.handle_outbox_request):
        poll_thread = threading.Thread(target=daemon.poll_once, kwargs={"poll_timeout": 10.0})
        poll_thread.start()
        assert poll_in_flight.wait(timeout=2.0)

        # Send #1 completes WHILE poll_once is blocked inside getupdates!
        rc1 = _run_outbound_command(
            parser.parse_args(
                [
                    "--state-path",
                    str(state_path),
                    "send",
                    "--from-bot",
                    "assistant",
                    "--task-title",
                    "并发1",
                    "--text",
                    "轮询阻塞期间写入的第一条出站记录",
                ]
            ),
            is_reply=False,
            secret_store=GopassStore(runner=_forbid_gopass),
            state_store=sstore,
            out=io.StringIO(),
            err=io.StringIO(),
        )
        assert rc1 == 0

        # Start Send #2 and pause it mid-HTTP so poll_once saves cursor_from_poll_v99 BEFORE Send #2 saves!
        rc2_holder: list[int] = []

        def run_send2() -> None:
            rc2_holder.append(
                _run_outbound_command(
                    parser.parse_args(
                        [
                            "--state-path",
                            str(state_path),
                            "send",
                            "--from-bot",
                            "work",
                            "--task-title",
                            "并发2",
                            "--text",
                            "跨越游标更新写入的第二条出站记录",
                        ]
                    ),
                    is_reply=False,
                    secret_store=GopassStore(runner=_forbid_gopass),
                    state_store=sstore,
                    out=io.StringIO(),
                    err=io.StringIO(),
                )
            )

        t_send2 = threading.Thread(target=run_send2)
        t_send2.start()
        assert send2_in_flight.wait(timeout=2.0)

        # Now let poll_once finish and save cursor_from_poll_v99 first
        allow_poll_finish.set()
        poll_thread.join(timeout=2.0)

        # Now let Send #2 finish and save outbound #2 — MUST NOT clobber cursor_from_poll_v99!
        allow_send2_finish.set()
        t_send2.join(timeout=2.0)
        assert rc2_holder == [0]

    merged_state = sstore.load()
    assert merged_state.get_updates_buf == "cursor_from_poll_v99"
    assert [e["task_title"] for e in merged_state.outbound_history] == ["并发1", "并发2"]


# ---------------------------------------------------------------------------
# 4 & 5. Item-level & top-level ref_msg + ID-only Quote Cache restoration +
#        inbound self-quote + schema-key-only logging + structured webhook fields
# ---------------------------------------------------------------------------


def test_quote_routing_text_and_id_only_ref_msg_cache_and_schema_logging(
    tmp_path: Path,
) -> None:
    state_path = tmp_path / "state.json"
    sstore = StateStore(state_path)
    st = BridgeState()

    # Earlier inbound message from owner (to test quoting owner's own earlier message by ID)
    StateStore.record_inbound(
        st,
        msg_id="7534000000000000001",
        sender_id="owner@im.wechat",
        context_token="ctx_old_in",
        timestamp="2026-12-03T20:00:00+08:00",
        text="提醒我晚上九点检查备份脚本",
        media_paths=[],
        extra_msg_ids=["svr_in_owner_001"],
    )
    # Two outbound messages from different bots
    StateStore.record_outbound(
        st,
        in_reply_to_msg_id="7534000000000000001",
        client_ids=["wxclaw:1700-aaaa"],
        server_message_ids=["7534241084853922001", "svr_xt_101"],
        from_bot="bot:assistant",
        chat_id="chat_xt_99",
        task_title="备份巡检",
        text="Mac 端凭据库与备份脚本巡检全部正常，无需额外处理。",
        sent_at="2026-12-03T21:01:00+08:00",
    )
    StateStore.record_outbound(
        st,
        in_reply_to_msg_id="",
        client_ids=["wxclaw:1700-bbbb"],
        server_message_ids=["7534241084853922002"],
        from_bot="bot:work-assistant",
        chat_id="chat_xj_88",
        task_title="团队周报",
        text="本周工程项目周报草稿已生成，请确认是否提交。",
        sent_at="2026-12-03T21:05:00+08:00",
    )
    sstore.save(st)

    sensitive_quote_phrase = "本周工程项目周报草稿已生成"
    sensitive_reply_phrase = "确认可以提交周报"

    polls = iter(
        [
            # Cycle 1: Top-level msg.ref_msg with text (`title`), matching work bot's outbound message
            {
                "ret": 0,
                "get_updates_buf": "q_cur_1",
                "msgs": [
                    {
                        "message_id": "m_quote_text_1",
                        "from_user_id": "owner@im.wechat",
                        "message_type": 1,
                        "context_token": "ctx_qt_1",
                        "ref_msg": {
                            "title": f"{sensitive_quote_phrase}，请确认是否提交。",
                        },
                        "item_list": [
                            {"type": 1, "text_item": {"text": sensitive_reply_phrase}}
                        ],
                    }
                ],
            },
            # Cycle 2: ID-ONLY item.ref_msg (WeChat stripped title & message_item, left only svr_id!)
            # Matches assistant's outbound message 7534241084853922001 and restores ref_text + [引用: ...]
            {
                "ret": 0,
                "get_updates_buf": "q_cur_2",
                "msgs": [
                    {
                        "message_id": "m_quote_id_only_2",
                        "from_user_id": "owner@im.wechat",
                        "message_type": 1,
                        "context_token": "ctx_qt_2",
                        "item_list": [
                            {
                                "type": 1,
                                "text_item": {"text": "那顺便把定时频率改成每周一次"},
                                "ref_msg": {
                                    "svr_id": 7534241084853922001,
                                    "message_item": {"type": 1},
                                },
                            }
                        ],
                    }
                ],
            },
            # Cycle 3: ID-ONLY quote referencing owner's OWN earlier inbound message -> restores preview!
            {
                "ret": 0,
                "get_updates_buf": "q_cur_3",
                "msgs": [
                    {
                        "message_id": "m_quote_self_3",
                        "from_user_id": "owner@im.wechat",
                        "message_type": 1,
                        "context_token": "ctx_qt_3",
                        "ref_msg": {"message_id": "7534000000000000001"},
                        "item_list": [
                            {"type": 1, "text_item": {"text": "这条提醒先取消吧"}}
                        ],
                    }
                ],
            },
        ]
    )

    def ilink_http(method: str, url: str, **kw: Any) -> HttpResponse:
        if url.endswith("/ilink/bot/getupdates"):
            return HttpResponse(200, {}, json.dumps(next(polls)).encode("utf-8"))
        return HttpResponse(200, {}, b'{"ret":0}')

    webhooks: list[dict[str, Any]] = []
    log_stream = io.StringIO()
    daemon = BridgeDaemon(
        client=ILinkClient(bot_token="tok_priv", transport=FnTransport(ilink_http)),
        state_store=sstore,
        webhook_url="https://orca.example.org/wh_priv",
        owner_user_id="owner@im.wechat",
        inbox_root=tmp_path / "inbox",
        webhook_transport=FnTransport(
            lambda _m, _u, *, body=None, **_k: (
                webhooks.append(json.loads((body or b"{}").decode("utf-8")))
                or HttpResponse(200, {}, b'{"ok":true}')
            )
        ),
        logger=build_bridge_logger(secrets=("tok_priv", "https://orca.example.org/wh_priv"), stream=log_stream),
        coalesce_window_sec=0.0,
    )

    for _ in range(3):
        dispatched, _ = daemon.poll_once()
        assert dispatched == 1

    assert len(webhooks) == 3

    # Cycle 1 assertions: top-level ref_msg text match -> work-assistant
    wh1 = webhooks[0]
    assert wh1["ref_text"] == "本周工程项目周报草稿已生成，请确认是否提交。"
    assert wh1["text"] == f"[引用: {wh1['ref_text']}]\n{sensitive_reply_phrase}"
    assert wh1["matched_outbound"] is not None
    assert wh1["matched_outbound"]["from_bot"] == "bot:work-assistant"
    assert wh1["matched_outbound"]["orca_target"] == "bot:work-assistant"
    assert wh1["matched_outbound"]["match_kind"] == "text_fuzzy"
    assert wh1["matched_outbound"]["chat_id"] == "chat_xj_88"
    assert wh1["matched_inbound"] is None
    assert wh1["ref_unresolved"] is False
    assert wh1["recent_outbound"] == [
        "[21:05|bot:work-assistant|chat:chat_xj_88|团队周报]",
        "[21:01|bot:assistant|chat:chat_xt_99|备份巡检]",
    ]

    # Cycle 2 assertions: ID-only ref_msg (no title/text!) -> restored from outbound_history by svr_id -> assistant!
    wh2 = webhooks[1]
    expected_xt_preview = "Mac 端凭据库与备份脚本巡检全部正常，无需额外处理。"
    assert wh2["ref_text"] == expected_xt_preview
    assert wh2["text"] == f"[引用: {expected_xt_preview}]\n那顺便把定时频率改成每周一次"
    assert wh2["matched_outbound"] is not None
    assert wh2["matched_outbound"]["from_bot"] == "bot:assistant"
    assert wh2["matched_outbound"]["orca_target"] == "bot:assistant"
    assert wh2["matched_outbound"]["match_kind"] == "id_exact"
    assert wh2["matched_outbound"]["chat_id"] == "chat_xt_99"
    assert wh2["matched_outbound"]["task_title"] == "备份巡检"
    assert wh2["matched_inbound"] is None
    assert wh2["ref_unresolved"] is False

    # Cycle 3 assertions: ID-only ref_msg matching owner's earlier inbound message -> restored ref_text!
    wh3 = webhooks[2]
    assert wh3["ref_text"] == "提醒我晚上九点检查备份脚本"
    assert wh3["text"] == "[引用: 提醒我晚上九点检查备份脚本]\n这条提醒先取消吧"
    assert wh3["matched_outbound"] is None
    assert wh3["matched_inbound"] is not None
    assert wh3["matched_inbound"]["text_preview"] == "提醒我晚上九点检查备份脚本"
    assert wh3["ref_unresolved"] is False

    # Diagnostic schema logging MUST include keys & ref_ids, and ZERO user message text or secrets!
    logs = log_stream.getvalue()
    assert "Inbound quote/schema inspect" in logs
    assert "ref_msg_keys=['message_item', 'svr_id']" in logs
    assert "ref_ids=['7534241084853922001']" in logs
    assert sensitive_quote_phrase not in logs
    assert sensitive_reply_phrase not in logs
    assert "tok_priv" not in logs
    assert "wh_priv" not in logs
