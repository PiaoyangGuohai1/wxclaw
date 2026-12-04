"""Unit tests for the WYSIWYS in-memory hard approval gate (`approvals.py`) and standalone `wxclaw guard-hook` (`guard.py`)."""

from __future__ import annotations

import io
import json
import os
import sqlite3
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from wxclaw.bridge import BridgeDaemon, build_bridge_logger
from wxclaw.cli import build_parser, cmd_approve, cmd_exec, cmd_trash
from wxclaw.guard import check_wxclaw_gate, run_guard_hook_io
from wxclaw.outbox import OutboxServer
from wxclaw.protocol import HttpResponse, ILinkClient, MessageItemType
from wxclaw.store import StateStore


class _FnTransport:
    def __init__(self, fn: Any) -> None:
        self._fn = fn

    def request(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        return self._fn(method, url, **kwargs)


def test_wysiwys_approval_gate_strict_quote_voice_reject_trash_and_cancel(tmp_path: Path) -> None:
    state_dir = tmp_path / "state"
    sstore = StateStore(state_dir / "state.db")
    sstore.upsert_inbound(
        msg_id="m_seed_1",
        sender_id="owner@im.wechat",
        context_token="ctx_seed_1",
        timestamp="2026-12-04T09:00:00+08:00",
        text="Hello",
        media_paths=[],
        status="delivered",
    )

    sent_wechat_msgs: list[dict[str, Any]] = []
    webhook_payloads: list[dict[str, Any]] = []
    updates_queue: list[dict[str, Any]] = []
    srv_seq = 5000

    def ilink_http(method: str, url: str, *, body: bytes | None = None, **kw: Any) -> HttpResponse:
        nonlocal srv_seq
        if url.endswith("/ilink/bot/sendmessage"):
            req = json.loads((body or b"{}").decode("utf-8"))
            sent_wechat_msgs.append(req)
            srv_seq += 1
            return HttpResponse(
                200,
                {},
                json.dumps({"ret": 0, "message_id": f"srv_card_{srv_seq}"}).encode("utf-8"),
            )
        if url.endswith("/ilink/bot/getupdates"):
            batch = updates_queue.pop(0) if updates_queue else {"ret": 0, "msgs": []}
            return HttpResponse(200, {}, json.dumps(batch).encode("utf-8"))
        return HttpResponse(200, {}, b'{"ret":0}')

    def wh_http(method: str, url: str, *, body: bytes | None = None, **kw: Any) -> HttpResponse:
        webhook_payloads.append(json.loads((body or b"{}").decode("utf-8")))
        return HttpResponse(200, {}, b'{"ok":true}')

    daemon = BridgeDaemon(
        client=ILinkClient(bot_token="tok_apr", transport=_FnTransport(ilink_http)),
        state_store=sstore,
        webhook_url="https://hooks.orca.dev/hooks/apr_test",
        owner_user_id="owner@im.wechat",
        webhook_transport=_FnTransport(wh_http),
        logger=build_bridge_logger(secrets=("tok_apr",), stream=io.StringIO()),
    )

    non_git_doc = tmp_path / "notes" / "draft_report.docx"
    non_git_doc.parent.mkdir(parents=True)
    non_git_doc.write_bytes(b"important non-git document bytes")

    parser = build_parser()
    with OutboxServer(socket_path=sstore.outbox_socket_path, handler=daemon.handle_outbox_request):
        # 1. Propose `file_ops` trash card
        prop_out = io.StringIO()
        rc_prop = cmd_approve(
            parser.parse_args(
                [
                    "--state-path",
                    str(sstore.state_path),
                    "approve",
                    "propose",
                    "--from-bot",
                    "assistant",
                    "--task-title",
                    "Clean Notes",
                    "--kind",
                    "file_ops",
                    "--file-op",
                    "trash",
                    str(non_git_doc),
                ]
            ),
            state_store=sstore,
            out=prop_out,
            err=io.StringIO(),
        )
        assert rc_prop == 0
        prop_res = json.loads(prop_out.getvalue())
        apr_id = prop_res["approval_id"]
        card_srv_id = prop_res["server_message_id"]
        assert card_srv_id == "srv_card_5001"

        # Premature `wxclaw exec` BEFORE owner approval MUST be denied!
        err_early = io.StringIO()
        assert (
            cmd_exec(
                parser.parse_args(["--state-path", str(sstore.state_path), "exec", apr_id]),
                state_store=sstore,
                out=io.StringIO(),
                err=err_early,
            )
            == 1
        )
        assert "尚未获主人微信引用确认" in err_early.getvalue()
        assert non_git_doc.is_file()

        # 2. Voice message quoting the card saying "确认" MUST NOT approve (keeps pending & sends owner notice)
        updates_queue.append(
            {
                "ret": 0,
                "get_updates_buf": "c_v1",
                "msgs": [
                    {
                        "message_id": "m_voice_ok",
                        "from_user_id": "owner@im.wechat",
                        "item_list": [
                            {
                                "type": MessageItemType.VOICE,
                                "voice_item": {"text": "确认"},
                                "ref_msg": {"message_item": {"msg_id": card_srv_id}},
                            }
                        ],
                    }
                ],
            }
        )
        daemon.poll_once()
        assert webhook_payloads[-1]["approval_event"]["status"] == "voice_rejected_need_text"
        assert daemon.approval_manager.get_status(apr_id)["status"] == "pending"

        # 3. Exact typed quote reply "ok" approves the card and dispatches singleton `approval_event`
        updates_queue.append(
            {
                "ret": 0,
                "get_updates_buf": "c_t1",
                "msgs": [
                    {
                        "message_id": "m_text_ok",
                        "from_user_id": "owner@im.wechat",
                        "item_list": [
                            {
                                "type": MessageItemType.TEXT,
                                "text_item": {"text": "ok"},
                                "ref_msg": {"message_item": {"msg_id": card_srv_id}},
                            }
                        ],
                    }
                ],
            }
        )
        daemon.poll_once()
        assert webhook_payloads[-1]["approval_event"]["status"] == "approved"
        assert webhook_payloads[-1]["approval_event"]["approval_id"] == apr_id

        # 4. Execute `wxclaw exec <APR-id>` -> moves file to 7-day trash & sends WeChat receipt
        exec_out = io.StringIO()
        rc_exec = cmd_exec(
            parser.parse_args(["--state-path", str(sstore.state_path), "exec", apr_id]),
            state_store=sstore,
            out=exec_out,
            err=io.StringIO(),
        )
        assert rc_exec == 0
        exec_json = json.loads(exec_out.getvalue())
        assert exec_json["ok"] is True
        assert exec_json["status"] == "consumed"
        assert not non_git_doc.exists()

        # 5. Restore from 7-day trash with `wxclaw trash restore <APR-id>`
        tr_list_out = io.StringIO()
        assert (
            cmd_trash(
                parser.parse_args(["--state-path", str(sstore.state_path), "trash", "list", "--json"]),
                state_store=sstore,
                out=tr_list_out,
                err=io.StringIO(),
            )
            == 0
        )
        assert len(json.loads(tr_list_out.getvalue())) == 1

        assert (
            cmd_trash(
                parser.parse_args(["--state-path", str(sstore.state_path), "trash", "restore", apr_id]),
                state_store=sstore,
                out=io.StringIO(),
                err=io.StringIO(),
            )
            == 0
        )
        assert non_git_doc.read_bytes() == b"important non-git document bytes"

        # 6. Propose an `argv` card and cancel via `wxclaw approve cancel`
        p2_out = io.StringIO()
        assert (
            cmd_approve(
                parser.parse_args(
                    [
                        "--state-path",
                        str(sstore.state_path),
                        "approve",
                        "propose",
                        "--from-bot",
                        "front",
                        "--kind",
                        "argv",
                        "--",
                        "echo",
                        "hello",
                    ]
                ),
                state_store=sstore,
                out=p2_out,
                err=io.StringIO(),
            )
            == 0
        )
        apr2 = json.loads(p2_out.getvalue())["approval_id"]

        c_out = io.StringIO()
        assert (
            cmd_approve(
                parser.parse_args(
                    ["--state-path", str(sstore.state_path), "approve", "cancel", apr2, "--json"]
                ),
                state_store=sstore,
                out=c_out,
                err=io.StringIO(),
            )
            == 0
        )
        assert json.loads(c_out.getvalue())["status"] == "cancelled"


def test_tampered_file_after_approval_is_rejected_at_consume(tmp_path: Path) -> None:
    sstore = StateStore(tmp_path / "state" / "state.db")
    sstore.upsert_inbound(
        msg_id="m1",
        sender_id="owner@im.wechat",
        context_token="ctx1",
        timestamp="2026-12-04T09:00:00+08:00",
        text="hi",
        media_paths=[],
    )
    target_file = tmp_path / "data" / "report.csv"
    target_file.parent.mkdir()
    target_file.write_text("col1,col2\n1,2\n", encoding="utf-8")

    daemon = BridgeDaemon(
        client=ILinkClient(
            bot_token="tok",
            transport=_FnTransport(
                lambda _m, _u, **_k: HttpResponse(200, {}, b'{"ret":0,"message_id":"srv_t_1"}')
            ),
        ),
        state_store=sstore,
        webhook_url="https://hooks.orca.dev/hooks/t",
        owner_user_id="owner@im.wechat",
        logger=build_bridge_logger(secrets=("tok",), stream=io.StringIO()),
    )

    parser = build_parser()
    with OutboxServer(socket_path=sstore.outbox_socket_path, handler=daemon.handle_outbox_request):
        p_out = io.StringIO()
        cmd_approve(
            parser.parse_args(
                [
                    "--state-path",
                    str(sstore.state_path),
                    "approve",
                    "propose",
                    "--from-bot",
                    "front",
                    "--kind",
                    "file_ops",
                    "--file-op",
                    "delete",
                    str(target_file),
                ]
            ),
            state_store=sstore,
            out=p_out,
            err=io.StringIO(),
        )
        apr_id = json.loads(p_out.getvalue())["approval_id"]

        daemon.approval_manager.evaluate_raw_inbound(
            msg={},
            item_list=[
                {
                    "type": MessageItemType.TEXT,
                    "text_item": {"text": "确认"},
                    "ref_msg": {"message_item": {"msg_id": "srv_t_1"}},
                }
            ],
            msg_id="m_ok_t",
        )

        # Mutate file AFTER approval -> consume MUST fail closed!
        target_file.write_text("col1,col2\n1,2\nMODIFIED_AFTER_APPROVAL\n", encoding="utf-8")
        err_buf = io.StringIO()
        rc = cmd_exec(
            parser.parse_args(["--state-path", str(sstore.state_path), "exec", apr_id]),
            state_store=sstore,
            out=io.StringIO(),
            err=err_buf,
        )
        assert rc == 1
        assert "不一致" in err_buf.getvalue()
        assert target_file.is_file()


def test_standalone_guard_hook_session_scoping_policies_and_fast_path(tmp_path: Path) -> None:
    fake_home = tmp_path / "home"
    work_dir = tmp_path / "work"
    safe_tmp = tmp_path / "safe_tmp"
    for d in (fake_home, work_dir, safe_tmp):
        d.mkdir(parents=True)

    # Create mock Orca `agent-session-domain.db` with:
    # - `desktop-uuid-1111-...`: normal desktop chat -> NOT gated
    # - `wechat-root-2222-...`: WeChat ClawBot chat -> GATED
    # - `worker-child-3333-...`: worker spawned by `wechat-root-2222-...` -> GATED via coordinator hop!
    orca_db = tmp_path / "agent-session-domain.db"
    conn = sqlite3.connect(str(orca_db))
    conn.executescript(
        """
        CREATE TABLE agent_session_records (session_id TEXT PRIMARY KEY, record_json TEXT);
        CREATE TABLE journal_items (session_id TEXT, ordinal INTEGER, payload_json TEXT);
        """
    )
    desktop_sid = "11111111-1111-1111-1111-111111111111"
    wechat_sid = "22222222-2222-2222-2222-222222222222"
    worker_sid = "33333333-3333-3333-3333-333333333333"
    conn.execute(
        "INSERT INTO agent_session_records VALUES (?, ?)",
        (desktop_sid, json.dumps({"conversationName": "Desktop Refactor Chat"})),
    )
    conn.execute(
        "INSERT INTO agent_session_records VALUES (?, ?)",
        (wechat_sid, json.dumps({"conversationName": "WeChat ClawBot: owner"})),
    )
    conn.execute(
        "INSERT INTO agent_session_records VALUES (?, ?)",
        (worker_sid, json.dumps({"conversationName": "Dispatched Worker"})),
    )
    conn.execute(
        "INSERT INTO journal_items VALUES (?, 0, ?)",
        (
            worker_sid,
            f"Your coordinator's Orca session ID is: orca_session_id:{wechat_sid}",
        ),
    )
    conn.commit()
    conn.close()

    non_git_file = work_dir / "precious.xlsx"
    non_git_file.write_bytes(b"spreadsheet")

    inproc_budget_ms = 50.0 if os.environ.get("CI") else 10.0

    # 1. Desktop session (no ORCA_AGENT_SESSION_ID) -> instant allow (<10ms locally, <50ms on CI)
    t0 = time.perf_counter()
    assert (
        check_wxclaw_gate(
            "Bash",
            {"command": f"rm -rf {non_git_file} && git push"},
            env={},
            cwd=str(work_dir),
            home=fake_home,
            db_path=orca_db,
        )
        is None
    )
    assert (time.perf_counter() - t0) * 1000.0 < inproc_budget_ms

    # 2. Desktop session inside Orca (`desktop_sid`) -> allowed!
    assert (
        check_wxclaw_gate(
            "Bash",
            {"command": "git push origin main"},
            env={"ORCA_AGENT_SESSION_ID": desktop_sid},
            cwd=str(work_dir),
            home=fake_home,
            db_path=orca_db,
        )
        is None
    )

    # 3. WeChat session (`wechat_sid`) AND spawned worker (`worker_sid`) -> enforced!
    for sid in (wechat_sid, worker_sid):
        env_wx = {"ORCA_AGENT_SESSION_ID": sid}
        # Denies non-Git rm, git push, gmail send, self-protection SOUL.md & --state-path & extra exec args
        assert check_wxclaw_gate(
            "Bash",
            {"command": f"rm {non_git_file}"},
            env=env_wx,
            cwd=str(work_dir),
            home=fake_home,
            db_path=orca_db,
            safe_temp_roots=[str(safe_tmp)],
        ) is not None
        assert check_wxclaw_gate(
            "Bash",
            {"command": "git push origin main"},
            env=env_wx,
            cwd=str(work_dir),
            home=fake_home,
            db_path=orca_db,
        ) is not None
        assert check_wxclaw_gate(
            "Bash",
            {"command": "orca gmail send gmail:draft:123"},
            env=env_wx,
            cwd=str(work_dir),
            home=fake_home,
            db_path=orca_db,
        ) is not None
        assert check_wxclaw_gate(
            "write_file",
            {"Path": str(fake_home / ".orca" / "bots" / "front-desk" / "SOUL.md")},
            env=env_wx,
            cwd=str(work_dir),
            home=fake_home,
            db_path=orca_db,
        ) is not None
        assert check_wxclaw_gate(
            "Bash",
            {"command": "wxclaw --state-path /tmp/fake.db exec APR-1234"},
            env=env_wx,
            cwd=str(work_dir),
            home=fake_home,
            db_path=orca_db,
        ) is not None
        assert check_wxclaw_gate(
            "Bash",
            {"command": "wxclaw exec APR-1234 --extra"},
            env=env_wx,
            cwd=str(work_dir),
            home=fake_home,
            db_path=orca_db,
        ) is not None

        # Allows `/tmp` scratch cleanup, read-only commands, and exact single-arg `wxclaw exec APR-7F3A`
        tmp_scratch = safe_tmp / "scratch.txt"
        tmp_scratch.write_text("temp", encoding="utf-8")
        assert (
            check_wxclaw_gate(
                "Bash",
                {"command": f"rm {tmp_scratch} && git status && orca bot list --json && wxclaw exec APR-7F3A"},
                env=env_wx,
                cwd=str(work_dir),
                home=fake_home,
                db_path=orca_db,
                safe_temp_roots=[str(safe_tmp)],
            )
            is None
        )

    # 4. Both Claude Code (`tool_name`) and Antigravity (`toolCall`) JSON protocols
    cc_deny = json.loads(
        run_guard_hook_io(
            json.dumps({"tool_name": "Bash", "tool_input": {"command": "sudo ls"}}),
            env={"WXCLAW_GATE_ENFORCE": "1"},
            cwd=str(work_dir),
            home=fake_home,
        )
    )
    assert cc_deny["hookSpecificOutput"]["permissionDecision"] == "deny"

    agy_deny = json.loads(
        run_guard_hook_io(
            json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": "git push"}}}),
            env={"WXCLAW_GATE_ENFORCE": "1"},
            cwd=str(work_dir),
            home=fake_home,
        )
    )
    assert agy_deny["decision"] == "deny"

    agy_allow = json.loads(
        run_guard_hook_io(
            json.dumps({"toolCall": {"name": "run_command", "args": {"CommandLine": "git push"}}}),
            env={},
            cwd=str(work_dir),
            home=fake_home,
        )
    )
    assert agy_allow == {"decision": "allow"}

    # 5. Fast-path latency: in-process (<10ms locally, <50ms on CI) and subprocess CLI (`wxclaw.entrypoint guard-hook`)
    payload = json.dumps({"tool_name": "Bash", "tool_input": {"command": "rm -rf /tmp/x"}})
    inproc_t0 = time.perf_counter()
    assert run_guard_hook_io(payload, env={}, cwd=str(work_dir), home=fake_home) == ""
    assert (time.perf_counter() - inproc_t0) * 1000.0 < inproc_budget_ms

    clean_env = {"PATH": "/usr/bin:/bin"}
    cmd = [sys.executable, "-m", "wxclaw.entrypoint", "guard-hook"]
    # Warm-up run
    subprocess.run(cmd, input=payload, text=True, capture_output=True, env=clean_env, check=True)
    timings_ms: list[float] = []
    for _ in range(3):
        s_t0 = time.perf_counter()
        proc = subprocess.run(cmd, input=payload, text=True, capture_output=True, env=clean_env, check=True)
        timings_ms.append((time.perf_counter() - s_t0) * 1000.0)
        assert proc.stdout == ""
    # Shared GitHub Actions macOS VMs have ~90-150ms Python startup overhead vs ~30ms locally.
    budget_ms = 500.0 if os.environ.get("CI") else 60.0
    assert min(timings_ms) < budget_ms
