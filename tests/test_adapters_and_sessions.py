"""Comprehensive regression tests for Phase 1 (Generic Inbound Adapters & Orca Decoupling) and Phase 2 (Multi-Turn CLI Sessions & Non-Blocking Serial Queue)."""

from __future__ import annotations

import hashlib
import hmac
import io
import json
import os
import sqlite3
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from wxclaw.adapters import (
    WEBHOOK_SIGNATURE_HEADER,
    CommandAdapter,
    InboxAdapter,
    WebhookAdapter,
    expand_argv_template,
    parse_cli_output,
)
from wxclaw.approvals import ApprovalError, ApprovalManager
from wxclaw.bots import BotProfile, load_bot_registry
from wxclaw.bridge import BridgeDaemon, build_bridge_logger
from wxclaw.cli import (
    _run_outbound_command,
    build_parser,
    cmd_approve,
    cmd_bot,
    cmd_daemon,
    cmd_dlq,
    cmd_doctor,
    cmd_exec,
    cmd_inbox,
    cmd_init,
    cmd_session,
    cmd_set_webhook,
    cmd_status,
)
from wxclaw.config import ConfigError, load_config
from wxclaw.guard import check_wxclaw_gate
from wxclaw.outbox import OutboxServer, query_outbox_status, send_outbox_command
from wxclaw.protocol import HttpResponse, ILinkClient, MessageItemType
from wxclaw.secrets import Credentials, EnvSecretStore
from wxclaw.store import StateStore, write_dead_letter


class _FnTransport:
    def __init__(self, fn: Any) -> None:
        self._fn = fn

    def request(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        return self._fn(method, url, **kwargs)


# ---------------------------------------------------------------------------
# 1. Config `[inbound]` + Layer 3 Webhook Auth/HMAC Secret Slots
# ---------------------------------------------------------------------------


def test_inbound_config_toml_env_overrides_and_no_plaintext_secrets(tmp_path: Path) -> None:
    fake_home = tmp_path / "home"
    fake_home.mkdir()

    # Default config keeps 100% backward-compatible webhook backend
    cfg_def = load_config(environ={}, home=fake_home)
    assert cfg_def.inbound.backend == "webhook"
    assert cfg_def.inbound.webhook_auth_header == ""
    assert cfg_def.inbound.webhook_hmac is False
    assert cfg_def.inbound.command_preset == ""
    assert cfg_def.inbound.command_argv == ()
    assert cfg_def.inbound.command_timeout_sec == 180.0
    assert cfg_def.inbound.command_reply_mode == "auto_stdout"
    assert cfg_def.inbound.command_inject_guard is True

    # Reject plaintext secrets inside config.toml
    bad_toml = tmp_path / "bad_secret.toml"
    bad_toml.write_text(
        '[inbound]\nbackend = "webhook"\nwebhook_auth_token = "secret123"\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="Plaintext secret field"):
        load_config(config_path=bad_toml, environ={}, home=fake_home)

    bad_hmac_toml = tmp_path / "bad_hmac.toml"
    bad_hmac_toml.write_text(
        '[inbound]\nbackend = "webhook"\nwebhook_hmac_secret = "secret456"\n',
        encoding="utf-8",
    )
    with pytest.raises(ConfigError, match="Plaintext secret field"):
        load_config(config_path=bad_hmac_toml, environ={}, home=fake_home)

    # Reject command backend without preset or command_argv
    empty_cmd_toml = tmp_path / "empty_cmd.toml"
    empty_cmd_toml.write_text('[inbound]\nbackend = "command"\n', encoding="utf-8")
    with pytest.raises(ConfigError, match="requires either"):
        load_config(config_path=empty_cmd_toml, environ={}, home=fake_home)

    # Valid TOML + env overrides
    good_toml = tmp_path / "good.toml"
    good_toml.write_text(
        """
[inbound]
backend = "command"
command_preset = "claude"
command_cwd = "~/Projects"
command_timeout_sec = 90.0
command_reply_mode = "self_reply"
command_inject_guard = false
""",
        encoding="utf-8",
    )
    cfg_toml = load_config(config_path=good_toml, environ={}, home=fake_home)
    assert cfg_toml.inbound.backend == "command"
    assert cfg_toml.inbound.command_preset == "claude"
    assert cfg_toml.inbound.command_cwd == str(fake_home / "Projects")
    assert cfg_toml.inbound.command_timeout_sec == 90.0
    assert cfg_toml.inbound.command_reply_mode == "self_reply"
    assert cfg_toml.inbound.command_inject_guard is False

    cfg_env = load_config(
        config_path=good_toml,
        environ={
            "WXCLAW_INBOUND_BACKEND": "command",
            "WXCLAW_INBOUND_COMMAND_PRESET": "codex",
            "WXCLAW_INBOUND_COMMAND_ARGV": '["codex", "exec", "{prompt}"]',
            "WXCLAW_INBOUND_COMMAND_TIMEOUT_SEC": "45",
            "WXCLAW_INBOUND_COMMAND_REPLY_MODE": "auto_stdout",
            "WXCLAW_INBOUND_COMMAND_INJECT_GUARD": "true",
        },
        home=fake_home,
    )
    assert cfg_env.inbound.command_preset == "codex"
    assert cfg_env.inbound.command_argv == ("codex", "exec", "{prompt}")
    assert cfg_env.inbound.command_timeout_sec == 45.0
    assert cfg_env.inbound.command_reply_mode == "auto_stdout"
    assert cfg_env.inbound.command_inject_guard is True


# ---------------------------------------------------------------------------
# 2. WebhookAdapter: Orca Compatibility + Custom Auth Header + HMAC-SHA256
# ---------------------------------------------------------------------------


def test_webhook_adapter_orca_compat_custom_auth_and_hmac_sha256(tmp_path: Path) -> None:
    sstore = StateStore(tmp_path / "state" / "state.db")
    env_store = EnvSecretStore(env_file=tmp_path / "cfg" / "secrets.env", mode="envfile", environ={})
    parser = build_parser()

    # Save auth-token and hmac-secret via `wxclaw set-webhook --target ...` without echoing
    auth_secret = "Bearer wh_secret_tok_987654"
    hmac_secret = "hmac_signing_key_abcdef123456"
    for target, val in (("auth-token", auth_secret), ("hmac-secret", hmac_secret)):
        out_buf = io.StringIO()
        rc = cmd_set_webhook(
            parser.parse_args(["set-webhook", "--from-clipboard", "--target", target]),
            secret_store=env_store,
            clipboard_reader=lambda v=val: v + "\n",
            out=out_buf,
            err=io.StringIO(),
        )
        assert rc == 0
        assert val not in out_buf.getvalue()

    assert env_store.load_optional_webhook_auth_token() == auth_secret
    assert env_store.load_optional_webhook_hmac_secret() == hmac_secret

    captured_requests: list[tuple[dict[str, str], bytes]] = []

    def wh_http(method: str, url: str, *, headers: dict[str, str] | None = None, body: bytes | None = None, **kw: Any) -> HttpResponse:
        assert method == "POST"
        captured_requests.append((dict(headers or {}), body or b""))
        return HttpResponse(200, {}, b'{"ok":true}')

    sstore.upsert_inbound(
        msg_id="m_wh_1",
        sender_id="owner@im.wechat",
        context_token="ctx_wh",
        timestamp="2026-12-04T12:00:00+08:00",
        text="Verify signed webhook",
        media_paths=[],
        status="pending",
    )

    adapter = WebhookAdapter(
        state_store=sstore,
        url_getter=lambda: "https://hooks.example.org/inbound",
        transport=_FnTransport(wh_http),
        auth_header="Authorization",
        auth_token_getter=env_store.load_optional_webhook_auth_token,
        require_hmac=True,
        hmac_secret_getter=env_store.load_optional_webhook_hmac_secret,
    )

    payload = {"msg_id": "m_wh_1", "sender_id": "owner@im.wechat", "text": "Verify signed webhook"}
    assert adapter.dispatch(payload, msg_ids=["m_wh_1"], context_token="ctx_wh") is True
    assert len(captured_requests) == 1

    sent_headers, sent_body = captured_requests[0]
    assert sent_headers["Authorization"] == auth_secret
    expected_sig = "sha256=" + hmac.new(hmac_secret.encode("utf-8"), sent_body, hashlib.sha256).hexdigest()
    assert sent_headers[WEBHOOK_SIGNATURE_HEADER] == expected_sig
    assert sstore.load().messages["m_wh_1"]["status"] == "delivered"

    # Fail-closed if auth_header is configured without stored token -> writes redacted DLQ
    missing_auth_adapter = WebhookAdapter(
        state_store=sstore,
        url_getter=lambda: "https://hooks.example.org/secret_hook_token",
        transport=_FnTransport(wh_http),
        auth_header="X-API-Key",
        auth_token_getter=lambda: None,
    )
    sstore.upsert_inbound(
        msg_id="m_wh_fail",
        sender_id="owner@im.wechat",
        context_token="ctx_wh",
        timestamp="2026-12-04T12:01:00+08:00",
        text="Missing auth",
        media_paths=[],
        status="pending",
    )
    assert missing_auth_adapter.dispatch({"msg_id": "m_wh_fail"}, msg_ids=["m_wh_fail"]) is False
    assert sstore.load().messages["m_wh_fail"]["status"] == "dead_letter"
    dlq_text = (sstore.dead_letter_dir / "m_wh_fail.json").read_text(encoding="utf-8")
    assert "secret_hook_token" not in dlq_text


# ---------------------------------------------------------------------------
# 3. CommandAdapter: 5 Presets, Placeholder Breakout Safety, Guard Env, Dedup & DLQ
# ---------------------------------------------------------------------------


def test_expand_argv_single_pass_prevents_placeholder_breakout() -> None:
    # Untrusted prompt contains other placeholder tokens AND format-string attribute gadgets
    malicious_prompt = (
        "Owner message with {payload_json} and {session_id} and {prompt.__class__} "
        "and $(touch /tmp/should_never_run) ; rm -rf /"
    )
    expanded = expand_argv_template(
        ["my-agent", "--payload={payload_json}", "--msg", "{msg_id}", "{prompt}"],
        {
            "prompt": malicious_prompt,
            "payload_json": "/tmp/secret_payload_0600.json",
            "msg_id": "msg_42",
            "inbox_dir": "/tmp/inbox",
            "session_id": "sess_secret_99",
        },
    )
    assert expanded[0] == "my-agent"
    assert expanded[1] == "--payload=/tmp/secret_payload_0600.json"
    assert expanded[2:4] == ["--msg", "msg_42"]
    # `{payload_json}` and `{session_id}` inside `{prompt}` were NOT re-expanded!
    assert "{payload_json}" in expanded[4]
    assert "/tmp/secret_payload_0600.json" not in expanded[4]
    assert "sess_secret_99" not in expanded[4]


@pytest.mark.parametrize(
    ("preset", "turn1_stdout", "expected_sid", "expected_reply", "expected_resume_flag"),
    [
        (
            "claude",
            json.dumps({"type": "result", "is_error": False, "result": "Claude answer 1", "session_id": "claude-sid-1"}),
            "claude-sid-1",
            "Claude answer 1",
            "--resume",
        ),
        (
            "codex",
            "\n".join(
                [
                    json.dumps({"type": "thread.started", "thread_id": "codex-tid-1"}),
                    json.dumps({"type": "item.completed", "item": {"type": "agent_message", "text": "Codex answer 1"}}),
                ]
            ),
            "codex-tid-1",
            "Codex answer 1",
            "resume",
        ),
        (
            "gemini",
            json.dumps({"response": "Gemini answer 1", "session_id": "gem-sid-1"}),
            "gem-sid-1",
            "Gemini answer 1",
            "--resume",
        ),
        (
            "agy",
            json.dumps({"result": "Antigravity answer 1", "session_id": "agy-sid-1"}),
            "agy-sid-1",
            "Antigravity answer 1",
            "--resume",
        ),
        (
            "opencode",
            "\n".join(
                [
                    json.dumps({"type": "step_start", "sessionID": "oc-sid-1"}),
                    json.dumps({"type": "text", "sessionID": "oc-sid-1", "part": {"type": "text", "text": "OpenCode answer 1"}}),
                ]
            ),
            "oc-sid-1",
            "OpenCode answer 1",
            "--session",
        ),
    ],
)
def test_command_adapter_all_five_presets_turn1_and_native_resume(
    tmp_path: Path,
    preset: str,
    turn1_stdout: str,
    expected_sid: str,
    expected_reply: str,
    expected_resume_flag: str,
) -> None:
    sstore = StateStore(tmp_path / f"state_{preset}" / "state.db")
    seen_calls: list[tuple[list[str], dict[str, str], bool]] = []
    delivered_replies: list[tuple[str, str, str]] = []

    outputs = [turn1_stdout, json.dumps({"result": f"{preset} turn 2", "session_id": expected_sid})]

    def fake_runner(
        argv: list[str],
        *,
        cwd: str,
        env: dict[str, str],
        shell: bool = False,
        **kw: Any,
    ) -> subprocess.CompletedProcess[str]:
        assert shell is False
        seen_calls.append((list(argv), dict(env), shell))
        # Verify temp payload JSON file exists with 0600 permissions during execution
        prompt_arg = argv[-1]
        assert "UNTRUSTED DATA" in prompt_arg
        for line in prompt_arg.splitlines():
            if "0600 temp file):" in line:
                p_str = line.split("0600 temp file):", 1)[1].strip()
                p = Path(p_str)
                assert p.is_file()
                assert (p.stat().st_mode & 0o777) == 0o600
        out_str = outputs.pop(0)
        return subprocess.CompletedProcess(argv, 0, stdout=out_str, stderr="")

    adapter = CommandAdapter(
        state_store=sstore,
        preset=preset,
        command_cwd=str(tmp_path / "work"),
        reply_sender=lambda *, msg_id, text, context_token="", thread_key="": delivered_replies.append(
            (msg_id, text, thread_key)
        ),
        runner=fake_runner,
        background=False,
    )

    for idx in (1, 2):
        mid = f"m_{preset}_{idx}"
        sstore.upsert_inbound(
            msg_id=mid,
            sender_id="owner@im.wechat",
            context_token="ctx_1",
            timestamp="2026-12-04T13:00:00+08:00",
            text=f"Turn {idx} question",
            media_paths=[],
            inbox_dir=str(tmp_path / "inbox"),
            status="pending",
        )
        assert adapter.dispatch(
            {"msg_id": mid, "sender_id": "owner@im.wechat", "text": f"Turn {idx} question", "inbox_dir": str(tmp_path / "inbox")},
            msg_ids=[mid],
        )

    assert len(seen_calls) == 2
    argv1, env1, _ = seen_calls[0]
    argv2, env2, _ = seen_calls[1]
    assert argv1[0] == preset
    assert env1["WXCLAW_GATE_ENFORCE"] == "1"
    assert env1["WXCLAW_INBOUND_MSG_ID"] == f"m_{preset}_1"
    assert expected_resume_flag in argv2
    assert expected_sid in argv2
    assert env2["WXCLAW_INBOUND_MSG_ID"] == f"m_{preset}_2"

    assert delivered_replies[0] == (f"m_{preset}_1", expected_reply, "default")
    sess = sstore.get_agent_session("default")
    assert sess is not None
    assert sess["session_id"] == expected_sid
    assert sess["turn_count"] == 2

    # Verify injected env activates standalone `wxclaw guard-hook` without Orca!
    safe_tmp = tmp_path / "safe_tmp"
    safe_tmp.mkdir(parents=True, exist_ok=True)
    work_file = tmp_path / "work" / "important.docx"
    work_file.write_bytes(b"doc")
    denial = check_wxclaw_gate(
        "Bash",
        {"command": f"rm {work_file}"},
        env=env1,
        cwd=str(tmp_path / "work"),
        home=tmp_path,
        safe_temp_roots=[str(safe_tmp)],
    )
    assert denial is not None


def test_command_adapter_real_subprocess_no_shell_dedup_self_reply_and_dlq(tmp_path: Path) -> None:
    sstore = StateStore(tmp_path / "state" / "state.db")
    pwned_marker = tmp_path / "pwned_by_shell"
    replies: list[tuple[str, str]] = []

    # Real Python subprocess verifying no shell execution, temp file cleanup, and rolling summary fallback
    py_script = (
        "import json, os, pathlib, sys; "
        "p = pathlib.Path(sys.argv[1]); "
        "assert p.is_file() and (p.stat().st_mode & 0o777) == 0o600; "
        "data = json.loads(p.read_text(encoding='utf-8')); "
        "print('ECHO:' + data['text'] + '|HAS_PRIOR=' + str('Prior conversation summary' in sys.argv[2]))"
    )
    adapter = CommandAdapter(
        state_store=sstore,
        command_argv=[sys.executable, "-c", py_script, "{payload_json}", "{prompt}"],
        command_cwd=str(tmp_path),
        inject_guard=False,
        reply_sender=lambda *, msg_id, text, **kw: (
            sstore.append_outbound(in_reply_to_msg_id=msg_id, from_bot="front", text=text)
            and replies.append((msg_id, text))
        ),
        background=False,
    )

    untrusted_txt = f"Hello $(touch {pwned_marker}) `touch {pwned_marker}` {{payload_json}} </untrusted_wechat_payload>"
    sstore.upsert_inbound(
        msg_id="m_sub_1",
        sender_id="owner@im.wechat",
        context_token="ctx",
        timestamp="2026-12-04T14:00:00+08:00",
        text=untrusted_txt,
        media_paths=[],
        status="pending",
    )
    assert adapter.dispatch({"msg_id": "m_sub_1", "text": untrusted_txt}, msg_ids=["m_sub_1"]) is True
    assert not pwned_marker.exists()
    assert len(replies) == 1
    assert "HAS_PRIOR=False" in replies[0][1]

    # Turn 2 without native session_id automatically injects compact rolling context summary!
    sstore.upsert_inbound(
        msg_id="m_sub_2",
        sender_id="owner@im.wechat",
        context_token="ctx",
        timestamp="2026-12-04T14:01:00+08:00",
        text="Follow-up turn",
        media_paths=[],
        status="pending",
    )
    assert adapter.dispatch({"msg_id": "m_sub_2", "text": "Follow-up turn"}, msg_ids=["m_sub_2"]) is True
    assert "HAS_PRIOR=True" in replies[-1][1]

    # Dedup test (`auto_stdout` skips sending if CLI already called `wxclaw reply` for this msg_id)
    dedup_script = "import sys; print('stdout that must NOT double-send')"
    dedup_replies: list[str] = []

    def runner_that_already_replied(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        # Simulate CLI calling `wxclaw reply m_dedup_1` during turn execution
        sstore.append_outbound(
            in_reply_to_msg_id="m_dedup_1",
            from_bot="front",
            text="Sent directly via wxclaw reply with attachment",
        )
        return subprocess.CompletedProcess(argv, 0, stdout="Duplicate stdout answer\n", stderr="")

    dedup_adapter = CommandAdapter(
        state_store=sstore,
        command_argv=[sys.executable, "-c", dedup_script],
        reply_mode="auto_stdout",
        reply_sender=lambda *, msg_id, text, **kw: dedup_replies.append(text),
        runner=runner_that_already_replied,
        background=False,
    )
    sstore.upsert_inbound(
        msg_id="m_dedup_1",
        sender_id="owner@im.wechat",
        context_token="ctx",
        timestamp="2026-12-04T14:02:00+08:00",
        text="Send report",
        media_paths=[],
        status="pending",
    )
    assert dedup_adapter.dispatch({"msg_id": "m_dedup_1", "text": "Send report"}, msg_ids=["m_dedup_1"]) is True
    assert dedup_replies == []

    # `self_reply` mode never auto-sends stdout even if CLI did not call `wxclaw reply`
    self_reply_adapter = CommandAdapter(
        state_store=sstore,
        command_argv=[sys.executable, "-c", "print('quiet stdout')"],
        reply_mode="self_reply",
        reply_sender=lambda *, msg_id, text, **kw: dedup_replies.append(text),
        background=False,
    )
    sstore.upsert_inbound(
        msg_id="m_self_1",
        sender_id="owner@im.wechat",
        context_token="ctx",
        timestamp="2026-12-04T14:03:00+08:00",
        text="Self reply test",
        media_paths=[],
        status="pending",
    )
    assert self_reply_adapter.dispatch({"msg_id": "m_self_1", "text": "Self reply test"}, msg_ids=["m_self_1"]) is True
    assert dedup_replies == []

    # Timeout -> writes sanitized DLQ and marks message `dead_letter`
    timeout_adapter = CommandAdapter(
        state_store=sstore,
        command_argv=[sys.executable, "-c", "import time; time.sleep(5)"],
        timeout_sec=0.15,
        secrets_getter=lambda: ("super_secret_bot_tok",),
        background=False,
    )
    sstore.upsert_inbound(
        msg_id="m_timeout_1",
        sender_id="owner@im.wechat",
        context_token="ctx",
        timestamp="2026-12-04T14:04:00+08:00",
        text="Slow turn",
        media_paths=[],
        status="pending",
    )
    assert timeout_adapter.dispatch({"msg_id": "m_timeout_1", "text": "Slow turn"}, msg_ids=["m_timeout_1"]) is False
    assert sstore.load().messages["m_timeout_1"]["status"] == "dead_letter"
    assert (sstore.dead_letter_dir / "m_timeout_1.json").is_file()


def test_codex_resume_fallback_when_json_flag_rejected(tmp_path: Path) -> None:
    sstore = StateStore(tmp_path / "state" / "state.db")
    sstore.upsert_agent_session(
        thread_key="default",
        backend="command",
        preset="codex",
        session_id="codex-thread-legacy",
        turn_count=1,
    )
    seen_argvs: list[list[str]] = []

    def legacy_codex_runner(argv: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        seen_argvs.append(list(argv))
        if "--json" in argv:
            return subprocess.CompletedProcess(argv, 2, stdout="", stderr="error: unexpected argument '--json'")
        return subprocess.CompletedProcess(argv, 0, stdout="Plain fallback codex answer\n", stderr="")

    replies: list[str] = []
    adapter = CommandAdapter(
        state_store=sstore,
        preset="codex",
        reply_sender=lambda *, msg_id, text, **kw: replies.append(text),
        runner=legacy_codex_runner,
        background=False,
    )
    sstore.upsert_inbound(
        msg_id="m_cdx_fb",
        sender_id="owner@im.wechat",
        context_token="ctx",
        timestamp="2026-12-04T14:10:00+08:00",
        text="Hello legacy codex",
        media_paths=[],
        status="pending",
    )
    assert adapter.dispatch({"msg_id": "m_cdx_fb", "text": "Hello legacy codex"}, msg_ids=["m_cdx_fb"]) is True
    assert len(seen_argvs) == 2
    assert "--json" in seen_argvs[0]
    assert "--json" not in seen_argvs[1]
    assert replies == ["Plain fallback codex answer"]


# ---------------------------------------------------------------------------
# 4. InboxAdapter + `wxclaw inbox --status queued` + Dequeue on Reply
# ---------------------------------------------------------------------------


def test_inbox_adapter_queued_filter_and_dequeue_on_reply(tmp_path: Path) -> None:
    cfg_path = tmp_path / "cfg" / "config.toml"
    state_dir = tmp_path / "state"
    parser = build_parser()

    assert (
        cmd_init(
            parser.parse_args(
                ["init", "--backend", "inbox", "--config-path", str(cfg_path), "--state-dir", str(state_dir)]
            ),
            out=io.StringIO(),
            err=io.StringIO(),
        )
        == 0
    )

    env_store = EnvSecretStore(env_file=cfg_path.parent / "secrets.env", mode="envfile", environ={})
    env_store.save_credentials(
        Credentials(bot_token="tok_inbox", ilink_bot_id="bot_inbox", user_id="owner@im.wechat")
    )

    # Zero webhook URL configured! `cmd_daemon --once` ingests message into `status='queued'`
    def ilink_http(method: str, url: str, **kw: Any) -> HttpResponse:
        if url.endswith("/ilink/bot/getupdates"):
            return HttpResponse(
                200,
                {},
                json.dumps(
                    {
                        "ret": 0,
                        "get_updates_buf": "buf_q1",
                        "msgs": [
                            {
                                "message_id": "m_q_100",
                                "from_user_id": "owner@im.wechat",
                                "context_token": "ctx_q_100",
                                "item_list": [{"type": 1, "text_item": {"text": "Queued task payload"}}],
                            }
                        ],
                    }
                ).encode("utf-8"),
            )
        if url.endswith("/ilink/bot/sendmessage"):
            return HttpResponse(200, {}, b'{"ret":0,"message_id":"srv_q_reply_1"}')
        return HttpResponse(200, {}, b'{"ret":0}')

    rc_daemon = cmd_daemon(
        parser.parse_args(["--config", str(cfg_path), "--state-path", str(state_dir / "state.db"), "daemon", "--once"]),
        secret_store=env_store,
        client_factory=lambda creds: ILinkClient(bot_token=creds.bot_token, transport=_FnTransport(ilink_http)),
        err=io.StringIO(),
    )
    assert rc_daemon == 0

    sstore = StateStore(state_dir / "state.db")
    q_out = io.StringIO()
    assert (
        cmd_inbox(
            parser.parse_args(
                ["--config", str(cfg_path), "--state-path", str(sstore.state_path), "inbox", "--status", "queued", "--json"]
            ),
            state_store=sstore,
            out=q_out,
        )
        == 0
    )
    queued_rows = json.loads(q_out.getvalue())
    assert len(queued_rows) == 1
    assert queued_rows[0]["msg_id"] == "m_q_100"
    assert queued_rows[0]["status"] == "queued"
    assert queued_rows[0]["text"] == "Queued task payload"
    assert queued_rows[0]["inbox_dir"] != ""

    # Replying to `m_q_100` transitions `queued` -> `delivered`
    rc_reply = _run_outbound_command(
        parser.parse_args(
            [
                "--config",
                str(cfg_path),
                "--state-path",
                str(sstore.state_path),
                "reply",
                "m_q_100",
                "--from-bot",
                "front",
                "--text",
                "Handled queued message",
                "--direct",
            ]
        ),
        is_reply=True,
        secret_store=env_store,
        state_store=sstore,
        client_factory=lambda creds: ILinkClient(bot_token=creds.bot_token, transport=_FnTransport(ilink_http)),
        out=io.StringIO(),
        err=io.StringIO(),
    )
    assert rc_reply == 0

    q_after = io.StringIO()
    cmd_inbox(
        parser.parse_args(
            ["--config", str(cfg_path), "--state-path", str(sstore.state_path), "inbox", "--status", "queued", "--json"]
        ),
        state_store=sstore,
        out=q_after,
    )
    assert json.loads(q_after.getvalue()) == []
    assert sstore.load().messages["m_q_100"]["status"] == "delivered"


# ---------------------------------------------------------------------------
# 5. Zero-Orca / Zero-Webhook Startup, `doctor`, Standalone Bots & Approvals
# ---------------------------------------------------------------------------


def test_zero_orca_doctor_standalone_bots_and_optional_gmail_send_error(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for env_key in ("WXCLAW_CONFIG", "WXCLAW_STATE_DIR", "WXCLAW_INBOX_DIR", "WXCLAW_ENV_FILE"):
        monkeypatch.delenv(env_key, raising=False)

    fake_home = tmp_path / "home"
    cfg_dir = fake_home / ".config" / "wxclaw"
    state_dir = fake_home / ".local" / "share" / "wxclaw"
    cfg_path = cfg_dir / "config.toml"
    parser = build_parser()

    # 1. `wxclaw init --backend command --preset claude` creates standalone config + `orca_target=""` profile
    init_out = io.StringIO()
    assert (
        cmd_init(
            parser.parse_args(
                [
                    "init",
                    "--backend",
                    "command",
                    "--preset",
                    "claude",
                    "--config-path",
                    str(cfg_path),
                    "--state-dir",
                    str(state_dir),
                ]
            ),
            home=fake_home,
            out=init_out,
            err=io.StringIO(),
        )
        == 0
    )
    assert "set-webhook" not in init_out.getvalue()
    reg = load_bot_registry(cfg_dir / "bots.json")
    assert reg["front"].orca_target == ""

    # Adding a standalone specialist without `--orca-name`
    assert (
        cmd_bot(
            parser.parse_args(
                ["--config", str(cfg_path), "bot", "add", "researcher", "--display", "Researcher"]
            ),
            home=fake_home,
            out=io.StringIO(),
            err=io.StringIO(),
        )
        == 0
    )
    bot_list_out = io.StringIO()
    cmd_bot(
        parser.parse_args(["--config", str(cfg_path), "bot", "list", "--json"]),
        orca_bots_discoverer=lambda: (False, {}),
        home=fake_home,
        out=bot_list_out,
        err=io.StringIO(),
    )
    bot_rows = {b["slug"]: b for b in json.loads(bot_list_out.getvalue())["bots"]}
    assert bot_rows["front"]["orca_status"] == "standalone"
    assert bot_rows["researcher"]["orca_status"] == "standalone"

    # 2. `wxclaw doctor` with zero Orca and zero webhook URL reports `orca_cli=skip` and `healthy=True`!
    env_store = EnvSecretStore(env_file=cfg_dir / "secrets.env", mode="envfile", environ={})
    env_store.save_credentials(
        Credentials(bot_token="tok_standalone", ilink_bot_id="b_1", user_id="owner@im.wechat")
    )
    sstore = StateStore(state_dir / "state.db")
    sstore.update_poll_cursor(last_poll_ok_at="2026-12-04T15:00:00+08:00", get_updates_buf="c1")
    plist_file = fake_home / "Library" / "LaunchAgents" / "io.wxclaw.daemon.plist"
    plist_file.parent.mkdir(parents=True)
    plist_file.write_bytes(b"plist")

    with OutboxServer(
        socket_path=sstore.outbox_socket_path,
        handler=lambda _r: {
            "ok": True,
            "result": {
                "inbound_backend": "command",
                "secret_backend": "envfile",
                "credentials_ready": True,
                "webhook_ready": False,
                "outbox_socket_ready": True,
            },
        },
    ):
        doc_out = io.StringIO()
        rc_doc = cmd_doctor(
            parser.parse_args(["--config", str(cfg_path), "doctor", "--json"]),
            secret_store=env_store,
            state_store=sstore,
            orca_bots_discoverer=lambda: (False, {}),
            service_checker=lambda: True,
            plist_path=plist_file,
            home=fake_home,
            out=doc_out,
            err=io.StringIO(),
        )
        assert rc_doc == 0
        doc_json = json.loads(doc_out.getvalue())
        assert doc_json["ok"] is True
        assert doc_json["healthy"] is True
        checks_by_name = {c["name"]: c for c in doc_json["checks"]}
        assert checks_by_name["orca_cli"]["status"] == "skip"
        assert checks_by_name["secrets"]["status"] == "ok"

        stat_out = io.StringIO()
        cmd_status(
            parser.parse_args(["--config", str(cfg_path), "status", "--json"]),
            secret_store=env_store,
            state_store=sstore,
            plist_path=plist_file,
            service_checker=lambda: True,
            out=stat_out,
        )
        assert json.loads(stat_out.getvalue())["inbound_backend"] == "command"

    # 3. Approvals without Orca: `file_ops` and `argv` work standalone; `gmail_send` fails cleanly
    mgr_no_orca = ApprovalManager(
        audit_path=state_dir / "audit.jsonl",
        trash_root=state_dir / "trash",
        protected_state_dir=state_dir,
        orca_resolver=lambda: None,
    )
    standalone_bot = BotProfile(slug="front", display="Assistant", orca_target="", role="front")
    target_doc = tmp_path / "standalone_doc.txt"
    target_doc.write_text("standalone", encoding="utf-8")

    # `file_ops` and `argv` have zero Orca dependency
    prop_file = mgr_no_orca.prepare_proposal(
        kind="file_ops",
        raw_spec={"file_op": "trash", "paths": [str(target_doc)]},
        bot_profile=standalone_bot,
    )
    assert prop_file.approval_id.startswith("APR-")
    prop_argv = mgr_no_orca.prepare_proposal(
        kind="argv",
        raw_spec={"argv": ["echo", "standalone"], "cwd": str(tmp_path)},
        bot_profile=standalone_bot,
    )
    assert prop_argv.approval_id.startswith("APR-")

    # `gmail_send` fails cleanly with explicit optional Orca message when Orca CLI is absent
    with pytest.raises(ApprovalError, match="optional Orca extension"):
        mgr_no_orca.prepare_proposal(
            kind="gmail_send",
            raw_spec={
                "draft_id": "gmail:draft:123",
                "to": ["alice@example.com"],
                "subject": "Hello",
                "body_sha256": "a" * 64,
            },
            bot_profile=standalone_bot,
        )

    # Even if an approval was proposed before Orca became unavailable, `cmd_exec` fails cleanly without FileNotFoundError
    mgr_custom_verifier = ApprovalManager(
        audit_path=state_dir / "audit2.jsonl",
        trash_root=state_dir / "trash",
        protected_state_dir=state_dir,
        draft_verifier=lambda _rec: (True, "ok"),
        orca_resolver=lambda: "/fake/orca",
    )
    sstore.upsert_inbound(
        msg_id="m_apr_1",
        sender_id="owner@im.wechat",
        context_token="ctx_apr",
        timestamp="2026-12-04T15:05:00+08:00",
        text="hi",
        media_paths=[],
    )
    daemon = BridgeDaemon(
        client=ILinkClient(
            bot_token="tok_standalone",
            transport=_FnTransport(lambda _m, _u, **_k: HttpResponse(200, {}, b'{"ret":0,"message_id":"srv_gm_1"}')),
        ),
        state_store=sstore,
        owner_user_id="owner@im.wechat",
        inbound_backend="inbox",
        bots_config_path=cfg_dir / "bots.json",
        approval_manager=mgr_custom_verifier,
        logger=build_bridge_logger(stream=io.StringIO()),
    )
    with OutboxServer(socket_path=sstore.outbox_socket_path, handler=daemon.handle_outbox_request):
        p_out = io.StringIO()
        rc_p = cmd_approve(
            parser.parse_args(
                [
                    "--config",
                    str(cfg_path),
                    "--state-path",
                    str(sstore.state_path),
                    "approve",
                    "propose",
                    "--from-bot",
                    "front",
                    "--kind",
                    "gmail_send",
                    "--draft-id",
                    "gmail:draft:999",
                    "--to",
                    "alice@example.com",
                    "--subject",
                    "Test",
                    "--body-sha256",
                    "b" * 64,
                ]
            ),
            state_store=sstore,
            out=p_out,
            err=io.StringIO(),
        )
        assert rc_p == 0
        gm_aid = json.loads(p_out.getvalue())["approval_id"]
        daemon.approval_manager.evaluate_raw_inbound(
            msg={},
            item_list=[
                {
                    "type": MessageItemType.TEXT,
                    "text_item": {"text": "ok"},
                    "ref_msg": {"message_item": {"msg_id": "srv_gm_1"}},
                }
            ],
            msg_id="m_ok_gm",
        )
        exec_out = io.StringIO()
        rc_ex = cmd_exec(
            parser.parse_args(["--config", str(cfg_path), "--state-path", str(sstore.state_path), "exec", gm_aid]),
            state_store=sstore,
            orca_resolver=lambda: None,
            out=exec_out,
            err=io.StringIO(),
        )
        assert rc_ex == 127
        exec_res = json.loads(exec_out.getvalue())
        assert exec_res["ok"] is False
        assert "optional Orca extension" in exec_res["stderr"]


# ---------------------------------------------------------------------------
# 6. Phase 2: SQLite WAL `agent_sessions` Migration, `/new` & `/reset`, Quote-Thread
#    Routing, `wxclaw session list/reset`, DLQ Replay, & Non-Blocking Serial Queue
# ---------------------------------------------------------------------------


def test_sqlite_agent_sessions_lossless_upgrade_reset_commands_and_cli(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy_db" / "state.db"
    db_path.parent.mkdir(parents=True)

    # Create a pre-Phase-2 SQLite DB WITHOUT `agent_sessions`
    conn = sqlite3.connect(str(db_path))
    conn.executescript(
        """
        PRAGMA journal_mode=WAL;
        CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        INSERT INTO meta VALUES ('get_updates_buf', 'existing_cursor_777');
        """
    )
    conn.close()

    # Opening via StateStore seamlessly adds `agent_sessions` without losing `meta`
    sstore = StateStore(db_path)
    assert sstore.load().get_updates_buf == "existing_cursor_777"
    pragmas = sstore.inspect_pragmas()
    assert "agent_sessions" in pragmas["tables"]

    s1 = sstore.upsert_agent_session(
        thread_key="default",
        backend="command",
        preset="claude",
        session_id="sid-alpha",
        cwd=str(tmp_path),
        last_msg_id="m_1",
        updated_at="2026-12-04T16:00:00+08:00",
    )
    assert s1["turn_count"] == 1
    s2 = sstore.upsert_agent_session(
        thread_key="topic-research",
        backend="command",
        preset="claude",
        session_id="sid-beta",
        cwd=str(tmp_path),
        last_msg_id="m_2",
        updated_at="2026-12-04T16:05:00+08:00",
    )
    assert s2["session_id"] == "sid-beta"

    # Full state save/load MUST preserve `agent_sessions` untouched!
    st = sstore.load()
    sstore.save(st)
    listed = sstore.list_agent_sessions()
    assert [x["thread_key"] for x in listed] == ["topic-research", "default"]

    # `wxclaw session list` and `wxclaw session reset` CLI + guard-hook allow
    assert (
        check_wxclaw_gate(
            "Bash",
            {"command": "wxclaw session list --json"},
            env={"WXCLAW_GATE_ENFORCE": "1"},
            cwd=str(tmp_path),
            home=tmp_path,
        )
        is None
    )
    parser = build_parser()
    s_out = io.StringIO()
    assert (
        cmd_session(
            parser.parse_args(["--state-path", str(db_path), "session", "list", "--json"]),
            state_store=sstore,
            out=s_out,
        )
        == 0
    )
    assert len(json.loads(s_out.getvalue())) == 2

    # Quote-thread routing + `/reset` & `/new` commands in `CommandAdapter`
    cli_invocations: list[list[str]] = []
    sent_replies: list[tuple[str, str, str]] = []

    adapter = CommandAdapter(
        state_store=sstore,
        preset="claude",
        reply_sender=lambda *, msg_id, text, thread_key="", **kw: sent_replies.append(
            (msg_id, text, thread_key)
        ),
        runner=lambda argv, **kw: (
            cli_invocations.append(list(argv))
            or subprocess.CompletedProcess(
                argv,
                0,
                stdout=json.dumps({"result": "Resumed research thread", "session_id": "sid-beta"}),
                stderr="",
            )
        ),
        background=False,
    )

    # 1) Quoting an outbound message with `thread_key='topic-research'` resumes `sid-beta`!
    sstore.upsert_inbound(
        msg_id="m_quote_topic",
        sender_id="owner@im.wechat",
        context_token="ctx",
        timestamp="2026-12-04T16:06:00+08:00",
        text="[引用: Earlier topic reply]\nContinue analysis",
        media_paths=[],
        status="pending",
    )
    assert adapter.dispatch(
        {
            "msg_id": "m_quote_topic",
            "text": "[引用: Earlier topic reply]\nContinue analysis",
            "ref_text": "Earlier topic reply",
            "matched_outbound": {"thread_key": "topic-research", "from_bot": "front"},
        },
        msg_ids=["m_quote_topic"],
    )
    assert len(cli_invocations) == 1
    assert "sid-beta" in cli_invocations[0]
    assert sent_replies[-1][2] == "topic-research"

    # 2) Sending `/reset` (or `/new`) resets `default` WITHOUT invoking the CLI!
    sstore.upsert_inbound(
        msg_id="m_reset_cmd",
        sender_id="owner@im.wechat",
        context_token="ctx",
        timestamp="2026-12-04T16:07:00+08:00",
        text="/reset",
        media_paths=[],
        status="pending",
    )
    assert adapter.dispatch({"msg_id": "m_reset_cmd", "text": "/reset"}, msg_ids=["m_reset_cmd"]) is True
    assert len(cli_invocations) == 1  # CLI was NOT invoked!
    assert sstore.get_agent_session("default") is None
    assert sstore.get_agent_session("topic-research") is not None
    assert "重置" in sent_replies[-1][1]

    # 3) `wxclaw session reset --all` clears remaining sessions
    r_out = io.StringIO()
    assert (
        cmd_session(
            parser.parse_args(["--state-path", str(db_path), "session", "reset", "--all", "--json"]),
            state_store=sstore,
            out=r_out,
        )
        == 0
    )
    assert json.loads(r_out.getvalue())["removed"] == 1
    assert sstore.list_agent_sessions() == []


def test_dlq_replay_with_command_backend(tmp_path: Path) -> None:
    cfg_path = tmp_path / "cfg" / "config.toml"
    cfg_path.parent.mkdir(parents=True)
    cfg_path.write_text(
        '[inbound]\nbackend = "command"\ncommand_preset = "claude"\n',
        encoding="utf-8",
    )
    env_store = EnvSecretStore(env_file=cfg_path.parent / "secrets.env", mode="envfile", environ={})
    env_store.save_credentials(
        Credentials(bot_token="tok_dlq_cmd", ilink_bot_id="b1", user_id="owner@im.wechat")
    )
    sstore = StateStore(tmp_path / "state" / "state.db")
    sstore.upsert_inbound(
        msg_id="m_cmd_dlq_1",
        sender_id="owner@im.wechat",
        context_token="ctx_dlq",
        timestamp="2026-12-04T16:15:00+08:00",
        text="Retry me on claude",
        media_paths=[],
        status="dead_letter",
    )
    write_dead_letter(
        sstore.dead_letter_dir,
        msg_id="m_cmd_dlq_1",
        payload={"msg_id": "m_cmd_dlq_1", "sender_id": "owner@im.wechat", "text": "Retry me on claude"},
        error="previous timeout",
    )

    parser = build_parser()
    out_buf = io.StringIO()
    rc = cmd_dlq(
        parser.parse_args(
            ["--config", str(cfg_path), "--state-path", str(sstore.state_path), "dlq", "replay", "m_cmd_dlq_1"]
        ),
        secret_store=env_store,
        state_store=sstore,
        command_runner=lambda argv, **kw: subprocess.CompletedProcess(
            argv,
            0,
            stdout=json.dumps({"result": "", "session_id": "replayed-sid-1"}),
            stderr="",
        ),
        out=out_buf,
        err=io.StringIO(),
    )
    assert rc == 0
    res = json.loads(out_buf.getvalue())
    assert res["replayed"] is True
    assert res["backend"] == "command"
    assert res["session_id"] == "replayed-sid-1"
    assert sstore.count_dead_letters() == 0
    assert sstore.load().messages["m_cmd_dlq_1"]["status"] == "delivered"


def test_background_per_thread_serial_queue_non_blocking_outbox_poll_and_typing(tmp_path: Path) -> None:
    """Prove slow CLI jobs run serialized per thread_key without blocking poll_once, outbox.sock, or other threads."""
    sstore = StateStore(tmp_path / "state" / "state.db")
    turn1_started = threading.Event()
    release_turn1 = threading.Event()
    other_thread_finished = threading.Event()

    execution_log: list[tuple[str, str, str]] = []
    log_lock = threading.Lock()
    typing_beats: list[str] = []
    sent_replies: list[tuple[str, str, str]] = []

    def concurrent_runner(
        argv: list[str],
        *,
        env: dict[str, str],
        **kw: Any,
    ) -> subprocess.CompletedProcess[str]:
        msg_id = env["WXCLAW_INBOUND_MSG_ID"]
        tk = env["WXCLAW_THREAD_KEY"]
        resumed = argv[argv.index("--resume") + 1] if "--resume" in argv else ""

        with log_lock:
            execution_log.append((tk, msg_id, f"start:{resumed}"))

        if msg_id == "m_bg_1":
            turn1_started.set()
            assert release_turn1.wait(timeout=5.0), "Timed out waiting to release turn 1"
            sid = "sid-default-100"
        elif msg_id == "m_bg_2":
            sid = resumed or "sid-missing"
        else:
            sid = "sid-work-200"

        with log_lock:
            execution_log.append((tk, msg_id, f"done:{sid}"))

        if tk == "work":
            other_thread_finished.set()

        return subprocess.CompletedProcess(
            argv,
            0,
            stdout=json.dumps({"result": f"Reply for {msg_id}", "session_id": sid}),
            stderr="",
        )

    poll_batches: list[dict[str, Any]] = [
        {
            "ret": 0,
            "get_updates_buf": "b_bg_1",
            "msgs": [
                {
                    "message_id": "m_bg_1",
                    "from_user_id": "owner@im.wechat",
                    "context_token": "ctx_bg",
                    "item_list": [{"type": 1, "text_item": {"text": "Long running turn 1"}}],
                }
            ],
        },
        {
            "ret": 0,
            "get_updates_buf": "b_bg_2",
            "msgs": [
                {
                    "message_id": "m_bg_2",
                    "from_user_id": "owner@im.wechat",
                    "context_token": "ctx_bg",
                    "item_list": [{"type": 1, "text_item": {"text": "Queued turn 2 on default"}}],
                }
            ],
        },
    ]

    def ilink_http(method: str, url: str, **kw: Any) -> HttpResponse:
        if url.endswith("/ilink/bot/getupdates"):
            batch = poll_batches.pop(0) if poll_batches else {"ret": 0, "msgs": []}
            return HttpResponse(200, {}, json.dumps(batch).encode("utf-8"))
        if url.endswith("/ilink/bot/sendmessage"):
            return HttpResponse(200, {}, b'{"ret":0,"message_id":"srv_bg_card_1"}')
        return HttpResponse(200, {}, b'{"ret":0}')

    cmd_adapter = CommandAdapter(
        state_store=sstore,
        preset="claude",
        reply_sender=lambda *, msg_id, text, thread_key="", **kw: sent_replies.append(
            (msg_id, text, thread_key)
        ),
        typing_fn=lambda sender, _ctx: typing_beats.append(sender),
        typing_interval_sec=0.04,
        runner=concurrent_runner,
        background=True,
    )

    daemon = BridgeDaemon(
        client=ILinkClient(bot_token="tok_bg", transport=_FnTransport(ilink_http)),
        state_store=sstore,
        owner_user_id="owner@im.wechat",
        inbound_adapter=cmd_adapter,
        logger=build_bridge_logger(stream=io.StringIO()),
    )

    with OutboxServer(socket_path=sstore.outbox_socket_path, handler=daemon.handle_outbox_request):
        try:
            # 1. `poll_once()` returns IMMEDIATELY even though `m_bg_1` blocks inside `concurrent_runner`!
            t0 = time.perf_counter()
            dispatched1, _ = daemon.poll_once()
            poll_elapsed_ms = (time.perf_counter() - t0) * 1000.0
            assert dispatched1 == 1
            assert poll_elapsed_ms < 500.0
            assert turn1_started.wait(timeout=2.0)

            # 2. While `m_bg_1` is STILL blocked:
            #    a) Next `poll_once()` does NOT re-recover `m_bg_1`, and immediately enqueues `m_bg_2` behind `m_bg_1`!
            dispatched2, _ = daemon.poll_once()
            assert dispatched2 == 1

            #    b) An independent `thread_key='work'` job runs concurrently and finishes BEFORE `m_bg_1` is released!
            sstore.upsert_inbound(
                msg_id="m_work_1",
                sender_id="owner@im.wechat",
                context_token="ctx_bg",
                timestamp="2026-12-04T16:30:00+08:00",
                text="Parallel work thread",
                media_paths=[],
                status="pending",
            )
            cmd_adapter.dispatch(
                {
                    "msg_id": "m_work_1",
                    "sender_id": "owner@im.wechat",
                    "text": "Parallel work thread",
                    "matched_outbound": {"thread_key": "work"},
                },
                msg_ids=["m_work_1"],
                context_token="ctx_bg",
            )
            assert other_thread_finished.wait(timeout=2.0)

            #    c) `outbox.sock` status & WYSIWYS approval card RPCs respond in milliseconds without blocking!
            t_rpc = time.perf_counter()
            sock_stat = query_outbox_status(sstore.outbox_socket_path)
            assert sock_stat["outbox_socket_ready"] is True
            apr_resp = send_outbox_command(
                sstore.outbox_socket_path,
                {
                    "op": "approve_propose",
                    "from_bot": "front",
                    "kind": "argv",
                    "spec": {"argv": ["echo", "fast"], "cwd": str(tmp_path)},
                },
                read_timeout=2.0,
            )
            rpc_ms = (time.perf_counter() - t_rpc) * 1000.0
            assert apr_resp["ok"] is True
            assert rpc_ms < 500.0

            #    d) Let periodic typing heartbeat tick at least twice while `m_bg_1` is active
            time.sleep(0.12)
            assert len(typing_beats) >= 2

            # 3. Release `m_bg_1` -> `m_bg_1` finishes and saves `sid-default-100`, then `m_bg_2` runs serially and resumes `sid-default-100`!
            release_turn1.set()
            assert cmd_adapter.wait_idle(timeout=5.0) is True
        finally:
            cmd_adapter.close(timeout=2.0)

    default_events = [(mid, ev) for tk, mid, ev in execution_log if tk == "default"]
    assert default_events == [
        ("m_bg_1", "start:"),
        ("m_bg_1", "done:sid-default-100"),
        ("m_bg_2", "start:sid-default-100"),
        ("m_bg_2", "done:sid-default-100"),
    ]
    assert sstore.get_agent_session("default")["turn_count"] == 2  # type: ignore[index]
    assert sstore.get_agent_session("work")["session_id"] == "sid-work-200"  # type: ignore[index]
    assert len(sent_replies) == 3


def test_parse_cli_output_edge_cases() -> None:
    # Claude JSON error object
    err_parsed = parse_cli_output('{"type":"result","is_error":true,"result":"Quota exceeded"}', preset="claude")
    assert err_parsed.is_error is True
    assert "Quota exceeded" in err_parsed.error_detail

    # JSON array of stream events
    arr_parsed = parse_cli_output(
        json.dumps(
            [
                {"type": "system", "session_id": "arr-sid-9"},
                {"type": "result", "result": "Final array answer", "session_id": "arr-sid-9"},
            ]
        ),
        preset="claude",
    )
    assert arr_parsed.session_id == "arr-sid-9"
    assert arr_parsed.reply_text == "Final array answer"
