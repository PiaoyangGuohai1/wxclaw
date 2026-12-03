"""Comprehensive offline tests for P0 security/reliability guards and P1 bridge features."""

from __future__ import annotations

import argparse
import io
import json
import subprocess
import tempfile
import threading
from pathlib import Path
from typing import Any

import pytest

from wxclaw.bridge import (
    DEAD_LETTER_OWNER_NOTICE,
    DEFAULT_COALESCE_WINDOW_SEC,
    UNSUPPORTED_MSG_NOTICE,
    BridgeDaemon,
    build_bridge_logger,
    dispatch_outbound,
    validate_outbound_file,
)
from wxclaw.cli import _run_outbound_command, cmd_daemon, cmd_login, cmd_set_webhook, cmd_status
from wxclaw.crypto import encode_outbound_aes_key, encrypt_aes_128_ecb
from wxclaw.protocol import HttpResponse, ILinkClient
from wxclaw.secrets import (
    CREDENTIALS_GOPASS_ENTRY,
    WEBHOOK_GOPASS_ENTRY,
    WORK_WEBHOOK_GOPASS_ENTRY,
    Credentials,
    GopassStore,
    SecretStoreError,
)
from wxclaw.state import BridgeState, StateStore, acquire_daemon_lock


class FnTransport:
    def __init__(self, fn: Any) -> None:
        self._fn = fn

    def request(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        return self._fn(method, url, **kwargs)


# ---------------------------------------------------------------------------
# P0 #1: Fail-closed owner user_id in credentials, daemon startup, and login
# ---------------------------------------------------------------------------


def test_p0_fail_closed_owner_user_id_in_credentials_daemon_and_login(tmp_path: Path) -> None:
    # 1. Credentials.from_dict rejects empty user_id
    with pytest.raises(SecretStoreError, match="missing owner user_id"):
        Credentials.from_dict(
            {
                "bot_token": "tok_1",
                "ilink_bot_id": "bot_1",
                "baseurl": "https://ilinkai.weixin.qq.com",
                "user_id": "   ",
            }
        )

    # 2. BridgeDaemon refuses empty owner_user_id
    with pytest.raises(ValueError, match="empty owner_user_id"):
        BridgeDaemon(
            client=ILinkClient(bot_token="tok_1"),
            state_store=StateStore(tmp_path / "state.json"),
            webhook_url="https://orca.example.org/hook",
            owner_user_id="",
        )

    # 3. cmd_daemon refuses to start when gopass JSON lacks user_id
    def bad_gopass(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        if cmd[1:3] == ["show", "-o"] and cmd[3] == CREDENTIALS_GOPASS_ENTRY:
            raw = json.dumps({"bot_token": "t", "ilink_bot_id": "b", "baseurl": "https://ilinkai.weixin.qq.com"})
            return subprocess.CompletedProcess(cmd, 0, stdout=raw, stderr="")
        if cmd[1:3] == ["show", "-o"] and cmd[3] == WEBHOOK_GOPASS_ENTRY:
            return subprocess.CompletedProcess(cmd, 0, stdout="https://orca.example.org/h\n", stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

    err_buf = io.StringIO()
    rc = cmd_daemon(
        argparse.Namespace(
            state_path=str(tmp_path / "state.json"),
            once=True,
            poll_timeout=5.0,
            coalesce_sec=0.0,
        ),
        secret_store=GopassStore(runner=bad_gopass),
        err=err_buf,
    )
    assert rc == 1
    assert "missing owner user_id" in err_buf.getvalue()

    # 4. cmd_login fails cleanly if server omits ilink_user_id, and restarts service when loaded on valid login
    saved_creds: list[str] = []
    restarted_count = 0

    def gopass_save(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        if cmd[1:3] == ["insert", "-f"]:
            saved_creds.append(kw["input"])
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    def login_http_missing_owner(method: str, url: str, **kw: Any) -> HttpResponse:
        if "get_bot_qrcode" in url:
            return HttpResponse(
                200,
                {},
                json.dumps({"qrcode": "q1", "qrcode_img_content": "https://weixin.qq.com/x/q1"}).encode(),
            )
        return HttpResponse(
            200,
            {},
            json.dumps({"status": "confirmed", "bot_token": "tok_x", "ilink_bot_id": "bot_x"}).encode(),
        )

    login_err = io.StringIO()
    rc_missing = cmd_login(
        argparse.Namespace(bot_type="3", timeout=10, qr_png=str(tmp_path / "qr.png"), no_png=True),
        secret_store=GopassStore(runner=gopass_save),
        client=ILinkClient(transport=FnTransport(login_http_missing_owner)),
        sleep_fn=lambda _s: None,
        out=io.StringIO(),
        err=login_err,
    )
    assert rc_missing == 1
    assert saved_creds == []
    assert "omitted ilink_user_id" in login_err.getvalue()

    def login_http_valid(method: str, url: str, **kw: Any) -> HttpResponse:
        if "get_bot_qrcode" in url:
            return HttpResponse(
                200,
                {},
                json.dumps({"qrcode": "q2", "qrcode_img_content": "https://weixin.qq.com/x/q2"}).encode(),
            )
        return HttpResponse(
            200,
            {},
            json.dumps(
                {
                    "status": "confirmed",
                    "bot_token": "tok_good",
                    "ilink_bot_id": "bot_good",
                    "ilink_user_id": "owner_real@im.wechat",
                }
            ).encode(),
        )

    def fake_restart() -> dict[str, Any]:
        nonlocal restarted_count
        restarted_count += 1
        return {"launchd_loaded": True}

    login_out = io.StringIO()
    rc_ok = cmd_login(
        argparse.Namespace(bot_type="3", timeout=10, qr_png=str(tmp_path / "qr.png"), no_png=True),
        secret_store=GopassStore(runner=gopass_save),
        client=ILinkClient(transport=FnTransport(login_http_valid)),
        sleep_fn=lambda _s: None,
        service_loaded_fn=lambda: True,
        service_restart_fn=fake_restart,
        out=login_out,
        err=io.StringIO(),
    )
    assert rc_ok == 0
    assert len(saved_creds) == 1
    assert restarted_count == 1
    assert "Restarted running LaunchAgent" in login_out.getvalue()


# ---------------------------------------------------------------------------
# P0 #2: Outbound recipient lock & --file path/symlink/size guards
# ---------------------------------------------------------------------------


def test_p0_outbound_recipient_lock_blocks_third_party(tmp_path: Path) -> None:
    http_called = False

    def fail_if_called(method: str, url: str, **kw: Any) -> HttpResponse:
        nonlocal http_called
        http_called = True
        return HttpResponse(200, {}, b"{}")

    client = ILinkClient(bot_token="tok", transport=FnTransport(fail_if_called))

    with pytest.raises(PermissionError, match="locked to owner"):
        dispatch_outbound(
            client=client,
            to_user_id="attacker@im.wechat",
            owner_user_id="owner@im.wechat",
            text="exfiltrate",
        )
    assert http_called is False

    # Also test CLI `wxclaw send --to attacker@im.wechat`
    def fake_gopass(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        raw = Credentials(
            bot_token="tok_1",
            ilink_bot_id="bot_1",
            user_id="owner@im.wechat",
        ).to_json()
        return subprocess.CompletedProcess(cmd, 0, stdout=raw, stderr="")

    err_buf = io.StringIO()
    rc = _run_outbound_command(
        argparse.Namespace(
            state_path=str(tmp_path / "state.json"),
            text="hi",
            text_file=None,
            file=None,
            to="attacker@im.wechat",
            from_bot="front",
        ),
        is_reply=False,
        secret_store=GopassStore(runner=fake_gopass),
        client_factory=lambda _c: client,
        out=io.StringIO(),
        err=err_buf,
    )
    assert rc == 1
    assert "locked to owner" in err_buf.getvalue()
    assert http_called is False


def test_p0_outbound_file_guard_allowlist_denylist_symlink_and_20mb_cap(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Test real default production roots using a temporary directory inside /tmp
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="wxclaw-test-") as real_tmp_dir:
        real_tmp = Path(real_tmp_dir)
        good_file = real_tmp / "chart.png"
        good_file.write_bytes(b"\x89PNG\r\n\x1a\nok")
        resolved = validate_outbound_file(good_file)
        assert resolved == good_file.resolve()

        # File outside Workspace, /tmp, and ~/.local/share/wxclaw (/etc/hosts -> /private/etc/hosts)
        outside_system_file = Path("/etc/hosts")
        assert outside_system_file.is_file()
        with pytest.raises(PermissionError, match="outside allowed directories"):
            validate_outbound_file(outside_system_file)

        # Symlink inside /tmp pointing to outside system file -> MUST be blocked after resolve()!
        symlink_escape = real_tmp / "innocent.txt"
        symlink_escape.symlink_to(outside_system_file)
        with pytest.raises(PermissionError, match="outside allowed directories"):
            validate_outbound_file(symlink_escape)

        # Default 20 MB cap check (sparse file of 21 MiB in /tmp)
        oversize_file = real_tmp / "huge.bin"
        with oversize_file.open("wb") as fh:
            fh.seek(21 * 1024 * 1024 - 1)
            fh.write(b"\x00")
        monkeypatch.delenv("WXCLAW_MAX_UPLOAD_MB", raising=False)
        with pytest.raises(ValueError, match="exceeds upload size limit"):
            validate_outbound_file(oversize_file)

        # Explicit env var override WXCLAW_MAX_UPLOAD_MB=25 permits 21 MiB
        monkeypatch.setenv("WXCLAW_MAX_UPLOAD_MB", "25")
        assert validate_outbound_file(oversize_file) == oversize_file.resolve()
        monkeypatch.delenv("WXCLAW_MAX_UPLOAD_MB", raising=False)

    # 2. Test explicit DENY of restricted subdirectories inside Workspace (including symlinks)
    fake_ws = tmp_path / "Workspace"
    proj_dir = fake_ws / "projects" / "demo"
    work_dir = fake_ws / "corp_restricted" / "secret_proj"
    personal_dir = fake_ws / "personal_private" / "resume"
    for d in (proj_dir, work_dir, personal_dir):
        d.mkdir(parents=True)

    ok_doc = proj_dir / "notes.md"
    ok_doc.write_text("ok", encoding="utf-8")
    work_doc = work_dir / "internal.pdf"
    work_doc.write_text("corp", encoding="utf-8")
    id_doc = personal_dir / "passport.pdf"
    id_doc.write_text("pii", encoding="utf-8")
    link_to_pii = proj_dir / "link_passport.pdf"
    link_to_pii.symlink_to(id_doc)

    allowed = (fake_ws,)
    denied = (fake_ws / "corp_restricted", fake_ws / "personal_private")

    assert validate_outbound_file(ok_doc, allowed_roots=allowed, denied_roots=denied) == ok_doc.resolve()
    for blocked in (work_doc, id_doc, link_to_pii):
        with pytest.raises(PermissionError, match="restricted directory policy"):
            validate_outbound_file(blocked, allowed_roots=allowed, denied_roots=denied)

    # 3. Explicitly verify ~/.ssh, ~/.gnupg, ~/.config, ~/Library and ~/.local/share/wxclaw are rejected
    fake_home = tmp_path / "home_sim"
    home_allowed = (
        fake_home / "Workspace",
        fake_home / "tmp",
    )
    for d in home_allowed:
        d.mkdir(parents=True)
    for rel_dot_secret in (
        ".ssh/id_ed25519",
        ".gnupg/private-keys.key",
        ".config/magpie/providers.json",
        "Workspace/04_Projects/demo/.git/config",
        "Workspace/04_Projects/demo/.env",
    ):
        sec_file = fake_home / rel_dot_secret
        sec_file.parent.mkdir(parents=True, exist_ok=True)
        sec_file.write_text("secret", encoding="utf-8")
        with pytest.raises(PermissionError, match="sensitive dot-segment policy"):
            validate_outbound_file(sec_file, allowed_roots=home_allowed, denied_roots=())

    for rel_outside in (
        "Library/Keychains/login.keychain-db",
        ".local/share/wxclaw/state.json",
    ):
        sec_file = fake_home / rel_outside
        sec_file.parent.mkdir(parents=True, exist_ok=True)
        sec_file.write_text("secret", encoding="utf-8")
        with pytest.raises(PermissionError, match="outside allowed directories"):
            validate_outbound_file(sec_file, allowed_roots=home_allowed, denied_roots=())


# ---------------------------------------------------------------------------
# P0 #3: Single-instance flock on daemon
# ---------------------------------------------------------------------------


def test_p0_daemon_single_instance_flock(tmp_path: Path) -> None:
    state_path = tmp_path / "wxclaw" / "state.json"
    lock_path = state_path.parent / "daemon.lock"

    def fake_gopass(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        if cmd[3] == CREDENTIALS_GOPASS_ENTRY:
            c = Credentials("tok", "bot", user_id="owner@im.wechat").to_json()
            return subprocess.CompletedProcess(cmd, 0, stdout=c, stderr="")
        if cmd[3] == WEBHOOK_GOPASS_ENTRY:
            return subprocess.CompletedProcess(cmd, 0, stdout="https://orca.example.org/h\n", stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

    args = argparse.Namespace(
        state_path=str(state_path),
        once=True,
        poll_timeout=5.0,
        coalesce_sec=0.0,
    )

    with acquire_daemon_lock(lock_path):
        err_contended = io.StringIO()
        rc_locked = cmd_daemon(
            args,
            secret_store=GopassStore(runner=fake_gopass),
            err=err_contended,
        )
        assert rc_locked == 1
        assert "already running" in err_contended.getvalue()

    # Once released, daemon acquires lock and completes `--once` cleanly
    err_free = io.StringIO()
    rc_free = cmd_daemon(
        args,
        secret_store=GopassStore(runner=fake_gopass),
        client_factory=lambda creds: ILinkClient(
            bot_token=creds.bot_token,
            transport=FnTransport(
                lambda _m, _u, **_k: HttpResponse(
                    200,
                    {},
                    json.dumps({"ret": 0, "msgs": [], "get_updates_buf": "b1"}).encode(),
                )
            ),
        ),
        err=err_free,
    )
    assert rc_free == 0


# ---------------------------------------------------------------------------
# P0 #4: Record-before-dispatch, 408/429/5xx retry, zero duplicate downloads,
#        attachment isolation, and dead-letter + owner notice
# ---------------------------------------------------------------------------


def test_p0_webhook_408_429_retry_and_zero_duplicate_attachment_downloads(tmp_path: Path) -> None:
    aes_key = bytes(range(16))
    _, aes_key_b64 = encode_outbound_aes_key(aes_key)
    file_plain = b"important attachment content"
    cdn_cipher = encrypt_aes_128_ecb(file_plain, aes_key)

    cdn_downloads = 0
    webhook_statuses = iter([429, 408, 200])
    webhook_calls = 0

    def ilink_http(method: str, url: str, **kw: Any) -> HttpResponse:
        nonlocal cdn_downloads
        if url.endswith("/ilink/bot/getupdates"):
            return HttpResponse(
                200,
                {},
                json.dumps(
                    {
                        "ret": 0,
                        "get_updates_buf": "cur_after_retry",
                        "msgs": [
                            {
                                "message_id": "m_retry_1",
                                "from_user_id": "owner@im.wechat",
                                "message_type": 1,
                                "create_time_ms": 1796284800000,
                                "context_token": "ctx_1",
                                "item_list": [
                                    {"type": 1, "text_item": {"text": "看附件"}},
                                    {
                                        "type": 4,
                                        "file_item": {
                                            "file_name": "data.tsv",
                                            "media": {
                                                "encrypt_query_param": "dl_q_1",
                                                "aes_key": aes_key_b64,
                                            },
                                        },
                                    },
                                ],
                            }
                        ],
                    }
                ).encode(),
            )
        if "/download?" in url:
            cdn_downloads += 1
            return HttpResponse(200, {}, cdn_cipher)
        return HttpResponse(200, {}, b'{"ret":0}')

    def webhook_http(method: str, url: str, **kw: Any) -> HttpResponse:
        nonlocal webhook_calls
        webhook_calls += 1
        code = next(webhook_statuses)
        return HttpResponse(code, {}, b"{}")

    state_store = StateStore(tmp_path / "state" / "state.json")
    inbox_root = tmp_path / "inbox"
    daemon = BridgeDaemon(
        client=ILinkClient(bot_token="tok_s", transport=FnTransport(ilink_http)),
        state_store=state_store,
        webhook_url="https://orca.example.org/hook",
        owner_user_id="owner@im.wechat",
        inbox_root=inbox_root,
        webhook_transport=FnTransport(webhook_http),
        logger=build_bridge_logger(stream=io.StringIO()),
        sleep_fn=lambda _s: None,
    )

    dispatched, _ = daemon.poll_once()
    assert dispatched == 1
    assert webhook_calls == 3
    # Attachment downloaded ONCE despite 3 webhook attempts, and no _2_ duplicate file!
    assert cdn_downloads == 1
    saved_files = list(inbox_root.rglob("*"))
    only_files = [p for p in saved_files if p.is_file()]
    assert len(only_files) == 1
    assert only_files[0].name == "m_retry_1_data.tsv"

    st = state_store.load()
    assert st.messages["m_retry_1"]["status"] == "delivered"
    assert st.last_poll_ok_at != ""


def test_p0_dead_letter_and_attachment_error_isolation(tmp_path: Path) -> None:
    sent_ilink_notices: list[dict[str, Any]] = []
    cdn_calls = 0
    aes_key = bytes(range(16))
    _, aes_key_b64 = encode_outbound_aes_key(aes_key)
    good_cipher = encrypt_aes_128_ecb(b"good_bytes", aes_key)

    updates_batches = iter(
        [
            # Poll 1: 1 corrupt attachment + 1 valid attachment, webhook will fail 503 x 3 -> dead_letter
            {
                "ret": 0,
                "get_updates_buf": "cur_dlq_1",
                "msgs": [
                    {
                        "message_id": "m_dlq_100",
                        "from_user_id": "owner@im.wechat",
                        "message_type": 1,
                        "create_time_ms": 1796284800000,
                        "context_token": "ctx_dlq",
                        "item_list": [
                            {"type": 1, "text_item": {"text": "测试死信与坏附件隔离"}},
                            {
                                "type": 2,
                                "image_item": {
                                    "aeskey": "00" * 16,
                                    "media": {"encrypt_query_param": "corrupt_img"},
                                },
                            },
                            {
                                "type": 4,
                                "file_item": {
                                    "file_name": "ok.txt",
                                    "media": {
                                        "encrypt_query_param": "good_file",
                                        "aes_key": aes_key_b64,
                                    },
                                },
                            },
                        ],
                    }
                ],
            },
            # Poll 2: subsequent healthy message MUST NOT be blocked!
            {
                "ret": 0,
                "get_updates_buf": "cur_dlq_2",
                "msgs": [
                    {
                        "message_id": "m_next_101",
                        "from_user_id": "owner@im.wechat",
                        "message_type": 1,
                        "context_token": "ctx_next",
                        "item_list": [{"type": 1, "text_item": {"text": "后续消息正常通过"}}],
                    }
                ],
            },
        ]
    )

    def ilink_http(method: str, url: str, *, body: bytes | None = None, **kw: Any) -> HttpResponse:
        nonlocal cdn_calls
        if url.endswith("/ilink/bot/getupdates"):
            return HttpResponse(200, {}, json.dumps(next(updates_batches)).encode())
        if "corrupt_img" in url:
            cdn_calls += 1
            return HttpResponse(200, {}, b"not_valid_aes_block")
        if "good_file" in url:
            cdn_calls += 1
            return HttpResponse(200, {}, good_cipher)
        if url.endswith("/ilink/bot/sendmessage"):
            sent_ilink_notices.append(json.loads((body or b"{}").decode()))
            return HttpResponse(200, {}, b'{"ret":0,"message_id":"n1"}')
        return HttpResponse(200, {}, b'{"ret":0}')

    webhook_healthy = False
    delivered_webhooks: list[dict[str, Any]] = []

    def webhook_http(method: str, url: str, *, body: bytes | None = None, **kw: Any) -> HttpResponse:
        if not webhook_healthy:
            return HttpResponse(503, {}, b"orca down")
        delivered_webhooks.append(json.loads((body or b"{}").decode()))
        return HttpResponse(200, {}, b'{"ok":true}')

    state_store = StateStore(tmp_path / "state" / "state.json")
    daemon = BridgeDaemon(
        client=ILinkClient(bot_token="tok_s", transport=FnTransport(ilink_http)),
        state_store=state_store,
        webhook_url="https://orca.example.org/hook",
        owner_user_id="owner@im.wechat",
        inbox_root=tmp_path / "inbox",
        webhook_transport=FnTransport(webhook_http),
        logger=build_bridge_logger(stream=io.StringIO()),
        sleep_fn=lambda _s: None,
    )

    # Poll 1 -> fails webhook after 3 tries -> writes dead-letter (0600), advances cursor, notifies owner
    dispatched_1, _ = daemon.poll_once()
    assert dispatched_1 == 0
    assert cdn_calls == 2  # 1 corrupt + 1 good, never re-downloaded across 3 webhook attempts!

    dlq_file = state_store.dead_letter_dir / "m_dlq_100.json"
    assert dlq_file.is_file()
    assert (dlq_file.stat().st_mode & 0o777) == 0o600
    dlq_data = json.loads(dlq_file.read_text(encoding="utf-8"))
    assert len(dlq_data["payload"]["media_paths"]) == 1
    assert len(dlq_data["payload"]["attachment_errors"]) == 1
    assert len(sent_ilink_notices) == 1
    assert sent_ilink_notices[0]["msg"]["item_list"][0]["text_item"]["text"] == DEAD_LETTER_OWNER_NOTICE

    st_after_1 = state_store.load()
    assert st_after_1.get_updates_buf == "cur_dlq_1"
    assert st_after_1.messages["m_dlq_100"]["status"] == "dead_letter"

    # Poll 2 -> Orca comes back online; subsequent message dispatches cleanly!
    webhook_healthy = True
    dispatched_2, _ = daemon.poll_once()
    assert dispatched_2 == 1
    assert len(delivered_webhooks) == 1
    assert delivered_webhooks[0]["msg_id"] == "m_next_101"


# ---------------------------------------------------------------------------
# P1 #5, #6, #7, #8: Unsupported msg hint, burst coalescing, context_token
#                    fallback retry, -14 reload, and #工作 work-webhook routing
# ---------------------------------------------------------------------------


def test_p1_unsupported_message_type_sends_owner_hint(tmp_path: Path) -> None:
    ilink_sent: list[dict[str, Any]] = []
    webhook_called = False

    def ilink_http(method: str, url: str, *, body: bytes | None = None, **kw: Any) -> HttpResponse:
        if url.endswith("/ilink/bot/getupdates"):
            return HttpResponse(
                200,
                {},
                json.dumps(
                    {
                        "ret": 0,
                        "get_updates_buf": "cur_unsup",
                        "msgs": [
                            {
                                "message_id": "m_card_1",
                                "from_user_id": "owner@im.wechat",
                                "message_type": 1,
                                "context_token": "ctx_card",
                                # Unknown Official Account / merged chat record item type 49
                                "item_list": [{"type": 49}],
                            }
                        ],
                    }
                ).encode(),
            )
        if url.endswith("/ilink/bot/sendmessage"):
            ilink_sent.append(json.loads((body or b"{}").decode()))
            return HttpResponse(200, {}, b'{"ret":0}')
        return HttpResponse(200, {}, b'{"ret":0}')

    def webhook_http(*a: Any, **kw: Any) -> HttpResponse:
        nonlocal webhook_called
        webhook_called = True
        return HttpResponse(200, {}, b"{}")

    state_store = StateStore(tmp_path / "state.json")
    daemon = BridgeDaemon(
        client=ILinkClient(bot_token="tok", transport=FnTransport(ilink_http)),
        state_store=state_store,
        webhook_url="https://orca.example.org/default",
        owner_user_id="owner@im.wechat",
        inbox_root=tmp_path / "inbox",
        webhook_transport=FnTransport(webhook_http),
        logger=build_bridge_logger(stream=io.StringIO()),
    )

    dispatched, _ = daemon.poll_once()
    assert dispatched == 0
    assert webhook_called is False
    assert len(ilink_sent) == 1
    assert ilink_sent[0]["msg"]["item_list"][0]["text_item"]["text"] == UNSUPPORTED_MSG_NOTICE
    assert state_store.load().messages["m_card_1"]["status"] == "unsupported"


def test_p1_burst_coalescing_across_quiet_window_and_work_webhook_routing(tmp_path: Path) -> None:
    aes_key = bytes(range(16))
    _, aes_key_b64 = encode_outbound_aes_key(aes_key)
    cipher = encrypt_aes_128_ecb(b"doc_bytes", aes_key)

    polls = iter(
        [
            # Initial long-poll wakes with text starting with #工作
            {
                "ret": 0,
                "get_updates_buf": "c1",
                "msgs": [
                    {
                        "message_id": "m_b1",
                        "from_user_id": "owner@im.wechat",
                        "message_type": 1,
                        "context_token": "ctx_b1",
                        "item_list": [{"type": 1, "text_item": {"text": "#工作 帮我审一下这两份材料"}}],
                    }
                ],
            },
            # Follow-up quiet-window poll catches 2 attachments arriving 1s later
            {
                "ret": 0,
                "get_updates_buf": "c2",
                "msgs": [
                    {
                        "message_id": "m_b2",
                        "from_user_id": "owner@im.wechat",
                        "message_type": 1,
                        "context_token": "ctx_b2",
                        "item_list": [
                            {
                                "type": 4,
                                "file_item": {
                                    "file_name": "a.pdf",
                                    "media": {"encrypt_query_param": "f1", "aes_key": aes_key_b64},
                                },
                            }
                        ],
                    },
                    {
                        "message_id": "m_b3",
                        "from_user_id": "owner@im.wechat",
                        "message_type": 1,
                        "context_token": "ctx_b3",
                        "item_list": [
                            {
                                "type": 4,
                                "file_item": {
                                    "file_name": "b.pdf",
                                    "media": {"encrypt_query_param": "f2", "aes_key": aes_key_b64},
                                },
                            }
                        ],
                    },
                ],
            },
            # Third poll returns empty -> quiet window elapsed -> flush single merged webhook!
            {"ret": 0, "get_updates_buf": "c3", "msgs": []},
        ]
    )

    def ilink_http(method: str, url: str, **kw: Any) -> HttpResponse:
        if url.endswith("/ilink/bot/getupdates"):
            return HttpResponse(200, {}, json.dumps(next(polls)).encode())
        if "/download?" in url:
            return HttpResponse(200, {}, cipher)
        return HttpResponse(200, {}, b'{"ret":0}')

    webhook_hits: list[tuple[str, dict[str, Any]]] = []

    def webhook_http(method: str, url: str, *, body: bytes | None = None, **kw: Any) -> HttpResponse:
        webhook_hits.append((url, json.loads((body or b"{}").decode())))
        return HttpResponse(200, {}, b'{"ok":true}')

    default_wh = "https://orca.example.org/hooks/front_secret"
    work_wh = "https://orca.example.org/hooks/work_secret"
    state_store = StateStore(tmp_path / "state.json")

    assert DEFAULT_COALESCE_WINDOW_SEC == 1.5
    daemon = BridgeDaemon(
        client=ILinkClient(bot_token="tok", transport=FnTransport(ilink_http)),
        state_store=state_store,
        webhook_url=default_wh,
        work_webhook_url=work_wh,
        owner_user_id="owner@im.wechat",
        inbox_root=tmp_path / "inbox",
        webhook_transport=FnTransport(webhook_http),
        logger=build_bridge_logger(stream=io.StringIO()),
        coalesce_window_sec=DEFAULT_COALESCE_WINDOW_SEC,
    )

    dispatched, _ = daemon.poll_once()
    assert dispatched == 1
    assert len(webhook_hits) == 1
    hit_url, payload = webhook_hits[0]
    assert hit_url == default_wh
    assert payload["msg_id"] == "m_b3"
    assert payload["merged_msg_ids"] == ["m_b1", "m_b2", "m_b3"]
    assert payload["text"] == "#工作 帮我审一下这两份材料"
    assert len(payload["media_paths"]) == 2

    st = state_store.load()
    for mid in ("m_b1", "m_b2", "m_b3"):
        assert st.messages[mid]["status"] == "delivered"
    assert st.get_updates_buf == "c3"


def test_p1_outbound_context_token_fallback_retry_and_work_webhook_cli(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    sstore = StateStore(state_path)
    st = BridgeState(last_poll_ok_at="2026-12-03T20:00:00+08:00")
    StateStore.record_inbound(
        st,
        msg_id="m_old",
        sender_id="owner@im.wechat",
        context_token="ctx_stale_old",
        timestamp="2026-12-03T19:00:00+08:00",
        text="早先消息",
        media_paths=[],
    )
    StateStore.record_inbound(
        st,
        msg_id="m_new",
        sender_id="owner@im.wechat",
        context_token="ctx_fresh_latest",
        timestamp="2026-12-03T19:55:00+08:00",
        text="最新消息",
        media_paths=[],
    )
    sstore.save(st)

    tried_tokens: list[str] = []

    def send_http(method: str, url: str, *, body: bytes | None = None, **kw: Any) -> HttpResponse:
        req = json.loads((body or b"{}").decode())
        tok = req["msg"].get("context_token", "")
        tried_tokens.append(tok)
        if tok == "ctx_stale_old":
            return HttpResponse(200, {}, json.dumps({"ret": 40001, "errmsg": "stale context"}).encode())
        return HttpResponse(200, {}, json.dumps({"ret": 0, "message_id": "ok_1"}).encode())

    gopass_db: dict[str, str] = {
        CREDENTIALS_GOPASS_ENTRY: Credentials("tok_1", "bot_1", user_id="owner@im.wechat").to_json(),
        WEBHOOK_GOPASS_ENTRY: "https://orca.example.org/default_hook",
    }

    def fake_gopass(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        if cmd[1:3] == ["insert", "-f"]:
            gopass_db[cmd[3]] = kw["input"].strip()
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        val = gopass_db.get(cmd[3])
        if val is None:
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout=val, stderr="")

    gstore = GopassStore(runner=fake_gopass)

    # 1. Reply to m_old fails on ctx_stale_old and automatically retries with ctx_fresh_latest!
    rc = _run_outbound_command(
        argparse.Namespace(
            state_path=str(state_path),
            msg_id="m_old",
            text="已完成",
            text_file=None,
            file=None,
            from_bot="front",
        ),
        is_reply=True,
        secret_store=gstore,
        state_store=sstore,
        client_factory=lambda creds: ILinkClient(
            bot_token=creds.bot_token,
            transport=FnTransport(send_http),
        ),
        out=io.StringIO(),
        err=io.StringIO(),
    )
    assert rc == 0
    assert tried_tokens == ["ctx_stale_old", "ctx_fresh_latest"]

    # 2. `wxclaw set-webhook --target work` & `wxclaw status` fields
    wh_out = io.StringIO()
    rc_wh = cmd_set_webhook(
        argparse.Namespace(from_clipboard=True, target="work"),
        secret_store=gstore,
        clipboard_reader=lambda: "https://orca.example.org/work_secret_hook\n",
        out=wh_out,
        err=io.StringIO(),
    )
    assert rc_wh == 0
    assert gopass_db[WORK_WEBHOOK_GOPASS_ENTRY] == "https://orca.example.org/work_secret_hook"
    assert "work_secret_hook" not in wh_out.getvalue()

    st_out = io.StringIO()
    cmd_status(
        argparse.Namespace(state_path=str(state_path), json=True),
        secret_store=gstore,
        state_store=sstore,
        plist_path=tmp_path / "io.wxclaw.daemon.plist",
        service_checker=lambda: True,
        out=st_out,
    )
    st_json = json.loads(st_out.getvalue())
    assert st_json["work_webhook_ready"] is True
    assert st_json["last_poll_ok_at"] == "2026-12-03T20:00:00+08:00"
    assert st_json["dead_letter_count"] == 0
    assert "work_secret_hook" not in st_out.getvalue()


def test_p1_errcode_minus_14_notifies_and_reloads_refreshed_credentials(tmp_path: Path) -> None:
    current_token = "expired_tok_v1"
    notifications = 0
    stop_event = threading.Event()

    def reloader() -> tuple[Credentials, str, str | None]:
        return (
            Credentials(
                bot_token=current_token,
                ilink_bot_id="bot_1",
                user_id="owner@im.wechat",
            ),
            "https://orca.example.org/hook",
            None,
        )

    def notify_hook() -> None:
        nonlocal notifications, current_token
        notifications += 1
        # Simulate owner running `wxclaw login` after seeing the macOS notification
        current_token = "fresh_tok_v2"

    seen_auth_headers: list[str] = []

    def ilink_http(method: str, url: str, *, headers: dict[str, str] | None = None, **kw: Any) -> HttpResponse:
        auth = (headers or {}).get("Authorization", "")
        seen_auth_headers.append(auth)
        if "expired_tok_v1" in auth:
            return HttpResponse(200, {}, json.dumps({"ret": -14, "errcode": -14}).encode())
        # Once reloaded to fresh_tok_v2, succeed and stop the loop!
        stop_event.set()
        return HttpResponse(200, {}, json.dumps({"ret": 0, "msgs": [], "get_updates_buf": "ok"}).encode())

    daemon = BridgeDaemon(
        client=ILinkClient(bot_token=current_token, transport=FnTransport(ilink_http)),
        state_store=StateStore(tmp_path / "state.json"),
        webhook_url="https://orca.example.org/hook",
        owner_user_id="owner@im.wechat",
        inbox_root=tmp_path / "inbox",
        webhook_transport=FnTransport(lambda *a, **k: HttpResponse(200, {}, b"{}")),
        logger=build_bridge_logger(stream=io.StringIO()),
        session_expired_pause_sec=0.01,
        secret_reloader=reloader,
        session_expired_notifier=notify_hook,
    )

    rc = daemon.run(poll_timeout=5.0, once=False, stop_event=stop_event)
    assert rc == 0
    assert notifications == 1
    assert seen_auth_headers == ["Bearer expired_tok_v1", "Bearer fresh_tok_v2"]
