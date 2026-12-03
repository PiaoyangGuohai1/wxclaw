"""Unit tests for outbound reply/send chunking, CDN encrypted upload, status/inbox/service, and redaction."""

from __future__ import annotations

import argparse
import io
import json
import plistlib
import subprocess
from pathlib import Path
from typing import Any

import pytest

from wxclaw.bridge import chunk_text
from wxclaw.cli import _run_outbound_command, cmd_inbox, cmd_set_webhook, cmd_status
from wxclaw.crypto import decrypt_aes_128_ecb, parse_inbound_aes_key
from wxclaw.protocol import HttpResponse, ILinkClient, MessageItemType, UploadMediaType
from wxclaw.secrets import (
    CREDENTIALS_GOPASS_ENTRY,
    WEBHOOK_GOPASS_ENTRY,
    Credentials,
    GopassStore,
    SecretStoreError,
    validate_webhook_url,
)
from wxclaw.service import build_plist_dict, install_service, uninstall_service
from wxclaw.state import BridgeState, StateStore


def test_chunk_text_preserves_content_and_respects_limit() -> None:
    para1 = "第一段结论：" + ("测试内容A。" * 150)
    para2 = "第二段详情：" + ("测试内容B。" * 160)
    full = f"{para1}\n\n{para2}"
    assert len(full) > 1800

    chunks = chunk_text(full, max_chars=1800)
    assert len(chunks) >= 2
    assert all(len(c) <= 1800 for c in chunks)
    assert "".join(chunks) == full

    # Hard split when no whitespace or punctuation exists
    unbroken = "x" * 4000
    hard_chunks = chunk_text(unbroken, max_chars=1800)
    assert [len(c) for c in hard_chunks] == [1800, 1800, 400]
    assert "".join(hard_chunks) == unbroken


def test_reply_chunks_and_encrypts_outbound_file_attachment(tmp_path: Path) -> None:
    state_path = tmp_path / "state.json"
    store = StateStore(state_path)
    st = BridgeState()
    StateStore.record_inbound(
        st,
        msg_id="msg_555",
        sender_id="owner_wx@im.wechat",
        context_token="ctx_reply_555",
        timestamp="2026-12-03T16:00:00+08:00",
        text="请发报告",
        media_paths=[],
    )
    store.save(st)

    report_file = tmp_path / "summary.pdf"
    report_bytes = b"%PDF-1.7 confidential analysis output " * 30
    report_file.write_bytes(report_bytes)

    sent_messages: list[dict[str, Any]] = []
    uploaded_ciphertexts: list[bytes] = []
    upload_reqs: list[dict[str, Any]] = []

    def fake_http(
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        timeout: float = 15.0,
    ) -> HttpResponse:
        if url.endswith("/ilink/bot/getuploadurl"):
            req_json = json.loads((body or b"{}").decode("utf-8"))
            upload_reqs.append(req_json)
            return HttpResponse(
                200,
                {"content-type": "application/json"},
                json.dumps({"ret": 0, "upload_param": "up_tok_123"}).encode("utf-8"),
            )
        if "/upload?" in url:
            assert method == "POST"
            assert (headers or {}).get("Content-Type") == "application/octet-stream"
            uploaded_ciphertexts.append(body or b"")
            return HttpResponse(200, {"X-Encrypted-Param": "dl_tok_789"}, b"")
        if url.endswith("/ilink/bot/sendmessage"):
            req_json = json.loads((body or b"{}").decode("utf-8"))
            sent_messages.append(req_json)
            return HttpResponse(
                200,
                {"content-type": "application/json"},
                json.dumps({"ret": 0, "message_id": "srv_99"}).encode("utf-8"),
            )
        raise AssertionError(f"Unexpected URL: {url}")

    class _T:
        def request(self, method: str, url: str, **kw: Any) -> HttpResponse:
            return fake_http(method, url, **kw)

    def fake_gopass(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        if cmd[1:3] == ["show", "-o"] and cmd[3] == CREDENTIALS_GOPASS_ENTRY:
            payload = Credentials(
                bot_token="secret_tok_reply",
                ilink_bot_id="bot_1",
                baseurl="https://ilinkai.weixin.qq.com",
                user_id="owner_wx@im.wechat",
            ).to_json()
            return subprocess.CompletedProcess(cmd, 0, stdout=payload, stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="not found")

    secret_store = GopassStore(runner=fake_gopass)
    long_reply = ("分析结论段落。" * 350)  # > 1800 chars -> 2 chunks
    args = argparse.Namespace(
        state_path=str(state_path),
        msg_id="msg_555",
        text=long_reply,
        text_file=None,
        file=[str(report_file)],
        from_bot="front",
    )
    out_buf = io.StringIO()
    err_buf = io.StringIO()

    rc = _run_outbound_command(
        args,
        is_reply=True,
        secret_store=secret_store,
        state_store=store,
        client_factory=lambda creds: ILinkClient(
            base_url=creds.baseurl,
            bot_token=creds.bot_token,
            transport=_T(),
        ),
        allowed_upload_roots=[tmp_path],
        out=out_buf,
        err=err_buf,
    )
    assert rc == 0
    assert err_buf.getvalue() == ""

    # 2 text chunks + 1 encrypted PDF attachment = 3 sendmessage requests
    assert len(sent_messages) == 3
    for sm in sent_messages:
        assert sm["msg"]["to_user_id"] == "owner_wx@im.wechat"
        assert sm["msg"]["context_token"] == "ctx_reply_555"

    assert upload_reqs[0]["media_type"] == UploadMediaType.FILE
    assert upload_reqs[0]["no_need_thumb"] is True

    file_msg_item = sent_messages[2]["msg"]["item_list"][0]
    assert file_msg_item["type"] == MessageItemType.FILE
    assert file_msg_item["file_item"]["file_name"] == "summary.pdf"
    assert file_msg_item["file_item"]["len"] == str(len(report_bytes))
    assert file_msg_item["file_item"]["media"]["encrypt_query_param"] == "dl_tok_789"

    # Verify uploaded ciphertext actually decrypts with the key sent in sendmessage!
    recovered_key = parse_inbound_aes_key(
        media_aes_key_b64=file_msg_item["file_item"]["media"]["aes_key"]
    )
    assert recovered_key is not None
    assert decrypt_aes_128_ecb(uploaded_ciphertexts[0], recovered_key) == report_bytes


def test_set_webhook_status_inbox_and_zero_secret_leak(tmp_path: Path) -> None:
    secret_url = "https://orca.example.org/webhooks/super_secret_hook_token"
    secret_bot_token = "bot_token_never_leak_999"
    gopass_db: dict[str, str] = {
        CREDENTIALS_GOPASS_ENTRY: Credentials(
            bot_token=secret_bot_token,
            ilink_bot_id="bot_id_42",
            baseurl="https://ilinkai.weixin.qq.com",
            user_id="owner@im.wechat",
        ).to_json()
    }
    call_order: list[list[str]] = []

    def fake_gopass(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        call_order.append(cmd)
        if cmd[1:3] == ["insert", "-f"]:
            # Secret must arrive via stdin, never in argv
            assert secret_url not in " ".join(cmd)
            gopass_db[cmd[3]] = kw["input"].strip()
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if cmd[1:3] == ["show", "-o"]:
            val = gopass_db.get(cmd[3])
            if val is None:
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="not found")
            return subprocess.CompletedProcess(cmd, 0, stdout=val + "\n", stderr="")
        raise AssertionError(f"Unexpected cmd: {cmd}")

    gstore = GopassStore(runner=fake_gopass)

    # Invalid webhook URL must NOT echo the secret input in exception message
    with pytest.raises(SecretStoreError) as exc_info:
        validate_webhook_url("not_a_url_secret_xyz")
    assert "not_a_url_secret_xyz" not in str(exc_info.value)

    wh_out = io.StringIO()
    wh_err = io.StringIO()
    rc = cmd_set_webhook(
        argparse.Namespace(from_clipboard=True),
        secret_store=gstore,
        clipboard_reader=lambda: secret_url + "\n",
        out=wh_out,
        err=wh_err,
    )
    assert rc == 0
    assert gopass_db[WEBHOOK_GOPASS_ENTRY] == secret_url
    assert secret_url not in (wh_out.getvalue() + wh_err.getvalue())

    # Populate state with one message containing a context_token
    state_path = tmp_path / "state.json"
    sstore = StateStore(state_path)
    st = BridgeState()
    StateStore.record_inbound(
        st,
        msg_id="m_101",
        sender_id="owner@im.wechat",
        context_token="sensitive_ctx_token_abc",
        timestamp="2026-12-03T16:10:00+08:00",
        text="测试收件箱展示",
        media_paths=[str(tmp_path / "inbox" / "2026-12-03" / "m_101_a.png")],
    )
    sstore.save(st)

    status_out = io.StringIO()
    cmd_status(
        argparse.Namespace(state_path=str(state_path), json=True),
        secret_store=gstore,
        state_store=sstore,
        plist_path=tmp_path / "io.wxclaw.daemon.plist",
        service_checker=lambda: False,
        out=status_out,
    )
    status_data = json.loads(status_out.getvalue())
    assert status_data["secret_backend"] == "gopass"
    assert status_data["credentials_ready"] is True
    assert status_data["webhook_ready"] is True
    assert status_data["launchd_loaded"] is False
    assert status_data["recent_messages_count"] == 1

    inbox_out = io.StringIO()
    cmd_inbox(
        argparse.Namespace(state_path=str(state_path), limit=20, json=True),
        state_store=sstore,
        out=inbox_out,
    )
    combined = status_out.getvalue() + inbox_out.getvalue()
    assert secret_url not in combined
    assert secret_bot_token not in combined
    assert "sensitive_ctx_token_abc" not in combined


def test_launchagent_plist_generation_and_no_start_install(tmp_path: Path) -> None:
    plist_path = tmp_path / "LaunchAgents" / "io.wxclaw.daemon.plist"
    wx_bin = tmp_path / ".local" / "bin" / "wxclaw"
    log_path = tmp_path / "share" / "wxclaw" / "daemon.log"

    d = build_plist_dict(wxclaw_bin=wx_bin, log_path=log_path)
    assert d["Label"] == "io.wxclaw.daemon"
    assert d["ProgramArguments"] == [str(wx_bin), "daemon"]
    assert "/opt/homebrew/bin" in d["EnvironmentVariables"]["PATH"]
    assert str(wx_bin.parent) in d["EnvironmentVariables"]["PATH"]

    def fake_launchctl(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="not loaded")

    info = install_service(
        plist_path=plist_path,
        wxclaw_bin=wx_bin,
        log_path=log_path,
        start=False,
        uid=501,
        runner=fake_launchctl,
    )
    assert info["plist_installed"] is True
    assert info["launchd_loaded"] is False
    parsed = plistlib.loads(plist_path.read_bytes())
    assert parsed["StandardOutPath"] == str(log_path)

    info_after = uninstall_service(
        plist_path=plist_path,
        log_path=log_path,
        uid=501,
        runner=fake_launchctl,
    )
    assert info_after["plist_installed"] is False


def test_service_install_waits_for_bootout_and_retries_transient_bootstrap_eio(
    tmp_path: Path,
) -> None:
    plist_path = tmp_path / "LaunchAgents" / "io.wxclaw.daemon.plist"
    wx_bin = tmp_path / ".local" / "bin" / "wxclaw"
    log_path = tmp_path / "share" / "wxclaw" / "daemon.log"

    # Simulate: already loaded -> bootout called -> stays loaded for 2 polls then unloads
    # -> first bootstrap hits macOS EIO (Bootstrap failed: 5) -> second bootstrap succeeds
    # -> final status check sees loaded=True.
    print_states = iter([0, 0, 1, 0])
    bootstrap_attempts = 0
    sleeps: list[float] = []
    cmds: list[list[str]] = []

    def fake_launchctl(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        nonlocal bootstrap_attempts
        cmds.append(cmd)
        action = cmd[1]
        if action == "bootout":
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if action == "print":
            rc = next(print_states)
            return subprocess.CompletedProcess(cmd, rc, stdout="", stderr="")
        if action == "bootstrap":
            bootstrap_attempts += 1
            if bootstrap_attempts == 1:
                return subprocess.CompletedProcess(
                    cmd,
                    5,
                    stdout="",
                    stderr="Bootstrap failed: 5: Input/output error\n",
                )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        raise AssertionError(f"Unexpected launchctl command: {cmd}")

    info = install_service(
        plist_path=plist_path,
        wxclaw_bin=wx_bin,
        log_path=log_path,
        start=True,
        uid=501,
        runner=fake_launchctl,
        sleep_fn=sleeps.append,
    )
    assert info["plist_installed"] is True
    assert info["launchd_loaded"] is True
    assert bootstrap_attempts == 2
    # Two 0.2s bootout teardown polls + one 0.5s bootstrap retry backoff
    assert sleeps == [0.2, 0.2, 0.5]
    assert cmds[0][:2] == ["launchctl", "bootout"]


def test_service_install_raises_cleanly_after_bootstrap_retries_exhausted(
    tmp_path: Path,
) -> None:
    plist_path = tmp_path / "LaunchAgents" / "io.wxclaw.daemon.plist"
    wx_bin = tmp_path / ".local" / "bin" / "wxclaw"
    log_path = tmp_path / "share" / "wxclaw" / "daemon.log"

    bootstrap_attempts = 0
    sleeps: list[float] = []

    def fake_launchctl(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        nonlocal bootstrap_attempts
        action = cmd[1]
        if action == "bootout":
            return subprocess.CompletedProcess(cmd, 3, stdout="", stderr="No such process")
        if action == "print":
            return subprocess.CompletedProcess(cmd, 113, stdout="", stderr="Could not find service")
        if action == "bootstrap":
            bootstrap_attempts += 1
            return subprocess.CompletedProcess(
                cmd,
                5,
                stdout="",
                stderr="Bootstrap failed: 5: Input/output error",
            )
        raise AssertionError(f"Unexpected launchctl command: {cmd}")

    with pytest.raises(RuntimeError, match="Bootstrap failed: 5: Input/output error"):
        install_service(
            plist_path=plist_path,
            wxclaw_bin=wx_bin,
            log_path=log_path,
            start=True,
            uid=501,
            runner=fake_launchctl,
            sleep_fn=sleeps.append,
        )

    assert bootstrap_attempts == 4
    assert sleeps == [0.5, 1.0, 1.5]


@pytest.mark.parametrize(
    ("raw_input", "expected_url"),
    [
        # 1. Trailing newline / CRLF / spaces / BOM
        (
            "  \ufeffhttps://orca.example.org/webhooks/wh_clean_001\r\n  ",
            "https://orca.example.org/webhooks/wh_clean_001",
        ),
        # 2. Single- and double-quoted URLs
        (
            '"https://orca.example.org/webhooks/wh_quoted_002"\n',
            "https://orca.example.org/webhooks/wh_quoted_002",
        ),
        (
            "  'http://127.0.0.1:8787/hooks/local_dev_003'  ",
            "http://127.0.0.1:8787/hooks/local_dev_003",
        ),
        # 3. Single-line and multiline curl snippets with a single unambiguous URL
        (
            "curl -X POST 'https://orca.example.org/webhooks/wh_curl_004' "
            "-H 'Content-Type: application/json' -d '{\"hello\": \"world\"}'\n",
            "https://orca.example.org/webhooks/wh_curl_004",
        ),
        (
            "curl -sS --location \\\n  --request POST \"https://orca.example.org/webhooks/wh_curl_005\" \\\n  --data '{}'",
            "https://orca.example.org/webhooks/wh_curl_005",
        ),
    ],
)
def test_set_webhook_accepts_whitespace_quotes_and_single_url_curl(
    raw_input: str,
    expected_url: str,
) -> None:
    saved: dict[str, str] = {}

    def fake_gopass(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        assert cmd[1:3] == ["insert", "-f"]
        assert expected_url not in " ".join(cmd)
        saved[cmd[3]] = kw["input"].strip()
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    store = GopassStore(runner=fake_gopass)
    out_buf = io.StringIO()
    err_buf = io.StringIO()

    rc = cmd_set_webhook(
        argparse.Namespace(from_clipboard=True),
        secret_store=store,
        clipboard_reader=lambda: raw_input,
        out=out_buf,
        err=err_buf,
    )
    assert rc == 0
    assert saved[WEBHOOK_GOPASS_ENTRY] == expected_url
    combined = out_buf.getvalue() + err_buf.getvalue()
    assert expected_url not in combined
    assert "wh_" not in combined


@pytest.mark.parametrize(
    ("bad_input", "forbidden_substrings", "expected_hint_substr"),
    [
        # 4. Non-URL copied shell command in clipboard
        (
            "wxclaw set-webhook --from-clipboard #clipboard_sentinel_42\n",
            ["--from-clipboard", "clipboard_sentinel_42"],
            "Copy URL",
        ),
        (
            "echo secret_clipboard_token_777 | pbcopy",
            ["secret_clipboard_token_777", "pbcopy"],
            "Copy URL",
        ),
        # 5a. Internal space inside URL (bare, quoted, or inside curl)
        (
            "https://orca.example.org/webhooks/secret_part_A secret_part_B",
            ["orca.example.org", "secret_part_A", "secret_part_B"],
            "whitespace",
        ),
        (
            '"https://orca.example.org/webhooks/secret_part_C secret_part_D"',
            ["orca.example.org", "secret_part_C", "secret_part_D"],
            "whitespace",
        ),
        (
            "curl 'https://orca.example.org/webhooks/secret_part_E secret_part_F'",
            ["orca.example.org", "secret_part_E", "secret_part_F"],
            "whitespace",
        ),
        (
            "curl https://orca.example.org/webhooks/secret_part_G trailing_garbage_tok",
            ["orca.example.org", "secret_part_G", "trailing_garbage_tok"],
            "unexpected arguments",
        ),
        # 5b. Multiple URLs (plain, quoted, or in curl)
        (
            "https://orca.example.org/w/u1_sec https://orca.example.org/w/u2_sec",
            ["orca.example.org", "u1_sec", "u2_sec"],
            "multiple http(s):// URLs",
        ),
        (
            '"https://orca.example.org/w/u3_sec" "https://orca.example.org/w/u4_sec"',
            ["orca.example.org", "u3_sec", "u4_sec"],
            "multiple http(s):// URLs",
        ),
        (
            "curl https://orca.example.org/w/u5_sec https://orca.example.org/w/u6_sec",
            ["orca.example.org", "u5_sec", "u6_sec"],
            "multiple http(s):// URLs",
        ),
    ],
)
def test_set_webhook_rejects_invalid_inputs_without_echoing_clipboard(
    bad_input: str,
    forbidden_substrings: list[str],
    expected_hint_substr: str,
) -> None:
    gopass_called = False

    def fake_gopass(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        nonlocal gopass_called
        gopass_called = True
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    store = GopassStore(runner=fake_gopass)
    out_buf = io.StringIO()
    err_buf = io.StringIO()

    rc = cmd_set_webhook(
        argparse.Namespace(from_clipboard=True),
        secret_store=store,
        clipboard_reader=lambda: bad_input,
        out=out_buf,
        err=err_buf,
    )
    assert rc == 1
    assert gopass_called is False
    combined = out_buf.getvalue() + err_buf.getvalue()
    assert expected_hint_substr in combined
    for secret_piece in forbidden_substrings:
        assert secret_piece not in combined
