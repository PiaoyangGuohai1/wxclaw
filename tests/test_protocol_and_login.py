"""Unit tests for iLink headers, QR login state machine, and PNG/ASCII QR generation."""

from __future__ import annotations

import argparse
import base64
import io
import json
import subprocess
from pathlib import Path
from typing import Any

from wxclaw.cli import cmd_login
from wxclaw.protocol import (
    HttpResponse,
    ILinkClient,
    build_post_headers,
    encode_client_version,
)
from wxclaw.qr import render_ascii_qr, write_qr_png
from wxclaw.secrets import CREDENTIALS_GOPASS_ENTRY, GopassStore


class FakeTransport:
    def __init__(self, handler: Any) -> None:
        self.handler = handler
        self.calls: list[dict[str, Any]] = []

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        timeout: float = 15.0,
    ) -> HttpResponse:
        rec = {
            "method": method,
            "url": url,
            "headers": dict(headers or {}),
            "body": body,
            "timeout": timeout,
        }
        self.calls.append(rec)
        return self.handler(rec)


def test_ilink_headers_and_client_version() -> None:
    assert encode_client_version("3.0.0-beta-1") == str(3 << 16)
    assert encode_client_version("1.0.11") == "65547"

    hdrs = build_post_headers("secret_bot_token_123")
    assert hdrs["Content-Type"] == "application/json"
    assert hdrs["AuthorizationType"] == "ilink_bot_token"
    assert hdrs["Authorization"] == "Bearer secret_bot_token_123"
    assert hdrs["iLink-App-Id"] == "bot"
    assert hdrs["iLink-App-ClientVersion"] == "196608"

    uin_decoded = base64.b64decode(hdrs["X-WECHAT-UIN"]).decode("utf-8")
    assert uin_decoded.isdigit()
    assert 0 <= int(uin_decoded) < 2**32


def test_qr_ascii_and_pure_stdlib_png(tmp_path: Path) -> None:
    url = "https://ilinkai.weixin.qq.com/qr/demo12345"
    ascii_art = render_ascii_qr(url)
    assert len(ascii_art.splitlines()) >= 10

    png_file = tmp_path / "qr.png"
    write_qr_png(url, png_file)
    raw = png_file.read_bytes()
    assert raw.startswith(b"\x89PNG\r\n\x1a\n")
    assert b"IHDR" in raw and b"IDAT" in raw and b"IEND" in raw
    assert (png_file.stat().st_mode & 0o777) == 0o600


def test_login_flow_redirect_pin_gopass_and_png_cleanup(tmp_path: Path) -> None:
    poll_responses = iter(
        [
            {"status": "wait"},
            {"status": "scaned_but_redirect", "redirect_host": "idc-gz.ilinkai.weixin.qq.com"},
            {"status": "need_verifycode"},
            {"status": "scaned"},
            {
                "status": "confirmed",
                "bot_token": "super_secret_token_999",
                "ilink_bot_id": "bot_wx_001",
                "baseurl": "https://idc-gz.ilinkai.weixin.qq.com",
                "ilink_user_id": "wx_owner_abc@im.wechat",
            },
        ]
    )

    def handle_http(req: dict[str, Any]) -> HttpResponse:
        if "get_bot_qrcode" in req["url"]:
            assert req["method"] == "POST"
            assert req["url"] == "https://ilinkai.weixin.qq.com/ilink/bot/get_bot_qrcode?bot_type=3"
            assert "Authorization" not in req["headers"]
            assert req["headers"]["AuthorizationType"] == "ilink_bot_token"
            payload = json.loads(req["body"].decode("utf-8"))
            assert payload == {"local_token_list": []}
            return HttpResponse(
                status=200,
                headers={"content-type": "application/json"},
                body=json.dumps(
                    {
                        "qrcode": "qr_ticket_xyz",
                        "qrcode_img_content": "https://weixin.qq.com/x/qr_ticket_xyz",
                    }
                ).encode("utf-8"),
            )
        if "get_qrcode_status" in req["url"]:
            assert req["method"] == "GET"
            assert "Authorization" not in req["headers"]
            assert req["headers"]["iLink-App-Id"] == "bot"
            nxt = next(poll_responses)
            return HttpResponse(
                status=200,
                headers={"content-type": "application/json"},
                body=json.dumps(nxt).encode("utf-8"),
            )
        raise AssertionError(f"Unexpected URL: {req['url']}")

    transport = FakeTransport(handle_http)
    client = ILinkClient(transport=transport)

    gopass_saved: dict[str, str] = {}

    def fake_gopass(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        assert Path(cmd[0]).name == "gopass"
        assert cmd[1:3] == ["insert", "-f"]
        gopass_saved[cmd[3]] = kwargs["input"]
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    store = GopassStore(runner=fake_gopass)
    qr_png = tmp_path / "wxclaw-login-qr.png"
    out_buf = io.StringIO()
    err_buf = io.StringIO()

    args = argparse.Namespace(
        bot_type="3",
        timeout=30,
        qr_png=str(qr_png),
        no_png=False,
    )
    rc = cmd_login(
        args,
        secret_store=store,
        client=client,
        input_fn=lambda _prompt: "654321",
        sleep_fn=lambda _s: None,
        out=out_buf,
        err=err_buf,
    )
    assert rc == 0
    # Temporary QR PNG must be cleaned up on exit
    assert not qr_png.exists()

    # Verify IDC redirect host and verify_code were honored in poll URLs
    poll_urls = [c["url"] for c in transport.calls if "get_qrcode_status" in c["url"]]
    assert poll_urls[0].startswith("https://ilinkai.weixin.qq.com/")
    assert poll_urls[2].startswith("https://idc-gz.ilinkai.weixin.qq.com/")
    assert "verify_code=654321" in poll_urls[3]
    assert "verify_code=" not in poll_urls[4]

    # Verify credentials saved via stdin to gopass and token never printed
    saved_json = json.loads(gopass_saved[CREDENTIALS_GOPASS_ENTRY])
    assert saved_json == {
        "bot_token": "super_secret_token_999",
        "ilink_bot_id": "bot_wx_001",
        "baseurl": "https://idc-gz.ilinkai.weixin.qq.com",
        "user_id": "wx_owner_abc@im.wechat",
    }
    combined_output = out_buf.getvalue() + err_buf.getvalue()
    assert "super_secret_token_999" not in combined_output
