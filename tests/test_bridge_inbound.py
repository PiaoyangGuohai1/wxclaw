"""Unit tests for inbound getupdates, AES media decrypt to wechat_inbox, dedup, webhook POST, and errcode -14."""

from __future__ import annotations

import base64
import io
import json
from pathlib import Path
from typing import Any

from wxclaw.bridge import BridgeDaemon, build_bridge_logger
from wxclaw.crypto import encode_outbound_aes_key, encrypt_aes_128_ecb
from wxclaw.protocol import HttpResponse, ILinkClient
from wxclaw.state import StateStore


class MockRouter:
    def __init__(self) -> None:
        self.ilink_calls: list[dict[str, Any]] = []
        self.webhook_calls: list[dict[str, Any]] = []
        self.updates_queue: list[dict[str, Any]] = []
        self.cdn_blobs: dict[str, bytes] = {}

    def ilink_request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        timeout: float = 15.0,
    ) -> HttpResponse:
        self.ilink_calls.append({"method": method, "url": url, "headers": headers or {}, "body": body})
        if url.endswith("/ilink/bot/getupdates"):
            payload = self.updates_queue.pop(0) if self.updates_queue else {"ret": 0, "msgs": [], "get_updates_buf": "buf_idle"}
            return HttpResponse(200, {"content-type": "application/json"}, json.dumps(payload).encode("utf-8"))
        if url.endswith("/ilink/bot/getconfig"):
            return HttpResponse(200, {"content-type": "application/json"}, json.dumps({"ret": 0, "typing_ticket": "ticket_b64"}).encode("utf-8"))
        if url.endswith("/ilink/bot/sendtyping"):
            return HttpResponse(200, {"content-type": "application/json"}, json.dumps({"ret": 0}).encode("utf-8"))
        if "/download?" in url or url.startswith("https://cdn.example.com/"):
            for key, blob in self.cdn_blobs.items():
                if key in url:
                    return HttpResponse(200, {"content-type": "application/octet-stream"}, blob)
            return HttpResponse(404, {}, b"not found")
        raise AssertionError(f"Unhandled URL: {url}")

    def webhook_request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        timeout: float = 15.0,
    ) -> HttpResponse:
        self.webhook_calls.append(
            {
                "method": method,
                "url": url,
                "headers": headers or {},
                "json": json.loads((body or b"{}").decode("utf-8")),
            }
        )
        return HttpResponse(200, {"content-type": "application/json"}, b'{"ok":true}')


class FnTransport:
    def __init__(self, fn: Any) -> None:
        self._fn = fn

    def request(self, method: str, url: str, **kwargs: Any) -> HttpResponse:
        return self._fn(method, url, **kwargs)


def test_inbound_parse_decrypt_dedup_cursor_and_orca_webhook(tmp_path: Path) -> None:
    router = MockRouter()

    img_key = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")
    png_plain = b"\x89PNG\r\n\x1a\nfake_png_payload_bytes"
    router.cdn_blobs["img_param_1"] = encrypt_aes_128_ecb(png_plain, img_key)

    pdf_key = bytes.fromhex("102030405060708090a0b0c0d0e0f001")
    _, pdf_key_b64 = encode_outbound_aes_key(pdf_key)
    pdf_plain = b"%PDF-1.7 sample document content"
    router.cdn_blobs["pdf_param_1"] = encrypt_aes_128_ecb(pdf_plain, pdf_key)

    # First poll: 1 valid owner msg (text + image + traversal-named PDF), 1 bot echo, 1 non-owner msg
    router.updates_queue.append(
        {
            "ret": 0,
            "get_updates_buf": "cursor_v2",
            "longpolling_timeout_ms": 40000,
            "msgs": [
                {
                    "message_id": 987654321012345678,
                    "from_user_id": "owner_wx@im.wechat",
                    "message_type": 1,
                    "create_time_ms": 1796284800000,
                    "context_token": "ctx_tok_secret_1",
                    "item_list": [
                        {"type": 1, "text_item": {"text": "帮我看看这张图和附件"}},
                        {
                            "type": 2,
                            "image_item": {
                                "aeskey": img_key.hex(),
                                "media": {"encrypt_query_param": "img_param_1"},
                            },
                        },
                        {
                            "type": 4,
                            "file_item": {
                                "file_name": "../../evil/论文草稿.pdf",
                                "media": {
                                    "encrypt_query_param": "pdf_param_1",
                                    "aes_key": pdf_key_b64,
                                },
                            },
                        },
                    ],
                },
                {
                    "message_id": "bot_echo_1",
                    "from_user_id": "owner_wx@im.wechat",
                    "message_type": 2,
                    "item_list": [{"type": 1, "text_item": {"text": "echo"}}],
                },
                {
                    "message_id": "stranger_1",
                    "from_user_id": "stranger@im.wechat",
                    "message_type": 1,
                    "item_list": [{"type": 1, "text_item": {"text": "intruder"}}],
                },
            ],
        }
    )

    state_path = tmp_path / "state" / "state.json"
    inbox_root = tmp_path / "wechat_inbox"
    secret_token = "bot_tok_ultra_secret"
    secret_webhook = "https://orca-hook.internal.example/hooks/secret_path_abc"
    log_stream = io.StringIO()

    client = ILinkClient(
        base_url="https://ilinkai.weixin.qq.com",
        bot_token=secret_token,
        transport=FnTransport(router.ilink_request),
    )
    daemon = BridgeDaemon(
        client=client,
        state_store=StateStore(state_path),
        webhook_url=secret_webhook,
        owner_user_id="owner_wx@im.wechat",
        inbox_root=inbox_root,
        webhook_transport=FnTransport(router.webhook_request),
        logger=build_bridge_logger(secrets=(secret_token, secret_webhook), stream=log_stream),
    )

    dispatched, next_timeout = daemon.poll_once(poll_timeout=35.0)
    assert dispatched == 1
    assert next_timeout == 40.0
    assert len(router.webhook_calls) == 1

    wh = router.webhook_calls[0]["json"]
    assert wh["msg_id"] == "987654321012345678"
    assert wh["sender_id"] == "owner_wx@im.wechat"
    assert wh["text"] == "帮我看看这张图和附件"
    assert len(wh["media_paths"]) == 2

    saved_png = Path(wh["media_paths"][0])
    saved_pdf = Path(wh["media_paths"][1])
    assert saved_png.read_bytes() == png_plain
    assert saved_png.suffix == ".png"
    assert saved_pdf.read_bytes() == pdf_plain
    assert saved_pdf.name == "987654321012345678_论文草稿.pdf"
    assert inbox_root.resolve() in saved_pdf.resolve().parents

    # State persisted atomically with chmod 600 and new cursor
    assert (state_path.stat().st_mode & 0o777) == 0o600
    loaded_state = StateStore(state_path).load()
    assert loaded_state.get_updates_buf == "cursor_v2"

    # Second poll with duplicate msg_id must be deduplicated
    router.updates_queue.append(
        {
            "ret": 0,
            "get_updates_buf": "cursor_v3",
            "msgs": [
                {
                    "message_id": 987654321012345678,
                    "from_user_id": "owner_wx@im.wechat",
                    "message_type": 1,
                    "item_list": [{"type": 1, "text_item": {"text": "帮我看看这张图和附件"}}],
                }
            ],
        }
    )
    dispatched_dup, _ = daemon.poll_once(poll_timeout=35.0)
    assert dispatched_dup == 0
    assert len(router.webhook_calls) == 1
    assert StateStore(state_path).load().get_updates_buf == "cursor_v3"

    # Logs must never contain token or webhook URL
    logs = log_stream.getvalue()
    assert secret_token not in logs
    assert secret_webhook not in logs


def test_session_expired_errcode_minus_14_alert_and_redaction(tmp_path: Path) -> None:
    secret_token = "tok_expired_xyz987"
    secret_webhook = "https://orca.local/webhook/top_secret_999"
    log_stream = io.StringIO()

    def expired_handler(method: str, url: str, **kwargs: Any) -> HttpResponse:
        body = json.dumps(
            {
                "ret": -14,
                "errcode": -14,
                "errmsg": f"invalid session Bearer {secret_token}",
            }
        ).encode("utf-8")
        return HttpResponse(200, {"content-type": "application/json"}, body)

    client = ILinkClient(bot_token=secret_token, transport=FnTransport(expired_handler))
    daemon = BridgeDaemon(
        client=client,
        state_store=StateStore(tmp_path / "state.json"),
        webhook_url=secret_webhook,
        owner_user_id="owner_wx@im.wechat",
        inbox_root=tmp_path / "inbox",
        webhook_transport=FnTransport(lambda *a, **kw: HttpResponse(200, {}, b"{}")),
        logger=build_bridge_logger(secrets=(secret_token, secret_webhook), stream=log_stream),
        session_expired_notifier=lambda: None,
    )

    rc = daemon.run(poll_timeout=5.0, once=True)
    assert rc == 2
    logs = log_stream.getvalue()
    assert "errcode=-14" in logs
    assert "wxclaw login" in logs
    assert secret_token not in logs
    assert secret_webhook not in logs
    assert base64.b64encode(secret_token.encode()).decode() not in logs
