"""Official Tencent iLink Bot API HTTP client & CDN media transport."""

from __future__ import annotations

import base64
import functools
import http.client
import itertools
import json
import os
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

from wxclaw.crypto import (
    aes_ecb_padded_size,
    decrypt_aes_128_ecb,
    encode_outbound_aes_key,
    encrypt_aes_128_ecb,
    md5_hex,
    parse_inbound_aes_key,
)
from wxclaw.secrets import DEFAULT_BASE_URL, redact_text

DEFAULT_CDN_BASE_URL = "https://novac2c.cdn.weixin.qq.com/c2c"
DEFAULT_BOT_TYPE = "3"

ILINK_APP_ID = "bot"
CHANNEL_VERSION = "3.0.0-beta-1"
BOT_AGENT = "wxclaw/0.1.0"

STALE_TOKEN_ERRCODE = -14
UPLOAD_MAX_RETRIES = 3


def encode_client_version(version: str = CHANNEL_VERSION) -> str:
    """Encode `major.minor.patch` as uint32 `0x00MMNNPP` decimal string."""
    clean = version.lstrip("vV").split("-", 1)[0].split("+", 1)[0]
    parts = clean.split(".")
    major = int(parts[0]) if len(parts) > 0 and parts[0].isdigit() else 0
    minor = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    patch = int(parts[2]) if len(parts) > 2 and parts[2].isdigit() else 0
    val = ((major & 0xFF) << 16) | ((minor & 0xFF) << 8) | (patch & 0xFF)
    return str(val)


ILINK_CLIENT_VERSION = encode_client_version(CHANNEL_VERSION)


class MessageType:
    NONE = 0
    USER = 1
    BOT = 2


class MessageState:
    NEW = 0
    GENERATING = 1
    FINISH = 2


class MessageItemType:
    NONE = 0
    TEXT = 1
    IMAGE = 2
    VOICE = 3
    FILE = 4
    VIDEO = 5


class UploadMediaType:
    IMAGE = 1
    VIDEO = 2
    FILE = 3
    VOICE = 4


class TypingStatus:
    TYPING = 1
    CANCEL = 2


IMAGE_EXTENSIONS = frozenset({".jpg", ".jpeg", ".png", ".gif", ".webp", ".bmp"})
VIDEO_EXTENSIONS = frozenset({".mp4", ".mov", ".webm", ".mkv", ".m4v"})


class ILinkError(RuntimeError):
    """Base error for iLink protocol failures."""


class TransportTimeoutError(ILinkError):
    """Client-side HTTP timeout (normal on idle long-poll)."""


class TransportNetworkError(ILinkError):
    """Transient DNS/TCP/TLS transport error."""


class ILinkApiError(ILinkError):
    """Business or HTTP error returned by iLink server."""

    def __init__(self, message: str, *, ret: int | None = None, errcode: int | None = None) -> None:
        super().__init__(message)
        self.ret = ret
        self.errcode = errcode


class SessionExpiredError(ILinkApiError):
    """Raised when iLink returns errcode/ret == -14 (bot token expired/invalidated)."""


@dataclass(frozen=True)
class HttpResponse:
    status: int
    headers: dict[str, str]
    body: bytes

    def header(self, name: str) -> str | None:
        target = name.lower()
        for k, v in self.headers.items():
            if k.lower() == target:
                return v
        return None

    def text(self) -> str:
        return self.body.decode("utf-8", errors="replace")


class HttpTransport(Protocol):
    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        timeout: float = 15.0,
    ) -> HttpResponse: ...


DEFAULT_CONNECT_TIMEOUT_SEC = 4.0
_MAX_CONNECT_ATTEMPTS = 4


def _interleave_addrinfos(infos: list[Any]) -> list[Any]:
    """Interleave leading address family (e.g. IPv6) with alternate family (e.g. IPv4)."""
    if not infos:
        return []
    lead_af = infos[0][0]
    lead = [info for info in infos if info[0] == lead_af]
    rest = [info for info in infos if info[0] != lead_af]
    return [info for pair in itertools.zip_longest(lead, rest) for info in pair if info is not None]


def _direct_create_connection(
    address: tuple[str, int],
    timeout: float | object | None = socket._GLOBAL_DEFAULT_TIMEOUT,
    source_address: tuple[str, int] | None = None,
    *,
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT_SEC,
) -> socket.socket:
    """Connect directly with per-address connect timeout and IPv6/IPv4 interleaving."""
    host, port = address
    infos = socket.getaddrinfo(host, port, 0, socket.SOCK_STREAM)
    if not infos:
        raise OSError(f"getaddrinfo returned no addresses for {host}:{port}")

    eff_timeout: float | None = (
        None if timeout is None or timeout is socket._GLOBAL_DEFAULT_TIMEOUT else float(timeout)
    )
    dial_timeout = min(eff_timeout, connect_timeout) if eff_timeout is not None else connect_timeout

    last_err: OSError | None = None
    for af, socktype, proto, _canonname, sa in _interleave_addrinfos(infos)[:_MAX_CONNECT_ATTEMPTS]:
        sock: socket.socket | None = None
        try:
            sock = socket.socket(af, socktype, proto)
            sock.settimeout(dial_timeout)
            if source_address:
                sock.bind(source_address)
            sock.connect(sa)
            sock.settimeout(eff_timeout)
            return sock
        except OSError as exc:
            last_err = exc
            if sock is not None:
                sock.close()
    raise last_err or OSError(f"Failed to connect to {host}:{port}")


class _DirectHTTPConnection(http.client.HTTPConnection):
    def __init__(
        self,
        *args: Any,
        connect_timeout: float = DEFAULT_CONNECT_TIMEOUT_SEC,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self._create_connection = functools.partial(
            _direct_create_connection, connect_timeout=connect_timeout
        )


class _DirectHTTPSConnection(http.client.HTTPSConnection):
    def __init__(
        self,
        *args: Any,
        connect_timeout: float = DEFAULT_CONNECT_TIMEOUT_SEC,
        **kwargs: Any,
    ) -> None:
        super().__init__(*args, **kwargs)
        self._create_connection = functools.partial(
            _direct_create_connection, connect_timeout=connect_timeout
        )


class _DirectHTTPHandler(urllib.request.HTTPHandler):
    def __init__(self, *, connect_timeout: float = DEFAULT_CONNECT_TIMEOUT_SEC) -> None:
        super().__init__()
        self._connect_timeout = connect_timeout

    def http_open(self, req: urllib.request.Request) -> Any:
        connect_timeout = self._connect_timeout

        def _factory(host: str, **kwargs: Any) -> _DirectHTTPConnection:
            return _DirectHTTPConnection(host, connect_timeout=connect_timeout, **kwargs)

        return self.do_open(_factory, req)


class _DirectHTTPSHandler(urllib.request.HTTPSHandler):
    def __init__(self, *, connect_timeout: float = DEFAULT_CONNECT_TIMEOUT_SEC) -> None:
        super().__init__()
        self._connect_timeout = connect_timeout

    def https_open(self, req: urllib.request.Request) -> Any:
        connect_timeout = self._connect_timeout

        def _factory(host: str, **kwargs: Any) -> _DirectHTTPSConnection:
            return _DirectHTTPSConnection(host, connect_timeout=connect_timeout, **kwargs)

        return self.do_open(_factory, req, context=self._context)


class UrllibTransport:
    """Minimal stdlib HTTP transport with explicit timeout, proxy isolation & error classification."""

    def __init__(
        self,
        *,
        bypass_proxy: bool = False,
        connect_timeout: float = DEFAULT_CONNECT_TIMEOUT_SEC,
    ) -> None:
        self.bypass_proxy = bool(bypass_proxy)
        self.connect_timeout = max(0.1, float(connect_timeout))
        if self.bypass_proxy:
            # Instance-private opener: never touches global install_opener(), os.environ, or macOS proxy.
            self._opener: urllib.request.OpenerDirector | None = urllib.request.build_opener(
                urllib.request.ProxyHandler({}),
                _DirectHTTPHandler(connect_timeout=self.connect_timeout),
                _DirectHTTPSHandler(connect_timeout=self.connect_timeout),
            )
        else:
            self._opener = None

    @property
    def route_label(self) -> str:
        return "direct" if self.bypass_proxy else "system-proxy"

    def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        body: bytes | None = None,
        timeout: float = 15.0,
    ) -> HttpResponse:
        req = urllib.request.Request(url=url, data=body, headers=headers or {}, method=method.upper())
        try:
            resp_ctx = (
                self._opener.open(req, timeout=timeout)
                if self._opener is not None
                else urllib.request.urlopen(req, timeout=timeout)
            )
            with resp_ctx as resp:
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                return HttpResponse(status=int(resp.status), headers=resp_headers, body=resp.read())
        except urllib.error.HTTPError as err:
            err_headers = {k.lower(): v for k, v in (err.headers.items() if err.headers else [])}
            err_body = err.read() if err.fp is not None else b""
            return HttpResponse(status=int(err.code), headers=err_headers, body=err_body)
        except (TimeoutError, socket.timeout) as err:
            raise TransportTimeoutError("HTTP request timed out") from err
        except urllib.error.URLError as err:
            # URLError wraps connect/TLS-handshake errors (including connect timeouts); never swallow as idle poll timeout.
            raise TransportNetworkError(f"Network request failed: {redact_text(str(err.reason))}") from err
        except OSError as err:
            raise TransportNetworkError(f"Socket error: {redact_text(str(err))}") from err


def random_wechat_uin() -> str:
    """X-WECHAT-UIN header: random uint32 -> decimal ASCII string -> base64."""
    uint32 = int.from_bytes(os.urandom(4), "big")
    return base64.b64encode(str(uint32).encode("utf-8")).decode("ascii")


def generate_client_id(prefix: str = "wxclaw") -> str:
    ms = int(time.time() * 1000)
    rand_hex = os.urandom(4).hex()
    return f"{prefix}:{ms}-{rand_hex}"


def build_base_info() -> dict[str, str]:
    return {
        "channel_version": CHANNEL_VERSION,
        "bot_agent": BOT_AGENT,
    }


def build_common_headers() -> dict[str, str]:
    return {
        "iLink-App-Id": ILINK_APP_ID,
        "iLink-App-ClientVersion": ILINK_CLIENT_VERSION,
    }


def build_post_headers(bot_token: str | None = None) -> dict[str, str]:
    headers = {
        "Content-Type": "application/json",
        "AuthorizationType": "ilink_bot_token",
        "X-WECHAT-UIN": random_wechat_uin(),
        **build_common_headers(),
    }
    if bot_token and bot_token.strip():
        headers["Authorization"] = f"Bearer {bot_token.strip()}"
    return headers


def build_cdn_download_url(
    encrypted_query_param: str,
    cdn_base_url: str = DEFAULT_CDN_BASE_URL,
) -> str:
    encoded = urllib.parse.quote(encrypted_query_param, safe="")
    return f"{cdn_base_url.rstrip('/')}/download?encrypted_query_param={encoded}"


def build_cdn_upload_url(
    upload_param: str,
    filekey: str,
    cdn_base_url: str = DEFAULT_CDN_BASE_URL,
) -> str:
    q_param = urllib.parse.quote(upload_param, safe="")
    q_key = urllib.parse.quote(filekey, safe="")
    return f"{cdn_base_url.rstrip('/')}/upload?encrypted_query_param={q_param}&filekey={q_key}"


def classify_upload_media_type(file_path: Path) -> int:
    ext = file_path.suffix.lower()
    if ext in IMAGE_EXTENSIONS:
        return UploadMediaType.IMAGE
    if ext in VIDEO_EXTENSIONS:
        return UploadMediaType.VIDEO
    return UploadMediaType.FILE


def detect_image_extension(data: bytes) -> str:
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return ".png"
    if data.startswith(b"\xff\xd8\xff"):
        return ".jpg"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return ".gif"
    if len(data) >= 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return ".webp"
    if data.startswith(b"BM"):
        return ".bmp"
    return ".jpg"


def _join_endpoint(base_url: str, endpoint: str) -> str:
    return f"{base_url.rstrip('/')}/{endpoint.lstrip('/')}"


_SEND_RESPONSE_ID_KEYS = ("message_id", "svr_id", "msg_id", "new_msg_id", "seq", "client_id")


def _extract_sendmessage_ids(data: dict[str, Any]) -> list[str]:
    """Extract all candidate server/message IDs returned by `ilink/bot/sendmessage`."""
    ids: list[str] = []
    containers: list[dict[str, Any]] = [data]
    for nested_key in ("msg", "message", "data"):
        nested = data.get(nested_key)
        if isinstance(nested, dict):
            containers.append(nested)

    for obj in containers:
        for key in _SEND_RESPONSE_ID_KEYS:
            val = obj.get(key)
            if val is None or isinstance(val, bool):
                continue
            cleaned = str(val).strip()
            if cleaned and cleaned != "0" and cleaned not in ids:
                ids.append(cleaned)
    return ids


def _raise_for_api_code(label: str, data: dict[str, Any], secrets: tuple[str, ...] = ()) -> None:
    ret = data.get("ret")
    errcode = data.get("errcode")
    if ret == STALE_TOKEN_ERRCODE or errcode == STALE_TOKEN_ERRCODE:
        raise SessionExpiredError(
            f"{label}: iLink session expired (errcode={STALE_TOKEN_ERRCODE}); run 'wxclaw login' to re-authenticate",
            ret=ret if isinstance(ret, int) else None,
            errcode=STALE_TOKEN_ERRCODE,
        )
    if (ret is not None and ret != 0) or (errcode is not None and errcode != 0):
        errmsg = redact_text(str(data.get("errmsg") or ""), secrets)
        raise ILinkApiError(
            f"{label} failed: ret={ret} errcode={errcode} errmsg={errmsg}",
            ret=ret if isinstance(ret, int) else None,
            errcode=errcode if isinstance(errcode, int) else None,
        )


class ILinkClient:
    """Thin client for the official Tencent WeChat ClawBot iLink API."""

    def __init__(
        self,
        *,
        base_url: str = DEFAULT_BASE_URL,
        cdn_base_url: str = DEFAULT_CDN_BASE_URL,
        bot_token: str | None = None,
        transport: HttpTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/") or DEFAULT_BASE_URL
        self.cdn_base_url = cdn_base_url.rstrip("/") or DEFAULT_CDN_BASE_URL
        self.bot_token = bot_token
        self.transport: HttpTransport = transport or UrllibTransport(bypass_proxy=True)

    def _secrets(self) -> tuple[str, ...]:
        return (self.bot_token,) if self.bot_token else ()

    def _post_json(
        self,
        endpoint: str,
        payload: dict[str, Any],
        *,
        label: str,
        timeout: float = 15.0,
        include_auth: bool = True,
        base_url_override: str | None = None,
    ) -> dict[str, Any]:
        url = _join_endpoint(base_url_override or self.base_url, endpoint)
        headers = build_post_headers(self.bot_token if include_auth else None)
        body_bytes = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        resp = self.transport.request("POST", url, headers=headers, body=body_bytes, timeout=timeout)
        raw_text = resp.text()
        if resp.status < 200 or resp.status >= 300:
            raise ILinkApiError(
                f"{label} HTTP {resp.status}: {redact_text(raw_text[:300], self._secrets())}"
            )
        if not raw_text.strip():
            raise ILinkApiError(f"{label} returned HTTP {resp.status} with an empty JSON body")
        try:
            parsed = json.loads(raw_text)
        except json.JSONDecodeError as exc:
            raise ILinkApiError(f"{label} returned invalid JSON") from exc
        if not isinstance(parsed, dict):
            raise ILinkApiError(f"{label} returned non-object JSON")
        return parsed

    def fetch_bot_qrcode(
        self,
        *,
        bot_type: str = DEFAULT_BOT_TYPE,
        local_token_list: list[str] | None = None,
        timeout: float = 15.0,
    ) -> dict[str, str]:
        """Request self-bind QR code at fixed `https://ilinkai.weixin.qq.com`."""
        endpoint = f"ilink/bot/get_bot_qrcode?bot_type={urllib.parse.quote(bot_type, safe='')}"
        data = self._post_json(
            endpoint,
            {"local_token_list": list(local_token_list or [])},
            label="get_bot_qrcode",
            timeout=timeout,
            include_auth=False,
            base_url_override=DEFAULT_BASE_URL,
        )
        _raise_for_api_code("get_bot_qrcode", data, self._secrets())
        qrcode_val = str(data.get("qrcode") or "").strip()
        qrcode_img = str(data.get("qrcode_img_content") or "").strip()
        if not qrcode_val or not qrcode_img:
            raise ILinkApiError("get_bot_qrcode response missing qrcode or qrcode_img_content")
        return {"qrcode": qrcode_val, "qrcode_img_content": qrcode_img}

    def poll_qrcode_status(
        self,
        qrcode_val: str,
        *,
        poll_base_url: str = DEFAULT_BASE_URL,
        verify_code: str | None = None,
        timeout: float = 35.0,
    ) -> dict[str, Any]:
        """Long-poll QR scan status (GET). Timeouts/network errors return `{'status': 'wait'}`."""
        q_code = urllib.parse.quote(qrcode_val, safe="")
        endpoint = f"ilink/bot/get_qrcode_status?qrcode={q_code}"
        if verify_code:
            endpoint += f"&verify_code={urllib.parse.quote(verify_code, safe='')}"
        url = _join_endpoint(poll_base_url, endpoint)
        try:
            resp = self.transport.request(
                "GET",
                url,
                headers=build_common_headers(),
                body=None,
                timeout=timeout,
            )
        except (TransportTimeoutError, TransportNetworkError):
            return {"status": "wait"}

        if resp.status < 200 or resp.status >= 300:
            return {"status": "wait"}
        try:
            parsed = json.loads(resp.text())
        except json.JSONDecodeError:
            return {"status": "wait"}
        return parsed if isinstance(parsed, dict) else {"status": "wait"}

    def get_updates(self, get_updates_buf: str = "", *, timeout: float = 35.0) -> dict[str, Any]:
        """Long-poll `ilink/bot/getupdates`. Client timeout returns empty message list."""
        try:
            data = self._post_json(
                "ilink/bot/getupdates",
                {
                    "get_updates_buf": get_updates_buf or "",
                    "base_info": build_base_info(),
                },
                label="getupdates",
                timeout=timeout,
            )
        except TransportTimeoutError:
            return {"ret": 0, "msgs": [], "get_updates_buf": get_updates_buf or ""}

        _raise_for_api_code("getupdates", data, self._secrets())
        return data

    def get_config(
        self,
        ilink_user_id: str,
        *,
        context_token: str | None = None,
        timeout: float = 10.0,
    ) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "ilink_user_id": ilink_user_id,
            "base_info": build_base_info(),
        }
        if context_token:
            payload["context_token"] = context_token
        data = self._post_json("ilink/bot/getconfig", payload, label="getconfig", timeout=timeout)
        _raise_for_api_code("getconfig", data, self._secrets())
        return data

    def send_typing(
        self,
        ilink_user_id: str,
        typing_ticket: str,
        *,
        status: int = TypingStatus.TYPING,
        timeout: float = 10.0,
    ) -> None:
        payload = {
            "ilink_user_id": ilink_user_id,
            "typing_ticket": typing_ticket,
            "status": status,
            "base_info": build_base_info(),
        }
        data = self._post_json("ilink/bot/sendtyping", payload, label="sendtyping", timeout=timeout)
        _raise_for_api_code("sendtyping", data, self._secrets())

    def send_message_item(
        self,
        *,
        to_user_id: str,
        item: dict[str, Any],
        context_token: str | None = None,
        client_id: str | None = None,
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        cid = client_id or generate_client_id()
        msg: dict[str, Any] = {
            "from_user_id": "",
            "to_user_id": to_user_id,
            "client_id": cid,
            "message_type": MessageType.BOT,
            "message_state": MessageState.FINISH,
            "item_list": [item],
        }
        if context_token:
            msg["context_token"] = context_token
        data = self._post_json(
            "ilink/bot/sendmessage",
            {"msg": msg, "base_info": build_base_info()},
            label="sendmessage",
            timeout=timeout,
        )
        _raise_for_api_code("sendmessage", data, self._secrets())
        server_ids = _extract_sendmessage_ids(data)
        primary_srv_id = str(data.get("message_id") or "").strip() or (
            server_ids[0] if server_ids else ""
        )
        return {
            "client_id": cid,
            "server_message_id": primary_srv_id,
            "server_message_ids": server_ids,
            "response_keys": sorted(str(k) for k in data.keys()),
        }

    def send_text(
        self,
        *,
        to_user_id: str,
        text: str,
        context_token: str | None = None,
        client_id: str | None = None,
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        return self.send_message_item(
            to_user_id=to_user_id,
            item={"type": MessageItemType.TEXT, "text_item": {"text": text}},
            context_token=context_token,
            client_id=client_id,
            timeout=timeout,
        )

    def get_upload_url(
        self,
        *,
        filekey: str,
        media_type: int,
        to_user_id: str,
        rawsize: int,
        rawfilemd5: str,
        filesize: int,
        aeskey_hex: str,
        timeout: float = 15.0,
    ) -> dict[str, Any]:
        payload = {
            "filekey": filekey,
            "media_type": media_type,
            "to_user_id": to_user_id,
            "rawsize": rawsize,
            "rawfilemd5": rawfilemd5,
            "filesize": filesize,
            "no_need_thumb": True,
            "aeskey": aeskey_hex,
            "base_info": build_base_info(),
        }
        data = self._post_json(
            "ilink/bot/getuploadurl",
            payload,
            label="getuploadurl",
            timeout=timeout,
        )
        _raise_for_api_code("getuploadurl", data, self._secrets())
        return data

    def download_media(
        self,
        *,
        encrypt_query_param: str = "",
        full_url: str | None = None,
        hex_key: str | None = None,
        media_aes_key_b64: str | None = None,
        allow_plaintext: bool = False,
        timeout: float = 60.0,
    ) -> bytes:
        """Download CDN bytes via `full_url` or fallback CDN URL and AES-128-ECB decrypt."""
        url = (full_url or "").strip()
        if url:
            parsed = urllib.parse.urlparse(url)
            if (
                parsed.scheme != "https"
                or not parsed.netloc
                or not parsed.hostname
                or any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in url)
            ):
                raise ILinkError("Refusing non-HTTPS inbound media full_url")
        else:
            if not encrypt_query_param.strip():
                raise ILinkError("Inbound media has neither full_url nor encrypt_query_param")
            url = build_cdn_download_url(encrypt_query_param, self.cdn_base_url)

        key = parse_inbound_aes_key(hex_key=hex_key, media_aes_key_b64=media_aes_key_b64)
        if key is None and not allow_plaintext:
            raise ILinkError("Inbound media is missing AES key")

        resp = self.transport.request("GET", url, headers={}, body=None, timeout=timeout)
        if resp.status < 200 or resp.status >= 300:
            raise ILinkApiError(f"CDN download failed with HTTP {resp.status}")

        if key is None:
            return resp.body
        return decrypt_aes_128_ecb(resp.body, key)

    def upload_file_as_item(
        self,
        *,
        file_path: Path,
        to_user_id: str,
        timeout: float = 60.0,
    ) -> dict[str, Any]:
        """Encrypt a local file with AES-128-ECB, upload to CDN, and return its MessageItem."""
        plaintext = file_path.read_bytes()
        rawsize = len(plaintext)
        rawfilemd5 = md5_hex(plaintext)
        filesize = aes_ecb_padded_size(rawsize)
        filekey = os.urandom(16).hex()
        aeskey_raw = os.urandom(16)
        aeskey_hex, aes_key_b64 = encode_outbound_aes_key(aeskey_raw)
        media_type = classify_upload_media_type(file_path)

        up_resp = self.get_upload_url(
            filekey=filekey,
            media_type=media_type,
            to_user_id=to_user_id,
            rawsize=rawsize,
            rawfilemd5=rawfilemd5,
            filesize=filesize,
            aeskey_hex=aeskey_hex,
        )
        upload_full_url = str(up_resp.get("upload_full_url") or "").strip()
        upload_param = str(up_resp.get("upload_param") or "").strip()
        if upload_full_url:
            cdn_url = upload_full_url
        elif upload_param:
            cdn_url = build_cdn_upload_url(upload_param, filekey, self.cdn_base_url)
        else:
            raise ILinkApiError("getuploadurl returned neither upload_full_url nor upload_param")

        ciphertext = encrypt_aes_128_ecb(plaintext, aeskey_raw)
        download_param: str | None = None
        last_err: Exception | None = None

        for attempt in range(1, UPLOAD_MAX_RETRIES + 1):
            try:
                resp = self.transport.request(
                    "POST",
                    cdn_url,
                    headers={"Content-Type": "application/octet-stream"},
                    body=ciphertext,
                    timeout=timeout,
                )
                if 400 <= resp.status < 500:
                    err_hdr = resp.header("x-error-message") or resp.text()[:200]
                    raise ILinkApiError(f"CDN upload client error HTTP {resp.status}: {err_hdr}")
                if resp.status != 200:
                    err_hdr = resp.header("x-error-message") or f"HTTP {resp.status}"
                    raise TransportNetworkError(f"CDN upload server error: {err_hdr}")
                dl_hdr = (resp.header("x-encrypted-param") or "").strip()
                if not dl_hdr:
                    raise TransportNetworkError("CDN upload HTTP 200 missing x-encrypted-param header")
                download_param = dl_hdr
                break
            except ILinkApiError:
                raise
            except Exception as exc:
                last_err = exc
                if attempt < UPLOAD_MAX_RETRIES:
                    time.sleep(0.5 * attempt)

        if not download_param:
            raise ILinkError(f"CDN upload failed after {UPLOAD_MAX_RETRIES} attempts: {last_err}")

        media_ref = {
            "encrypt_query_param": download_param,
            "aes_key": aes_key_b64,
            "encrypt_type": 1,
        }
        if media_type == UploadMediaType.IMAGE:
            return {
                "type": MessageItemType.IMAGE,
                "image_item": {
                    "media": media_ref,
                    "mid_size": filesize,
                },
            }
        if media_type == UploadMediaType.VIDEO:
            return {
                "type": MessageItemType.VIDEO,
                "video_item": {
                    "media": media_ref,
                    "video_size": filesize,
                },
            }
        return {
            "type": MessageItemType.FILE,
            "file_item": {
                "media": media_ref,
                "file_name": file_path.name,
                "len": str(rawsize),
            },
        }
