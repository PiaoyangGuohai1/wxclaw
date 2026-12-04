"""Pluggable secret stores (`keychain`, `gopass`, `envfile`/`env`) and strict log/output redaction."""

from __future__ import annotations

import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import threading
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path, PurePath
from typing import Protocol, runtime_checkable
from urllib.parse import urlparse

from wxclaw.config import (
    DEFAULT_GOPASS_PREFIX,
    DEFAULT_KEYCHAIN_SERVICE,
    WxclawConfig,
    default_env_file,
    load_config,
)

DEFAULT_BASE_URL = "https://ilinkai.weixin.qq.com"
FALLBACK_GOPASS_BINS: tuple[str, ...] = (
    "/opt/homebrew/bin/gopass",
    "/usr/local/bin/gopass",
    "/usr/bin/gopass",
)
FALLBACK_GOPASS_BIN = FALLBACK_GOPASS_BINS[0]


def resolve_gopass_bin(
    *,
    which_fn: Callable[[str], str | None] = shutil.which,
    fallback_bins: Iterable[str] = FALLBACK_GOPASS_BINS,
    is_exe_fn: Callable[[str], bool] | None = None,
) -> str:
    """Resolve `gopass` via `PATH` first, then standard macOS/Linux fallback paths."""
    found = which_fn("gopass")
    if found:
        return found
    check_exe = is_exe_fn or (lambda p: os.path.isfile(p) and os.access(p, os.X_OK))
    candidates = tuple(fallback_bins)
    for candidate in candidates:
        if check_exe(candidate):
            return candidate
    return candidates[0] if candidates else FALLBACK_GOPASS_BIN

ACCOUNT_CREDENTIALS = "credentials-json"
ACCOUNT_WEBHOOK = "orca-webhook-url"
ACCOUNT_WORK_WEBHOOK = "orca-work-webhook-url"
ACCOUNT_WEBHOOK_AUTH_TOKEN = "webhook-auth-token"
ACCOUNT_WEBHOOK_HMAC_SECRET = "webhook-hmac-secret"

CREDENTIALS_GOPASS_ENTRY = f"{DEFAULT_GOPASS_PREFIX}/{ACCOUNT_CREDENTIALS}"
WEBHOOK_GOPASS_ENTRY = f"{DEFAULT_GOPASS_PREFIX}/{ACCOUNT_WEBHOOK}"
WORK_WEBHOOK_GOPASS_ENTRY = f"{DEFAULT_GOPASS_PREFIX}/{ACCOUNT_WORK_WEBHOOK}"
WEBHOOK_AUTH_TOKEN_GOPASS_ENTRY = f"{DEFAULT_GOPASS_PREFIX}/{ACCOUNT_WEBHOOK_AUTH_TOKEN}"
WEBHOOK_HMAC_SECRET_GOPASS_ENTRY = f"{DEFAULT_GOPASS_PREFIX}/{ACCOUNT_WEBHOOK_HMAC_SECRET}"

ENV_CREDENTIALS_JSON = "WXCLAW_CREDENTIALS_JSON"
ENV_WEBHOOK_URL = "WXCLAW_ORCA_WEBHOOK_URL"
ENV_WORK_WEBHOOK_URL = "WXCLAW_ORCA_WORK_WEBHOOK_URL"
ENV_WEBHOOK_AUTH_TOKEN = "WXCLAW_WEBHOOK_AUTH_TOKEN"
ENV_WEBHOOK_HMAC_SECRET = "WXCLAW_WEBHOOK_HMAC_SECRET"

WEBHOOK_ACCOUNT_SLOTS = {
    "default": ACCOUNT_WEBHOOK,
    "work": ACCOUNT_WORK_WEBHOOK,
}
WEBHOOK_ENV_SLOTS = {
    "default": ENV_WEBHOOK_URL,
    "work": ENV_WORK_WEBHOOK_URL,
}

# Global lock ensures gopass is never invoked concurrently (prevents age-agent socket collision).
_GOPASS_LOCK = threading.Lock()
_ENVFILE_LOCK = threading.RLock()

_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._\-+/=@:]+", re.IGNORECASE)
_JSON_SECRET_RE = re.compile(
    r'("(?:bot_token|orca_webhook_url|orca_work_webhook_url|webhook_url|webhook_auth_token|webhook_hmac_secret|aes_key|aeskey)"\s*:\s*")([^"]*)(")',
    re.IGNORECASE,
)
_QUERY_SECRET_RE = re.compile(
    r"((?:qrcode|verify_code|encrypted_query_param|token)=)[^&\s\"']+",
    re.IGNORECASE,
)
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


class SecretStoreError(RuntimeError):
    """Raised when a secret backend or secret validation fails (never contains secret values)."""


@dataclass(frozen=True)
class Credentials:
    bot_token: str
    ilink_bot_id: str
    baseurl: str = DEFAULT_BASE_URL
    user_id: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, object]) -> Credentials:
        bot_token = str(data.get("bot_token") or "").strip()
        ilink_bot_id = str(data.get("ilink_bot_id") or "").strip()
        baseurl = str(data.get("baseurl") or DEFAULT_BASE_URL).strip() or DEFAULT_BASE_URL
        user_id = str(data.get("user_id") or data.get("ilink_user_id") or "").strip()
        if not bot_token:
            raise SecretStoreError("Stored credentials JSON is missing bot_token")
        if not ilink_bot_id:
            raise SecretStoreError("Stored credentials JSON is missing ilink_bot_id")
        if not user_id:
            raise SecretStoreError(
                "Stored credentials JSON is missing owner user_id (ilink_user_id); "
                "refusing fail-open startup — re-run 'wxclaw login'"
            )
        validate_http_url(baseurl, label="credentials baseurl", require_https=True)
        return cls(
            bot_token=bot_token,
            ilink_bot_id=ilink_bot_id,
            baseurl=baseurl.rstrip("/"),
            user_id=user_id,
        )

    def to_dict(self) -> dict[str, str]:
        return {
            "bot_token": self.bot_token,
            "ilink_bot_id": self.ilink_bot_id,
            "baseurl": self.baseurl,
            "user_id": self.user_id,
        }

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), ensure_ascii=False)


_STRIP_CHARS = " \t\r\n\v\f\u200b\ufeff"
_CURL_VALUE_FLAGS = frozenset(
    {
        "-X",
        "--request",
        "-H",
        "--header",
        "-d",
        "--data",
        "--data-raw",
        "--data-binary",
        "--data-ascii",
        "--data-urlencode",
        "--json",
        "-F",
        "--form",
        "-u",
        "--user",
        "-A",
        "--user-agent",
        "-e",
        "--referer",
        "-m",
        "--max-time",
        "--connect-timeout",
        "-o",
        "--output",
        "-x",
        "--proxy",
        "--url",
    }
)
_WEBHOOK_ONBOARDING_HINT = (
    "Run 'wxclaw set-webhook' interactively and paste right after clicking "
    "'Copy URL' on the Orca automation card."
)


def _strip_outer_quotes(text: str) -> str:
    if len(text) >= 2 and text[0] == text[-1] and text[0] in {"'", '"', "`"}:
        inner = text[1:-1]
        if text[0] not in inner:
            return inner
    return text


def validate_http_url(raw: str, *, label: str = "URL", require_https: bool = False) -> str:
    """Validate http(s) URL without ever echoing the raw URL in error messages."""
    cleaned = _strip_outer_quotes(raw.strip(_STRIP_CHARS))
    if not cleaned:
        raise SecretStoreError(f"Empty {label}")
    if any(ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise SecretStoreError(f"Invalid {label}: contains internal whitespace or control characters")
    parsed = urlparse(cleaned)
    allowed_schemes = {"https"} if require_https else {"http", "https"}
    if (
        parsed.scheme not in allowed_schemes
        or not parsed.netloc
        or not parsed.hostname
        or any(q in parsed.netloc for q in {"'", '"', "`"})
    ):
        scheme_hint = "https://" if require_https else "http:// or https://"
        raise SecretStoreError(f"Invalid {label}: must start with {scheme_hint} and include host")
    return cleaned


def _extract_url_from_curl_snippet(cleaned: str) -> str | None:
    """If `cleaned` is a `curl ...` snippet with a single unambiguous URL, return it; else raise or None."""
    normalized = re.sub(r"\\\r?\n", " ", cleaned)
    try:
        tokens = shlex.split(normalized, posix=True)
    except ValueError as exc:
        raise SecretStoreError(
            f"Invalid Orca webhook URL: malformed quoted snippet. {_WEBHOOK_ONBOARDING_HINT}"
        ) from exc

    if not tokens:
        return None
    first_cmd = PurePath(tokens[0]).name.lower()
    if first_cmd not in {"curl", "curl.exe"}:
        return None

    url_candidates: list[str] = []
    expect_flag_value = False
    flag_is_url = False

    for tok in tokens[1:]:
        if expect_flag_value:
            if flag_is_url:
                url_candidates.append(tok)
            expect_flag_value = False
            flag_is_url = False
            continue

        if tok in _CURL_VALUE_FLAGS:
            expect_flag_value = True
            flag_is_url = tok == "--url"
            continue
        if tok.startswith("--url="):
            url_candidates.append(tok.split("=", 1)[1])
            continue
        if tok.startswith("-"):
            continue

        if tok.startswith(("http://", "https://")):
            url_candidates.append(tok)
        else:
            raise SecretStoreError(
                f"Invalid Orca webhook URL: curl snippet contains unexpected arguments or unquoted spaces. {_WEBHOOK_ONBOARDING_HINT}"
            )

    if len(url_candidates) == 0:
        raise SecretStoreError(
            f"Invalid Orca webhook URL: curl snippet contains no http(s):// URL. {_WEBHOOK_ONBOARDING_HINT}"
        )
    if len(url_candidates) > 1:
        raise SecretStoreError(
            "Invalid Orca webhook URL: multiple http(s):// URLs found in curl snippet; provide a single webhook URL."
        )
    return validate_http_url(url_candidates[0], label="Orca webhook URL")


def validate_webhook_url(raw: str) -> str:
    """Normalize and validate Orca webhook URL (or single-URL curl snippet) without echoing input."""
    cleaned = _strip_outer_quotes(raw.strip(_STRIP_CHARS))
    if not cleaned:
        raise SecretStoreError(f"Empty Orca webhook URL. {_WEBHOOK_ONBOARDING_HINT}")

    if not any(ch.isspace() for ch in cleaned):
        return validate_http_url(cleaned, label="Orca webhook URL")

    extracted = _extract_url_from_curl_snippet(cleaned)
    if extracted is not None:
        return extracted

    tokens = cleaned.split()
    http_like_count = sum(
        1 for tok in tokens if _strip_outer_quotes(tok).startswith(("http://", "https://"))
    )
    if http_like_count > 1:
        raise SecretStoreError(
            "Invalid Orca webhook URL: multiple http(s):// URLs found in input; provide a single webhook URL."
        )
    if http_like_count == 1 and cleaned.startswith(("http://", "https://")):
        raise SecretStoreError(
            f"Invalid Orca webhook URL: URL contains internal whitespace. {_WEBHOOK_ONBOARDING_HINT}"
        )
    raise SecretStoreError(
        "Invalid Orca webhook URL: input contains multiple words instead of a plain http(s):// URL "
        "(clipboard may hold a copied shell command). "
        f"{_WEBHOOK_ONBOARDING_HINT}"
    )


def redact_text(text: str, extra_secrets: Iterable[str] = ()) -> str:
    """Scrub tokens, webhook URLs, and query secrets from log or error strings."""
    if not text:
        return text
    out = text
    for secret in extra_secrets:
        if secret and len(secret) >= 4:
            out = out.replace(secret, "[REDACTED]")
    out = _BEARER_RE.sub(r"\1[REDACTED]", out)
    out = _JSON_SECRET_RE.sub(r"\1[REDACTED]\3", out)
    out = _QUERY_SECRET_RE.sub(r"\1[REDACTED]", out)
    return out


SubprocessRunner = Callable[..., subprocess.CompletedProcess[str]]


@runtime_checkable
class SecretStore(Protocol):
    """Protocol implemented by all `wxclaw` secret storage backends."""

    @property
    def backend_name(self) -> str: ...

    def load_credentials(self) -> Credentials: ...

    def save_credentials(self, creds: Credentials) -> str: ...

    def has_credentials(self) -> bool: ...

    def load_webhook_url(self, *, target: str = "default") -> str: ...

    def load_optional_work_webhook_url(self) -> str | None: ...

    def save_webhook_url(self, raw_url: str, *, target: str = "default") -> str: ...

    def has_webhook_url(self, *, target: str = "default") -> bool: ...

    def load_optional_webhook_auth_token(self) -> str | None: ...

    def save_webhook_auth_token(self, raw_token: str) -> str: ...

    def load_optional_webhook_hmac_secret(self) -> str | None: ...

    def save_webhook_hmac_secret(self, raw_secret: str) -> str: ...

    def load_daemon_secrets(self) -> tuple[Credentials, str]: ...

    def load_all_daemon_secrets(self) -> tuple[Credentials, str, str | None]: ...

    def delete_all_secrets(self) -> list[str]: ...


class _BaseSecretStore:
    """Shared validation and readiness helpers across secret store backends."""

    backend_name: str = "unknown"

    def _read_raw_secret(self, slot: str) -> tuple[str | None, str]:
        raise NotImplementedError

    def _write_raw_secret(self, slot: str, secret_value: str) -> str:
        raise NotImplementedError

    @staticmethod
    def _validate_webhook_target(target: str) -> str:
        if target not in WEBHOOK_ACCOUNT_SLOTS:
            raise SecretStoreError(f"Unknown webhook target '{target}' (expected 'default' or 'work')")
        return WEBHOOK_ACCOUNT_SLOTS[target]

    def load_credentials(self) -> Credentials:
        raw, locator = self._read_raw_secret(ACCOUNT_CREDENTIALS)
        if not raw:
            raise SecretStoreError(
                f"Missing credentials in {self.backend_name} ({locator}); run 'wxclaw login' first"
            )
        try:
            data = json.loads(raw)
        except json.JSONDecodeError as exc:
            raise SecretStoreError(f"Malformed JSON in {self.backend_name} ({locator})") from exc
        if not isinstance(data, dict):
            raise SecretStoreError(f"Expected JSON object in {self.backend_name} ({locator})")
        return Credentials.from_dict(data)

    def save_credentials(self, creds: Credentials) -> str:
        validated = Credentials.from_dict(creds.to_dict())
        return self._write_raw_secret(ACCOUNT_CREDENTIALS, validated.to_json())

    def has_credentials(self) -> bool:
        try:
            self.load_credentials()
            return True
        except SecretStoreError:
            return False

    def load_webhook_url(self, *, target: str = "default") -> str:
        slot = self._validate_webhook_target(target)
        raw, locator = self._read_raw_secret(slot)
        if not raw:
            hint_cmd = "wxclaw set-webhook" if target == "default" else "wxclaw set-webhook --target work"
            raise SecretStoreError(
                f"Missing Orca webhook URL in {self.backend_name} ({locator}); run '{hint_cmd}' first"
            )
        return validate_webhook_url(raw)

    def load_optional_work_webhook_url(self) -> str | None:
        raw, _ = self._read_raw_secret(ACCOUNT_WORK_WEBHOOK)
        if not raw:
            return None
        return validate_webhook_url(raw)

    def save_webhook_url(self, raw_url: str, *, target: str = "default") -> str:
        slot = self._validate_webhook_target(target)
        validated = validate_webhook_url(raw_url)
        return self._write_raw_secret(slot, validated)

    def has_webhook_url(self, *, target: str = "default") -> bool:
        try:
            self.load_webhook_url(target=target)
            return True
        except SecretStoreError:
            return False

    @staticmethod
    def _validate_header_secret(raw: str, *, label: str) -> str:
        cleaned = _strip_outer_quotes(raw.strip(_STRIP_CHARS))
        if not cleaned:
            raise SecretStoreError(f"Empty {label}")
        if any(ch in {"\r", "\n"} or ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
            raise SecretStoreError(f"Invalid {label}: contains newline or control characters")
        return cleaned

    def load_optional_webhook_auth_token(self) -> str | None:
        raw, _ = self._read_raw_secret(ACCOUNT_WEBHOOK_AUTH_TOKEN)
        if not raw:
            return None
        return self._validate_header_secret(raw, label="webhook auth token")

    def save_webhook_auth_token(self, raw_token: str) -> str:
        validated = self._validate_header_secret(raw_token, label="webhook auth token")
        return self._write_raw_secret(ACCOUNT_WEBHOOK_AUTH_TOKEN, validated)

    def load_optional_webhook_hmac_secret(self) -> str | None:
        raw, _ = self._read_raw_secret(ACCOUNT_WEBHOOK_HMAC_SECRET)
        if not raw:
            return None
        return self._validate_header_secret(raw, label="webhook HMAC secret")

    def save_webhook_hmac_secret(self, raw_secret: str) -> str:
        validated = self._validate_header_secret(raw_secret, label="webhook HMAC secret")
        return self._write_raw_secret(ACCOUNT_WEBHOOK_HMAC_SECRET, validated)

    def load_daemon_secrets(self) -> tuple[Credentials, str]:
        """Sequentially load credentials then default Orca webhook URL into memory."""
        creds = self.load_credentials()
        webhook_url = self.load_webhook_url(target="default")
        return creds, webhook_url

    def load_all_daemon_secrets(self) -> tuple[Credentials, str, str | None]:
        """Sequentially load credentials, default webhook URL, and optional work webhook URL."""
        creds = self.load_credentials()
        webhook_url = self.load_webhook_url(target="default")
        work_webhook_url = self.load_optional_work_webhook_url()
        return creds, webhook_url, work_webhook_url

    def delete_all_secrets(self) -> list[str]:
        return []


def _validate_safe_identifier(value: str, *, label: str) -> str:
    cleaned = (value or "").strip()
    if not cleaned:
        raise SecretStoreError(f"{label} must be non-empty")
    if any(
        ch.isspace() or ord(ch) < 0x20 or ord(ch) == 0x7F or ch in {"'", '"', "`", "\\"}
        for ch in cleaned
    ):
        raise SecretStoreError(f"Invalid {label}: must not contain whitespace, quotes, or control characters")
    return cleaned


def _maybe_decode_keychain_hex(raw: str, *, slot: str) -> str:
    """Handle macOS `security find-generic-password -w` hex output for non-ASCII items."""
    if not raw or len(raw) % 2 != 0 or not _HEX_RE.fullmatch(raw):
        return raw
    if slot == ACCOUNT_CREDENTIALS and raw.startswith("{"):
        return raw
    if slot != ACCOUNT_CREDENTIALS and raw.startswith(("http://", "https://")):
        return raw
    try:
        decoded = bytes.fromhex(raw).decode("utf-8").strip()
    except (ValueError, UnicodeDecodeError):
        return raw
    if slot == ACCOUNT_CREDENTIALS and decoded.startswith("{"):
        return decoded
    if slot != ACCOUNT_CREDENTIALS and decoded.startswith(("http://", "https://")):
        return decoded
    return raw


class KeychainStore(_BaseSecretStore):
    """macOS Keychain secret store via `/usr/bin/security` (`ps`-safe `-q -i` + `-X` hex stdin writes)."""

    backend_name = "keychain"

    def __init__(
        self,
        *,
        service: str = DEFAULT_KEYCHAIN_SERVICE,
        security_bin: str = "/usr/bin/security",
        runner: SubprocessRunner = subprocess.run,
    ) -> None:
        self.service = _validate_safe_identifier(service, label="keychain service")
        self.security_bin = security_bin
        self._runner = runner

    def _locator(self, slot: str) -> str:
        return f"{self.service}/{slot}"

    def _read_raw_secret(self, slot: str) -> tuple[str | None, str]:
        account = _validate_safe_identifier(slot, label="keychain account")
        locator = self._locator(account)
        try:
            proc = self._runner(
                [
                    self.security_bin,
                    "find-generic-password",
                    "-s",
                    self.service,
                    "-a",
                    account,
                    "-w",
                ],
                check=False,
                capture_output=True,
                text=True,
                timeout=15,
            )
        except FileNotFoundError as exc:
            raise SecretStoreError(f"macOS security binary not found at {self.security_bin}") from exc
        except subprocess.TimeoutExpired as exc:
            raise SecretStoreError(f"macOS Keychain timed out reading {locator}") from exc

        if proc.returncode != 0:
            stderr_clean = (proc.stderr or "").strip()
            lowered = stderr_clean.lower()
            # Exit 44 is errSecItemNotFound on macOS; empty/"not found" covers missing items cleanly.
            if proc.returncode == 44 or "not found" in lowered or not stderr_clean:
                return None, locator
            raise SecretStoreError(
                f"macOS Keychain error reading {locator}: {redact_text(stderr_clean) or f'exit {proc.returncode}'}"
            )

        val = (proc.stdout or "").strip()
        if not val:
            return None, locator
        return _maybe_decode_keychain_hex(val, slot=account), locator

    def _write_raw_secret(self, slot: str, secret_value: str) -> str:
        account = _validate_safe_identifier(slot, label="keychain account")
        locator = self._locator(account)
        if not secret_value:
            raise SecretStoreError(f"Refusing to write empty secret to {locator}")

        # Encode secret bytes as hex and feed via `security -q -i` stdin:
        # 1. Secret NEVER appears in `ps` command-line arguments (`argv` is `["/usr/bin/security", "-q", "-i"]`).
        # 2. Pure `[0-9a-f]` hex avoids all quote/backslash/JSON parsing quirks in `security -i`.
        hex_secret = secret_value.encode("utf-8").hex()
        stdin_cmd = f"add-generic-password -U -s {self.service} -a {account} -X {hex_secret}\n"
        try:
            proc = self._runner(
                [self.security_bin, "-q", "-i"],
                input=stdin_cmd,
                check=False,
                capture_output=True,
                text=True,
                timeout=15,
            )
        except FileNotFoundError as exc:
            raise SecretStoreError(f"macOS security binary not found at {self.security_bin}") from exc
        except subprocess.TimeoutExpired as exc:
            raise SecretStoreError(f"macOS Keychain timed out writing {locator}") from exc

        if proc.returncode != 0:
            raw_err = ((proc.stderr or "") + " " + (proc.stdout or "")).strip()
            err_summary = redact_text(raw_err, [secret_value, hex_secret])
            raise SecretStoreError(
                f"macOS Keychain write failed for {locator}: {err_summary or f'exit {proc.returncode}'}"
            )
        return locator

    def delete_all_secrets(self) -> list[str]:
        removed: list[str] = []
        for slot in (
            ACCOUNT_CREDENTIALS,
            ACCOUNT_WEBHOOK,
            ACCOUNT_WORK_WEBHOOK,
            ACCOUNT_WEBHOOK_AUTH_TOKEN,
            ACCOUNT_WEBHOOK_HMAC_SECRET,
        ):
            try:
                proc = self._runner(
                    [self.security_bin, "delete-generic-password", "-s", self.service, "-a", slot],
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=10,
                )
                if proc.returncode == 0:
                    removed.append(self._locator(slot))
            except (FileNotFoundError, subprocess.TimeoutExpired):
                pass
        return removed


class GopassStore(_BaseSecretStore):
    """Sequential wrapper around `gopass` with configurable entry prefix."""

    backend_name = "gopass"

    def __init__(
        self,
        *,
        gopass_bin: str | None = None,
        prefix: str = DEFAULT_GOPASS_PREFIX,
        which_fn: Callable[[str], str | None] = shutil.which,
        is_exe_fn: Callable[[str], bool] | None = None,
        runner: SubprocessRunner = subprocess.run,
    ) -> None:
        clean_prefix = (prefix or DEFAULT_GOPASS_PREFIX).strip().strip("/")
        if not clean_prefix:
            raise SecretStoreError("gopass prefix must be non-empty")
        self.prefix = clean_prefix
        self.gopass_bin = gopass_bin or resolve_gopass_bin(
            which_fn=which_fn,
            is_exe_fn=is_exe_fn,
        )
        self._runner = runner

    def _entry_for_slot(self, slot: str) -> str:
        return f"{self.prefix}/{slot}"

    def _read_raw_secret(self, slot: str) -> tuple[str | None, str]:
        entry = self._entry_for_slot(slot)
        with _GOPASS_LOCK:
            try:
                proc = self._runner(
                    [self.gopass_bin, "show", "-o", entry],
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
            except FileNotFoundError as exc:
                raise SecretStoreError(f"gopass binary not found at {self.gopass_bin}") from exc
            except subprocess.TimeoutExpired as exc:
                raise SecretStoreError(f"gopass timed out reading {entry}") from exc

        if proc.returncode != 0:
            return None, entry
        val = (proc.stdout or "").strip()
        return (val if val else None), entry

    def _write_raw_secret(self, slot: str, secret_value: str) -> str:
        entry = self._entry_for_slot(slot)
        if not secret_value:
            raise SecretStoreError(f"Refusing to write empty secret to {entry}")
        payload = secret_value if secret_value.endswith("\n") else f"{secret_value}\n"
        with _GOPASS_LOCK:
            try:
                proc = self._runner(
                    [self.gopass_bin, "insert", "-f", entry],
                    input=payload,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=15,
                )
            except FileNotFoundError as exc:
                raise SecretStoreError(f"gopass binary not found at {self.gopass_bin}") from exc
            except subprocess.TimeoutExpired as exc:
                raise SecretStoreError(f"gopass timed out writing {entry}") from exc

        if proc.returncode != 0:
            err_summary = redact_text((proc.stderr or "").strip(), [secret_value])
            raise SecretStoreError(
                f"gopass insert failed for {entry}: {err_summary or f'exit {proc.returncode}'}"
            )
        return entry


def _parse_env_value(raw_val: str) -> str:
    val = raw_val.strip()
    if len(val) >= 2 and val[0] == '"' and val[-1] == '"':
        try:
            decoded = json.loads(val)
            if isinstance(decoded, str):
                return decoded
        except json.JSONDecodeError:
            return val[1:-1]
    if len(val) >= 2 and val[0] == "'" and val[-1] == "'":
        return val[1:-1]
    return val


def _parse_env_file_text(content: str, *, path_label: str) -> dict[str, str]:
    parsed: dict[str, str] = {}
    for lineno, raw_line in enumerate(content.splitlines(), start=1):
        stripped = raw_line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("export "):
            stripped = stripped[len("export ") :].lstrip()
        if "=" not in stripped:
            raise SecretStoreError(
                f"Malformed line {lineno} in {path_label}: expected KEY=VALUE"
            )
        key, raw_val = stripped.split("=", 1)
        clean_key = key.strip()
        if not clean_key or any(ch.isspace() for ch in clean_key):
            raise SecretStoreError(f"Invalid variable name on line {lineno} in {path_label}")
        parsed[clean_key] = _parse_env_value(raw_val)
    return parsed


class EnvSecretStore(_BaseSecretStore):
    """Environment variable + `chmod 600` `secrets.env` secret store (`env` / `envfile`)."""

    _SLOT_TO_ENV = {
        ACCOUNT_CREDENTIALS: ENV_CREDENTIALS_JSON,
        ACCOUNT_WEBHOOK: ENV_WEBHOOK_URL,
        ACCOUNT_WORK_WEBHOOK: ENV_WORK_WEBHOOK_URL,
        ACCOUNT_WEBHOOK_AUTH_TOKEN: ENV_WEBHOOK_AUTH_TOKEN,
        ACCOUNT_WEBHOOK_HMAC_SECRET: ENV_WEBHOOK_HMAC_SECRET,
    }

    def __init__(
        self,
        *,
        env_file: Path | None = None,
        mode: str = "envfile",
        environ: Mapping[str, str] | None = None,
    ) -> None:
        if mode not in {"env", "envfile"}:
            raise SecretStoreError(f"Invalid EnvSecretStore mode {mode!r} (expected 'env' or 'envfile')")
        self.backend_name = mode
        self.env_file = (env_file if env_file is not None else default_env_file()).expanduser()
        self._environ = environ

    def _active_env(self) -> Mapping[str, str]:
        return os.environ if self._environ is None else self._environ

    def _verify_env_file_permissions(self) -> bool:
        """Return True if `env_file` exists with safe `0600` permissions; raise `SecretStoreError` if loose."""
        try:
            lst = self.env_file.lstat()
        except FileNotFoundError:
            return False
        except OSError as exc:
            raise SecretStoreError(f"Cannot stat {self.env_file}: {exc}") from exc

        if os.path.islink(self.env_file):
            raise SecretStoreError(
                f"Refusing symlinked secrets file {self.env_file}; use a regular chmod 600 file"
            )
        if (lst.st_mode & 0o077) != 0:
            mode_oct = oct(lst.st_mode & 0o777)
            raise SecretStoreError(
                f"Insecure permissions ({mode_oct}) on {self.env_file}; "
                f"refusing to read secrets until fixed with 'chmod 600 {self.env_file}'"
            )
        return True

    def _load_env_file_dict(self) -> dict[str, str]:
        if not self._verify_env_file_permissions():
            return {}
        try:
            raw_text = self.env_file.read_text(encoding="utf-8")
        except OSError as exc:
            raise SecretStoreError(f"Failed reading {self.env_file}: {exc}") from exc
        return _parse_env_file_text(raw_text, path_label=str(self.env_file))

    def _read_raw_secret(self, slot: str) -> tuple[str | None, str]:
        env_key = self._SLOT_TO_ENV[slot]
        locator = f"{env_key} / {self.env_file}"
        with _ENVFILE_LOCK:
            # Fail-closed check runs even when env vars are set so a world-readable secrets.env is never ignored.
            file_map = self._load_env_file_dict()
            env_val = (self._active_env().get(env_key) or "").strip()
            if env_val:
                return env_val, env_key
            file_val = (file_map.get(env_key) or "").strip()
            return (file_val if file_val else None), locator

    def _write_raw_secret(self, slot: str, secret_value: str) -> str:
        env_key = self._SLOT_TO_ENV[slot]
        if not secret_value:
            raise SecretStoreError(f"Refusing to write empty secret for {env_key}")

        with _ENVFILE_LOCK:
            existing = self._load_env_file_dict()
            existing[env_key] = secret_value

            parent = self.env_file.parent
            parent.mkdir(parents=True, exist_ok=True)
            try:
                os.chmod(parent, 0o700)
            except OSError:
                pass

            ordered_keys = [
                k
                for k in (ENV_CREDENTIALS_JSON, ENV_WEBHOOK_URL, ENV_WORK_WEBHOOK_URL)
                if k in existing
            ] + [
                k
                for k in sorted(existing.keys())
                if k not in {ENV_CREDENTIALS_JSON, ENV_WEBHOOK_URL, ENV_WORK_WEBHOOK_URL}
            ]
            lines = ["# wxclaw secrets (chmod 600 — DO NOT COMMIT)"]
            for k in ordered_keys:
                lines.append(f"{k}={json.dumps(existing[k], ensure_ascii=False)}")
            serialized = "\n".join(lines) + "\n"

            fd, tmp_name = tempfile.mkstemp(prefix=".secrets.", suffix=".tmp", dir=str(parent))
            tmp_path = Path(tmp_name)
            try:
                os.fchmod(fd, 0o600)
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    fh.write(serialized)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.replace(tmp_path, self.env_file)
                os.chmod(self.env_file, 0o600)
            except Exception as exc:
                tmp_path.unlink(missing_ok=True)
                raise SecretStoreError(
                    f"Failed writing {self.env_file}: {redact_text(str(exc), [secret_value])}"
                ) from exc

        return f"{self.env_file}:{env_key}"

    def delete_all_secrets(self) -> list[str]:
        with _ENVFILE_LOCK:
            if self.env_file.exists():
                self.env_file.unlink(missing_ok=True)
                return [str(self.env_file)]
        return []


def _has_explicit_secret_env(env: Mapping[str, str]) -> bool:
    return any(
        bool((env.get(k) or "").strip())
        for k in (
            ENV_CREDENTIALS_JSON,
            ENV_WEBHOOK_URL,
            ENV_WORK_WEBHOOK_URL,
            ENV_WEBHOOK_AUTH_TOKEN,
            ENV_WEBHOOK_HMAC_SECRET,
        )
    )


def create_secret_store(
    config: WxclawConfig | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    platform: str | None = None,
    which_fn: Callable[[str], str | None] = shutil.which,
    runner: SubprocessRunner = subprocess.run,
) -> SecretStore:
    """Instantiate the configured or auto-detected `SecretStore` backend."""
    cfg = config if config is not None else load_config(environ=environ)
    env = os.environ if environ is None else environ
    plat = sys.platform if platform is None else platform
    backend = cfg.secret_backend.strip().lower()

    if backend == "auto":
        if _has_explicit_secret_env(env):
            return EnvSecretStore(env_file=cfg.env_file, mode="env", environ=environ)
        if plat == "darwin":
            return KeychainStore(service=cfg.keychain_service, runner=runner)
        gopass_path = which_fn("gopass")
        if not gopass_path and which_fn is shutil.which:
            for candidate in FALLBACK_GOPASS_BINS:
                if os.path.isfile(candidate) and os.access(candidate, os.X_OK):
                    gopass_path = candidate
                    break
        if gopass_path:
            return GopassStore(
                gopass_bin=gopass_path,
                prefix=cfg.gopass_prefix,
                which_fn=which_fn,
                runner=runner,
            )
        return EnvSecretStore(env_file=cfg.env_file, mode="envfile", environ=environ)

    if backend == "keychain":
        return KeychainStore(service=cfg.keychain_service, runner=runner)
    if backend == "gopass":
        return GopassStore(
            prefix=cfg.gopass_prefix,
            which_fn=which_fn,
            runner=runner,
        )
    if backend in {"envfile", "env"}:
        return EnvSecretStore(env_file=cfg.env_file, mode=backend, environ=environ)

    raise SecretStoreError(
        f"Unsupported secret backend {backend!r} (expected auto|keychain|gopass|envfile|env)"
    )
