"""Externalized 4-layer TOML + environment configuration for `wxclaw` (Python 3.12 `tomllib`).

Layer separation:
1. Code (Git repository / package)
2. Private config (`~/.config/wxclaw/config.toml` + `bots.json`, overridable via `WXCLAW_CONFIG_DIR` / `WXCLAW_BOTS_FILE`)
3. Secrets (`keychain` default on macOS / `gopass` / `0600` `secrets.env`)
4. Runtime state & untrusted attachments (`~/.local/share/wxclaw/state.db`, `inbox/`, `trash/`, `audit.jsonl`)
"""

from __future__ import annotations

import os
import shlex
import tomllib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

DEFAULT_SECRET_BACKEND = "auto"
VALID_SECRET_BACKENDS: frozenset[str] = frozenset(
    {"auto", "keychain", "gopass", "envfile", "env"}
)
DEFAULT_GOPASS_PREFIX = "services/wxclaw"
DEFAULT_KEYCHAIN_SERVICE = "wxclaw"
DEFAULT_LAUNCHD_LABEL = "io.wxclaw.daemon"
DEFAULT_MAX_UPLOAD_MB = 20.0
DEFAULT_UNSUPPORTED_MSG_NOTICE = (
    "暂不支持直接转发该微信消息类型（如公众号卡片或合并聊天记录）。"
    "公众号请复制链接发纯文本；电脑端群聊可使用系统分享扩展转发。"
)

DEFAULT_INBOUND_BACKEND = "webhook"
VALID_INBOUND_BACKENDS: frozenset[str] = frozenset({"webhook", "command", "inbox"})
VALID_COMMAND_PRESETS: frozenset[str] = frozenset(
    {"", "claude", "codex", "gemini", "agy", "opencode"}
)
DEFAULT_COMMAND_TIMEOUT_SEC = 180.0
DEFAULT_COMMAND_REPLY_MODE = "auto_stdout"
VALID_COMMAND_REPLY_MODES: frozenset[str] = frozenset({"auto_stdout", "self_reply"})
DEFAULT_COMMAND_INJECT_GUARD = True
_FORBIDDEN_INBOUND_PLAINTEXT_SECRET_KEYS: frozenset[str] = frozenset(
    {"webhook_auth_token", "webhook_hmac_secret"}
)

SENSITIVE_DOT_SEGMENTS: frozenset[str] = frozenset(
    {".ssh", ".gnupg", ".config", ".aws", ".git", ".env", ".agents", ".kube"}
)


class ConfigError(ValueError):
    """Raised when `config.toml` or `WXCLAW_*` environment settings are invalid."""


def _expand_path(raw: str | Path, *, home: Path | None = None) -> Path:
    if isinstance(raw, Path):
        raw_str = str(raw)
    else:
        raw_str = str(raw).strip()
    if not raw_str:
        raise ConfigError("Configured path value must be non-empty")
    if home is not None:
        eff_home = home.expanduser()
        if raw_str == "~":
            return eff_home
        if raw_str.startswith("~/"):
            return eff_home / raw_str[2:]
    return Path(raw_str).expanduser()


def default_config_dir(
    home: Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> Path:
    env = environ if environ is not None else (os.environ if home is None else {})
    raw_dir = env.get("WXCLAW_CONFIG_DIR", "").strip()
    if raw_dir:
        return _expand_path(raw_dir, home=home)
    base = (home if home is not None else Path.home()).expanduser()
    return base / ".config" / "wxclaw"


def default_config_path(
    home: Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> Path:
    return default_config_dir(home, environ=environ) / "config.toml"


def default_bots_path(
    home: Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> Path:
    env = environ if environ is not None else (os.environ if home is None else {})
    raw_bots = env.get("WXCLAW_BOTS_FILE", "").strip()
    if raw_bots:
        return _expand_path(raw_bots, home=home)
    return default_config_dir(home, environ=environ) / "bots.json"


def default_env_file(
    home: Path | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> Path:
    return default_config_dir(home, environ=environ) / "secrets.env"


def default_state_dir(home: Path | None = None) -> Path:
    base = (home if home is not None else Path.home()).expanduser()
    return base / ".local" / "share" / "wxclaw"


def _dedup_paths(paths: Iterable[Path]) -> tuple[Path, ...]:
    seen: set[str] = set()
    ordered: list[Path] = []
    for raw_p in paths:
        key = str(raw_p)
        if key not in seen:
            seen.add(key)
            ordered.append(raw_p)
    return tuple(ordered)


def builtin_denied_dirs(state_dir: Path, *, home: Path | None = None) -> tuple[Path, ...]:
    """Built-in restricted directories that are ALWAYS enforced on outbound file/text reads."""
    base = (home if home is not None else Path.home()).expanduser()
    return _dedup_paths(
        (
            state_dir,
            base / ".ssh",
            base / ".gnupg",
            base / ".config",
            base / ".aws",
            base / "Library",
        )
    )


def default_allowed_upload_dirs(
    *,
    inbox_dir: Path | None = None,
    state_dir: Path | None = None,
    cwd: Path | None = None,
) -> tuple[Path, ...]:
    """Default outbound allowlist (`[cwd, /tmp, /private/tmp]`, plus external `inbox_dir` if outside `state_dir`)."""
    eff_cwd = (cwd if cwd is not None else Path.cwd()).expanduser()
    roots: list[Path] = []
    # Never implicitly allow filesystem root `/` when a daemon starts with `/` as cwd.
    if eff_cwd != Path("/"):
        roots.append(eff_cwd)
    roots.extend((Path("/tmp"), Path("/private/tmp")))
    if inbox_dir is not None:
        if state_dir is None or not inbox_dir.resolve(strict=False).is_relative_to(
            state_dir.resolve(strict=False)
        ):
            roots.append(inbox_dir)
    return _dedup_paths(roots)


def _parse_colon_paths(raw: str, *, home: Path | None = None) -> tuple[Path, ...]:
    parts = [seg.strip() for seg in raw.split(":") if seg.strip()]
    return _dedup_paths(_expand_path(seg, home=home) for seg in parts)


def _parse_toml_path_list(
    raw_val: Any,
    *,
    field_name: str,
    home: Path | None = None,
) -> tuple[Path, ...]:
    if not isinstance(raw_val, list) or not all(isinstance(x, str) for x in raw_val):
        raise ConfigError(f"Config '{field_name}' must be a list of path strings")
    return _dedup_paths(_expand_path(item, home=home) for item in raw_val if item.strip())


def _parse_bool_value(raw: Any, *, field_name: str) -> bool:
    if isinstance(raw, bool):
        return raw
    if isinstance(raw, str):
        low = raw.strip().lower()
        if low in {"1", "true", "yes", "on"}:
            return True
        if low in {"0", "false", "no", "off"}:
            return False
    raise ConfigError(f"Invalid boolean value for '{field_name}': {raw!r}")


def _validate_http_header_name(raw: str, *, field_name: str) -> str:
    cleaned = raw.strip()
    if not cleaned:
        return ""
    if any(
        ch.isspace() or ord(ch) < 0x21 or ord(ch) >= 0x7F or ch == ":"
        for ch in cleaned
    ):
        raise ConfigError(
            f"Invalid HTTP header name in '{field_name}': must be a valid ASCII header token"
        )
    return cleaned


def _parse_command_argv_env(raw: str) -> tuple[str, ...]:
    stripped = raw.strip()
    if not stripped:
        return ()
    if stripped.startswith("["):
        import json

        try:
            parsed = json.loads(stripped)
        except json.JSONDecodeError as exc:
            raise ConfigError(
                f"Invalid JSON list in WXCLAW_INBOUND_COMMAND_ARGV: {exc}"
            ) from exc
        if not isinstance(parsed, list) or not all(isinstance(x, str) for x in parsed):
            raise ConfigError("WXCLAW_INBOUND_COMMAND_ARGV JSON must be a list of strings")
        return tuple(parsed)
    try:
        tokens = shlex.split(stripped, posix=True)
    except ValueError as exc:
        raise ConfigError(f"Malformed WXCLAW_INBOUND_COMMAND_ARGV: {exc}") from exc
    return tuple(tokens)


@dataclass(frozen=True)
class InboundConfig:
    backend: str = DEFAULT_INBOUND_BACKEND
    webhook_auth_header: str = ""
    webhook_hmac: bool = False
    command_preset: str = ""
    command_argv: tuple[str, ...] = ()
    command_cwd: str = ""
    command_timeout_sec: float = DEFAULT_COMMAND_TIMEOUT_SEC
    command_reply_mode: str = DEFAULT_COMMAND_REPLY_MODE
    command_inject_guard: bool = DEFAULT_COMMAND_INJECT_GUARD


@dataclass(frozen=True)
class WxclawConfig:
    config_path: Path
    state_dir: Path
    inbox_dir: Path
    bots_file: Path | None = None
    secret_backend: str = DEFAULT_SECRET_BACKEND
    gopass_prefix: str = DEFAULT_GOPASS_PREFIX
    keychain_service: str = DEFAULT_KEYCHAIN_SERVICE
    env_file: Path = Path("~/.config/wxclaw/secrets.env")
    launchd_label: str = DEFAULT_LAUNCHD_LABEL
    allowed_upload_dirs: tuple[Path, ...] = ()
    denied_upload_dirs: tuple[Path, ...] = ()
    allowed_text_dirs: tuple[Path, ...] = ()
    denied_text_dirs: tuple[Path, ...] = ()
    max_upload_mb: float = DEFAULT_MAX_UPLOAD_MB
    work_route_prefixes: tuple[str, ...] = ()
    unsupported_msg_notice: str = DEFAULT_UNSUPPORTED_MSG_NOTICE
    inbound: InboundConfig = field(default_factory=InboundConfig)

    @property
    def config_dir(self) -> Path:
        return self.config_path.parent

    @property
    def state_path(self) -> Path:
        return self.state_dir / "state.db"

    @property
    def legacy_state_json_path(self) -> Path:
        return self.state_dir / "state.json"

    @property
    def bots_path(self) -> Path:
        return self.bots_file if self.bots_file is not None else (self.config_dir / "bots.json")

    @property
    def legacy_bots_path(self) -> Path:
        return self.state_dir / "bots.json"

    def resolve_bots_path(self) -> Path:
        """Return active `bots.json` path, falling back to legacy `<state_dir>/bots.json` for read compatibility."""
        if self.bots_file is not None or self.bots_path.is_file():
            return self.bots_path
        if self.legacy_bots_path.is_file():
            return self.legacy_bots_path
        return self.bots_path

    @property
    def log_path(self) -> Path:
        return self.state_dir / "daemon.log"

    def plist_path(self, *, home: Path | None = None) -> Path:
        base = (home if home is not None else Path.home()).expanduser()
        return base / "Library" / "LaunchAgents" / f"{self.launchd_label}.plist"


def load_config(
    config_path: Path | str | None = None,
    *,
    environ: Mapping[str, str] | None = None,
    home: Path | None = None,
    cwd: Path | None = None,
) -> WxclawConfig:
    """Load `WxclawConfig` with strict precedence: `WXCLAW_*` env vars > `config.toml` > defaults."""
    env = os.environ if environ is None else environ
    eff_home = (home if home is not None else Path.home()).expanduser()

    env_cfg = env.get("WXCLAW_CONFIG", "").strip()
    if config_path is not None and str(config_path).strip():
        resolved_cfg_path = _expand_path(config_path, home=eff_home)
    elif env_cfg:
        resolved_cfg_path = _expand_path(env_cfg, home=eff_home)
    else:
        resolved_cfg_path = default_config_path(eff_home, environ=env)

    toml_data: dict[str, Any] = {}
    if resolved_cfg_path.is_file():
        try:
            raw_bytes = resolved_cfg_path.read_bytes()
            parsed = tomllib.loads(raw_bytes.decode("utf-8"))
        except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError) as exc:
            raise ConfigError(f"Failed to parse config file {resolved_cfg_path}: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ConfigError(f"Expected TOML table in {resolved_cfg_path}")
        nested = parsed.get("wxclaw")
        if isinstance(nested, dict):
            toml_data.update(nested)
        for k, v in parsed.items():
            if k != "wxclaw":
                toml_data[k] = v

    raw_state_dir = env.get("WXCLAW_STATE_DIR", "").strip() or toml_data.get("state_dir")
    state_dir = (
        _expand_path(raw_state_dir, home=eff_home)
        if raw_state_dir
        else default_state_dir(eff_home)
    )

    raw_inbox_dir = env.get("WXCLAW_INBOX_DIR", "").strip() or toml_data.get("inbox_dir")
    inbox_dir = (
        _expand_path(raw_inbox_dir, home=eff_home)
        if raw_inbox_dir
        else (state_dir / "inbox")
    )

    raw_bots_file = env.get("WXCLAW_BOTS_FILE", "").strip() or toml_data.get("bots_file")
    bots_file = _expand_path(raw_bots_file, home=eff_home) if raw_bots_file else None

    raw_backend = (
        env.get("WXCLAW_SECRET_BACKEND", "").strip()
        or str(toml_data.get("secret_backend") or DEFAULT_SECRET_BACKEND).strip()
    ).lower()
    if raw_backend not in VALID_SECRET_BACKENDS:
        allowed = ", ".join(sorted(VALID_SECRET_BACKENDS))
        raise ConfigError(
            f"Invalid secret_backend {raw_backend!r}; expected one of: {allowed}"
        )

    raw_gopass_prefix = (
        env.get("WXCLAW_GOPASS_PREFIX", "").strip()
        or str(toml_data.get("gopass_prefix") or DEFAULT_GOPASS_PREFIX).strip()
    ).strip("/")
    if not raw_gopass_prefix:
        raise ConfigError("gopass_prefix must be non-empty")

    raw_keychain_service = (
        env.get("WXCLAW_KEYCHAIN_SERVICE", "").strip()
        or str(toml_data.get("keychain_service") or DEFAULT_KEYCHAIN_SERVICE).strip()
    )
    if not raw_keychain_service:
        raise ConfigError("keychain_service must be non-empty")

    raw_env_file = env.get("WXCLAW_ENV_FILE", "").strip() or toml_data.get("env_file")
    env_file = (
        _expand_path(raw_env_file, home=eff_home)
        if raw_env_file
        else default_env_file(eff_home, environ=env)
    )

    raw_label = (
        env.get("WXCLAW_LAUNCHD_LABEL", "").strip()
        or str(toml_data.get("launchd_label") or DEFAULT_LAUNCHD_LABEL).strip()
    )
    if not raw_label:
        raise ConfigError("launchd_label must be non-empty")

    if "WXCLAW_ALLOWED_UPLOAD_DIRS" in env and env["WXCLAW_ALLOWED_UPLOAD_DIRS"].strip():
        allowed_upload_dirs = _parse_colon_paths(
            env["WXCLAW_ALLOWED_UPLOAD_DIRS"], home=eff_home
        )
    elif "allowed_upload_dirs" in toml_data:
        allowed_upload_dirs = _parse_toml_path_list(
            toml_data["allowed_upload_dirs"],
            field_name="allowed_upload_dirs",
            home=eff_home,
        )
    else:
        allowed_upload_dirs = default_allowed_upload_dirs(
            inbox_dir=inbox_dir,
            state_dir=state_dir,
            cwd=cwd,
        )

    core_denied = builtin_denied_dirs(state_dir, home=eff_home)

    if "WXCLAW_DENIED_UPLOAD_DIRS" in env and env["WXCLAW_DENIED_UPLOAD_DIRS"].strip():
        extra_denied_upload = _parse_colon_paths(
            env["WXCLAW_DENIED_UPLOAD_DIRS"], home=eff_home
        )
    elif "denied_upload_dirs" in toml_data:
        extra_denied_upload = _parse_toml_path_list(
            toml_data["denied_upload_dirs"],
            field_name="denied_upload_dirs",
            home=eff_home,
        )
    else:
        extra_denied_upload = ()
    denied_upload_dirs = _dedup_paths((*core_denied, *extra_denied_upload))

    if "WXCLAW_ALLOWED_TEXT_DIRS" in env and env["WXCLAW_ALLOWED_TEXT_DIRS"].strip():
        allowed_text_dirs = _parse_colon_paths(
            env["WXCLAW_ALLOWED_TEXT_DIRS"], home=eff_home
        )
    elif "allowed_text_dirs" in toml_data:
        allowed_text_dirs = _parse_toml_path_list(
            toml_data["allowed_text_dirs"],
            field_name="allowed_text_dirs",
            home=eff_home,
        )
    else:
        allowed_text_dirs = allowed_upload_dirs

    if "WXCLAW_DENIED_TEXT_DIRS" in env and env["WXCLAW_DENIED_TEXT_DIRS"].strip():
        extra_denied_text = _parse_colon_paths(
            env["WXCLAW_DENIED_TEXT_DIRS"], home=eff_home
        )
    elif "denied_text_dirs" in toml_data:
        extra_denied_text = _parse_toml_path_list(
            toml_data["denied_text_dirs"],
            field_name="denied_text_dirs",
            home=eff_home,
        )
    else:
        extra_denied_text = ()
    denied_text_dirs = _dedup_paths((*core_denied, *extra_denied_text))

    raw_max_mb_env = env.get("WXCLAW_MAX_UPLOAD_MB", "").strip()
    raw_max_mb: Any = raw_max_mb_env if raw_max_mb_env else toml_data.get("max_upload_mb", DEFAULT_MAX_UPLOAD_MB)
    try:
        max_upload_mb = float(raw_max_mb)
    except (TypeError, ValueError) as exc:
        raise ConfigError(f"Invalid max_upload_mb {raw_max_mb!r}: must be a positive number") from exc
    if max_upload_mb <= 0:
        raise ConfigError("max_upload_mb must be positive")

    if "WXCLAW_WORK_ROUTE_PREFIXES" in env and env["WXCLAW_WORK_ROUTE_PREFIXES"].strip():
        work_route_prefixes = tuple(
            p.strip() for p in env["WXCLAW_WORK_ROUTE_PREFIXES"].split(",") if p.strip()
        )
    elif "work_route_prefixes" in toml_data:
        raw_prefixes = toml_data["work_route_prefixes"]
        if not isinstance(raw_prefixes, list) or not all(isinstance(x, str) for x in raw_prefixes):
            raise ConfigError("Config 'work_route_prefixes' must be a list of strings")
        work_route_prefixes = tuple(p.strip() for p in raw_prefixes if p.strip())
    else:
        work_route_prefixes = ()

    raw_unsup_env = env.get("WXCLAW_UNSUPPORTED_MSG_NOTICE", "").strip()
    if raw_unsup_env:
        unsupported_msg_notice = raw_unsup_env
    elif "unsupported_msg_notice" in toml_data:
        if not isinstance(toml_data["unsupported_msg_notice"], str) or not toml_data["unsupported_msg_notice"].strip():
            raise ConfigError("Config 'unsupported_msg_notice' must be a non-empty string")
        unsupported_msg_notice = toml_data["unsupported_msg_notice"].strip()
    else:
        unsupported_msg_notice = DEFAULT_UNSUPPORTED_MSG_NOTICE

    raw_inbound = toml_data.get("inbound")
    if raw_inbound is None:
        inbound_toml: dict[str, Any] = {}
    elif isinstance(raw_inbound, dict):
        inbound_toml = dict(raw_inbound)
    else:
        raise ConfigError("Config '[inbound]' must be a TOML table")

    for forbidden_key in _FORBIDDEN_INBOUND_PLAINTEXT_SECRET_KEYS:
        if forbidden_key in inbound_toml or forbidden_key in toml_data:
            raise ConfigError(
                f"Plaintext secret field '{forbidden_key}' is forbidden in config.toml; "
                "store secrets in Layer 3 secret store ('webhook-auth-token' / 'webhook-hmac-secret')"
            )

    inbound_backend = (
        env.get("WXCLAW_INBOUND_BACKEND", "").strip()
        or str(inbound_toml.get("backend") or DEFAULT_INBOUND_BACKEND).strip()
    ).lower()
    if inbound_backend not in VALID_INBOUND_BACKENDS:
        allowed_in = ", ".join(sorted(VALID_INBOUND_BACKENDS))
        raise ConfigError(
            f"Invalid inbound.backend {inbound_backend!r}; expected one of: {allowed_in}"
        )

    raw_auth_hdr_env = env.get("WXCLAW_INBOUND_WEBHOOK_AUTH_HEADER")
    if raw_auth_hdr_env is not None and raw_auth_hdr_env.strip():
        webhook_auth_header = _validate_http_header_name(
            raw_auth_hdr_env, field_name="WXCLAW_INBOUND_WEBHOOK_AUTH_HEADER"
        )
    elif "webhook_auth_header" in inbound_toml:
        if not isinstance(inbound_toml["webhook_auth_header"], str):
            raise ConfigError("Config 'inbound.webhook_auth_header' must be a string")
        webhook_auth_header = _validate_http_header_name(
            inbound_toml["webhook_auth_header"], field_name="inbound.webhook_auth_header"
        )
    else:
        webhook_auth_header = ""

    raw_hmac_env = env.get("WXCLAW_INBOUND_WEBHOOK_HMAC", "").strip()
    if raw_hmac_env:
        webhook_hmac = _parse_bool_value(
            raw_hmac_env, field_name="WXCLAW_INBOUND_WEBHOOK_HMAC"
        )
    elif "webhook_hmac" in inbound_toml:
        webhook_hmac = _parse_bool_value(
            inbound_toml["webhook_hmac"], field_name="inbound.webhook_hmac"
        )
    else:
        webhook_hmac = False

    raw_preset_env = env.get("WXCLAW_INBOUND_COMMAND_PRESET")
    if raw_preset_env is not None and raw_preset_env.strip():
        command_preset = raw_preset_env.strip().lower()
    elif "command_preset" in inbound_toml:
        if not isinstance(inbound_toml["command_preset"], str):
            raise ConfigError("Config 'inbound.command_preset' must be a string")
        command_preset = inbound_toml["command_preset"].strip().lower()
    else:
        command_preset = ""
    if command_preset not in VALID_COMMAND_PRESETS:
        allowed_p = ", ".join(sorted(p for p in VALID_COMMAND_PRESETS if p))
        raise ConfigError(
            f"Invalid inbound.command_preset {command_preset!r}; expected empty or one of: {allowed_p}"
        )

    if "WXCLAW_INBOUND_COMMAND_ARGV" in env and env["WXCLAW_INBOUND_COMMAND_ARGV"].strip():
        command_argv = _parse_command_argv_env(env["WXCLAW_INBOUND_COMMAND_ARGV"])
    elif "command_argv" in inbound_toml:
        raw_cargv = inbound_toml["command_argv"]
        if not isinstance(raw_cargv, list) or not all(isinstance(x, str) for x in raw_cargv):
            raise ConfigError("Config 'inbound.command_argv' must be a list of strings")
        command_argv = tuple(raw_cargv)
    else:
        command_argv = ()

    if command_argv and not command_argv[0].strip():
        raise ConfigError("Config 'inbound.command_argv[0]' must be a non-empty executable")
    if inbound_backend == "command" and not command_argv and not command_preset:
        raise ConfigError(
            "inbound.backend='command' requires either 'inbound.command_preset' "
            "(claude|codex|gemini|agy|opencode) or non-empty 'inbound.command_argv'"
        )

    raw_cmd_cwd = (
        env.get("WXCLAW_INBOUND_COMMAND_CWD", "").strip()
        or inbound_toml.get("command_cwd")
    )
    if raw_cmd_cwd is not None and str(raw_cmd_cwd).strip():
        if not isinstance(raw_cmd_cwd, str):
            raise ConfigError("Config 'inbound.command_cwd' must be a path string")
        command_cwd = str(_expand_path(raw_cmd_cwd, home=eff_home))
    else:
        command_cwd = ""

    raw_timeout_env = env.get("WXCLAW_INBOUND_COMMAND_TIMEOUT_SEC", "").strip()
    raw_timeout_val: Any = (
        raw_timeout_env
        if raw_timeout_env
        else inbound_toml.get("command_timeout_sec", DEFAULT_COMMAND_TIMEOUT_SEC)
    )
    if isinstance(raw_timeout_val, bool):
        raise ConfigError("Invalid inbound.command_timeout_sec: must be a positive number")
    try:
        command_timeout_sec = float(raw_timeout_val)
    except (TypeError, ValueError) as exc:
        raise ConfigError(
            f"Invalid inbound.command_timeout_sec {raw_timeout_val!r}: must be a positive number"
        ) from exc
    if command_timeout_sec <= 0:
        raise ConfigError("inbound.command_timeout_sec must be positive")

    command_reply_mode = (
        env.get("WXCLAW_INBOUND_COMMAND_REPLY_MODE", "").strip()
        or str(inbound_toml.get("command_reply_mode") or DEFAULT_COMMAND_REPLY_MODE).strip()
    ).lower()
    if command_reply_mode not in VALID_COMMAND_REPLY_MODES:
        allowed_rm = ", ".join(sorted(VALID_COMMAND_REPLY_MODES))
        raise ConfigError(
            f"Invalid inbound.command_reply_mode {command_reply_mode!r}; expected one of: {allowed_rm}"
        )

    raw_guard_env = env.get("WXCLAW_INBOUND_COMMAND_INJECT_GUARD", "").strip()
    if raw_guard_env:
        command_inject_guard = _parse_bool_value(
            raw_guard_env, field_name="WXCLAW_INBOUND_COMMAND_INJECT_GUARD"
        )
    elif "command_inject_guard" in inbound_toml:
        command_inject_guard = _parse_bool_value(
            inbound_toml["command_inject_guard"], field_name="inbound.command_inject_guard"
        )
    else:
        command_inject_guard = DEFAULT_COMMAND_INJECT_GUARD

    inbound_cfg = InboundConfig(
        backend=inbound_backend,
        webhook_auth_header=webhook_auth_header,
        webhook_hmac=webhook_hmac,
        command_preset=command_preset,
        command_argv=command_argv,
        command_cwd=command_cwd,
        command_timeout_sec=command_timeout_sec,
        command_reply_mode=command_reply_mode,
        command_inject_guard=command_inject_guard,
    )

    return WxclawConfig(
        config_path=resolved_cfg_path,
        state_dir=state_dir,
        inbox_dir=inbox_dir,
        bots_file=bots_file,
        secret_backend=raw_backend,
        gopass_prefix=raw_gopass_prefix,
        keychain_service=raw_keychain_service,
        env_file=env_file,
        launchd_label=raw_label,
        allowed_upload_dirs=allowed_upload_dirs,
        denied_upload_dirs=denied_upload_dirs,
        allowed_text_dirs=allowed_text_dirs,
        denied_text_dirs=denied_text_dirs,
        max_upload_mb=max_upload_mb,
        work_route_prefixes=work_route_prefixes,
        unsupported_msg_notice=unsupported_msg_notice,
        inbound=inbound_cfg,
    )


def render_starter_config_toml(
    *,
    backend: str = DEFAULT_INBOUND_BACKEND,
    preset: str = "",
    command_cwd: str = "",
) -> str:
    """Render starter `~/.config/wxclaw/config.toml` created by `wxclaw init`."""
    clean_backend = (backend or DEFAULT_INBOUND_BACKEND).strip().lower()
    clean_preset = (preset or "").strip().lower()
    clean_cwd = (command_cwd or "").strip()

    if clean_backend == "command":
        preset_val = clean_preset or "claude"
        cwd_line = f'command_cwd = "{clean_cwd}"' if clean_cwd else '# command_cwd = "~/Workspace"'
        inbound_block = f"""# Inbound dispatch adapter: "webhook" (Orca / custom HTTP) | "command" (local CLI) | "inbox" (pull queue)
[inbound]
backend = "command"
command_preset = "{preset_val}"
# command_argv = ["claude", "-p", "--output-format", "json", "{{prompt}}"]
{cwd_line}
command_timeout_sec = 180.0
command_reply_mode = "auto_stdout"
command_inject_guard = true
"""
    elif clean_backend == "inbox":
        inbound_block = """# Inbound dispatch adapter: "webhook" (Orca / custom HTTP) | "command" (local CLI) | "inbox" (pull queue)
[inbound]
backend = "inbox"
"""
    else:
        inbound_block = """# Inbound dispatch adapter: "webhook" (default: Orca or any HTTP JSON receiver) | "command" | "inbox"
[inbound]
backend = "webhook"
# webhook_auth_header = "Authorization"   # Value read from Layer 3 secret slot 'webhook-auth-token'
# webhook_hmac = false                    # Sends X-Wxclaw-Signature-256 using slot 'webhook-hmac-secret'
# command_preset = "claude"               # "claude" | "codex" | "gemini" | "agy" | "opencode"
# command_argv = ["claude", "-p", "--output-format", "json", "{prompt}"]
# command_cwd = "~/Workspace"
# command_timeout_sec = 180.0
# command_reply_mode = "auto_stdout"      # "auto_stdout" | "self_reply"
# command_inject_guard = true
"""

    return f"""# wxclaw configuration (4-layer model: Code / ~/.config/wxclaw / Secrets / ~/.local/share/wxclaw)
# Environment variables (WXCLAW_*) override values in this file.

# Layer 2: Bot registry location (defaults to ~/.config/wxclaw/bots.json)
# bots_file = "~/.config/wxclaw/bots.json"

# Layer 4: Runtime SQLite WAL state & decrypted inbound attachment directory (treat inbox_dir as UNTRUSTED DATA)
state_dir = "~/.local/share/wxclaw"
inbox_dir = "~/.local/share/wxclaw/inbox"

# Layer 3: Secret backend: "auto" | "keychain" | "gopass" | "envfile" | "env"
# "auto" selects macOS Keychain on macOS, gopass on Linux if installed, else secrets.env.
secret_backend = "auto"
keychain_service = "wxclaw"
gopass_prefix = "services/wxclaw"
env_file = "~/.config/wxclaw/secrets.env"

# macOS LaunchAgent label (~/.local/bin/wxclaw daemon)
launchd_label = "io.wxclaw.daemon"

# Outbound attachment & --text-file containment boundaries
# Built-in restricted dirs ([state_dir, ~/.ssh, ~/.gnupg, ~/.config, ~/.aws, ~/Library])
# and sensitive dot-segments (.ssh, .gnupg, .config, .aws, .git, .env, .agents, .kube)
# are ALWAYS blocked regardless of allowed_upload_dirs.
max_upload_mb = 20.0
# allowed_upload_dirs = ["~/Workspace", "/tmp", "/private/tmp"]
# denied_upload_dirs = ["~/Workspace/Private"]
# allowed_text_dirs = ["~/Workspace", "/tmp", "/private/tmp"]
# denied_text_dirs = ["~/Workspace/Private"]

{inbound_block}"""
