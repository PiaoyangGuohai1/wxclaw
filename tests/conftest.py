"""Hermetic pytest environment isolation so tests never touch live `~/.config/wxclaw` or `~/.local/share/wxclaw`."""

from __future__ import annotations

from pathlib import Path

import pytest


@pytest.fixture(autouse=True)
def _isolate_wxclaw_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    iso_root = tmp_path / "_wxclaw_test_env"
    cfg_dir = iso_root / "config"
    state_dir = iso_root / "state"
    cfg_dir.mkdir(parents=True, exist_ok=True)
    state_dir.mkdir(parents=True, exist_ok=True)

    monkeypatch.setenv("WXCLAW_CONFIG", str(cfg_dir / "config.toml"))
    monkeypatch.setenv("WXCLAW_STATE_DIR", str(state_dir))
    monkeypatch.setenv("WXCLAW_INBOX_DIR", str(state_dir / "inbox"))
    monkeypatch.setenv("WXCLAW_ENV_FILE", str(cfg_dir / "secrets.env"))

    for var in (
        "WXCLAW_CONFIG_DIR",
        "WXCLAW_BOTS_FILE",
        "WXCLAW_SECRET_BACKEND",
        "WXCLAW_GOPASS_PREFIX",
        "WXCLAW_KEYCHAIN_SERVICE",
        "WXCLAW_LAUNCHD_LABEL",
        "WXCLAW_ALLOWED_UPLOAD_DIRS",
        "WXCLAW_DENIED_UPLOAD_DIRS",
        "WXCLAW_ALLOWED_TEXT_DIRS",
        "WXCLAW_DENIED_TEXT_DIRS",
        "WXCLAW_MAX_UPLOAD_MB",
        "WXCLAW_WORK_ROUTE_PREFIXES",
        "WXCLAW_UNSUPPORTED_MSG_NOTICE",
        "WXCLAW_CREDENTIALS_JSON",
        "WXCLAW_ORCA_WEBHOOK_URL",
        "WXCLAW_ORCA_WORK_WEBHOOK_URL",
        "WXCLAW_WEBHOOK_AUTH_TOKEN",
        "WXCLAW_WEBHOOK_HMAC_SECRET",
        "WXCLAW_INBOUND_BACKEND",
        "WXCLAW_INBOUND_WEBHOOK_AUTH_HEADER",
        "WXCLAW_INBOUND_WEBHOOK_HMAC",
        "WXCLAW_INBOUND_COMMAND_PRESET",
        "WXCLAW_INBOUND_COMMAND_ARGV",
        "WXCLAW_INBOUND_COMMAND_CWD",
        "WXCLAW_INBOUND_COMMAND_TIMEOUT_SEC",
        "WXCLAW_INBOUND_COMMAND_REPLY_MODE",
        "WXCLAW_INBOUND_COMMAND_INJECT_GUARD",
    ):
        monkeypatch.delenv(var, raising=False)
