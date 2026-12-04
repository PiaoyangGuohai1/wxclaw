"""Unit tests for externalized config (`config.py`), pluggable secret backends (`secrets.py`), `bots.json`, and `wxclaw init`."""

from __future__ import annotations

import io
import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from wxclaw.bots import load_bot_registry, resolve_bot
from wxclaw.cli import build_parser, cmd_init, main
from wxclaw.config import ConfigError, builtin_denied_dirs, load_config
from wxclaw.secrets import (
    ACCOUNT_CREDENTIALS,
    ACCOUNT_WEBHOOK,
    ACCOUNT_WORK_WEBHOOK,
    ENV_CREDENTIALS_JSON,
    ENV_WEBHOOK_URL,
    ENV_WORK_WEBHOOK_URL,
    Credentials,
    EnvSecretStore,
    GopassStore,
    KeychainStore,
    SecretStoreError,
    create_secret_store,
)


def test_config_defaults_toml_and_env_precedence_with_immutable_denied_dirs(
    tmp_path: Path,
) -> None:
    fake_home = tmp_path / "home"
    fake_cwd = tmp_path / "workspace"
    fake_home.mkdir()
    fake_cwd.mkdir()

    # 1. Sensible defaults when config.toml is absent
    cfg_default = load_config(environ={}, home=fake_home, cwd=fake_cwd)
    assert cfg_default.state_dir == fake_home / ".local" / "share" / "wxclaw"
    assert cfg_default.inbox_dir == cfg_default.state_dir / "inbox"
    assert cfg_default.secret_backend == "auto"
    assert cfg_default.gopass_prefix == "services/wxclaw"
    assert cfg_default.keychain_service == "wxclaw"
    assert cfg_default.env_file == fake_home / ".config" / "wxclaw" / "secrets.env"
    assert cfg_default.launchd_label == "io.wxclaw.daemon"
    assert cfg_default.max_upload_mb == 20.0
    assert cfg_default.work_route_prefixes == ()
    assert fake_cwd in cfg_default.allowed_upload_dirs
    assert Path("/tmp") in cfg_default.allowed_upload_dirs
    assert cfg_default.allowed_text_dirs == cfg_default.allowed_upload_dirs

    core_denied = builtin_denied_dirs(cfg_default.state_dir, home=fake_home)
    for d in core_denied:
        assert d in cfg_default.denied_upload_dirs
        assert d in cfg_default.denied_text_dirs

    # Guard against `/` cwd accidentally allowing the entire filesystem
    cfg_root_cwd = load_config(environ={}, home=fake_home, cwd=Path("/"))
    assert Path("/") not in cfg_root_cwd.allowed_upload_dirs

    # 2. config.toml overrides defaults AND merges custom denied_upload_dirs with built-in denied dirs
    toml_path = fake_home / ".config" / "wxclaw" / "config.toml"
    toml_path.parent.mkdir(parents=True)
    toml_path.write_text(
        """
state_dir = "~/custom_state"
secret_backend = "gopass"
gopass_prefix = "/team/wxclaw/"
keychain_service = "wxclaw-custom"
launchd_label = "org.example.wxclaw"
max_upload_mb = 35.5
allowed_upload_dirs = ["~/Projects", "/tmp"]
denied_upload_dirs = ["~/Projects/SecretVault"]
work_route_prefixes = ["#work", "@ops"]
unsupported_msg_notice = "Custom unsupported hint"
""",
        encoding="utf-8",
    )

    cfg_toml = load_config(config_path=toml_path, environ={}, home=fake_home, cwd=fake_cwd)
    assert cfg_toml.state_dir == fake_home / "custom_state"
    assert cfg_toml.inbox_dir == fake_home / "custom_state" / "inbox"
    assert cfg_toml.secret_backend == "gopass"
    assert cfg_toml.gopass_prefix == "team/wxclaw"
    assert cfg_toml.keychain_service == "wxclaw-custom"
    assert cfg_toml.launchd_label == "org.example.wxclaw"
    assert cfg_toml.max_upload_mb == 35.5
    assert cfg_toml.allowed_upload_dirs == (fake_home / "Projects", Path("/tmp"))
    # allowed_text_dirs defaults to allowed_upload_dirs when omitted
    assert cfg_toml.allowed_text_dirs == cfg_toml.allowed_upload_dirs
    assert cfg_toml.work_route_prefixes == ("#work", "@ops")
    assert cfg_toml.unsupported_msg_notice == "Custom unsupported hint"

    # Built-in denied dirs MUST still be present alongside user denied dirs!
    assert (fake_home / "Projects" / "SecretVault") in cfg_toml.denied_upload_dirs
    for d in builtin_denied_dirs(cfg_toml.state_dir, home=fake_home):
        assert d in cfg_toml.denied_upload_dirs
        assert d in cfg_toml.denied_text_dirs

    # 3. Environment variables override config.toml
    env_overrides = {
        "WXCLAW_CONFIG": str(toml_path),
        "WXCLAW_STATE_DIR": str(tmp_path / "env_state"),
        "WXCLAW_INBOX_DIR": str(tmp_path / "env_inbox"),
        "WXCLAW_SECRET_BACKEND": "envfile",
        "WXCLAW_GOPASS_PREFIX": "env/prefix",
        "WXCLAW_KEYCHAIN_SERVICE": "wxclaw-env",
        "WXCLAW_ENV_FILE": str(tmp_path / "env_secrets.env"),
        "WXCLAW_LAUNCHD_LABEL": "io.wxclaw.env",
        "WXCLAW_ALLOWED_UPLOAD_DIRS": f"{tmp_path / 'u1'}:{tmp_path / 'u2'}",
        "WXCLAW_DENIED_UPLOAD_DIRS": f"{tmp_path / 'd1'}",
        "WXCLAW_ALLOWED_TEXT_DIRS": f"{tmp_path / 't1'}",
        "WXCLAW_DENIED_TEXT_DIRS": f"{tmp_path / 'td1'}",
        "WXCLAW_MAX_UPLOAD_MB": "12.5",
    }
    cfg_env = load_config(environ=env_overrides, home=fake_home, cwd=fake_cwd)
    assert cfg_env.state_dir == tmp_path / "env_state"
    assert cfg_env.inbox_dir == tmp_path / "env_inbox"
    assert cfg_env.secret_backend == "envfile"
    assert cfg_env.gopass_prefix == "env/prefix"
    assert cfg_env.keychain_service == "wxclaw-env"
    assert cfg_env.env_file == tmp_path / "env_secrets.env"
    assert cfg_env.launchd_label == "io.wxclaw.env"
    assert cfg_env.allowed_upload_dirs == (tmp_path / "u1", tmp_path / "u2")
    assert cfg_env.allowed_text_dirs == (tmp_path / "t1",)
    assert (tmp_path / "d1") in cfg_env.denied_upload_dirs
    assert (tmp_path / "td1") in cfg_env.denied_text_dirs
    assert (tmp_path / "env_state") in cfg_env.denied_upload_dirs
    assert (fake_home / ".ssh") in cfg_env.denied_upload_dirs
    assert cfg_env.max_upload_mb == 12.5

    # Invalid backend raises ConfigError
    with pytest.raises(ConfigError, match="Invalid secret_backend"):
        load_config(environ={"WXCLAW_SECRET_BACKEND": "vault_unknown"}, home=fake_home)


def test_keychain_store_ps_safe_stdin_write_read_and_redaction() -> None:
    keychain_db: dict[tuple[str, str], str] = {}
    seen_argvs: list[list[str]] = []

    secret_token = "kc_super_secret_token_9911"
    secret_wh = "https://hooks.orca.dev/hooks/kc_secret_hook_2233"

    def fake_security(
        cmd: list[str],
        *,
        input: str | None = None,
        **kwargs: Any,
    ) -> subprocess.CompletedProcess[str]:
        seen_argvs.append(list(cmd))
        joined_argv = " ".join(cmd)
        # Secret values and hex encodings MUST NEVER appear in command-line argv (`ps`)!
        assert secret_token not in joined_argv
        assert secret_token.encode("utf-8").hex() not in joined_argv
        assert secret_wh not in joined_argv
        assert secret_wh.encode("utf-8").hex() not in joined_argv

        if cmd[1:] == ["-q", "-i"]:
            assert input is not None
            parts = input.strip().split()
            assert parts[:3] == ["add-generic-password", "-U", "-s"]
            svc = parts[3]
            assert parts[4] == "-a"
            acct = parts[5]
            assert parts[6] == "-X"
            decoded = bytes.fromhex(parts[7]).decode("utf-8")
            keychain_db[(svc, acct)] = decoded
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        if cmd[1] == "find-generic-password":
            svc = cmd[cmd.index("-s") + 1]
            acct = cmd[cmd.index("-a") + 1]
            assert "-w" in cmd
            val = keychain_db.get((svc, acct))
            if val is None:
                return subprocess.CompletedProcess(
                    cmd,
                    44,
                    stdout="",
                    stderr="security: SecKeychainSearchCopyNext: The specified item could not be found in the keychain.\n",
                )
            return subprocess.CompletedProcess(cmd, 0, stdout=val + "\n", stderr="")

        raise AssertionError(f"Unexpected security invocation: {cmd}")

    store = KeychainStore(service="wxclaw-test", runner=fake_security)
    assert store.backend_name == "keychain"
    assert store.has_credentials() is False
    assert store.has_webhook_url() is False

    creds = Credentials(
        bot_token=secret_token,
        ilink_bot_id="bot_kc_1",
        baseurl="https://ilinkai.weixin.qq.com",
        user_id="owner_kc@im.wechat",
    )
    loc = store.save_credentials(creds)
    assert loc == f"wxclaw-test/{ACCOUNT_CREDENTIALS}"
    wh_loc = store.save_webhook_url(secret_wh)
    assert wh_loc == f"wxclaw-test/{ACCOUNT_WEBHOOK}"

    loaded_creds, loaded_wh, loaded_work = store.load_all_daemon_secrets()
    assert loaded_creds == creds
    assert loaded_wh == secret_wh
    assert loaded_work is None
    assert ("wxclaw-test", ACCOUNT_WORK_WEBHOOK) not in keychain_db

    # Also verify write failure scrubs both raw secret and hex secret from exception
    def failing_security(cmd: list[str], *, input: str | None = None, **kw: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(
            cmd,
            1,
            stdout="",
            stderr=f"err echoing {secret_wh} and {secret_wh.encode().hex()}",
        )

    bad_store = KeychainStore(service="wxclaw-test", runner=failing_security)
    with pytest.raises(SecretStoreError) as exc_info:
        bad_store.save_webhook_url(secret_wh)
    err_str = str(exc_info.value)
    assert secret_wh not in err_str
    assert secret_wh.encode().hex() not in err_str


def test_gopass_store_which_discovery_and_custom_prefix() -> None:
    recorded_cmds: list[list[str]] = []
    db: dict[str, str] = {}

    def fake_gopass(cmd: list[str], *, input: str | None = None, **kw: Any) -> subprocess.CompletedProcess[str]:
        recorded_cmds.append(cmd)
        if cmd[1:3] == ["insert", "-f"]:
            db[cmd[3]] = (input or "").strip()
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if cmd[1:3] == ["show", "-o"]:
            val = db.get(cmd[3])
            return (
                subprocess.CompletedProcess(cmd, 0, stdout=val + "\n", stderr="")
                if val is not None
                else subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")
            )
        raise AssertionError(cmd)

    gstore = GopassStore(
        prefix="custom/vault/wxclaw",
        which_fn=lambda name: "/usr/local/bin/gopass" if name == "gopass" else None,
        runner=fake_gopass,
    )
    assert gstore.gopass_bin == "/usr/local/bin/gopass"
    saved_entry = gstore.save_webhook_url("https://hooks.orca.dev/hooks/gp_1")
    assert saved_entry == "custom/vault/wxclaw/orca-webhook-url"
    assert gstore.load_webhook_url() == "https://hooks.orca.dev/hooks/gp_1"
    assert recorded_cmds[0][0] == "/usr/local/bin/gopass"


def test_env_secret_store_atomic_write_precedence_and_fail_closed_chmod_600(
    tmp_path: Path,
) -> None:
    env_file = tmp_path / "cfg" / "secrets.env"
    env_dict: dict[str, str] = {}
    store = EnvSecretStore(env_file=env_file, mode="envfile", environ=env_dict)
    assert store.backend_name == "envfile"
    assert store.has_credentials() is False

    creds = Credentials(
        bot_token='tok_with_"quotes"_and_#hash',
        ilink_bot_id="bot_env_1",
        baseurl="https://ilinkai.weixin.qq.com",
        user_id="owner_env@im.wechat",
    )
    store.save_credentials(creds)
    store.save_webhook_url("https://hooks.orca.dev/hooks/env_default")
    store.save_webhook_url("https://hooks.orca.dev/hooks/env_work", target="work")

    # Verify atomic chmod 600 on secrets.env and 0700 on parent dir
    assert env_file.is_file()
    assert (env_file.stat().st_mode & 0o777) == 0o600
    assert (env_file.parent.stat().st_mode & 0o777) == 0o700

    loaded_c, loaded_wh, loaded_work = store.load_all_daemon_secrets()
    assert loaded_c == creds
    assert loaded_wh == "https://hooks.orca.dev/hooks/env_default"
    assert loaded_work == "https://hooks.orca.dev/hooks/env_work"

    # Environment variable overrides secrets.env value
    env_dict[ENV_WEBHOOK_URL] = "https://hooks.orca.dev/hooks/from_env_override"
    assert store.load_webhook_url() == "https://hooks.orca.dev/hooks/from_env_override"
    assert store.load_optional_work_webhook_url() == "https://hooks.orca.dev/hooks/env_work"

    # FAIL-CLOSED permission check: loosening permissions (0644 / 0640 / 0604) MUST refuse to read!
    for bad_mode in (0o644, 0o640, 0o604):
        os.chmod(env_file, bad_mode)
        with pytest.raises(SecretStoreError, match="chmod 600"):
            store.load_credentials()
        with pytest.raises(SecretStoreError, match="chmod 600"):
            store.load_webhook_url()

    # Restoring chmod 600 immediately recovers
    os.chmod(env_file, 0o600)
    assert store.load_credentials() == creds

    # Symlinked secrets.env is also refused
    symlink_env = tmp_path / "symlink_secrets.env"
    symlink_env.symlink_to(env_file)
    sym_store = EnvSecretStore(env_file=symlink_env, mode="envfile", environ={})
    with pytest.raises(SecretStoreError, match="symlink"):
        sym_store.load_credentials()


def test_create_secret_store_auto_detection_order(tmp_path: Path) -> None:
    base_cfg = load_config(
        environ={"WXCLAW_ENV_FILE": str(tmp_path / "secrets.env")},
        home=tmp_path,
    )

    # 1. Explicit env secret present -> EnvSecretStore(mode="env") even on darwin
    s_env_auto = create_secret_store(
        base_cfg,
        environ={ENV_CREDENTIALS_JSON: '{"bot_token":"t","ilink_bot_id":"b","user_id":"u"}'},
        platform="darwin",
        which_fn=lambda _: "/opt/homebrew/bin/gopass",
    )
    assert isinstance(s_env_auto, EnvSecretStore)
    assert s_env_auto.backend_name == "env"

    # 2. macOS (`darwin`) without secret env vars -> KeychainStore
    s_mac = create_secret_store(
        base_cfg,
        environ={},
        platform="darwin",
        which_fn=lambda _: "/opt/homebrew/bin/gopass",
    )
    assert isinstance(s_mac, KeychainStore)
    assert s_mac.backend_name == "keychain"

    # 3. Linux with `gopass` available -> GopassStore
    s_linux_gp = create_secret_store(
        base_cfg,
        environ={},
        platform="linux",
        which_fn=lambda name: "/usr/bin/gopass" if name == "gopass" else None,
    )
    assert isinstance(s_linux_gp, GopassStore)
    assert s_linux_gp.gopass_bin == "/usr/bin/gopass"

    # 4. Linux without `gopass` -> EnvSecretStore(mode="envfile")
    s_linux_envfile = create_secret_store(
        base_cfg,
        environ={},
        platform="linux",
        which_fn=lambda _: None,
    )
    assert isinstance(s_linux_envfile, EnvSecretStore)
    assert s_linux_envfile.backend_name == "envfile"

    # 5. Explicit config override (`gopass` on darwin)
    gp_cfg = load_config(
        environ={"WXCLAW_SECRET_BACKEND": "gopass"},
        home=tmp_path,
    )
    s_explicit_gp = create_secret_store(gp_cfg, environ={}, platform="darwin")
    assert isinstance(s_explicit_gp, GopassStore)


def test_bots_json_replace_defaults_and_wxclaw_init_lifecycle(tmp_path: Path) -> None:
    cfg_path = tmp_path / "config" / "config.toml"
    state_dir = tmp_path / "state"
    bots_path = cfg_path.parent / "bots.json"

    parser = build_parser()

    # 1. `wxclaw init` creates starter config.toml & bots.json in unified config dir with 0600 permissions
    out1 = io.StringIO()
    rc1 = cmd_init(
        parser.parse_args(
            ["init", "--config-path", str(cfg_path), "--state-dir", str(state_dir)]
        ),
        out=out1,
        err=io.StringIO(),
    )
    assert rc1 == 0
    assert cfg_path.is_file()
    assert bots_path.is_file()
    assert (cfg_path.stat().st_mode & 0o777) == 0o600
    assert (bots_path.stat().st_mode & 0o777) == 0o600
    assert "wxclaw login" in out1.getvalue()
    assert "wxclaw set-webhook" in out1.getvalue()
    assert "wxclaw service install" in out1.getvalue()

    # 1b. Legacy fallback: if config/bots.json is absent and <state_dir>/bots.json exists, resolve_bots_path falls back cleanly
    legacy_home = tmp_path / "legacy_home"
    legacy_state_bots = legacy_home / ".local" / "share" / "wxclaw" / "bots.json"
    legacy_state_bots.parent.mkdir(parents=True)
    legacy_state_bots.write_text(bots_path.read_text(encoding="utf-8"), encoding="utf-8")
    legacy_cfg = load_config(environ={}, home=legacy_home)
    assert legacy_cfg.bots_path == legacy_home / ".config" / "wxclaw" / "bots.json"
    assert legacy_cfg.resolve_bots_path() == legacy_state_bots

    # 2. Re-running `wxclaw init` without --force skips existing files without clobbering
    custom_marker = "# user customized line\n" + cfg_path.read_text(encoding="utf-8")
    cfg_path.write_text(custom_marker, encoding="utf-8")
    out2 = io.StringIO()
    rc2 = cmd_init(
        parser.parse_args(
            ["init", "--config-path", str(cfg_path), "--state-dir", str(state_dir)]
        ),
        out=out2,
        err=io.StringIO(),
    )
    assert rc2 == 0
    assert "Skipped existing config" in out2.getvalue()
    assert "Skipped existing bot profiles" in out2.getvalue()
    assert cfg_path.read_text(encoding="utf-8").startswith("# user customized line\n")

    # 3. `wxclaw init --force` overwrites cleanly
    rc3 = main(["init", "--force", "--config-path", str(cfg_path), "--state-dir", str(state_dir)])
    assert rc3 == 0
    assert not cfg_path.read_text(encoding="utf-8").startswith("# user customized line\n")

    # 4. `replace_defaults: true` completely replaces built-in front/assistant/work profiles
    replace_bots_path = tmp_path / "custom_bots.json"
    replace_bots_path.write_text(
        json.dumps(
            {
                "replace_defaults": True,
                "bots": {
                    "reception": {
                        "display": "Reception",
                        "orca_target": "bot:reception",
                        "auto_header": False,
                        "aliases": ["desk", "bot:reception"],
                    },
                    "analyst": {
                        "display": "Analyst",
                        "orca_target": "bot:analyst",
                        "auto_header": True,
                        "aliases": ["bot:analyst"],
                    },
                },
            },
            ensure_ascii=False,
        ),
        encoding="utf-8",
    )
    custom_reg = load_bot_registry(replace_bots_path)
    assert set(custom_reg.keys()) == {"reception", "analyst"}
    assert resolve_bot("desk", config_path=replace_bots_path).slug == "reception"
    with pytest.raises(ValueError, match="reception\\|analyst"):
        resolve_bot("front", config_path=replace_bots_path)

    # Empty replace_defaults is rejected
    empty_bots_path = tmp_path / "empty_bots.json"
    empty_bots_path.write_text('{"replace_defaults": true, "bots": {}}', encoding="utf-8")
    with pytest.raises(ValueError, match="at least one bot profile"):
        load_bot_registry(empty_bots_path)
