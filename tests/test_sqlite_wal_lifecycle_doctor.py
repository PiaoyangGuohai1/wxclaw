"""Unit tests for SQLite WAL store, lossless `state.json` migration, 4-layer config, bot lifecycle, `SOUL.md` marker idempotency, socket-wait service restart, `doctor`, and `uninstall`."""

from __future__ import annotations

import io
import json
import os
import subprocess
from pathlib import Path
from typing import Any

import pytest

from wxclaw.bots import (
    PROTOCOL_END_MARKER,
    PROTOCOL_START_MARKER,
    load_bot_registry,
)
from wxclaw.cli import (
    build_parser,
    cmd_bot,
    cmd_doctor,
    cmd_init,
    cmd_uninstall,
)
from wxclaw.config import load_config
from wxclaw.outbox import OutboxServer
from wxclaw.secrets import Credentials, EnvSecretStore
from wxclaw.service import restart_service, start_service, wait_for_outbox_socket
from wxclaw.store import SQLiteStateStore, StateStore


def test_sqlite_wal_pragmas_indexed_tables_and_incremental_ops(tmp_path: Path) -> None:
    db_path = tmp_path / "share" / "state.db"
    store = SQLiteStateStore(db_path)

    store.update_poll_cursor(last_poll_ok_at="2026-12-04T10:00:00+08:00", get_updates_buf="cur_1")
    pragmas = store.inspect_pragmas()
    assert pragmas["journal_mode"] == "wal"
    assert pragmas["synchronous"] == 1  # NORMAL
    assert pragmas["busy_timeout"] == 5000
    assert set(pragmas["tables"]) >= {
        "meta",
        "processed_ids",
        "messages",
        "message_alt_ids",
        "sender_contexts",
        "outbound_history",
        "outbound_ref_ids",
    }
    assert (db_path.stat().st_mode & 0o777) == 0o600
    assert (db_path.parent.stat().st_mode & 0o777) == 0o700

    store.upsert_inbound(
        msg_id="m_wal_1",
        sender_id="owner@im.wechat",
        context_token="ctx_wal_1",
        timestamp="2026-12-04T10:01:00+08:00",
        text="Pending inbound body",
        media_paths=["/tmp/a.png"],
        extra_msg_ids=["svr_wal_1"],
        status="pending",
    )
    snap_pending = store.load()
    assert snap_pending.get_updates_buf == "cur_1"
    assert StateStore.get_pending_record(snap_pending, "m_wal_1") is not None
    assert StateStore.is_processed(snap_pending, "m_wal_1") is False

    store.set_delivery_status(["m_wal_1"], status="delivered")
    snap_done = store.load()
    assert StateStore.is_processed(snap_done, "m_wal_1") is True
    assert snap_done.messages["m_wal_1"]["text"] == "Pending inbound body"
    assert snap_done.find_inbound_by_id(["svr_wal_1"]) is not None

    store.append_outbound(
        in_reply_to_msg_id="m_wal_1",
        client_ids=["cid_w1"],
        server_message_ids=["srv_out_w1"],
        from_bot="assistant",
        chat_id="chat_42",
        task_title="Summary",
        text="【Assistant｜Summary】\nCompleted report.",
    )
    snap_out = store.load()
    matched = snap_out.match_outbound_by_ref(["srv_out_w1"])
    assert matched is not None
    assert matched["from_bot"] == "assistant"
    assert matched["chat_id"] == "chat_42"


def test_lossless_one_time_migration_from_legacy_state_json_to_state_db(tmp_path: Path) -> None:
    state_dir = tmp_path / "wxclaw_state"
    state_dir.mkdir(parents=True)
    legacy_json = state_dir / "state.json"
    legacy_payload = {
        "version": 1,
        "get_updates_buf": "legacy_cursor_abc",
        "latest_sender_id": "owner_mig@im.wechat",
        "last_poll_ok_at": "2026-12-03T23:59:00+08:00",
        "updated_at": "2026-12-03T23:59:01+08:00",
        "processed_ids": ["m_old_1", "m_old_2"],
        "messages": {
            "m_old_2": {
                "msg_id": "m_old_2",
                "msg_ids": ["m_old_2", "aux_old_2"],
                "sender_id": "owner_mig@im.wechat",
                "context_token": "ctx_mig_99",
                "timestamp": "2026-12-03T23:58:00+08:00",
                "text_preview": "Hello from v0.1",
                "media_paths": [],
                "status": "delivered",
            }
        },
        "sender_contexts": {
            "owner_mig@im.wechat": {
                "sender_id": "owner_mig@im.wechat",
                "context_token": "ctx_mig_99",
                "last_msg_id": "m_old_2",
                "updated_at": "2026-12-03T23:58:00+08:00",
            }
        },
        "outbound_history": [
            {
                "sent_at": "2026-12-03T23:58:30+08:00",
                "in_reply_to_msg_id": "m_old_2",
                "client_ids": ["cid_mig_1"],
                "server_message_ids": ["srv_mig_777"],
                "from_bot": "front",
                "chat_id": "chat_mig_1",
                "task_title": "",
                "text_preview": "Reply before SQLite upgrade",
            }
        ],
    }
    legacy_json.write_text(json.dumps(legacy_payload, ensure_ascii=False, indent=2), encoding="utf-8")

    # Opening default `<state_dir>/state.db` migrates `state.json` -> `state.db` and writes `state.json.bak`
    db_path = state_dir / "state.db"
    store = StateStore(db_path)
    migrated = store.load()

    bak_path = state_dir / "state.json.bak"
    assert db_path.is_file()
    assert not legacy_json.exists()
    assert bak_path.is_file()
    assert (bak_path.stat().st_mode & 0o777) == 0o600
    assert json.loads(bak_path.read_text(encoding="utf-8"))["get_updates_buf"] == "legacy_cursor_abc"

    assert migrated.get_updates_buf == "legacy_cursor_abc"
    assert migrated.latest_sender_id == "owner_mig@im.wechat"
    assert migrated.processed_ids == ["m_old_1", "m_old_2"]
    assert StateStore.latest_context_token(migrated, "owner_mig@im.wechat") == "ctx_mig_99"
    assert migrated.find_inbound_by_id(["aux_old_2"]) is not None
    assert migrated.match_outbound_by_ref(["srv_mig_777"]) is not None


def test_config_dir_and_bots_file_env_overrides(tmp_path: Path) -> None:
    fake_home = tmp_path / "home"
    custom_cfg_dir = tmp_path / "custom_cfg"
    custom_bots = tmp_path / "elsewhere" / "my_bots.json"
    fake_home.mkdir()

    cfg = load_config(
        environ={
            "WXCLAW_CONFIG_DIR": str(custom_cfg_dir),
            "WXCLAW_BOTS_FILE": str(custom_bots),
        },
        home=fake_home,
    )
    assert cfg.config_path == custom_cfg_dir / "config.toml"
    assert cfg.env_file == custom_cfg_dir / "secrets.env"
    assert cfg.bots_path == custom_bots
    assert cfg.state_path == fake_home / ".local" / "share" / "wxclaw" / "state.db"


def test_bot_lifecycle_mode1_to_mode2_and_soul_marker_idempotency(tmp_path: Path) -> None:
    fake_home = tmp_path / "home"
    cfg_dir = fake_home / ".config" / "wxclaw"
    cfg_path = cfg_dir / "config.toml"

    # Pre-create existing user bots in fake `~/.orca/bots/<name>/` with custom SOUL.md and MEMORY.md
    solo_dir = fake_home / ".orca" / "bots" / "solo-bot"
    router_dir = fake_home / ".orca" / "bots" / "router-bot"
    coder_dir = fake_home / ".orca" / "bots" / "coder-bot"
    for d, title in ((solo_dir, "Solo Bot"), (router_dir, "Router Bot"), (coder_dir, "Coder Bot")):
        d.mkdir(parents=True)
        (d / "SOUL.md").write_text(f"# {title}\n\nUser-authored persona rules.\n\n## Never\n- Keep secrets safe.\n", encoding="utf-8")
        (d / "MEMORY.md").write_text(f"# Memory for {title}\n- 2026-12-01 User fact.\n", encoding="utf-8")

    orig_solo_memory = (solo_dir / "MEMORY.md").read_text(encoding="utf-8")
    parser = build_parser()

    # 1. Mode 1 onboarding: attach `solo-bot` directly as front with `--sync-soul`
    init_out = io.StringIO()
    rc_init = cmd_init(
        parser.parse_args(
            [
                "init",
                "--config-path",
                str(cfg_path),
                "--mode",
                "single",
                "--front-orca-name",
                "solo-bot",
                "--front-slug",
                "solo",
                "--sync-soul",
            ]
        ),
        home=fake_home,
        out=init_out,
        err=io.StringIO(),
    )
    assert rc_init == 0
    reg1 = load_bot_registry(cfg_dir / "bots.json")
    assert list(reg1.keys()) == ["solo"]
    assert reg1["solo"].role == "front"
    assert reg1["solo"].auto_header is False

    solo_soul_1 = (solo_dir / "SOUL.md").read_text(encoding="utf-8")
    assert "# Solo Bot\n\nUser-authored persona rules." in solo_soul_1
    assert "## Never\n- Keep secrets safe." in solo_soul_1
    assert PROTOCOL_START_MARKER in solo_soul_1
    assert "Single-Bot Direct Mode" in solo_soul_1
    assert (solo_dir / "MEMORY.md").read_text(encoding="utf-8") == orig_solo_memory

    # 2. Idempotency: running `wxclaw bot sync` again produces byte-identical SOUL.md!
    rc_sync = cmd_bot(
        parser.parse_args(["--config", str(cfg_path), "bot", "sync", "--json"]),
        home=fake_home,
        out=io.StringIO(),
        err=io.StringIO(),
    )
    assert rc_sync == 0
    assert (solo_dir / "SOUL.md").read_text(encoding="utf-8") == solo_soul_1

    # 3. Seamless upgrade to Mode 2: add `coder` specialist + `router` and `set-front router`
    assert (
        cmd_bot(
            parser.parse_args(
                [
                    "--config",
                    str(cfg_path),
                    "bot",
                    "add",
                    "coder",
                    "--orca-name",
                    "coder-bot",
                    "--display",
                    "Coder",
                    "--route",
                    "Code & tests",
                    "--sync-soul",
                ]
            ),
            home=fake_home,
            out=io.StringIO(),
            err=io.StringIO(),
        )
        == 0
    )
    assert (
        cmd_bot(
            parser.parse_args(
                [
                    "--config",
                    str(cfg_path),
                    "bot",
                    "add",
                    "router",
                    "--orca-name",
                    "router-bot",
                    "--display",
                    "Router",
                    "--role",
                    "specialist",
                ]
            ),
            home=fake_home,
            out=io.StringIO(),
            err=io.StringIO(),
        )
        == 0
    )
    assert (
        cmd_bot(
            parser.parse_args(
                ["--config", str(cfg_path), "bot", "set-front", "router", "--sync-soul"]
            ),
            home=fake_home,
            out=io.StringIO(),
            err=io.StringIO(),
        )
        == 0
    )

    reg2 = load_bot_registry(cfg_dir / "bots.json")
    assert reg2["router"].role == "front"
    assert reg2["router"].auto_header is False
    assert reg2["solo"].role == "specialist"
    assert reg2["solo"].auto_header is True

    router_soul = (router_dir / "SOUL.md").read_text(encoding="utf-8")
    assert "### Registered Specialist Bots" in router_soul
    assert "`coder`" in router_soul
    assert "`solo`" in router_soul

    # 4. `wxclaw bot list --json` compares against live `orca bot list`
    list_out = io.StringIO()
    assert (
        cmd_bot(
            parser.parse_args(["--config", str(cfg_path), "bot", "list", "--json"]),
            orca_bots_discoverer=lambda: (
                True,
                {
                    "router-bot": {"id": "router-bot", "paused": False},
                    "solo-bot": {"id": "solo-bot", "paused": False},
                },
            ),
            home=fake_home,
            out=list_out,
            err=io.StringIO(),
        )
        == 0
    )
    listed = json.loads(list_out.getvalue())
    assert listed["mode"] == "multi"
    by_slug = {b["slug"]: b for b in listed["bots"]}
    assert by_slug["router"]["orca_status"] == "present"
    assert by_slug["coder"]["orca_status"] == "missing_in_orca"
    assert by_slug["router"]["soul_synced"] is True

    # 5. `wxclaw bot remove` refuses active front bot, succeeds on specialist & cleans its SOUL.md markers
    err_rm_front = io.StringIO()
    rc_rm_front = cmd_bot(
        parser.parse_args(["--config", str(cfg_path), "bot", "remove", "router"]),
        home=fake_home,
        out=io.StringIO(),
        err=err_rm_front,
    )
    assert rc_rm_front == 1
    assert "active front bot" in err_rm_front.getvalue()

    assert (
        cmd_bot(
            parser.parse_args(["--config", str(cfg_path), "bot", "remove", "coder", "--sync-soul"]),
            home=fake_home,
            out=io.StringIO(),
            err=io.StringIO(),
        )
        == 0
    )
    coder_soul_after = (coder_dir / "SOUL.md").read_text(encoding="utf-8")
    assert PROTOCOL_START_MARKER not in coder_soul_after
    assert PROTOCOL_END_MARKER not in coder_soul_after
    assert "# Coder Bot\n\nUser-authored persona rules." in coder_soul_after
    assert "`coder`" not in (router_dir / "SOUL.md").read_text(encoding="utf-8")


def test_service_restart_and_start_poll_until_outbox_socket_ready(tmp_path: Path) -> None:
    plist_path = tmp_path / "LaunchAgents" / "io.wxclaw.daemon.plist"
    plist_path.parent.mkdir(parents=True)
    plist_path.write_bytes(b"plist")
    log_path = tmp_path / "state" / "daemon.log"
    sock_path = tmp_path / "state" / "outbox.sock"

    polls = 0
    sleeps: list[float] = []

    def fake_probe(_p: Path) -> bool:
        nonlocal polls
        polls += 1
        return polls >= 3

    def fake_launchctl(cmd: list[str], **kw: Any) -> subprocess.CompletedProcess[str]:
        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

    info = restart_service(
        plist_path=plist_path,
        log_path=log_path,
        uid=501,
        runner=fake_launchctl,
        sleep_fn=sleeps.append,
        outbox_socket_path=sock_path,
        socket_wait_timeout=2.0,
        socket_poll_interval=0.1,
        socket_probe_fn=fake_probe,
    )
    assert info["outbox_socket_ready"] is True
    assert polls == 3
    assert len(sleeps) == 2

    # Timeout when daemon crashes on startup and never binds outbox.sock
    with pytest.raises(RuntimeError, match="did not become connectable"):
        start_service(
            plist_path=plist_path,
            log_path=log_path,
            uid=501,
            runner=fake_launchctl,
            sleep_fn=lambda _: None,
            outbox_socket_path=sock_path,
            socket_wait_timeout=0.25,
            socket_poll_interval=0.1,
            socket_probe_fn=lambda _: False,
        )

    # Also test real AF_UNIX OutboxServer readiness with wait_for_outbox_socket
    from wxclaw.service import DEFAULT_SOCKET_WAIT_TIMEOUT_SEC

    assert DEFAULT_SOCKET_WAIT_TIMEOUT_SEC == 30.0
    real_sock = tmp_path / "live.sock"
    with OutboxServer(socket_path=real_sock, handler=lambda _r: {"ok": True, "result": {}}):
        assert wait_for_outbox_socket(real_sock, timeout_sec=1.0) is True


def test_daemon_startup_skips_optional_webhook_gopass_slots_when_disabled(
    tmp_path: Path,
) -> None:
    from wxclaw.cli import cmd_daemon
    from wxclaw.protocol import HttpResponse, ILinkClient

    cfg_path = tmp_path / "config.toml"
    state_dir = tmp_path / "state"
    cfg_path.write_text(
        f'state_dir = "{state_dir}"\n[inbound]\nbackend = "webhook"\nwebhook_auth_header = ""\nwebhook_hmac = false\n',
        encoding="utf-8",
    )

    class _StrictStore:
        backend_name = "gopass"

        def load_all_daemon_secrets(self) -> tuple[Credentials, str, str | None]:
            return self.load_credentials(), self.load_webhook_url(), None

        def load_credentials(self) -> Credentials:
            return Credentials(bot_token="tok_fast", ilink_bot_id="b1", user_id="owner@im.wechat")

        def load_webhook_url(self, target: str = "default") -> str:
            return "https://hooks.orca.dev/hooks/fast"

        def load_optional_webhook_url(self, target: str) -> str | None:
            return None

        def load_optional_webhook_auth_token(self) -> str | None:
            raise AssertionError("optional webhook auth token slot must NOT be queried when disabled")

        def load_optional_webhook_hmac_secret(self) -> str | None:
            raise AssertionError("optional webhook hmac secret slot must NOT be queried when disabled")

    parser = build_parser()
    rc = cmd_daemon(
        parser.parse_args(["--config", str(cfg_path), "daemon", "--once", "--poll-timeout", "0.1"]),
        secret_store=_StrictStore(),  # type: ignore[arg-type]
        state_store=StateStore(state_dir / "state.db"),
        client_factory=lambda creds: ILinkClient(
            bot_token=creds.bot_token,
            transport=type(
                "_T",
                (),
                {"request": lambda self, *a, **k: HttpResponse(200, {}, b'{"ret":0,"msgs":[]}')},
            )(),
        ),
        err=io.StringIO(),
    )
    assert rc == 0


def test_doctor_and_clean_uninstall_preserve_user_soul_and_support_purge(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for env_key in ("WXCLAW_CONFIG", "WXCLAW_STATE_DIR", "WXCLAW_INBOX_DIR", "WXCLAW_ENV_FILE"):
        monkeypatch.delenv(env_key, raising=False)
    fake_home = tmp_path / "home"
    cfg_dir = fake_home / ".config" / "wxclaw"
    state_dir = fake_home / ".local" / "share" / "wxclaw"
    cfg_path = cfg_dir / "config.toml"
    bot_dir = fake_home / ".orca" / "bots" / "desk-bot"
    bot_dir.mkdir(parents=True)
    user_soul = "# Desk Bot\n\nCustom user instructions.\n"
    (bot_dir / "SOUL.md").write_text(user_soul, encoding="utf-8")

    parser = build_parser()
    cmd_init(
        parser.parse_args(
            [
                "init",
                "--config-path",
                str(cfg_path),
                "--state-dir",
                str(state_dir),
                "--front-orca-name",
                "desk-bot",
                "--sync-soul",
            ]
        ),
        home=fake_home,
        out=io.StringIO(),
        err=io.StringIO(),
    )
    assert PROTOCOL_START_MARKER in (bot_dir / "SOUL.md").read_text(encoding="utf-8")

    env_store = EnvSecretStore(env_file=cfg_dir / "secrets.env", mode="envfile", environ={})
    env_store.save_credentials(
        Credentials(bot_token="tok_doc", ilink_bot_id="b_doc", user_id="owner@im.wechat")
    )
    env_store.save_webhook_url("https://hooks.orca.dev/hooks/doc_1")

    s_store = StateStore(state_dir / "state.db")
    s_store.update_poll_cursor(last_poll_ok_at="2026-12-04T11:00:00+08:00", get_updates_buf="c_doc")
    plist_file = fake_home / "Library" / "LaunchAgents" / "io.wxclaw.daemon.plist"
    plist_file.parent.mkdir(parents=True)
    plist_file.write_bytes(b"plist")

    with OutboxServer(
        socket_path=s_store.outbox_socket_path,
        handler=lambda _r: {
            "ok": True,
            "result": {
                "secret_backend": "envfile",
                "credentials_ready": True,
                "webhook_ready": True,
                "outbox_socket_ready": True,
            },
        },
    ):
        doc_out = io.StringIO()
        rc_doc = cmd_doctor(
            parser.parse_args(["--config", str(cfg_path), "doctor", "--json"]),
            secret_store=env_store,
            state_store=s_store,
            orca_bots_discoverer=lambda: (True, {"desk-bot": {"id": "desk-bot", "paused": False}}),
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

    # 1) `wxclaw uninstall --yes` strips SOUL markers & stops service while preserving config & state
    uninst_called = False

    def fake_uninst() -> dict[str, Any]:
        nonlocal uninst_called
        uninst_called = True
        return {}

    u_out1 = io.StringIO()
    rc_u1 = cmd_uninstall(
        parser.parse_args(["--config", str(cfg_path), "uninstall", "--yes"]),
        secret_store=env_store,
        service_uninstaller=fake_uninst,
        home=fake_home,
        out=u_out1,
        err=io.StringIO(),
    )
    assert rc_u1 == 0
    assert uninst_called is True
    assert (bot_dir / "SOUL.md").read_text(encoding="utf-8") == user_soul
    assert cfg_dir.is_dir()
    assert state_dir.is_dir()
    assert "orca plugin uninstall" in u_out1.getvalue()
    assert "uv tool uninstall wxclaw" in u_out1.getvalue()

    # 2) `wxclaw uninstall --purge-data --yes --json` removes secrets, config_dir, and state_dir
    u_out2 = io.StringIO()
    rc_u2 = cmd_uninstall(
        parser.parse_args(["--config", str(cfg_path), "uninstall", "--purge-data", "--yes", "--json"]),
        secret_store=env_store,
        service_uninstaller=fake_uninst,
        home=fake_home,
        out=u_out2,
        err=io.StringIO(),
    )
    assert rc_u2 == 0
    u_json = json.loads(u_out2.getvalue())
    assert u_json["purge_data"] is True
    assert not cfg_dir.exists()
    assert not state_dir.exists()
    assert (bot_dir / "SOUL.md").read_text(encoding="utf-8") == user_soul
