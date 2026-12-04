"""Command-line interface for `wxclaw`."""

from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from collections.abc import Callable, Sequence
from pathlib import Path
from typing import Any

from wxclaw.adapters import (
    CommandAdapter,
    InboxAdapter,
    SubprocessRunnerFn,
    WebhookAdapter,
)
from wxclaw.approvals import (
    APPROVAL_ID_RE,
    DEFAULT_LARGE_FILE_THRESHOLD_MB,
    DEFAULT_PENDING_TTL_SEC,
    DEFAULT_TRASH_RETENTION_DAYS,
    ORCA_GMAIL_UNAVAILABLE_MSG,
    ApprovalError,
    _resolve_target_path_preserve_leaf_symlink,
    execute_file_ops,
    format_human_bytes,
    list_trash_entries,
    prune_trash_entries,
    resolve_orca_binary,
    restore_trash_entry,
)
from wxclaw.bots import (
    BotLifecycleError,
    add_or_update_bot,
    apply_auto_header,
    has_managed_soul_block,
    load_bot_registry,
    query_live_orca_bots,
    remove_bot_profile,
    render_starter_bots_json,
    resolve_bot,
    sanitize_task_title,
    set_front_bot,
    strip_bot_soul_file,
    sync_all_bot_souls,
)
from wxclaw.bridge import (
    DEFAULT_COALESCE_WINDOW_SEC,
    BridgeDaemon,
    PartialOutboundDeliveryError,
    build_bridge_logger,
    compute_poll_stale_sec,
    dispatch_outbound,
    validate_outbound_text_file,
)
from wxclaw.config import (
    ConfigError,
    WxclawConfig,
    load_config,
    render_starter_config_toml,
)
from wxclaw.guard import main_guard_hook
from wxclaw.outbox import (
    DEFAULT_OUTBOX_READ_TIMEOUT_SEC,
    OutboxConnectError,
    OutboxError,
    OutboxOutcomeUnknownError,
    query_outbox_status,
    send_outbox_command,
)
from wxclaw.protocol import DEFAULT_BOT_TYPE, HttpTransport, ILinkClient, UrllibTransport
from wxclaw.qr import DEFAULT_QR_PNG_PATH, cleanup_qr_png, render_ascii_qr, write_qr_png
from wxclaw.secrets import (
    DEFAULT_BASE_URL,
    Credentials,
    SecretStore,
    SecretStoreError,
    create_secret_store,
    redact_text,
)
from wxclaw.service import (
    DEFAULT_SOCKET_WAIT_TIMEOUT_SEC,
    get_service_status,
    install_service,
    is_service_loaded,
    plist_path_for_label,
    restart_service,
    start_service,
    uninstall_service,
)
from wxclaw.state import (
    DaemonAlreadyRunningError,
    StateStore,
    acquire_daemon_lock,
    sanitize_filename,
)
from wxclaw.updater import (
    HttpJsonFetcher,
    SubprocessRunner as UpdaterSubprocessRunner,
    WhichFn,
    default_http_json_fetcher,
    run_update,
)

MAX_QR_REFRESH = 3


def _load_cli_config(args: argparse.Namespace) -> WxclawConfig:
    return load_config(getattr(args, "config", None))


def _resolve_state_store(
    args: argparse.Namespace,
    cfg: WxclawConfig,
    state_store: StateStore | None = None,
) -> StateStore:
    if state_store is not None:
        return state_store
    raw_state_path = getattr(args, "state_path", None)
    if raw_state_path and str(raw_state_path).strip():
        return StateStore(Path(str(raw_state_path)).expanduser())
    return StateStore(cfg.state_path)


def _effective_bots_path(
    args: argparse.Namespace,
    cfg: WxclawConfig,
    s_store: StateStore | None = None,
    *,
    for_write: bool = False,
) -> Path:
    explicit_bots = getattr(args, "bots_path", None)
    if explicit_bots and str(explicit_bots).strip():
        return Path(str(explicit_bots)).expanduser()
    if not for_write and s_store is not None:
        adj = s_store.state_path.parent / "bots.json"
        if adj.is_file() and not cfg.bots_path.is_file() and cfg.bots_file is None:
            return adj
    return cfg.bots_path if for_write else cfg.resolve_bots_path()


def _atomic_write_chmod_600(dest: Path, content: str) -> None:
    parent = dest.parent
    parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(parent, 0o700)
    except OSError:
        pass

    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", suffix=".tmp", dir=str(parent))
    tmp_path = Path(tmp_name)
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(content)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, dest)
        os.chmod(dest, 0o600)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _read_text_input(
    text: str | None,
    text_file: str | None,
    *,
    text_stdin: bool = False,
    stdin: Any = None,
    allowed_text_roots: Sequence[Path] | None = None,
    denied_text_roots: Sequence[Path] | None = None,
) -> str:
    if text is not None:
        return text
    if text_file is not None:
        validated = validate_outbound_text_file(
            Path(text_file),
            allowed_roots=allowed_text_roots,
            denied_roots=denied_text_roots,
        )
        return validated.read_text(encoding="utf-8")
    if text_stdin:
        eff_stdin = stdin if stdin is not None else sys.stdin
        if hasattr(eff_stdin, "reconfigure"):
            try:
                eff_stdin.reconfigure(encoding="utf-8")
            except Exception:
                pass
        raw = eff_stdin.read()
        return raw.decode("utf-8") if isinstance(raw, bytes) else str(raw)
    return ""


def _display_login_qr(qrcode_url: str, *, png_path: Path | None, out: Any) -> None:
    ascii_qr = render_ascii_qr(qrcode_url)
    out.write("\nScan this QR code with WeChat to connect your ClawBot:\n")
    out.write(ascii_qr)
    if not ascii_qr.endswith("\n"):
        out.write("\n")
    if png_path is not None:
        write_qr_png(qrcode_url, png_path)
        out.write(f"Temporary QR image written to: {png_path} (will be deleted automatically)\n")
    out.flush()


def cmd_init(
    args: argparse.Namespace,
    *,
    input_fn: Callable[[str], str] = input,
    orca_bots_Discoverer: Callable[[], tuple[bool, dict[str, dict[str, Any]]]] | None = None,
    home: Path | None = None,
    out: Any = sys.stdout,
    err: Any = sys.stderr,
) -> int:
    try:
        explicit_cfg = getattr(args, "config_path", None) or getattr(args, "config", None)
        cfg = load_config(explicit_cfg, home=home)
    except ConfigError as exc:
        err.write(f"init error: {exc}\n")
        return 1

    target_cfg_path = cfg.config_path
    raw_state_dir = getattr(args, "state_dir", None)
    target_state_dir = (
        Path(str(raw_state_dir)).expanduser()
        if raw_state_dir and str(raw_state_dir).strip()
        else cfg.state_dir
    )
    raw_bots_path = getattr(args, "bots_path", None)
    if raw_bots_path and str(raw_bots_path).strip():
        target_bots_path = Path(str(raw_bots_path)).expanduser()
    elif cfg.bots_file is not None:
        target_bots_path = cfg.bots_file
    else:
        target_bots_path = target_cfg_path.parent / "bots.json"

    force = bool(getattr(args, "force", False))
    interactive = bool(getattr(args, "interactive", False))
    front_orca_name = str(getattr(args, "front_orca_name", "") or "").strip()
    front_slug = str(getattr(args, "front_slug", "front") or "front").strip()
    front_display = str(getattr(args, "front_display", "") or "").strip()
    front_soul_path = str(getattr(args, "front_soul_path", "") or "").strip()
    raw_mode = getattr(args, "mode", None)
    raw_backend = getattr(args, "backend", None)
    raw_preset = str(getattr(args, "preset", "") or "").strip().lower()
    raw_cmd_cwd = str(getattr(args, "command_cwd", "") or "").strip()

    eff_backend = (
        str(raw_backend).strip().lower()
        if raw_backend
        else ("command" if raw_preset else "webhook")
    )
    eff_preset = raw_preset or ("claude" if eff_backend == "command" else "")
    is_standalone = eff_backend in {"command", "inbox"} and not front_orca_name

    if interactive and not front_orca_name and eff_backend == "webhook":
        discover = orca_bots_Discoverer or query_live_orca_bots
        orca_ok, live_bots = discover()
        unique_ids: list[str] = []
        for item in live_bots.values():
            bid = str(item.get("id") or "").strip()
            if bid and bid not in unique_ids:
                unique_ids.append(bid)
        if orca_ok and unique_ids:
            out.write("Detected existing Orca bots:\n")
            for idx, bid in enumerate(unique_ids, start=1):
                out.write(f"  {idx}. {bid}\n")
            choice = input_fn("Select front-desk Orca bot name or number (Enter for default 'front-desk'): ").strip()
            if choice.isdigit() and 1 <= int(choice) <= len(unique_ids):
                front_orca_name = unique_ids[int(choice) - 1]
            elif choice:
                front_orca_name = choice
        else:
            choice = input_fn("Enter front-desk Orca bot name (Enter for default 'front-desk'): ").strip()
            if choice:
                front_orca_name = choice

    eff_mode = (
        str(raw_mode)
        if raw_mode in {"single", "multi"}
        else ("single" if (front_orca_name or is_standalone) else "multi")
    )
    eff_front_display = front_display or (
        eff_preset.capitalize() if (is_standalone and eff_preset) else ""
    )

    try:
        bots_content = render_starter_bots_json(
            front_orca_name=front_orca_name,
            front_slug=front_slug,
            front_display=eff_front_display,
            front_soul_path=front_soul_path,
            mode=eff_mode,
            standalone=is_standalone,
        )
    except BotLifecycleError as exc:
        err.write(f"init error: {exc}\n")
        return 2

    try:
        if target_cfg_path.exists() and not force:
            out.write(f"Skipped existing config: {target_cfg_path} (pass --force to overwrite)\n")
        else:
            _atomic_write_chmod_600(
                target_cfg_path,
                render_starter_config_toml(
                    backend=eff_backend,
                    preset=eff_preset,
                    command_cwd=raw_cmd_cwd,
                ),
            )
            out.write(f"Wrote starter config: {target_cfg_path}\n")

        if target_bots_path.exists() and not force:
            out.write(f"Skipped existing bot profiles: {target_bots_path} (pass --force to overwrite)\n")
        else:
            _atomic_write_chmod_600(target_bots_path, bots_content)
            out.write(f"Wrote starter bot profiles ({eff_mode} mode): {target_bots_path}\n")

        inbox_dir = target_state_dir / "inbox" if raw_state_dir else cfg.inbox_dir
        inbox_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(inbox_dir, 0o700)
        except OSError:
            pass

        if getattr(args, "sync_soul", False):
            sync_res = sync_all_bot_souls(target_bots_path, home=home)
            for item in sync_res["results"]:
                if item.get("synced"):
                    out.write(f"Synced SOUL.md protocol markers for '{item['slug']}': {item['soul_path']}\n")
    except OSError as exc:
        err.write(f"init error: {redact_text(str(exc))}\n")
        return 1

    if eff_backend == "webhook":
        out.write(
            "\nNext steps:\n"
            f"  1. Review or manage bots with: wxclaw bot list  (config: {target_cfg_path}, bots: {target_bots_path})\n"
            "  2. Bind your personal WeChat ClawBot: wxclaw login\n"
            "  3. Save your Orca front-desk webhook URL: wxclaw set-webhook\n"
            "  4. Start the background daemon: wxclaw service install && wxclaw doctor\n"
        )
    elif eff_backend == "command":
        out.write(
            "\nNext steps:\n"
            f"  1. Review config ({target_cfg_path}, preset={eff_preset!r}) and profiles ({target_bots_path})\n"
            "  2. Bind your personal WeChat ClawBot: wxclaw login\n"
            "  3. Start the background daemon: wxclaw service install && wxclaw doctor\n"
        )
    else:
        out.write(
            "\nNext steps:\n"
            f"  1. Review config ({target_cfg_path}, backend='inbox') and profiles ({target_bots_path})\n"
            "  2. Bind your personal WeChat ClawBot: wxclaw login\n"
            "  3. Start the background daemon: wxclaw service install && wxclaw doctor\n"
            "  4. Pull queued messages anytime via: wxclaw inbox --status queued --json\n"
        )
    return 0


def cmd_bot(
    args: argparse.Namespace,
    *,
    orca_bots_discoverer: Callable[[], tuple[bool, dict[str, dict[str, Any]]]] | None = None,
    home: Path | None = None,
    out: Any = sys.stdout,
    err: Any = sys.stderr,
) -> int:
    try:
        cfg = load_config(getattr(args, "config", None), home=home)
    except ConfigError as exc:
        err.write(f"bot error: {exc}\n")
        return 1

    action = args.bot_action
    emit_json = bool(getattr(args, "json", False))

    if action == "list":
        read_path = _effective_bots_path(args, cfg, for_write=False)
        try:
            registry = load_bot_registry(read_path)
        except Exception as exc:
            err.write(f"bot list error: {exc}\n")
            return 1

        discover = orca_bots_discoverer or query_live_orca_bots
        orca_ok, live_bots = discover()
        using_legacy = (
            read_path.resolve(strict=False) == cfg.legacy_bots_path.resolve(strict=False)
            and cfg.bots_file is None
            and not cfg.bots_path.is_file()
            and cfg.legacy_bots_path.is_file()
        )

        rows: list[dict[str, Any]] = []
        for slug, prof in registry.items():
            oname = prof.orca_name
            live = live_bots.get(oname.lower()) if orca_ok and oname else None
            if not oname:
                orca_status = "standalone"
            elif not orca_ok:
                orca_status = "orca_unavailable"
            elif live is not None:
                orca_status = "paused" if live.get("paused") else "present"
            else:
                orca_status = "missing_in_orca"

            soul_file = prof.resolve_soul_path(home=home)
            soul_synced = False
            if soul_file is not None and soul_file.is_file():
                try:
                    soul_synced = has_managed_soul_block(soul_file.read_text(encoding="utf-8"))
                except OSError:
                    soul_synced = False

            rows.append(
                {
                    "slug": slug,
                    "role": prof.role,
                    "display": prof.display,
                    "orca_target": prof.orca_target,
                    "orca_name": oname,
                    "auto_header": prof.auto_header,
                    "aliases": list(prof.aliases),
                    "route": prof.route,
                    "orca_status": orca_status,
                    "soul_path": str(soul_file) if soul_file else "",
                    "soul_synced": soul_synced,
                }
            )

        payload = {
            "bots_path": str(read_path),
            "file_exists": read_path.is_file(),
            "using_legacy_bots_path": using_legacy,
            "mode": "single" if len(rows) == 1 else "multi",
            "orca_cli_available": orca_ok,
            "bots": rows,
        }
        if emit_json:
            out.write(json.dumps(payload, ensure_ascii=False, indent=2) + "\n")
            return 0

        out.write(f"Bot registry: {read_path} (mode={payload['mode']})\n")
        if using_legacy:
            out.write(
                f"Note: reading legacy {read_path}; run 'wxclaw bot sync' or move to {cfg.bots_path}.\n"
            )
        for r in rows:
            aliases_str = ",".join(r["aliases"]) if r["aliases"] else "-"
            soul_tag = "synced" if r["soul_synced"] else "unsynced"
            out.write(
                f"  - {r['slug']} [{r['role']}] display={r['display']!r} target={r['orca_target']} "
                f"orca={r['orca_status']} soul={soul_tag} aliases={aliases_str}\n"
            )
        return 0

    write_path = _effective_bots_path(args, cfg, for_write=True)
    # If migrating from legacy `<state_dir>/bots.json` on first write, seed from read_path first!
    read_path = _effective_bots_path(args, cfg, for_write=False)
    if not write_path.is_file() and read_path.is_file() and read_path != write_path:
        _atomic_write_chmod_600(write_path, read_path.read_text(encoding="utf-8"))

    try:
        if action == "add":
            res = add_or_update_bot(
                write_path,
                slug=args.slug,
                orca_name=args.orca_name,
                display=args.display,
                aliases=tuple(args.alias or ()),
                role=args.role,
                route=args.route,
                soul_path=args.soul_path,
                sync_soul=bool(args.sync_soul),
                home=home,
            )
        elif action == "remove":
            res = remove_bot_profile(
                write_path,
                args.slug,
                sync_soul=bool(args.sync_soul),
                home=home,
            )
        elif action == "set-front":
            res = set_front_bot(
                write_path,
                args.slug,
                sync_soul=bool(args.sync_soul),
                home=home,
            )
        elif action == "sync":
            if not write_path.is_file() and read_path.is_file():
                target_sync_path = read_path
            else:
                target_sync_path = write_path
            res = sync_all_bot_souls(target_sync_path, home=home)
        else:
            err.write(f"Unknown bot action: {action}\n")
            return 2
    except (BotLifecycleError, ValueError, OSError) as exc:
        err.write(f"bot {action} error: {exc}\n")
        return 1

    if emit_json:
        out.write(json.dumps(res, ensure_ascii=False, indent=2) + "\n")
    else:
        out.write(json.dumps(res, ensure_ascii=False) + "\n")
    return 0


def cmd_login(
    args: argparse.Namespace,
    *,
    secret_store: SecretStore | None = None,
    client: ILinkClient | None = None,
    input_fn: Callable[[str], str] = input,
    sleep_fn: Callable[[float], None] = time.sleep,
    service_loaded_fn: Callable[[], bool] | None = None,
    service_restart_fn: Callable[[], dict[str, Any]] | None = None,
    out: Any = sys.stdout,
    err: Any = sys.stderr,
) -> int:
    try:
        cfg = _load_cli_config(args)
        store = secret_store or create_secret_store(cfg)
    except (ConfigError, SecretStoreError) as exc:
        err.write(f"Login failed: {redact_text(str(exc))}\n")
        return 1

    ilink = client or ILinkClient(base_url=DEFAULT_BASE_URL)
    png_path: Path | None = None if args.no_png else Path(args.qr_png)
    label = cfg.launchd_label

    check_loaded = (
        service_loaded_fn
        if service_loaded_fn is not None
        else ((lambda: is_service_loaded(label=label)) if secret_store is None else (lambda: False))
    )
    do_restart = (
        service_restart_fn
        if service_restart_fn is not None
        else (
            lambda: restart_service(
                label=label,
                log_path=cfg.log_path,
                outbox_socket_path=cfg.state_dir / "outbox.sock",
            )
        )
    )

    try:
        qr_resp = ilink.fetch_bot_qrcode(bot_type=args.bot_type)
        qrcode_val = qr_resp["qrcode"]
        qrcode_url = qr_resp["qrcode_img_content"]
        _display_login_qr(qrcode_url, png_path=png_path, out=out)

        poll_base_url = DEFAULT_BASE_URL
        deadline = time.monotonic() + float(args.timeout)
        refresh_count = 0
        scanned_notice_shown = False
        pending_verify_code: str | None = None

        while time.monotonic() < deadline:
            status_resp = ilink.poll_qrcode_status(
                qrcode_val,
                poll_base_url=poll_base_url,
                verify_code=pending_verify_code,
            )
            status = str(status_resp.get("status") or "wait").strip()

            if status == "wait":
                sleep_fn(1.0)
                continue

            if "need_verifycode" in status:
                digits = input_fn("Enter verification digits shown in WeChat: ").strip()
                pending_verify_code = digits or None
                continue

            if status == "scaned":
                pending_verify_code = None
                if not scanned_notice_shown:
                    out.write("QR scanned on phone — please confirm login in WeChat...\n")
                    out.flush()
                    scanned_notice_shown = True
                sleep_fn(1.0)
                continue

            if status == "scaned_but_redirect":
                redirect_host = str(status_resp.get("redirect_host") or "").strip()
                if redirect_host:
                    poll_base_url = (
                        redirect_host
                        if redirect_host.startswith(("http://", "https://"))
                        else f"https://{redirect_host}"
                    )
                continue

            if status in {"expired", "verify_code_blocked"}:
                pending_verify_code = None
                refresh_count += 1
                if refresh_count > MAX_QR_REFRESH:
                    err.write("QR code expired too many times; aborting login.\n")
                    return 1
                out.write("QR code expired; refreshing...\n")
                qr_resp = ilink.fetch_bot_qrcode(bot_type=args.bot_type)
                qrcode_val = qr_resp["qrcode"]
                qrcode_url = qr_resp["qrcode_img_content"]
                poll_base_url = DEFAULT_BASE_URL
                scanned_notice_shown = False
                _display_login_qr(qrcode_url, png_path=png_path, out=out)
                continue

            if status == "binded_redirect":
                out.write("WeChat ClawBot is already bound to existing credentials.\n")
                return 0

            if status == "confirmed":
                user_id = str(
                    status_resp.get("ilink_user_id") or status_resp.get("user_id") or ""
                ).strip()
                if not user_id:
                    err.write(
                        "Login refused: server response omitted ilink_user_id (cannot bind owner safely).\n"
                    )
                    return 1

                creds = Credentials(
                    bot_token=str(status_resp.get("bot_token") or "").strip(),
                    ilink_bot_id=str(status_resp.get("ilink_bot_id") or "").strip(),
                    baseurl=str(status_resp.get("baseurl") or DEFAULT_BASE_URL).strip() or DEFAULT_BASE_URL,
                    user_id=user_id,
                )
                validated = Credentials.from_dict(creds.to_dict())
                loc = store.save_credentials(validated)
                out.write(
                    f"Login confirmed! Saved credentials via {store.backend_name} "
                    f"({loc}, ilink_bot_id={validated.ilink_bot_id}).\n"
                )
                if check_loaded():
                    try:
                        do_restart()
                        out.write(
                            f"Restarted running LaunchAgent {label} with new credentials.\n"
                        )
                    except Exception as restart_exc:
                        err.write(
                            f"Warning: failed to auto-restart {label} "
                            f"({redact_text(str(restart_exc))}); run 'wxclaw service restart' manually.\n"
                        )
                return 0

            sleep_fn(1.0)

        err.write("Timed out waiting for WeChat QR scan/confirmation.\n")
        return 1
    except KeyboardInterrupt:
        err.write("\nLogin cancelled.\n")
        return 130
    except Exception as exc:
        err.write(f"Login failed: {redact_text(str(exc))}\n")
        return 1
    finally:
        if png_path is not None:
            cleanup_qr_png(png_path)


def cmd_set_webhook(
    args: argparse.Namespace,
    *,
    secret_store: SecretStore | None = None,
    clipboard_reader: Callable[[], str] | None = None,
    prompt_reader: Callable[[str], str] = getpass.getpass,
    stdin: Any = sys.stdin,
    out: Any = sys.stdout,
    err: Any = sys.stderr,
) -> int:
    try:
        cfg = _load_cli_config(args)
        store = secret_store or create_secret_store(cfg)
    except (ConfigError, SecretStoreError) as exc:
        err.write(f"set-webhook error: {exc}\n")
        return 1

    target = getattr(args, "target", "default") or "default"
    labels = {
        "default": "Orca Webhook URL",
        "work": "Orca Work Webhook URL",
        "auth-token": "Webhook Auth Token",
        "hmac-secret": "Webhook HMAC Secret",
    }
    prompt_label = labels.get(target, "Webhook Secret")
    if target == "work":
        err.write(
            "Note: --target work is deprecated; wxclaw daemon routes all inbound messages "
            "to the default front-desk webhook.\n"
        )
    try:
        if args.from_clipboard:
            if clipboard_reader is not None:
                raw_url = clipboard_reader()
            else:
                proc = subprocess.run(
                    ["pbpaste"],
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=5,
                )
                if proc.returncode != 0:
                    err.write("Failed to read clipboard via pbpaste.\n")
                    return 1
                raw_url = proc.stdout
        elif hasattr(stdin, "isatty") and stdin.isatty():
            raw_url = prompt_reader(f"Paste {prompt_label} (hidden): ")
        else:
            raw_url = stdin.read()

        if target == "auth-token":
            entry = store.save_webhook_auth_token(raw_url)
        elif target == "hmac-secret":
            entry = store.save_webhook_hmac_secret(raw_url)
        else:
            entry = store.save_webhook_url(raw_url, target=target)
        out.write(f"Saved {prompt_label} via {store.backend_name} ({entry}).\n")
        return 0
    except SecretStoreError as exc:
        err.write(f"set-webhook error: {exc}\n")
        return 1


def cmd_daemon(
    args: argparse.Namespace,
    *,
    secret_store: SecretStore | None = None,
    state_store: StateStore | None = None,
    inbox_root: Path | None = None,
    client_factory: Callable[[Credentials], ILinkClient] | None = None,
    webhook_transport: Any = None,
    command_runner: SubprocessRunnerFn | None = None,
    session_expired_notifier: Callable[[], None] | None = None,
    err: Any = sys.stderr,
) -> int:
    try:
        cfg = _load_cli_config(args)
        store = secret_store or create_secret_store(cfg)
    except (ConfigError, SecretStoreError) as exc:
        err.write(f"daemon startup error: {exc}\n")
        return 1

    s_store = _resolve_state_store(args, cfg, state_store)
    eff_inbox = inbox_root if inbox_root is not None else cfg.inbox_dir
    eff_bots_path = _effective_bots_path(args, cfg, s_store, for_write=False)
    inbound_backend = cfg.inbound.backend

    try:
        with acquire_daemon_lock(s_store.lock_path):
            try:
                if inbound_backend == "webhook":
                    creds, webhook_url, work_webhook_url = store.load_all_daemon_secrets()
                    reloader: Callable[[], tuple[Credentials, str, str | None]] = (
                        store.load_all_daemon_secrets
                    )
                else:
                    creds = store.load_credentials()
                    webhook_url = ""
                    work_webhook_url = None
                    reloader = lambda: (store.load_credentials(), "", None)
            except SecretStoreError as exc:
                err.write(f"daemon startup error: {exc}\n")
                return 1

            if not creds.user_id.strip():
                err.write("daemon startup error: credentials missing owner user_id (fail-closed)\n")
                return 1

            auth_tok = (
                store.load_optional_webhook_auth_token()
                if inbound_backend == "webhook" and cfg.inbound.webhook_auth_header
                else None
            )
            hmac_sec = (
                store.load_optional_webhook_hmac_secret()
                if inbound_backend == "webhook" and cfg.inbound.webhook_hmac
                else None
            )
            secrets = tuple(
                s
                for s in (creds.bot_token, webhook_url, work_webhook_url, auth_tok, hmac_sec)
                if s
            )
            logger = build_bridge_logger(secrets=secrets, stream=err)
            client = (
                client_factory(creds)
                if client_factory is not None
                else ILinkClient(base_url=creds.baseurl, bot_token=creds.bot_token)
            )
            outbox_client = (
                client_factory(creds)
                if client_factory is not None
                else ILinkClient(base_url=creds.baseurl, bot_token=creds.bot_token)
            )
            typing_client = (
                client_factory(creds)
                if client_factory is not None
                else ILinkClient(base_url=creds.baseurl, bot_token=creds.bot_token)
            )
            raw_coalesce = getattr(args, "coalesce_sec", None)
            coalesce_sec = (
                float(raw_coalesce)
                if raw_coalesce is not None
                else (0.0 if args.once else DEFAULT_COALESCE_WINDOW_SEC)
            )
            daemon = BridgeDaemon(
                client=client,
                outbox_client=outbox_client,
                typing_client=typing_client,
                state_store=s_store,
                webhook_url=webhook_url,
                work_webhook_url=work_webhook_url,
                inbound_backend=inbound_backend,
                webhook_auth_header=cfg.inbound.webhook_auth_header,
                webhook_hmac=cfg.inbound.webhook_hmac,
                webhook_auth_token_getter=store.load_optional_webhook_auth_token,
                webhook_hmac_secret_getter=store.load_optional_webhook_hmac_secret,
                owner_user_id=creds.user_id,
                inbox_root=eff_inbox,
                webhook_transport=webhook_transport,
                logger=logger,
                coalesce_window_sec=coalesce_sec,
                secret_reloader=reloader,
                secret_backend=store.backend_name,
                bots_config_path=eff_bots_path if eff_bots_path.is_file() else None,
                unsupported_msg_notice=cfg.unsupported_msg_notice,
                session_expired_notifier=session_expired_notifier,
                allowed_upload_roots=cfg.allowed_upload_dirs,
                denied_upload_roots=cfg.denied_upload_dirs,
                max_upload_mb=cfg.max_upload_mb,
            )

            if inbound_backend == "command":
                cmd_adapter = CommandAdapter(
                    state_store=s_store,
                    preset=cfg.inbound.command_preset,
                    command_argv=cfg.inbound.command_argv,
                    command_cwd=cfg.inbound.command_cwd,
                    timeout_sec=cfg.inbound.command_timeout_sec,
                    reply_mode=cfg.inbound.command_reply_mode,
                    inject_guard=cfg.inbound.command_inject_guard,
                    reply_sender=daemon.send_adapter_reply,
                    typing_fn=daemon.send_typing_safe,
                    owner_notice_fn=lambda msg, ctx: daemon._best_effort_owner_notice(
                        msg,
                        context_token=ctx,
                        state=s_store.load(),
                    ),
                    error_recorder=daemon._set_last_error,
                    secrets_getter=daemon._current_secrets,
                    extra_env={
                        "WXCLAW_CONFIG": str(cfg.config_path),
                        "WXCLAW_INBOX_DIR": str(eff_inbox),
                    },
                    runner=command_runner,
                    background=not bool(args.once),
                    logger=logger,
                )
                daemon.inbound_adapter = cmd_adapter
                daemon.inbound_backend = "command"

            stop_event = threading.Event()
            if not args.once and threading.current_thread() is threading.main_thread():
                def _handle_sig(_signum: int, _frame: Any) -> None:
                    stop_event.set()

                signal.signal(signal.SIGINT, _handle_sig)
                signal.signal(signal.SIGTERM, _handle_sig)

            return daemon.run(
                poll_timeout=float(args.poll_timeout),
                once=bool(args.once),
                coalesce_window_sec=coalesce_sec,
                stop_event=stop_event,
            )
    except DaemonAlreadyRunningError as exc:
        err.write(f"daemon lock error: {exc}\n")
        return 1


def _run_outbound_command(
    args: argparse.Namespace,
    *,
    is_reply: bool,
    secret_store: SecretStore | None = None,
    state_store: StateStore | None = None,
    client_factory: Callable[[Credentials], ILinkClient] | None = None,
    allowed_upload_roots: Sequence[Path] | None = None,
    denied_upload_roots: Sequence[Path] | None = None,
    allowed_text_roots: Sequence[Path] | None = None,
    denied_text_roots: Sequence[Path] | None = None,
    max_upload_mb: float | None = None,
    outbox_read_timeout: float = DEFAULT_OUTBOX_READ_TIMEOUT_SEC,
    request_id: str | None = None,
    deadline_epoch: float | None = None,
    stdin: Any = None,
    out: Any = sys.stdout,
    err: Any = sys.stderr,
) -> int:
    try:
        cfg = _load_cli_config(args)
    except ConfigError as exc:
        err.write(f"config error: {exc}\n")
        return 1

    s_store = _resolve_state_store(args, cfg, state_store)
    eff_bots_path = _effective_bots_path(args, cfg, s_store, for_write=False)

    raw_from_bot = str(getattr(args, "from_bot", "") or "").strip()
    try:
        bot_profile = resolve_bot(raw_from_bot, config_path=eff_bots_path)
    except ValueError as exc:
        err.write(f"validation error: {exc}\n")
        return 2

    eff_allowed_text = allowed_text_roots if allowed_text_roots is not None else cfg.allowed_text_dirs
    eff_denied_text = denied_text_roots if denied_text_roots is not None else cfg.denied_text_dirs

    try:
        text = _read_text_input(
            getattr(args, "text", None),
            getattr(args, "text_file", None),
            text_stdin=bool(getattr(args, "text_stdin", False)),
            stdin=stdin,
            allowed_text_roots=eff_allowed_text,
            denied_text_roots=eff_denied_text,
        )
    except (FileNotFoundError, PermissionError, ValueError, OSError) as exc:
        err.write(f"send failed: {redact_text(str(exc))}\n")
        return 1

    raw_files = list(getattr(args, "file", None) or [])
    if not text and not raw_files:
        err.write("Provide --text, --text-file, --text-stdin, or at least one --file.\n")
        return 2

    no_header = bool(getattr(args, "no_header", False))
    raw_task_title = str(getattr(args, "task_title", "") or "")
    clean_task_title = sanitize_task_title(raw_task_title)
    if bot_profile.auto_header and text.strip() and not no_header and not clean_task_title:
        err.write(
            f"validation error: --task-title is required when --from-bot={bot_profile.slug} "
            "sends text (or pass --no-header).\n"
        )
        return 2

    text = apply_auto_header(
        text,
        bot_profile,
        clean_task_title,
        no_header=no_header,
    )

    chat_id = (
        str(getattr(args, "chat_id", "") or "").strip()
        or os.environ.get("ORCA_AGENT_SESSION_ID", "").strip()
    )
    thread_key = os.environ.get("WXCLAW_THREAD_KEY", "").strip()
    from_bot = bot_profile.slug
    use_direct = bool(getattr(args, "direct", False))

    if not use_direct:
        resolved_file_strs = [str(Path(p).expanduser().resolve()) for p in raw_files]
        req_id = (request_id or "").strip() or uuid.uuid4().hex
        eff_deadline = (
            float(deadline_epoch)
            if deadline_epoch is not None
            else (time.time() + max(5.0, float(outbox_read_timeout) - 2.0))
        )
        if is_reply:
            outbox_req: dict[str, Any] = {
                "op": "reply",
                "msg_id": args.msg_id,
                "text": text,
                "files": resolved_file_strs,
                "from_bot": from_bot,
                "chat_id": chat_id,
                "thread_key": thread_key,
                "task_title": clean_task_title,
                "no_header": no_header,
                "request_id": req_id,
                "deadline_epoch": eff_deadline,
            }
        else:
            outbox_req = {
                "op": "send",
                "to": (getattr(args, "to", None) or "").strip(),
                "text": text,
                "files": resolved_file_strs,
                "from_bot": from_bot,
                "chat_id": chat_id,
                "thread_key": thread_key,
                "task_title": clean_task_title,
                "no_header": no_header,
                "request_id": req_id,
                "deadline_epoch": eff_deadline,
            }

        try:
            resp = send_outbox_command(
                s_store.outbox_socket_path,
                outbox_req,
                read_timeout=outbox_read_timeout,
            )
        except OutboxConnectError:
            resp = None
        except OutboxOutcomeUnknownError as exc:
            err.write(f"send failed: {exc}\n")
            return 1
        except Exception as exc:
            err.write(f"send failed: {redact_text(str(exc))}\n")
            return 1

        if resp is not None:
            if resp.get("ok") is True and isinstance(resp.get("result"), dict):
                out.write(json.dumps(resp["result"], ensure_ascii=False) + "\n")
                return 0
            err_kind = str(resp.get("error_kind") or "send")
            err_msg = str(resp.get("error") or "outbox request failed")
            prefix = "routing error" if err_kind == "routing" else "send failed"
            err.write(f"{prefix}: {err_msg}\n")
            return 1

    file_paths = [Path(p) for p in raw_files]
    try:
        store = secret_store or create_secret_store(cfg)
        creds = store.load_credentials()
    except SecretStoreError as exc:
        err.write(f"credentials error: {exc}\n")
        return 1

    state = s_store.load()
    try:
        if is_reply:
            to_user_id, context_token = StateStore.resolve_reply_target(state, args.msg_id)
        else:
            explicit_to = (getattr(args, "to", None) or "").strip()
            if explicit_to and explicit_to != creds.user_id:
                err.write(
                    f"routing error: outbound recipient is locked to owner ({creds.user_id}); "
                    f"refusing --to '{explicit_to}'\n"
                )
                return 1
            to_user_id, context_token = StateStore.resolve_send_target(
                state,
                sender_id=explicit_to or creds.user_id,
                fallback_user_id=creds.user_id,
            )
    except LookupError as exc:
        err.write(f"routing error: {exc}\n")
        return 1

    latest_ctx = StateStore.latest_context_token(state, creds.user_id)
    ilink = (
        client_factory(creds)
        if client_factory is not None
        else ILinkClient(base_url=creds.baseurl, bot_token=creds.bot_token)
    )
    eff_allowed_upload = allowed_upload_roots if allowed_upload_roots is not None else cfg.allowed_upload_dirs
    eff_denied_upload = denied_upload_roots if denied_upload_roots is not None else cfg.denied_upload_dirs
    eff_max_mb = max_upload_mb if max_upload_mb is not None else cfg.max_upload_mb

    try:
        summary = dispatch_outbound(
            client=ilink,
            to_user_id=to_user_id,
            owner_user_id=creds.user_id,
            context_token=context_token,
            fallback_context_token=latest_ctx,
            text=text,
            files=file_paths,
            allowed_upload_roots=eff_allowed_upload,
            denied_upload_roots=eff_denied_upload,
            max_upload_mb=eff_max_mb,
        )
    except PartialOutboundDeliveryError as partial_exc:
        s_store.append_outbound(
            in_reply_to_msg_id=args.msg_id if is_reply else "",
            client_ids=partial_exc.client_ids,
            server_message_ids=partial_exc.server_message_ids,
            from_bot=from_bot,
            chat_id=chat_id,
            task_title=clean_task_title,
            text=partial_exc.delivered_text or text,
            file_names=partial_exc.delivered_file_names,
            thread_key=thread_key,
        )
        err.write(f"send failed: {redact_text(str(partial_exc), [creds.bot_token])}\n")
        return 1
    except Exception as exc:
        err.write(f"send failed: {redact_text(str(exc), [creds.bot_token])}\n")
        return 1

    s_store.append_outbound(
        in_reply_to_msg_id=args.msg_id if is_reply else "",
        client_ids=summary.get("client_ids") or [],
        server_message_ids=summary.get("server_message_ids") or [],
        from_bot=from_bot,
        chat_id=chat_id,
        task_title=clean_task_title,
        text=text,
        file_names=[p.name for p in file_paths],
        thread_key=thread_key,
    )

    out.write(json.dumps(summary, ensure_ascii=False) + "\n")
    return 0


def cmd_status(
    args: argparse.Namespace,
    *,
    secret_store: SecretStore | None = None,
    state_store: StateStore | None = None,
    plist_path: Path | None = None,
    inbox_root: Path | None = None,
    service_checker: Callable[[], bool] | None = None,
    out: Any = sys.stdout,
    err: Any = sys.stderr,
) -> int:
    try:
        cfg = _load_cli_config(args)
    except ConfigError as exc:
        err.write(f"status error: {exc}\n")
        return 1

    s_store = _resolve_state_store(args, cfg, state_store)
    state = s_store.load()
    label = cfg.launchd_label
    eff_plist = plist_path if plist_path is not None else plist_path_for_label(label)
    eff_inbox = inbox_root if inbox_root is not None else cfg.inbox_dir

    try:
        sock_status = query_outbox_status(s_store.outbox_socket_path)
        inbound_backend = str(sock_status.get("inbound_backend") or cfg.inbound.backend)
        raw_backend = str(sock_status.get("secret_backend") or "").strip()
        if raw_backend and raw_backend != "unknown":
            backend_name = raw_backend
        elif secret_store is not None:
            backend_name = secret_store.backend_name
        else:
            backend_name = create_secret_store(cfg).backend_name
        creds_ok = bool(sock_status.get("credentials_ready"))
        webhook_ok = bool(sock_status.get("webhook_ready"))
        work_webhook_ok = bool(sock_status.get("work_webhook_ready"))
        outbox_ready = bool(sock_status.get("outbox_socket_ready", True))
        raw_stale = sock_status.get("poll_stale_sec")
        poll_stale_sec = (
            float(raw_stale)
            if isinstance(raw_stale, (int, float))
            else compute_poll_stale_sec(state.last_poll_ok_at)
        )
        last_error = str(sock_status.get("last_error") or "")
    except OutboxError:
        inbound_backend = cfg.inbound.backend
        store = secret_store or create_secret_store(cfg)
        backend_name = store.backend_name
        creds_ok = store.has_credentials()
        webhook_ok = store.has_webhook_url(target="default")
        work_webhook_ok = store.has_webhook_url(target="work")
        outbox_ready = False
        poll_stale_sec = compute_poll_stale_sec(state.last_poll_ok_at)
        last_error = ""

    loaded = (
        service_checker()
        if service_checker is not None
        else is_service_loaded(label=label)
    )

    report = {
        "inbound_backend": inbound_backend,
        "secret_backend": backend_name,
        "credentials_ready": creds_ok,
        "webhook_ready": webhook_ok,
        "work_webhook_ready": work_webhook_ok,
        "outbox_socket_ready": outbox_ready,
        "launchd_label": label,
        "launchd_loaded": loaded,
        "plist_installed": eff_plist.is_file(),
        "last_poll_ok_at": state.last_poll_ok_at or None,
        "poll_stale_sec": poll_stale_sec,
        "last_error": last_error,
        "config_path": str(cfg.config_path),
        "bots_path": str(_effective_bots_path(args, cfg, s_store, for_write=False)),
        "state_path": str(s_store.state_path),
        "dead_letter_count": s_store.count_dead_letters(),
        "recent_messages_count": len(state.messages),
        "inbox_dir": str(eff_inbox),
    }
    out.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    return 0


def cmd_inbox(
    args: argparse.Namespace,
    *,
    state_store: StateStore | None = None,
    out: Any = sys.stdout,
    err: Any = sys.stderr,
) -> int:
    try:
        cfg = _load_cli_config(args)
    except ConfigError as exc:
        err.write(f"inbox error: {exc}\n")
        return 1

    s_store = _resolve_state_store(args, cfg, state_store)
    state = s_store.load()
    status_filter = getattr(args, "status", None)
    rows = StateStore.list_inbox(state, limit=args.limit, status=status_filter)
    if args.json:
        out.write(json.dumps(rows, ensure_ascii=False, indent=2) + "\n")
        return 0
    if not rows:
        out.write("Inbox is empty.\n")
        return 0
    for row in rows:
        att = f" attachments={row['media_paths']}" if row["media_paths"] else ""
        out.write(
            f"[{row['timestamp']}] msg_id={row['msg_id']} status={row['status']} "
            f"from={row['sender_id']} text={row['text_preview']!r}{att}\n"
        )
    return 0


def cmd_history(
    args: argparse.Namespace,
    *,
    state_store: StateStore | None = None,
    out: Any = sys.stdout,
    err: Any = sys.stderr,
) -> int:
    try:
        cfg = _load_cli_config(args)
    except ConfigError as exc:
        err.write(f"history error: {exc}\n")
        return 1

    s_store = _resolve_state_store(args, cfg, state_store)
    chat_filter = str(getattr(args, "chat", "") or "").strip() or None
    rows = s_store.query_chat_history(chat_id=chat_filter, limit=args.limit)
    if args.json:
        out.write(json.dumps(rows, ensure_ascii=False, indent=2) + "\n")
        return 0
    if not rows:
        out.write("No chat history found.\n")
        return 0
    for row in rows:
        chat_tag = f" chat={row['chat_id']}" if row.get("chat_id") else ""
        att = f" attachments={row['media_paths']}" if row.get("media_paths") else ""
        if row["direction"] == "inbound":
            out.write(
                f"[{row['timestamp']}] IN  msg_id={row['msg_id']}{chat_tag}: {row['text']}{att}\n"
            )
        else:
            bot = row.get("from_bot") or "wxclaw"
            title_tag = f" title={row['task_title']!r}" if row.get("task_title") else ""
            reply_tag = (
                f" reply_to={row['in_reply_to_msg_id']}" if row.get("in_reply_to_msg_id") else ""
            )
            out.write(
                f"[{row['timestamp']}] OUT bot={bot}{chat_tag}{title_tag}{reply_tag}: {row['text']}{att}\n"
            )
    return 0


def cmd_session(
    args: argparse.Namespace,
    *,
    state_store: StateStore | None = None,
    out: Any = sys.stdout,
    err: Any = sys.stderr,
) -> int:
    try:
        cfg = _load_cli_config(args)
    except ConfigError as exc:
        err.write(f"session error: {exc}\n")
        return 1

    s_store = _resolve_state_store(args, cfg, state_store)
    action = args.session_action
    emit_json = bool(getattr(args, "json", False))

    if action == "list":
        limit = int(getattr(args, "limit", 100) or 100)
        sessions = s_store.list_agent_sessions(limit=limit)
        if emit_json:
            out.write(json.dumps(sessions, ensure_ascii=False, indent=2) + "\n")
            return 0
        if not sessions:
            out.write("No active CLI sessions.\n")
            return 0
        for item in sessions:
            sid_disp = item["session_id"] or "(rolling-context)"
            preset_disp = item["preset"] or "custom"
            out.write(
                f"[{item['updated_at']}] thread={item['thread_key']} preset={preset_disp} "
                f"session_id={sid_disp} turns={item['turn_count']} last_msg_id={item['last_msg_id']}\n"
            )
        return 0

    if action == "reset":
        reset_all = bool(getattr(args, "all", False))
        raw_tk = str(getattr(args, "thread_key", "") or "").strip()
        thread_key = raw_tk or "default"
        removed = s_store.reset_agent_session(thread_key, reset_all=reset_all)
        res = {
            "ok": True,
            "reset_all": reset_all,
            "thread_key": "*" if reset_all else thread_key,
            "removed": removed,
        }
        if emit_json:
            out.write(json.dumps(res, ensure_ascii=False, indent=2) + "\n")
        else:
            if reset_all:
                out.write(f"Reset {removed} CLI session(s) (--all).\n")
            else:
                out.write(f"Reset CLI session '{thread_key}' (removed={removed}).\n")
        return 0

    err.write(f"Unknown session action: {action}\n")
    return 2


def cmd_dlq(
    args: argparse.Namespace,
    *,
    secret_store: SecretStore | None = None,
    state_store: StateStore | None = None,
    webhook_transport: HttpTransport | None = None,
    command_runner: SubprocessRunnerFn | None = None,
    out: Any = sys.stdout,
    err: Any = sys.stderr,
) -> int:
    try:
        cfg = _load_cli_config(args)
    except ConfigError as exc:
        err.write(f"dlq error: {exc}\n")
        return 1

    s_store = _resolve_state_store(args, cfg, state_store)
    dlq_dir = s_store.dead_letter_dir
    action = args.dlq_action

    if action == "list":
        rows: list[dict[str, Any]] = []
        if dlq_dir.is_dir():
            for fpath in sorted(dlq_dir.glob("*.json")):
                try:
                    data = json.loads(fpath.read_text(encoding="utf-8"))
                except Exception:
                    data = {}
                payload = data.get("payload") if isinstance(data, dict) else None
                payload_dict = payload if isinstance(payload, dict) else {}
                rows.append(
                    {
                        "msg_id": str(payload_dict.get("msg_id") or fpath.stem),
                        "failed_at": str(data.get("failed_at") or "") if isinstance(data, dict) else "",
                        "error": str(data.get("error") or "") if isinstance(data, dict) else "",
                        "text_preview": str(payload_dict.get("text") or "")[:120],
                        "path": str(fpath),
                    }
                )
        if getattr(args, "json", False):
            out.write(json.dumps(rows, ensure_ascii=False, indent=2) + "\n")
            return 0
        if not rows:
            out.write("Dead-letter queue is empty.\n")
            return 0
        for row in rows:
            out.write(
                f"[{row['failed_at']}] msg_id={row['msg_id']} "
                f"error={row['error']!r} text={row['text_preview']!r} path={row['path']}\n"
            )
        return 0

    if action == "replay":
        raw_id = str(getattr(args, "msg_id", "") or "").strip()
        if raw_id.endswith(".json"):
            raw_id = raw_id[:-5]
        safe_id = sanitize_filename(raw_id, default="")
        if not safe_id:
            err.write("dlq replay error: invalid msg_id\n")
            return 2
        dlq_file = dlq_dir / f"{safe_id}.json"
        if not dlq_file.is_file():
            err.write(f"dlq replay error: dead-letter file not found: {dlq_file}\n")
            return 1

        try:
            record = json.loads(dlq_file.read_text(encoding="utf-8"))
        except Exception as exc:
            err.write(f"dlq replay error: invalid dead-letter JSON ({redact_text(str(exc))})\n")
            return 1

        payload = record.get("payload") if isinstance(record, dict) else None
        if not isinstance(payload, dict):
            err.write(f"dlq replay error: dead-letter file missing 'payload' object: {dlq_file}\n")
            return 1

        primary_id = str(payload.get("msg_id") or safe_id)
        merged_ids = [str(x) for x in (payload.get("merged_msg_ids") or []) if str(x)]
        target_ids = list(dict.fromkeys([primary_id, *merged_ids]))
        dlq_file_str = str(dlq_file)

        st = s_store.load()
        extra_dlq_ids = [
            mid
            for mid, rec in st.messages.items()
            if isinstance(rec, dict) and rec.get("dead_letter_path") == dlq_file_str
        ]
        all_msg_ids = list(dict.fromkeys([*target_ids, *extra_dlq_ids]))

        inbound_backend = cfg.inbound.backend
        if inbound_backend == "inbox":
            inbox_adapter = InboxAdapter(state_store=s_store)
            replay_res = inbox_adapter.replay_dead_letter(payload, msg_ids=all_msg_ids)
        elif inbound_backend == "command":
            store_opt = secret_store or create_secret_store(cfg)
            creds_opt: Credentials | None = None
            try:
                creds_opt = store_opt.load_credentials()
            except SecretStoreError:
                creds_opt = None

            def _dlq_reply_sender(
                *,
                msg_id: str,
                text: str,
                context_token: str = "",
                thread_key: str = "",
            ) -> None:
                if creds_opt is None:
                    return
                snap_now = s_store.load()
                latest_ctx = StateStore.latest_context_token(snap_now, creds_opt.user_id)
                ilink = ILinkClient(base_url=creds_opt.baseurl, bot_token=creds_opt.bot_token)
                summary = dispatch_outbound(
                    client=ilink,
                    to_user_id=creds_opt.user_id,
                    owner_user_id=creds_opt.user_id,
                    context_token=context_token or latest_ctx,
                    fallback_context_token=latest_ctx,
                    text=text,
                    files=(),
                    allowed_upload_roots=cfg.allowed_upload_dirs,
                    denied_upload_roots=cfg.denied_upload_dirs,
                    max_upload_mb=cfg.max_upload_mb,
                )
                s_store.append_outbound(
                    in_reply_to_msg_id=msg_id,
                    client_ids=summary.get("client_ids") or [],
                    server_message_ids=summary.get("server_message_ids") or [],
                    from_bot="front",
                    chat_id=f"thread:{thread_key}" if thread_key else "",
                    text=text,
                    thread_key=thread_key,
                )

            cmd_adapter = CommandAdapter(
                state_store=s_store,
                preset=cfg.inbound.command_preset,
                command_argv=cfg.inbound.command_argv,
                command_cwd=cfg.inbound.command_cwd,
                timeout_sec=cfg.inbound.command_timeout_sec,
                reply_mode=cfg.inbound.command_reply_mode,
                inject_guard=cfg.inbound.command_inject_guard,
                reply_sender=_dlq_reply_sender,
                extra_env={
                    "WXCLAW_CONFIG": str(cfg.config_path),
                    "WXCLAW_INBOX_DIR": str(cfg.inbox_dir),
                },
                runner=command_runner,
                background=False,
            )
            try:
                replay_res = cmd_adapter.replay_dead_letter(payload, msg_ids=all_msg_ids)
            except Exception as exc:
                err.write(f"dlq replay failed: {redact_text(str(exc))}\n")
                return 1
        else:
            try:
                store = secret_store or create_secret_store(cfg)
                webhook_url = store.load_webhook_url(target="default")
            except SecretStoreError as exc:
                err.write(f"dlq replay error: {exc}\n")
                return 1

            wh_adapter = WebhookAdapter(
                state_store=s_store,
                url_getter=lambda: webhook_url,
                transport=webhook_transport or UrllibTransport(bypass_proxy=False),
                auth_header=cfg.inbound.webhook_auth_header,
                auth_token_getter=store.load_optional_webhook_auth_token,
                require_hmac=cfg.inbound.webhook_hmac,
                hmac_secret_getter=store.load_optional_webhook_hmac_secret,
            )
            try:
                replay_res = wh_adapter.replay_dead_letter(payload, msg_ids=all_msg_ids)
            except Exception as exc:
                err.write(f"dlq replay failed: {redact_text(str(exc), [webhook_url])}\n")
                return 1

        dlq_file.unlink(missing_ok=True)
        out.write(json.dumps(replay_res, ensure_ascii=False) + "\n")
        return 0

    err.write(f"Unknown dlq action: {action}\n")
    return 2


def _flatten_csv_list(items: Sequence[str] | None) -> list[str]:
    out: list[str] = []
    for raw in items or ():
        for part in str(raw).split(","):
            cleaned = part.strip()
            if cleaned and cleaned not in out:
                out.append(cleaned)
    return out


def cmd_approve(
    args: argparse.Namespace,
    *,
    state_store: StateStore | None = None,
    outbox_read_timeout: float = DEFAULT_OUTBOX_READ_TIMEOUT_SEC,
    out: Any = sys.stdout,
    err: Any = sys.stderr,
) -> int:
    try:
        cfg = _load_cli_config(args)
    except ConfigError as exc:
        err.write(f"approve error: {exc}\n")
        return 1

    s_store = _resolve_state_store(args, cfg, state_store)
    action = args.approve_action

    if action == "status":
        aid = str(getattr(args, "approval_id", "") or "").strip().upper()
        try:
            resp = send_outbox_command(
                s_store.outbox_socket_path,
                {"op": "approve_status", "approval_id": aid},
                read_timeout=10.0,
            )
        except OutboxConnectError as exc:
            err.write(f"approve status error: wxclaw daemon is not running ({exc})\n")
            return 1
        except Exception as exc:
            err.write(f"approve status error: {redact_text(str(exc))}\n")
            return 1

        if resp.get("ok") is not True or not isinstance(resp.get("result"), dict):
            err.write(f"approve status error: {resp.get('error') or 'request failed'}\n")
            return 1

        res = resp["result"]
        if getattr(args, "json", False) or aid:
            out.write(json.dumps(res, ensure_ascii=False, indent=2) + "\n")
            return 0

        approvals = res.get("approvals") or []
        if not approvals:
            out.write("No active or recent approvals in daemon memory.\n")
            return 0
        for item in approvals:
            out.write(
                f"{item['approval_id']} status={item['status']} kind={item['kind']} "
                f"from={item['from_bot']} expires={item['expires_at']}\n"
            )
        return 0

    if action == "cancel":
        aid = str(getattr(args, "approval_id", "") or "").strip().upper()
        cancel_all = bool(getattr(args, "all", False))
        if not aid and not cancel_all:
            err.write("approve cancel validation error: specify APR-XXXX or pass --all\n")
            return 2
        try:
            resp = send_outbox_command(
                s_store.outbox_socket_path,
                {"op": "approve_cancel", "approval_id": aid, "cancel_all": cancel_all},
                read_timeout=10.0,
            )
        except OutboxConnectError as exc:
            err.write(f"approve cancel error: wxclaw daemon is not running ({exc})\n")
            return 1
        except Exception as exc:
            err.write(f"approve cancel error: {redact_text(str(exc))}\n")
            return 1

        if resp.get("ok") is not True or not isinstance(resp.get("result"), dict):
            err.write(f"approve cancel error: {resp.get('error') or 'request failed'}\n")
            return 1

        out.write(json.dumps(resp["result"], ensure_ascii=False, indent=2) + "\n")
        return 0

    if action == "propose":
        eff_bots_path = _effective_bots_path(args, cfg, s_store, for_write=False)
        raw_from_bot = str(getattr(args, "from_bot", "") or "").strip()
        try:
            bot_profile = resolve_bot(raw_from_bot, config_path=eff_bots_path)
        except ValueError as exc:
            err.write(f"validation error: {exc}\n")
            return 2

        kind = str(args.kind or "").strip()
        raw_targets = list(getattr(args, "targets", None) or [])
        if raw_targets and raw_targets[0] == "--":
            raw_targets = raw_targets[1:]

        spec: dict[str, Any]
        if kind == "argv":
            if not raw_targets:
                err.write("validation error: --kind argv requires command arguments after '--'\n")
                return 2
            cwd_val = str(getattr(args, "cwd", "") or "").strip() or os.getcwd()
            spec = {
                "argv": [str(x) for x in raw_targets],
                "cwd": str(Path(cwd_val).expanduser().resolve(strict=False)),
                "idempotent": bool(getattr(args, "idempotent", False)),
                "summary": str(getattr(args, "summary", "") or ""),
            }
        elif kind == "file_ops":
            if not raw_targets:
                err.write("validation error: --kind file_ops requires at least one target path\n")
                return 2
            resolved_paths = [
                str(_resolve_target_path_preserve_leaf_symlink(p)) for p in raw_targets
            ]
            raw_staging = str(getattr(args, "staging_file", "") or "").strip()
            staging_resolved = (
                str(Path(raw_staging).expanduser().resolve(strict=False)) if raw_staging else ""
            )
            spec = {
                "file_op": str(getattr(args, "file_op", "trash") or "trash"),
                "paths": resolved_paths,
                "staging_file": staging_resolved,
                "large_file_threshold_mb": float(
                    getattr(args, "large_file_threshold_mb", DEFAULT_LARGE_FILE_THRESHOLD_MB)
                ),
            }
        elif kind == "gmail_send":
            to_list = _flatten_csv_list(getattr(args, "to", None))
            cc_list = _flatten_csv_list(getattr(args, "cc", None))
            attachments = [
                str(x).strip()
                for x in (getattr(args, "attachment", None) or ())
                if str(x).strip()
            ]
            body_sha = str(getattr(args, "body_sha256", "") or "").strip().lower()
            body_preview = str(getattr(args, "body_preview", "") or "").strip()
            raw_body_file = str(getattr(args, "body_file", "") or "").strip()
            if raw_body_file:
                bf = Path(raw_body_file).expanduser().resolve(strict=False)
                if not bf.is_file():
                    err.write(f"validation error: --body-file not found: {bf}\n")
                    return 2
                raw_bytes = bf.read_bytes()
                computed_sha = hashlib.sha256(raw_bytes).hexdigest()
                if body_sha and body_sha != computed_sha:
                    err.write(
                        "validation error: --body-sha256 does not match --body-file contents\n"
                    )
                    return 2
                body_sha = computed_sha
                if not body_preview:
                    body_preview = raw_bytes.decode("utf-8", errors="replace").strip()[:120]

            spec = {
                "draft_id": str(getattr(args, "draft_id", "") or "").strip(),
                "to": to_list,
                "cc": cc_list,
                "subject": str(getattr(args, "subject", "") or "").strip(),
                "body_sha256": body_sha,
                "body_preview": body_preview,
                "attachments": attachments,
                "account": str(getattr(args, "account", "") or "").strip(),
                "message_id": str(getattr(args, "message_id", "") or "").strip(),
            }
        else:
            err.write(f"validation error: unknown --kind {kind!r}\n")
            return 2

        chat_id = (
            str(getattr(args, "chat_id", "") or "").strip()
            or os.environ.get("ORCA_AGENT_SESSION_ID", "").strip()
        )
        req_payload = {
            "op": "approve_propose",
            "from_bot": bot_profile.slug,
            "kind": kind,
            "spec": spec,
            "reply_to_msg_id": str(getattr(args, "reply_to", "") or "").strip(),
            "chat_id": chat_id,
            "task_title": sanitize_task_title(str(getattr(args, "task_title", "") or "")),
            "ttl_sec": float(getattr(args, "ttl", DEFAULT_PENDING_TTL_SEC)),
            "request_id": uuid.uuid4().hex,
        }
        try:
            resp = send_outbox_command(
                s_store.outbox_socket_path,
                req_payload,
                read_timeout=outbox_read_timeout,
            )
        except OutboxConnectError as exc:
            err.write(f"approve propose error: wxclaw daemon outbox.sock unavailable ({exc})\n")
            return 1
        except Exception as exc:
            err.write(f"approve propose error: {redact_text(str(exc))}\n")
            return 1

        if resp.get("ok") is True and isinstance(resp.get("result"), dict):
            out.write(json.dumps(resp["result"], ensure_ascii=False) + "\n")
            return 0
        err.write(f"approve propose failed: {resp.get('error') or 'request failed'}\n")
        return 1

    err.write(f"Unknown approve action: {action}\n")
    return 2


def cmd_exec(
    args: argparse.Namespace,
    *,
    state_store: StateStore | None = None,
    runner: Callable[..., subprocess.CompletedProcess[str]] = subprocess.run,
    orca_resolver: Callable[[], str | None] = resolve_orca_binary,
    exec_timeout: float = 300.0,
    out: Any = sys.stdout,
    err: Any = sys.stderr,
) -> int:
    clean_id = str(getattr(args, "approval_id", "") or "").strip().upper()
    if not APPROVAL_ID_RE.match(clean_id):
        err.write(f"exec validation error: invalid approval_id {clean_id!r} (expected APR-XXXX)\n")
        return 2

    try:
        cfg = _load_cli_config(args)
    except ConfigError as exc:
        err.write(f"exec config error: {exc}\n")
        return 1

    s_store = _resolve_state_store(args, cfg, state_store)
    try:
        consume_resp = send_outbox_command(
            s_store.outbox_socket_path,
            {"op": "approve_consume", "approval_id": clean_id},
            read_timeout=30.0,
        )
    except OutboxConnectError as exc:
        err.write(f"exec error: wxclaw daemon outbox.sock unavailable ({exc})\n")
        return 1
    except Exception as exc:
        err.write(f"exec error: {redact_text(str(exc))}\n")
        return 1

    if consume_resp.get("ok") is not True or not isinstance(consume_resp.get("result"), dict):
        err_msg = str(consume_resp.get("error") or "consume rejected")
        err.write(f"exec denied: {err_msg}\n")
        return 1

    grant = consume_resp["result"]
    kind = str(grant.get("kind") or "")
    spec = grant.get("spec") if isinstance(grant.get("spec"), dict) else {}
    attempt = int(grant.get("attempt") or 1)
    max_attempts = int(grant.get("max_attempts") or 1)

    exec_ok = False
    exit_code = 1
    stdout_str = ""
    stderr_str = ""
    summary_str = ""
    err_str = ""
    detail_payload: dict[str, Any] = {}

    if kind == "file_ops":
        trash_root = s_store.state_path.parent / "trash"
        try:
            detail_payload = execute_file_ops(
                spec,
                approval_id=clean_id,
                trash_root=trash_root,
            )
            exec_ok = True
            exit_code = 0
            fop = str(detail_payload.get("file_op") or "")
            if fop == "trash":
                summary_str = (
                    f"已移入回收站 {detail_payload.get('trashed_count', 0)} 项，"
                    f"{format_human_bytes(int(detail_payload.get('total_bytes') or 0))}"
                )
            elif fop == "delete":
                summary_str = (
                    f"已永久删除 {detail_payload.get('deleted_count', 0)} 项，"
                    f"{format_human_bytes(int(detail_payload.get('total_bytes') or 0))}"
                )
            else:
                summary_str = f"已完成覆盖写入 {detail_payload.get('target_path', '')}"
        except Exception as exc:
            exec_ok = False
            exit_code = 1
            err_str = redact_text(str(exc))
            stderr_str = err_str
    elif kind in {"argv", "gmail_send"}:
        argv = [str(x) for x in (spec.get("argv") or [])]
        orca_missing_for_gmail = False
        if kind == "gmail_send" and argv and argv[0] == "orca":
            resolved_orca = orca_resolver()
            if resolved_orca:
                argv[0] = resolved_orca
            else:
                orca_missing_for_gmail = True
                exec_ok = False
                exit_code = 127
                err_str = ORCA_GMAIL_UNAVAILABLE_MSG
                stderr_str = err_str
        cwd = str(spec.get("cwd") or os.getcwd())
        if not orca_missing_for_gmail:
            try:
                proc = runner(
                    argv,
                    cwd=cwd,
                    shell=False,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=exec_timeout,
                )
                exit_code = int(proc.returncode)
                stdout_str = proc.stdout or ""
                stderr_str = proc.stderr or ""
                exec_ok = exit_code == 0
                if exec_ok:
                    summary_str = "exit_code=0"
                else:
                    err_str = (stderr_str or stdout_str or f"exit_code={exit_code}").strip()[:200]
            except subprocess.TimeoutExpired:
                exec_ok = False
                exit_code = 124
                err_str = f"command timed out after {exec_timeout}s"
                stderr_str = err_str
            except Exception as exc:
                exec_ok = False
                exit_code = 1
                err_str = redact_text(str(exc))
                stderr_str = err_str
    else:
        err_str = f"unsupported approval kind: {kind}"

    final_status = "consumed" if exec_ok else "failed"
    try:
        rcpt_resp = send_outbox_command(
            s_store.outbox_socket_path,
            {
                "op": "approve_receipt",
                "approval_id": clean_id,
                "exec_ok": exec_ok,
                "exit_code": exit_code,
                "summary": summary_str,
                "error": err_str,
            },
            read_timeout=30.0,
        )
        if rcpt_resp.get("ok") is True and isinstance(rcpt_resp.get("result"), dict):
            final_status = str(rcpt_resp["result"].get("status") or final_status)
    except Exception as exc:
        err.write(f"warning: failed to report approve_receipt to daemon: {redact_text(str(exc))}\n")

    output_obj: dict[str, Any] = {
        "ok": exec_ok,
        "approval_id": clean_id,
        "kind": kind,
        "status": final_status,
        "attempt": attempt,
        "max_attempts": max_attempts,
        "exit_code": exit_code,
    }
    if detail_payload:
        output_obj["details"] = detail_payload
    if stdout_str:
        output_obj["stdout"] = stdout_str
    if stderr_str:
        output_obj["stderr"] = stderr_str

    out.write(json.dumps(output_obj, ensure_ascii=False) + "\n")
    return 0 if exec_ok else (exit_code if exit_code > 0 else 1)


def cmd_trash(
    args: argparse.Namespace,
    *,
    state_store: StateStore | None = None,
    now_epoch: float | None = None,
    out: Any = sys.stdout,
    err: Any = sys.stderr,
) -> int:
    try:
        cfg = _load_cli_config(args)
    except ConfigError as exc:
        err.write(f"trash error: {exc}\n")
        return 1

    s_store = _resolve_state_store(args, cfg, state_store)
    trash_root = s_store.state_path.parent / "trash"
    action = args.trash_action

    if action == "list":
        rows = list_trash_entries(trash_root)
        if getattr(args, "json", False):
            out.write(json.dumps(rows, ensure_ascii=False, indent=2) + "\n")
            return 0
        if not rows:
            out.write("Trash is empty.\n")
            return 0
        for r in rows:
            large_note = " [LARGE >=500MB]" if r["has_large_files"] else ""
            out.write(
                f"[{r['trashed_at']}] {r['approval_id']} op={r['file_op']} "
                f"items={len(r['entries'])} size={format_human_bytes(r['total_bytes'])}{large_note}\n"
            )
        return 0

    if action == "restore":
        try:
            res = restore_trash_entry(args.approval_id, trash_root=trash_root)
        except (FileNotFoundError, FileExistsError, ApprovalError) as exc:
            err.write(f"trash restore error: {exc}\n")
            return 1
        out.write(json.dumps(res, ensure_ascii=False, indent=2) + "\n")
        return 0

    if action == "prune":
        res = prune_trash_entries(
            trash_root=trash_root,
            days=float(args.days),
            include_large=bool(args.include_large),
            now_epoch=now_epoch,
        )
        if res["skipped_large"]:
            err.write(
                f"Note: skipped {res['skipped_large_count']} expired entry(ies) >=500MB; "
                "permanent deletion requires explicit owner confirmation (--include-large).\n"
            )
        out.write(json.dumps(res, ensure_ascii=False, indent=2) + "\n")
        return 0

    err.write(f"Unknown trash action: {action}\n")
    return 2


def cmd_doctor(
    args: argparse.Namespace,
    *,
    secret_store: SecretStore | None = None,
    state_store: StateStore | None = None,
    orca_bots_discoverer: Callable[[], tuple[bool, dict[str, dict[str, Any]]]] | None = None,
    service_checker: Callable[[], bool] | None = None,
    plist_path: Path | None = None,
    home: Path | None = None,
    out: Any = sys.stdout,
    err: Any = sys.stderr,
) -> int:
    checks: list[dict[str, Any]] = []

    def _add_check(name: str, status: str, summary: str, **details: Any) -> None:
        item: dict[str, Any] = {"name": name, "status": status, "summary": summary}
        if details:
            item["details"] = details
        checks.append(item)

    # 1. Python & uv
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    uv_bin = shutil.which("uv")
    _add_check(
        "python_env",
        "ok" if sys.version_info >= (3, 12) else "fail",
        f"Python {py_ver}" + (f", uv={uv_bin}" if uv_bin else " (uv not found in PATH)"),
        python=py_ver,
        uv_bin=uv_bin,
    )

    # 2. Config
    try:
        cfg = load_config(getattr(args, "config", None), home=home)
        eff_bots_path = _effective_bots_path(args, cfg, for_write=False)
        using_legacy_bots = (
            eff_bots_path.resolve(strict=False) == cfg.legacy_bots_path.resolve(strict=False)
            and cfg.bots_file is None
            and not cfg.bots_path.is_file()
            and cfg.legacy_bots_path.is_file()
        )
        _add_check(
            "config",
            "warn" if using_legacy_bots else "ok",
            (
                f"Config loaded ({cfg.config_path}); reading legacy {eff_bots_path}"
                if using_legacy_bots
                else f"Config ready ({cfg.config_path})"
            ),
            config_path=str(cfg.config_path),
            config_exists=cfg.config_path.is_file(),
            bots_path=str(eff_bots_path),
            state_dir=str(cfg.state_dir),
        )
    except ConfigError as exc:
        _add_check("config", "fail", f"Invalid config: {exc}")
        report = {"ok": False, "healthy": False, "checks": checks}
        if getattr(args, "json", False):
            out.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
        else:
            err.write(f"[FAIL] config: {exc}\n")
        return 1

    # 3. Orca CLI (required only when inbound.backend == 'webhook' with Orca-targeted bots)
    inbound_backend = cfg.inbound.backend
    orca_configured = inbound_backend == "webhook"
    if eff_bots_path.is_file():
        try:
            reg_preview = load_bot_registry(eff_bots_path)
            if not any(bool(p.orca_target) for p in reg_preview.values()):
                orca_configured = False
        except Exception:
            pass

    orca_bin = resolve_orca_binary()
    if inbound_backend != "webhook" or not orca_configured:
        orca_ok = False
        live_bots = {}
        _add_check(
            "orca_cli",
            "skip",
            f"Skipped (inbound.backend={inbound_backend}; Orca is optional)",
            orca_bin=orca_bin,
            reachable=False,
            inbound_backend=inbound_backend,
        )
    else:
        discover = orca_bots_discoverer or query_live_orca_bots
        orca_ok, live_bots = discover()
        _add_check(
            "orca_cli",
            "ok" if orca_ok else "warn",
            (
                f"Orca CLI reachable ({orca_bin or 'orca'}, {len(live_bots)} bot key(s))"
                if orca_ok
                else "Orca CLI not reachable (start Orca desktop app or add 'orca' to PATH)"
            ),
            orca_bin=orca_bin,
            reachable=orca_ok,
        )

    # 4. SQLite WAL state DB
    s_store = _resolve_state_store(args, cfg, state_store)
    try:
        if s_store.state_path.exists() or (s_store.state_path.parent / "state.json").is_file():
            pragmas = s_store.inspect_pragmas()
            wal_ok = pragmas["journal_mode"] == "wal"
            _add_check(
                "state_db",
                "ok" if wal_ok else "warn",
                f"SQLite journal_mode={pragmas['journal_mode']} busy_timeout={pragmas['busy_timeout']}ms ({s_store.state_path})",
                **pragmas,
                state_path=str(s_store.state_path),
                dead_letter_count=s_store.count_dead_letters(),
            )
        else:
            _add_check(
                "state_db",
                "ok",
                f"SQLite WAL path ready ({s_store.state_path}, created on first poll/send)",
                state_path=str(s_store.state_path),
                dead_letter_count=s_store.count_dead_letters(),
            )
    except Exception as exc:
        _add_check("state_db", "fail", f"State DB error: {redact_text(str(exc))}")

    # 5. Outbox socket & Secrets
    t0 = time.perf_counter()
    sock_status: dict[str, Any] | None = None
    try:
        sock_status = query_outbox_status(s_store.outbox_socket_path)
        ping_ms = round((time.perf_counter() - t0) * 1000.0, 2)
    except OutboxError:
        ping_ms = None

    try:
        if sock_status is not None:
            backend_name = str(sock_status.get("secret_backend") or cfg.secret_backend)
            creds_ok = bool(sock_status.get("credentials_ready"))
            webhook_ok = bool(sock_status.get("webhook_ready"))
        else:
            store = secret_store or create_secret_store(cfg)
            backend_name = store.backend_name
            creds_ok = store.has_credentials()
            webhook_ok = store.has_webhook_url(target="default")
        if inbound_backend == "webhook":
            sec_status = "ok" if (creds_ok and webhook_ok) else "warn"
            sec_hint = ""
            if not creds_ok:
                sec_hint += " [run 'wxclaw login']"
            if not webhook_ok:
                sec_hint += " [run 'wxclaw set-webhook']"
            sec_summary = (
                f"backend={backend_name} credentials_ready={creds_ok} webhook_ready={webhook_ok}{sec_hint}"
            )
        else:
            sec_status = "ok" if creds_ok else "warn"
            sec_hint = " [run 'wxclaw login']" if not creds_ok else ""
            sec_summary = (
                f"backend={backend_name} credentials_ready={creds_ok} inbound_backend={inbound_backend}{sec_hint}"
            )
        _add_check(
            "secrets",
            sec_status,
            sec_summary,
            backend=backend_name,
            credentials_ready=creds_ok,
            webhook_ready=webhook_ok,
            inbound_backend=inbound_backend,
        )
    except SecretStoreError as exc:
        _add_check("secrets", "fail", f"Secret store error: {exc}")

    # 6. Service & Outbox Socket
    eff_plist = plist_path if plist_path is not None else cfg.plist_path(home=home)
    loaded = (
        service_checker()
        if service_checker is not None
        else (is_service_loaded(label=cfg.launchd_label) if sys.platform == "darwin" else False)
    )
    _add_check(
        "service",
        "ok" if loaded else "warn",
        (
            f"LaunchAgent {cfg.launchd_label} loaded (plist={eff_plist.is_file()})"
            if loaded
            else f"Daemon service not loaded (run 'wxclaw service install' on macOS)"
        ),
        label=cfg.launchd_label,
        plist_installed=eff_plist.is_file(),
        launchd_loaded=loaded,
    )
    _add_check(
        "outbox_socket",
        "ok" if sock_status is not None else "warn",
        (
            f"outbox.sock ready ({ping_ms}ms)"
            if sock_status is not None
            else f"outbox.sock offline ({s_store.outbox_socket_path})"
        ),
        socket_path=str(s_store.outbox_socket_path),
        ready=sock_status is not None,
        ping_ms=ping_ms,
    )

    # 7. Bot registry health
    try:
        reg = load_bot_registry(eff_bots_path)
        fronts = [s for s, p in reg.items() if p.role == "front"]
        missing_orca = [
            p.slug
            for p in reg.values()
            if orca_ok and p.orca_name and p.orca_name.lower() not in live_bots
        ]
        if len(fronts) != 1:
            _add_check(
                "bots",
                "fail",
                f"Expected exactly 1 'front' bot in {eff_bots_path}, found {len(fronts)}: {fronts}",
            )
        elif missing_orca and eff_bots_path.is_file():
            _add_check(
                "bots",
                "warn",
                f"{len(reg)} bot(s) registered (front={fronts[0]}), missing in live Orca: {missing_orca}",
                front_bot=fronts[0],
                count=len(reg),
                missing_in_orca=missing_orca,
            )
        else:
            _add_check(
                "bots",
                "ok",
                f"{len(reg)} bot(s) registered (front={fronts[0]}, mode={'single' if len(reg) == 1 else 'multi'})",
                front_bot=fronts[0],
                count=len(reg),
                mode="single" if len(reg) == 1 else "multi",
            )
    except Exception as exc:
        _add_check("bots", "fail", f"Bot registry invalid: {exc}")

    has_fail = any(c["status"] == "fail" for c in checks)
    has_warn = any(c["status"] == "warn" for c in checks)
    report = {
        "ok": not has_fail,
        "healthy": (not has_fail) and (not has_warn),
        "checks": checks,
    }
    if getattr(args, "json", False):
        out.write(json.dumps(report, ensure_ascii=False, indent=2) + "\n")
    else:
        for c in checks:
            tag = c["status"].upper()
            out.write(f"[{tag}] {c['name']}: {c['summary']}\n")
    return 1 if has_fail else 0


def cmd_update(
    args: argparse.Namespace,
    *,
    source_root: Path | None = None,
    plist_path: Path | None = None,
    home: Path | None = None,
    http_fetcher: HttpJsonFetcher = default_http_json_fetcher,
    which_fn: WhichFn = shutil.which,
    orca_detector: Callable[[], str | None] | None = None,
    runner: UpdaterSubprocessRunner = subprocess.run,
    out: Any = sys.stdout,
    err: Any = sys.stderr,
) -> int:
    emit_json = bool(getattr(args, "json", False))
    res = run_update(
        check_only=bool(getattr(args, "check", False)),
        ref=getattr(args, "ref", None),
        no_post=bool(getattr(args, "no_post", False)),
        source_root=source_root,
        config_path=getattr(args, "config", None),
        state_path=getattr(args, "state_path", None),
        plist_path=plist_path,
        home=home,
        http_fetcher=http_fetcher,
        which_fn=which_fn,
        orca_detector=orca_detector,
        runner=runner,
    )

    if emit_json:
        out.write(json.dumps(res, ensure_ascii=False, indent=2) + "\n")
        return 0 if res.get("ok") else 1

    if not res.get("ok"):
        err.write(f"update failed: {res.get('error', 'unknown error')}\n")
        return 1

    if res.get("mode") == "check":
        loc_sha = f" ({res['local_commit'][:7]})" if res.get("local_commit") else ""
        out.write(
            f"Installed: v{res.get('installed_version')}{loc_sha} [{res.get('install_mode')}]\n"
        )
        if res.get("remote_source") == "release":
            out.write(f"Latest release: {res.get('latest_tag')} ({res.get('html_url')})\n")
        else:
            headline = (
                f" — {res['latest_commit_summary']}"
                if res.get("latest_commit_summary")
                else ""
            )
            out.write(
                f"Latest commit ({res.get('ref', 'main')}): {res.get('latest_commit_short')}{headline}\n"
            )
        if res.get("update_available"):
            out.write("Update available! Run 'wxclaw update' to upgrade.\n")
        else:
            out.write("wxclaw is up to date.\n")
        return 0

    if res.get("fetched"):
        out.write(f"{res.get('guidance', '')}\n")
        return 0

    if res.get("install_mode") == "editable_git":
        b_sha = (res.get("before_commit") or "")[:7] or "?"
        a_sha = (res.get("after_commit") or "")[:7] or "?"
        if res.get("already_up_to_date"):
            out.write(
                f"Editable git checkout already up to date at {a_sha} (v{res.get('after_version')}).\n"
            )
        else:
            out.write(
                f"Updated editable git checkout: {b_sha} -> {a_sha} (v{res.get('after_version')}).\n"
            )
    else:
        out.write(f"Updated packaged wxclaw via uv: {res.get('install_spec')}\n")

    post = res.get("post_update") or {}
    if not post.get("skipped"):
        svc = post.get("service_restart") or {}
        if svc.get("attempted"):
            out.write(
                f"Service restarted ({svc.get('label')}, outbox_socket_ready={svc.get('outbox_socket_ready')}).\n"
            )
        else:
            out.write("LaunchAgent plist not installed; skipped service restart.\n")

        doc = post.get("doctor") or {}
        if doc.get("ran"):
            out.write(f"Doctor summary: {doc.get('summary')}\n")

        if post.get("orca_cli_detected") and post.get("orca_plugin_hint"):
            out.write(
                f"Orca CLI detected — to update the Orca plugin, run: {post['orca_plugin_hint']}\n"
            )

    return 0


def cmd_uninstall(
    args: argparse.Namespace,
    *,
    secret_store: SecretStore | None = None,
    service_uninstaller: Callable[[], dict[str, Any]] | None = None,
    input_fn: Callable[[str], str] = input,
    stdin: Any = sys.stdin,
    home: Path | None = None,
    out: Any = sys.stdout,
    err: Any = sys.stderr,
) -> int:
    try:
        cfg = load_config(getattr(args, "config", None), home=home)
    except ConfigError as exc:
        err.write(f"uninstall config error: {exc}\n")
        return 1

    purge_data = bool(getattr(args, "purge_data", False))
    confirmed = bool(getattr(args, "yes", False))
    if not confirmed:
        if hasattr(stdin, "isatty") and stdin.isatty():
            scope_desc = "service + SOUL markers + ALL config/secrets/state" if purge_data else "service + SOUL markers (preserving config/state)"
            ans = input_fn(f"Uninstall wxclaw ({scope_desc})? [y/N]: ").strip().lower()
            if ans not in {"y", "yes"}:
                out.write("Uninstall cancelled.\n")
                return 0
        else:
            err.write("uninstall refused: pass --yes in non-interactive shells.\n")
            return 2

    # 1. Stop & remove LaunchAgent / systemd user service
    service_removed = False
    try:
        if service_uninstaller is not None:
            service_uninstaller()
            service_removed = True
        elif sys.platform == "darwin":
            uninstall_service(
                plist_path=cfg.plist_path(home=home),
                log_path=cfg.log_path,
                label=cfg.launchd_label,
            )
            service_removed = True
    except Exception as exc:
        err.write(f"warning: service teardown issue: {redact_text(str(exc))}\n")

    eff_home = (home if home is not None else Path.home()).expanduser()
    systemd_unit = eff_home / ".config" / "systemd" / "user" / "wxclaw.service"
    if systemd_unit.is_file():
        systemd_unit.unlink(missing_ok=True)
        service_removed = True

    # Clean runtime socket / lock
    (cfg.state_dir / "outbox.sock").unlink(missing_ok=True)
    (cfg.state_dir / "daemon.lock").unlink(missing_ok=True)

    # 2. Strip managed <!-- wxclaw:protocol:* --> blocks from registered bot SOUL.md files (never delete user prose!)
    stripped_souls: list[dict[str, Any]] = []
    eff_bots_path = _effective_bots_path(args, cfg, for_write=False)
    if eff_bots_path.is_file():
        try:
            reg = load_bot_registry(eff_bots_path)
            for prof in reg.values():
                info = strip_bot_soul_file(prof, home=home)
                if info.get("stripped"):
                    stripped_souls.append(info)
        except Exception as exc:
            err.write(f"warning: skipped SOUL.md marker cleanup ({exc})\n")

    # 3. Optional --purge-data cleanup
    removed_secrets: list[str] = []
    purged_dirs: list[str] = []
    if purge_data:
        try:
            store = secret_store or create_secret_store(cfg, environ={})
            removed_secrets = store.delete_all_secrets()
        except Exception as exc:
            err.write(f"warning: secret cleanup issue: {redact_text(str(exc))}\n")

        for d in (cfg.config_dir, cfg.state_dir):
            if d.exists() and len(d.resolve(strict=False).parts) >= 3:
                shutil.rmtree(d, ignore_errors=True)
                purged_dirs.append(str(d))

    follow_up_commands = [
        "orca plugin uninstall PiaoyangGuohai1.wxclaw",
        "uv tool uninstall wxclaw",
    ]
    summary = {
        "ok": True,
        "service_removed": service_removed,
        "stripped_soul_files": stripped_souls,
        "purge_data": purge_data,
        "removed_secrets": removed_secrets,
        "purged_dirs": purged_dirs,
        "follow_up_commands": follow_up_commands,
    }

    if getattr(args, "json", False):
        out.write(json.dumps(summary, ensure_ascii=False, indent=2) + "\n")
    else:
        out.write("wxclaw local daemon & managed SOUL.md blocks cleaned.\n")
        if stripped_souls:
            out.write(f"  Stripped managed protocol markers from {len(stripped_souls)} SOUL.md file(s).\n")
        if purge_data:
            out.write(f"  Purged directories: {purged_dirs}\n")
        else:
            out.write(f"  Preserved config ({cfg.config_dir}) and state ({cfg.state_dir}); pass --purge-data to remove.\n")
        out.write("\nTo remove the Orca plugin and CLI binary, run:\n")
        for cmd in follow_up_commands:
            out.write(f"  {cmd}\n")
    return 0


def cmd_service(
    args: argparse.Namespace,
    *,
    out: Any = sys.stdout,
    err: Any = sys.stderr,
) -> int:
    try:
        cfg = _load_cli_config(args)
    except ConfigError as exc:
        err.write(f"service error: {exc}\n")
        return 1

    s_store = _resolve_state_store(args, cfg)
    action = args.service_action
    label = (getattr(args, "label", None) or "").strip() or cfg.launchd_label
    wait_timeout = float(getattr(args, "wait_timeout", DEFAULT_SOCKET_WAIT_TIMEOUT_SEC))
    no_wait = bool(getattr(args, "no_wait_socket", False))
    extra_env: dict[str, str] = {}
    if getattr(args, "config", None) or os.environ.get("WXCLAW_CONFIG", "").strip():
        extra_env["WXCLAW_CONFIG"] = str(cfg.config_path)

    try:
        if action == "status":
            info = get_service_status(
                label=label,
                log_path=cfg.log_path,
                outbox_socket_path=s_store.outbox_socket_path,
            )
        elif action == "install":
            should_start = not args.no_start
            info = install_service(
                label=label,
                log_path=cfg.log_path,
                extra_env=extra_env or None,
                start=should_start,
                outbox_socket_path=s_store.outbox_socket_path if (should_start and not no_wait) else None,
                wait_for_socket=(should_start and not no_wait),
                socket_wait_timeout=wait_timeout,
            )
        elif action == "start":
            info = start_service(
                label=label,
                log_path=cfg.log_path,
                outbox_socket_path=s_store.outbox_socket_path,
                wait_for_socket=not no_wait,
                socket_wait_timeout=wait_timeout,
            )
        elif action == "uninstall":
            info = uninstall_service(label=label, log_path=cfg.log_path)
        elif action == "restart":
            info = restart_service(
                label=label,
                log_path=cfg.log_path,
                outbox_socket_path=s_store.outbox_socket_path,
                wait_for_socket=not no_wait,
                socket_wait_timeout=wait_timeout,
            )
        else:
            err.write(f"Unknown service action: {action}\n")
            return 2
    except Exception as exc:
        err.write(f"service {action} failed: {redact_text(str(exc))}\n")
        return 1

    out.write(json.dumps(info, ensure_ascii=False, indent=2) + "\n")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="wxclaw",
        description="Thin WeChat ClawBot (official iLink API) <-> Orca multi-bot bridge CLI.",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="Path to config.toml (default: $WXCLAW_CONFIG or ~/.config/wxclaw/config.toml).",
    )
    parser.add_argument(
        "--state-path",
        default=None,
        help="Path to chmod-600 SQLite WAL state DB (default: <state_dir>/state.db).",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser(
        "init",
        help="Initialize ~/.config/wxclaw/{config.toml,bots.json} (single-bot or multi-bot mode).",
    )
    p_init.add_argument("--force", action="store_true", help="Overwrite existing config.toml and bots.json.")
    p_init.add_argument("--interactive", action="store_true", help="Interactively pick an existing Orca bot.")
    p_init.add_argument(
        "--mode",
        choices=["single", "multi"],
        default=None,
        help="Onboarding topology: 'single' (1 existing bot) or 'multi' (1 front router + N specialists).",
    )
    p_init.add_argument(
        "--backend",
        choices=["webhook", "command", "inbox"],
        default=None,
        help="Inbound adapter backend: 'webhook' (default: Orca/HTTP), 'command' (local CLI), or 'inbox' (pull queue).",
    )
    p_init.add_argument(
        "--preset",
        choices=["claude", "codex", "gemini", "agy", "opencode"],
        default="",
        help="Built-in local CLI preset when --backend=command.",
    )
    p_init.add_argument(
        "--command-cwd",
        default="",
        help="Optional working directory for --backend=command.",
    )
    p_init.add_argument("--front-orca-name", default="", help="Existing Orca bot name/target for front entry.")
    p_init.add_argument("--front-slug", default="front", help="Slug for front bot (default: front).")
    p_init.add_argument("--front-display", default="", help="Display name for front bot.")
    p_init.add_argument("--front-soul-path", default="", help="Optional explicit SOUL.md path for front bot.")
    p_init.add_argument(
        "--sync-soul",
        action="store_true",
        help="Idempotently inject managed <!-- wxclaw:protocol:* --> block into SOUL.md.",
    )
    p_init.add_argument("--config-path", default=None, help="Explicit output path for config.toml.")
    p_init.add_argument("--bots-path", default=None, help="Explicit output path for bots.json.")
    p_init.add_argument("--state-dir", default=None, help="Explicit runtime state directory.")

    p_bot = sub.add_parser(
        "bot",
        help="Manage registered Orca bots (list, add, remove, set-front, sync).",
    )
    p_bot.add_argument("--bots-path", default=None, help="Override bots.json path.")
    bot_sub = p_bot.add_subparsers(dest="bot_action", required=True)

    p_bot_list = bot_sub.add_parser("list", help="Compare bots.json against live 'orca bot list'.")
    p_bot_list.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_bot_add = bot_sub.add_parser("add", help="Register or update a bot profile in bots.json.")
    p_bot_add.add_argument("slug", help="Short bot slug for --from-bot (e.g. front, assistant, coder).")
    p_bot_add.add_argument(
        "--orca-name",
        default="",
        help="Orca bot name or target (e.g. my-bot or bot:my-bot); omit for standalone CLI profiles.",
    )
    p_bot_add.add_argument("--display", default="", help="WeChat header display name (defaults to Orca name).")
    p_bot_add.add_argument("--alias", action="append", default=[], help="Additional alias (repeatable).")
    p_bot_add.add_argument(
        "--role",
        choices=["specialist", "front"],
        default="specialist",
        help="Bot role: 'specialist' (auto-header) or 'front' (router/direct entry).",
    )
    p_bot_add.add_argument("--route", default="", help="Routing responsibility description for front router table.")
    p_bot_add.add_argument("--soul-path", default="", help="Optional explicit SOUL.md file path.")
    p_bot_add.add_argument("--sync-soul", action="store_true", help="Update managed SOUL.md protocol block(s).")
    p_bot_add.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_bot_rm = bot_sub.add_parser("remove", help="Remove a specialist bot from bots.json and clean its SOUL.md markers.")
    p_bot_rm.add_argument("slug", help="Bot slug to remove (active front bot cannot be removed directly).")
    p_bot_rm.add_argument("--sync-soul", action="store_true", help="Refresh front bot routing table in SOUL.md.")
    p_bot_rm.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_bot_front = bot_sub.add_parser("set-front", help="Switch active front bot (demotes old front to specialist).")
    p_bot_front.add_argument("slug", help="Registered bot slug to promote to front.")
    p_bot_front.add_argument("--sync-soul", action="store_true", help="Re-sync managed SOUL.md blocks.")
    p_bot_front.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_bot_sync = bot_sub.add_parser("sync", help="Idempotently update managed SOUL.md blocks for all registered bots.")
    p_bot_sync.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_login = sub.add_parser(
        "login",
        help="Scan QR code in WeChat and store iLink credentials in the configured secret backend.",
    )
    p_login.add_argument("--bot-type", default=DEFAULT_BOT_TYPE, help="iLink bot_type (default: 3).")
    p_login.add_argument("--timeout", type=int, default=480, help="Max login wait in seconds (default: 480).")
    p_login.add_argument(
        "--qr-png",
        default=str(DEFAULT_QR_PNG_PATH),
        help=f"Temporary PNG path for QR code (default: {DEFAULT_QR_PNG_PATH}).",
    )
    p_login.add_argument("--no-png", action="store_true", help="Skip temporary QR PNG output.")

    p_wh = sub.add_parser(
        "set-webhook",
        help="Save Orca webhook URL into the configured secret backend without echoing it.",
    )
    p_wh.add_argument(
        "--from-clipboard",
        action="store_true",
        help="Read Orca webhook URL from macOS clipboard (pbpaste).",
    )
    p_wh.add_argument(
        "--target",
        choices=["default", "work", "auth-token", "hmac-secret"],
        default="default",
        help="Secret slot: 'default' (webhook URL), 'auth-token', 'hmac-secret', or deprecated 'work'.",
    )

    p_daemon = sub.add_parser(
        "daemon",
        help="Long-poll WeChat iLink getupdates and dispatch to Orca webhook.",
    )
    p_daemon.add_argument("--once", action="store_true", help="Run a single poll cycle and exit.")
    p_daemon.add_argument(
        "--poll-timeout",
        type=float,
        default=35.0,
        help="Long-poll HTTP timeout in seconds (default: 35).",
    )
    p_daemon.add_argument(
        "--coalesce-sec",
        type=float,
        default=None,
        help=f"Quiet window in seconds to merge burst messages (default: {DEFAULT_COALESCE_WINDOW_SEC} in daemon, 0.0 in --once).",
    )

    p_reply = sub.add_parser("reply", help="Reply to a specific inbound WeChat message ID.")
    p_reply.add_argument("msg_id", help="Inbound message ID recorded in local state.")
    rg = p_reply.add_mutually_exclusive_group()
    rg.add_argument("--text", help="Reply text body.")
    rg.add_argument("--text-file", help="Read reply text body from validated UTF-8 file.")
    rg.add_argument("--text-stdin", action="store_true", help="Read reply text body as UTF-8 from stdin.")
    p_reply.add_argument("--file", action="append", help="Encrypt and attach a local file/image/video.")
    p_reply.add_argument(
        "--direct",
        action="store_true",
        help="Bypass local daemon outbox.sock and read credentials directly from secret backend.",
    )
    p_reply.add_argument(
        "--from-bot",
        required=True,
        help="Required sender bot slug or alias (from bots.json).",
    )
    p_reply.add_argument(
        "--chat-id",
        default="",
        help="Originating Orca chat ID (auto-filled from ORCA_AGENT_SESSION_ID if omitted).",
    )
    p_reply.add_argument(
        "--task-title",
        default="",
        help="Short task/topic label (required for specialist bots unless --no-header).",
    )
    p_reply.add_argument(
        "--no-header",
        action="store_true",
        help="Skip prepending 【Bot｜Task】 header on outbound text.",
    )

    p_send = sub.add_parser("send", help="Send a proactive message to the bound owner WeChat account.")
    sg = p_send.add_mutually_exclusive_group()
    sg.add_argument("--text", help="Message text body.")
    sg.add_argument("--text-file", help="Read message text body from validated UTF-8 file.")
    sg.add_argument("--text-stdin", action="store_true", help="Read message text body as UTF-8 from stdin.")
    p_send.add_argument("--file", action="append", help="Encrypt and attach a local file/image/video.")
    p_send.add_argument("--to", help="Explicit WeChat ilink_user_id (must match bound owner_user_id).")
    p_send.add_argument(
        "--direct",
        action="store_true",
        help="Bypass local daemon outbox.sock and read credentials directly from secret backend.",
    )
    p_send.add_argument(
        "--from-bot",
        required=True,
        help="Required sender bot slug or alias (from bots.json).",
    )
    p_send.add_argument(
        "--chat-id",
        default="",
        help="Originating Orca chat ID (auto-filled from ORCA_AGENT_SESSION_ID if omitted).",
    )
    p_send.add_argument(
        "--task-title",
        default="",
        help="Short task/topic label (required for specialist bots unless --no-header).",
    )
    p_send.add_argument(
        "--no-header",
        action="store_true",
        help="Skip prepending 【Bot｜Task】 header on outbound text.",
    )

    p_status = sub.add_parser("status", help="Show non-secret readiness and runtime summary.")
    p_status.add_argument("--json", action="store_true", help="Emit JSON summary (default output is JSON).")

    p_inbox = sub.add_parser("inbox", help="Show recent inbound messages and decrypted attachment paths.")
    p_inbox.add_argument("--limit", type=int, default=20, help="Max messages to list (default: 20).")
    p_inbox.add_argument(
        "--status",
        default="",
        help="Optional message status filter (e.g. 'queued', 'delivered', 'dead_letter').",
    )
    p_inbox.add_argument("--json", action="store_true", help="Emit JSON array.")

    p_hist = sub.add_parser(
        "history",
        help="Query chronological inbound + outbound WeChat messages from SQLite store.",
    )
    p_hist.add_argument(
        "--chat",
        "--chat-id",
        dest="chat",
        default="",
        help="Optional Orca chat/session ID filter (shows recent messages across chats if omitted).",
    )
    p_hist.add_argument(
        "--limit",
        type=int,
        default=20,
        help="Max chronological messages to display (default: 20).",
    )
    p_hist.add_argument("--json", action="store_true", help="Emit JSON array.")

    p_sess = sub.add_parser(
        "session",
        help="Inspect or reset multi-turn CLI sessions stored in SQLite WAL agent_sessions.",
    )
    sess_sub = p_sess.add_subparsers(dest="session_action", required=True)
    p_sess_list = sess_sub.add_parser("list", help="List multi-turn CLI sessions.")
    p_sess_list.add_argument("--limit", type=int, default=100, help="Max sessions to list (default: 100).")
    p_sess_list.add_argument("--json", action="store_true", help="Emit JSON array.")
    p_sess_reset = sess_sub.add_parser("reset", help="Reset a specific thread_key session (default: 'default') or --all.")
    p_sess_reset.add_argument("thread_key", nargs="?", default="default", help="Thread key to reset (default: default).")
    p_sess_reset.add_argument("--all", action="store_true", help="Reset all stored CLI sessions.")
    p_sess_reset.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_dlq = sub.add_parser("dlq", help="Inspect or replay failed Orca webhook dead-letter files.")
    dlq_sub = p_dlq.add_subparsers(dest="dlq_action", required=True)
    p_dlq_list = dlq_sub.add_parser("list", help="List dead-letter files in dead_letter/.")
    p_dlq_list.add_argument("--json", action="store_true", help="Emit JSON array.")
    p_dlq_replay = dlq_sub.add_parser("replay", help="Replay dead_letter/<msg_id>.json to default webhook.")
    p_dlq_replay.add_argument("msg_id", help="Inbound message ID (or <msg_id>.json) to replay.")

    p_svc = sub.add_parser("service", help="Manage macOS LaunchAgent io.wxclaw.daemon.plist.")
    p_svc.add_argument("service_action", choices=["install", "start", "uninstall", "status", "restart"])
    p_svc.add_argument(
        "--label",
        default=None,
        help="Override LaunchAgent label (default: config launchd_label or io.wxclaw.daemon).",
    )
    p_svc.add_argument(
        "--no-start",
        action="store_true",
        help="With 'install': write plist without bootstrapping via launchctl.",
    )
    p_svc.add_argument(
        "--wait-timeout",
        type=float,
        default=DEFAULT_SOCKET_WAIT_TIMEOUT_SEC,
        help=f"Seconds to poll for connectable outbox.sock after start/restart (default: {DEFAULT_SOCKET_WAIT_TIMEOUT_SEC}).",
    )
    p_svc.add_argument(
        "--no-wait-socket",
        action="store_true",
        help="Return immediately after launchctl without waiting for outbox.sock.",
    )

    p_approve = sub.add_parser(
        "approve",
        help="Propose structured WYSIWYS approval cards, inspect status, or cancel pending approvals.",
    )
    app_sub = p_approve.add_subparsers(dest="approve_action", required=True)
    p_propose = app_sub.add_parser(
        "propose",
        help="Propose a sensitive action (sends single card to owner WeChat; awaits strict quote confirm).",
    )
    p_propose.add_argument(
        "--from-bot",
        required=True,
        help="Required sender bot slug or alias (from bots.json).",
    )
    p_propose.add_argument(
        "--kind",
        required=True,
        choices=["argv", "file_ops", "gmail_send"],
        help="Structured approval kind.",
    )
    p_propose.add_argument("--reply-to", default="", help="Optional inbound WeChat msg_id.")
    p_propose.add_argument("--chat-id", default="", help="Originating Orca chat ID.")
    p_propose.add_argument("--task-title", default="", help="Short topic label (<=16 chars).")
    p_propose.add_argument(
        "--ttl",
        type=float,
        default=DEFAULT_PENDING_TTL_SEC,
        help=f"Pending approval TTL in seconds (default: {int(DEFAULT_PENDING_TTL_SEC)}).",
    )
    p_propose.add_argument("--cwd", default="", help="Working directory for --kind argv.")
    p_propose.add_argument(
        "--idempotent",
        action="store_true",
        help="Allow up to 3 attempts within the 10-minute execution window (--kind argv).",
    )
    p_propose.add_argument("--summary", default="", help="Optional short summary (<=80 chars).")
    p_propose.add_argument(
        "--file-op",
        choices=["trash", "delete", "overwrite"],
        default="trash",
        help="File operation mode for --kind file_ops (default: trash).",
    )
    p_propose.add_argument("--staging-file", default="", help="Staging file for --file-op overwrite.")
    p_propose.add_argument(
        "--large-file-threshold-mb",
        type=float,
        default=DEFAULT_LARGE_FILE_THRESHOLD_MB,
        help=f"Large-file warning threshold in MB (default: {int(DEFAULT_LARGE_FILE_THRESHOLD_MB)}).",
    )
    p_propose.add_argument("--draft-id", default="", help="Gmail draft ref (gmail:draft:...).")
    p_propose.add_argument("--to", action="extend", nargs="+", default=[], help="Recipient email(s).")
    p_propose.add_argument("--cc", action="extend", nargs="+", default=[], help="CC email(s).")
    p_propose.add_argument("--subject", default="", help="Email subject.")
    bg = p_propose.add_mutually_exclusive_group()
    bg.add_argument("--body-file", default="", help="Path to draft body file to compute SHA-256.")
    bg.add_argument("--body-sha256", default="", help="64-hex SHA-256 of draft body.")
    p_propose.add_argument("--body-preview", default="", help="Optional <=120-char body preview.")
    p_propose.add_argument(
        "--attachment",
        action="extend",
        nargs="+",
        default=[],
        help="Attachment filename(s) included in draft.",
    )
    p_propose.add_argument("--account", default="", help="Optional Google account email.")
    p_propose.add_argument("--message-id", default="", help="Optional Gmail message ref (gmail:msg:...).")
    p_propose.add_argument(
        "targets",
        nargs="*",
        help="Argv tokens (after '--') for --kind argv, or target paths for --kind file_ops.",
    )

    p_app_status = app_sub.add_parser("status", help="Query read-only in-memory approval status.")
    p_app_status.add_argument("approval_id", nargs="?", default="", help="Optional APR-XXXX ID.")
    p_app_status.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_app_cancel = app_sub.add_parser("cancel", help="Cancel a pending/approved APR-XXXX or all approvals.")
    p_app_cancel.add_argument("approval_id", nargs="?", default="", help="APR-XXXX ID to cancel.")
    p_app_cancel.add_argument("--all", action="store_true", help="Cancel all pending/approved entries.")
    p_app_cancel.add_argument("--json", action="store_true", help="Emit JSON output.")

    p_exec = sub.add_parser(
        "exec",
        help="Consume and execute a WeChat-approved APR-XXXX action (accepts ONLY approval_id).",
    )
    p_exec.add_argument("approval_id", help="Approved APR-XXXX identifier.")

    p_trash = sub.add_parser(
        "trash",
        help="List, restore, or prune 7-day non-Git recycle bin entries.",
    )
    tr_sub = p_trash.add_subparsers(dest="trash_action", required=True)
    p_tr_list = tr_sub.add_parser("list", help="List recycle bin entries.")
    p_tr_list.add_argument("--json", action="store_true", help="Emit JSON array.")
    p_tr_restore = tr_sub.add_parser("restore", help="Restore trashed files for an APR-XXXX entry.")
    p_tr_restore.add_argument("approval_id", help="APR-XXXX identifier to restore.")
    p_tr_prune = tr_sub.add_parser(
        "prune",
        help="Prune expired recycle bin entries (skips >=500MB entries by default).",
    )
    p_tr_prune.add_argument(
        "--days",
        type=float,
        default=DEFAULT_TRASH_RETENTION_DAYS,
        help=f"Retention window in days (default: {DEFAULT_TRASH_RETENTION_DAYS}).",
    )
    p_tr_prune.add_argument(
        "--include-large",
        action="store_true",
        help="Also delete expired entries >=500MB (requires owner confirmation).",
    )

    sub.add_parser(
        "guard-hook",
        help="Standalone PreToolUse hard-gate hook (reads JSON from stdin, <40ms desktop fast-path).",
    )

    p_doc = sub.add_parser(
        "doctor",
        help="Run end-to-end health diagnostics (Python/uv, Orca CLI, config, SQLite WAL, secrets, daemon, bots).",
    )
    p_doc.add_argument("--json", action="store_true", help="Emit machine-readable JSON diagnostics.")

    p_upd = sub.add_parser(
        "update",
        help="Check for updates or self-update wxclaw (preserves ~/.config/wxclaw and ~/.local/share/wxclaw).",
    )
    p_upd.add_argument(
        "--check",
        action="store_true",
        help="Query GitHub for the latest release/commit without modifying anything.",
    )
    p_upd.add_argument(
        "--ref",
        default=None,
        metavar="<tag|branch>",
        help="Target Git tag or branch (e.g. v0.2.0 or main).",
    )
    p_upd.add_argument(
        "--no-post",
        action="store_true",
        help="Skip post-update LaunchAgent restart, doctor summary check, and Orca plugin hint.",
    )
    p_upd.add_argument("--json", action="store_true", help="Emit structured JSON output.")

    p_uninst = sub.add_parser(
        "uninstall",
        help="Cleanly stop LaunchAgent/systemd, strip managed SOUL.md blocks, and optionally purge data.",
    )
    p_uninst.add_argument(
        "--purge-data",
        action="store_true",
        help="Also remove stored secrets, ~/.config/wxclaw, and ~/.local/share/wxclaw.",
    )
    p_uninst.add_argument("--yes", action="store_true", help="Skip interactive confirmation prompt.")
    p_uninst.add_argument("--json", action="store_true", help="Emit JSON summary.")

    return parser


def main(argv: list[str] | None = None) -> int:
    eff = sys.argv[1:] if argv is None else list(argv)
    if eff == ["guard-hook"]:
        return main_guard_hook()

    parser = build_parser()
    args = parser.parse_args(eff)

    if args.cmd == "init":
        return cmd_init(args)
    if args.cmd == "bot":
        return cmd_bot(args)
    if args.cmd == "login":
        return cmd_login(args)
    if args.cmd == "set-webhook":
        return cmd_set_webhook(args)
    if args.cmd == "daemon":
        return cmd_daemon(args)
    if args.cmd == "reply":
        return _run_outbound_command(args, is_reply=True)
    if args.cmd == "send":
        return _run_outbound_command(args, is_reply=False)
    if args.cmd == "status":
        return cmd_status(args)
    if args.cmd == "inbox":
        return cmd_inbox(args)
    if args.cmd == "history":
        return cmd_history(args)
    if args.cmd == "session":
        return cmd_session(args)
    if args.cmd == "dlq":
        return cmd_dlq(args)
    if args.cmd == "service":
        return cmd_service(args)
    if args.cmd == "approve":
        return cmd_approve(args)
    if args.cmd == "exec":
        return cmd_exec(args)
    if args.cmd == "trash":
        return cmd_trash(args)
    if args.cmd == "guard-hook":
        return main_guard_hook()
    if args.cmd == "doctor":
        return cmd_doctor(args)
    if args.cmd == "update":
        return cmd_update(args)
    if args.cmd == "uninstall":
        return cmd_uninstall(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
