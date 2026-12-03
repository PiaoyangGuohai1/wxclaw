"""Command-line interface for `wxclaw`."""

from __future__ import annotations

import argparse
import getpass
import json
import os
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

from wxclaw.bots import (
    apply_auto_header,
    render_starter_bots_json,
    resolve_bot,
    sanitize_task_title,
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
    get_service_status,
    install_service,
    is_service_loaded,
    plist_path_for_label,
    restart_service,
    uninstall_service,
)
from wxclaw.state import (
    DaemonAlreadyRunningError,
    StateStore,
    acquire_daemon_lock,
    sanitize_filename,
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
    out: Any = sys.stdout,
    err: Any = sys.stderr,
) -> int:
    try:
        explicit_cfg = getattr(args, "config_path", None) or getattr(args, "config", None)
        cfg = load_config(explicit_cfg)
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
    target_bots_path = target_state_dir / "bots.json"
    force = bool(getattr(args, "force", False))

    try:
        if target_cfg_path.exists() and not force:
            out.write(f"Skipped existing config: {target_cfg_path} (pass --force to overwrite)\n")
        else:
            _atomic_write_chmod_600(target_cfg_path, render_starter_config_toml())
            out.write(f"Wrote starter config: {target_cfg_path}\n")

        if target_bots_path.exists() and not force:
            out.write(f"Skipped existing bot profiles: {target_bots_path} (pass --force to overwrite)\n")
        else:
            _atomic_write_chmod_600(target_bots_path, render_starter_bots_json())
            out.write(f"Wrote starter bot profiles: {target_bots_path}\n")

        inbox_dir = target_state_dir / "inbox" if raw_state_dir else cfg.inbox_dir
        inbox_dir.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(inbox_dir, 0o700)
        except OSError:
            pass
    except OSError as exc:
        err.write(f"init error: {redact_text(str(exc))}\n")
        return 1

    out.write(
        "\nNext steps:\n"
        f"  1. (Optional) Customize bot names & paths in {target_cfg_path} and {target_bots_path}\n"
        "  2. Bind your personal WeChat ClawBot: wxclaw login\n"
        "  3. Save your Orca front-desk webhook URL: wxclaw set-webhook\n"
        "  4. Start the background daemon (macOS LaunchAgent): wxclaw service install\n"
    )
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

    # Avoid touching live launchd when unit tests inject a mock secret_store without service hooks
    check_loaded = (
        service_loaded_fn
        if service_loaded_fn is not None
        else ((lambda: is_service_loaded(label=label)) if secret_store is None else (lambda: False))
    )
    do_restart = (
        service_restart_fn
        if service_restart_fn is not None
        else (lambda: restart_service(label=label, log_path=cfg.log_path))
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
    prompt_label = "Orca Webhook URL" if target == "default" else "Orca Work Webhook URL"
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

    try:
        with acquire_daemon_lock(s_store.lock_path):
            try:
                creds, webhook_url, work_webhook_url = store.load_all_daemon_secrets()
            except SecretStoreError as exc:
                err.write(f"daemon startup error: {exc}\n")
                return 1

            if not creds.user_id.strip():
                err.write("daemon startup error: credentials missing owner user_id (fail-closed)\n")
                return 1

            secrets = tuple(s for s in (creds.bot_token, webhook_url, work_webhook_url) if s)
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
                owner_user_id=creds.user_id,
                inbox_root=eff_inbox,
                webhook_transport=webhook_transport,
                logger=logger,
                coalesce_window_sec=coalesce_sec,
                secret_reloader=store.load_all_daemon_secrets,
                secret_backend=store.backend_name,
                bots_config_path=s_store.state_path.parent / "bots.json",
                unsupported_msg_notice=cfg.unsupported_msg_notice,
                session_expired_notifier=session_expired_notifier,
                allowed_upload_roots=cfg.allowed_upload_dirs,
                denied_upload_roots=cfg.denied_upload_dirs,
                max_upload_mb=cfg.max_upload_mb,
            )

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
    bots_cfg_path = s_store.state_path.parent / "bots.json"
    eff_bots_path = bots_cfg_path if bots_cfg_path.is_file() else cfg.bots_path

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
    from_bot = bot_profile.slug
    use_direct = bool(getattr(args, "direct", False))

    if not use_direct:
        # Resolve relative --file paths on the CLI side before crossing outbox.sock.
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
        with s_store.transaction() as fresh_state:
            StateStore.record_outbound(
                fresh_state,
                in_reply_to_msg_id=args.msg_id if is_reply else "",
                client_ids=partial_exc.client_ids,
                server_message_ids=partial_exc.server_message_ids,
                from_bot=from_bot,
                chat_id=chat_id,
                task_title=clean_task_title,
                text=partial_exc.delivered_text or text,
                file_names=partial_exc.delivered_file_names,
            )
        err.write(f"send failed: {redact_text(str(partial_exc), [creds.bot_token])}\n")
        return 1
    except Exception as exc:
        err.write(f"send failed: {redact_text(str(exc), [creds.bot_token])}\n")
        return 1

    with s_store.transaction() as fresh_state:
        StateStore.record_outbound(
            fresh_state,
            in_reply_to_msg_id=args.msg_id if is_reply else "",
            client_ids=summary.get("client_ids") or [],
            server_message_ids=summary.get("server_message_ids") or [],
            from_bot=from_bot,
            chat_id=chat_id,
            task_title=clean_task_title,
            text=text,
            file_names=[p.name for p in file_paths],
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
    rows = StateStore.list_inbox(state, limit=args.limit)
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


def cmd_dlq(
    args: argparse.Namespace,
    *,
    secret_store: SecretStore | None = None,
    state_store: StateStore | None = None,
    webhook_transport: HttpTransport | None = None,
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

        try:
            store = secret_store or create_secret_store(cfg)
            webhook_url = store.load_webhook_url(target="default")
        except SecretStoreError as exc:
            err.write(f"dlq replay error: {exc}\n")
            return 1

        transport = webhook_transport or UrllibTransport(bypass_proxy=False)
        body = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        try:
            resp = transport.request(
                "POST",
                webhook_url,
                headers={"Content-Type": "application/json; charset=utf-8"},
                body=body,
                timeout=15.0,
            )
        except Exception as exc:
            err.write(f"dlq replay failed: {redact_text(str(exc), [webhook_url])}\n")
            return 1

        if not (200 <= resp.status < 300):
            err.write(f"dlq replay failed: Orca webhook returned HTTP {resp.status}\n")
            return 1

        dlq_file.unlink(missing_ok=True)
        primary_id = str(payload.get("msg_id") or safe_id)
        merged_ids = [str(x) for x in (payload.get("merged_msg_ids") or []) if str(x)]
        target_ids = list(dict.fromkeys([primary_id, *merged_ids]))
        dlq_file_str = str(dlq_file)

        with s_store.transaction() as st:
            for mid in target_ids:
                StateStore.update_delivery_status(st, mid, status="delivered")
            for mid, rec in st.messages.items():
                if isinstance(rec, dict) and rec.get("dead_letter_path") == dlq_file_str:
                    StateStore.update_delivery_status(st, mid, status="delivered")

        out.write(
            json.dumps(
                {"replayed": True, "msg_id": primary_id, "status": resp.status},
                ensure_ascii=False,
            )
            + "\n"
        )
        return 0

    err.write(f"Unknown dlq action: {action}\n")
    return 2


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

    action = args.service_action
    label = (getattr(args, "label", None) or "").strip() or cfg.launchd_label
    extra_env: dict[str, str] = {}
    if getattr(args, "config", None) or os.environ.get("WXCLAW_CONFIG", "").strip():
        extra_env["WXCLAW_CONFIG"] = str(cfg.config_path)

    try:
        if action == "status":
            info = get_service_status(label=label, log_path=cfg.log_path)
        elif action == "install":
            info = install_service(
                label=label,
                log_path=cfg.log_path,
                extra_env=extra_env or None,
                start=not args.no_start,
            )
        elif action == "uninstall":
            info = uninstall_service(label=label, log_path=cfg.log_path)
        elif action == "restart":
            info = restart_service(label=label, log_path=cfg.log_path)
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
        description="Thin WeChat ClawBot (official iLink API) <-> Orca webhook bridge CLI.",
    )
    parser.add_argument(
        "--config",
        default=None,
        help="Path to config.toml (default: $WXCLAW_CONFIG or ~/.config/wxclaw/config.toml).",
    )
    parser.add_argument(
        "--state-path",
        default=None,
        help="Path to chmod-600 runtime state JSON (default: <state_dir>/state.json).",
    )
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser(
        "init",
        help="Generate starter config.toml and bots.json without overwriting existing files.",
    )
    p_init.add_argument(
        "--force",
        action="store_true",
        help="Overwrite existing config.toml and bots.json.",
    )
    p_init.add_argument(
        "--config-path",
        default=None,
        help="Explicit output path for starter config.toml.",
    )
    p_init.add_argument(
        "--state-dir",
        default=None,
        help="Explicit state directory for starter bots.json.",
    )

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
        choices=["default", "work"],
        default="default",
        help="Webhook slot: 'default' (front-desk bot) or deprecated 'work' slot.",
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
    p_reply.add_argument("msg_id", help="Inbound message ID recorded in state.json.")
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
        help="Required sender bot slug or alias (default: front|assistant|work, or custom bots.json).",
    )
    p_reply.add_argument(
        "--chat-id",
        default="",
        help="Originating Orca chat ID (auto-filled from ORCA_AGENT_SESSION_ID if omitted).",
    )
    p_reply.add_argument(
        "--task-title",
        default="",
        help="Short task/topic label (required for auto-header bots such as assistant/work unless --no-header).",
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
        help="Required sender bot slug or alias (default: front|assistant|work, or custom bots.json).",
    )
    p_send.add_argument(
        "--chat-id",
        default="",
        help="Originating Orca chat ID (auto-filled from ORCA_AGENT_SESSION_ID if omitted).",
    )
    p_send.add_argument(
        "--task-title",
        default="",
        help="Short task/topic label (required for auto-header bots such as assistant/work unless --no-header).",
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
    p_inbox.add_argument("--json", action="store_true", help="Emit JSON array.")

    p_dlq = sub.add_parser("dlq", help="Inspect or replay failed Orca webhook dead-letter files.")
    dlq_sub = p_dlq.add_subparsers(dest="dlq_action", required=True)
    p_dlq_list = dlq_sub.add_parser("list", help="List dead-letter files in dead_letter/.")
    p_dlq_list.add_argument("--json", action="store_true", help="Emit JSON array.")
    p_dlq_replay = dlq_sub.add_parser("replay", help="Replay dead_letter/<msg_id>.json to default webhook.")
    p_dlq_replay.add_argument("msg_id", help="Inbound message ID (or <msg_id>.json) to replay.")

    p_svc = sub.add_parser("service", help="Manage macOS LaunchAgent io.wxclaw.daemon.plist.")
    p_svc.add_argument("service_action", choices=["install", "uninstall", "status", "restart"])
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

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.cmd == "init":
        return cmd_init(args)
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
    if args.cmd == "dlq":
        return cmd_dlq(args)
    if args.cmd == "service":
        return cmd_service(args)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
