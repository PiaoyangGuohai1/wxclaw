"""macOS LaunchAgent (`io.wxclaw.daemon.plist`) generation, lifecycle commands, and outbox socket readiness polling."""

from __future__ import annotations

import os
import plistlib
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from wxclaw.config import DEFAULT_LAUNCHD_LABEL
from wxclaw.outbox import OutboxError, _open_connected_socket
from wxclaw.state import DEFAULT_LOG_PATH, DEFAULT_OUTBOX_SOCKET_PATH

LAUNCHD_LABEL = DEFAULT_LAUNCHD_LABEL
DEFAULT_WXCLAW_BIN = Path.home() / ".local" / "bin" / "wxclaw"
DEFAULT_SOCKET_WAIT_TIMEOUT_SEC = 30.0
DEFAULT_SOCKET_POLL_INTERVAL_SEC = 0.1

BOOTOUT_WAIT_POLLS = 15
BOOTOUT_POLL_INTERVAL_SEC = 0.2
BOOTSTRAP_RETRY_DELAYS_SEC = (0.5, 1.0, 1.5)
_TRANSIENT_BOOTSTRAP_MARKERS = (
    "input/output error",
    "bootstrap failed: 5",
    "in progress",
    "bootstrap failed: 36",
    "bootstrap failed: 37",
)

SubprocessRunner = Callable[..., subprocess.CompletedProcess[str]]
SleepFn = Callable[[float], None]
SocketProbeFn = Callable[[Path], bool]


def plist_path_for_label(label: str = LAUNCHD_LABEL, *, home: Path | None = None) -> Path:
    base = (home if home is not None else Path.home()).expanduser()
    return base / "Library" / "LaunchAgents" / f"{label}.plist"


DEFAULT_PLIST_PATH = plist_path_for_label(LAUNCHD_LABEL)


def _default_socket_probe(socket_path: Path) -> bool:
    try:
        sock = _open_connected_socket(socket_path, connect_timeout=0.3)
        sock.close()
        return True
    except (OutboxError, OSError):
        return False


def wait_for_outbox_socket(
    socket_path: Path = DEFAULT_OUTBOX_SOCKET_PATH,
    *,
    timeout_sec: float = DEFAULT_SOCKET_WAIT_TIMEOUT_SEC,
    interval_sec: float = DEFAULT_SOCKET_POLL_INTERVAL_SEC,
    probe_fn: SocketProbeFn | None = None,
    sleep_fn: SleepFn = time.sleep,
    mono_fn: Callable[[], float] | None = None,
) -> bool:
    """Poll until `outbox.sock` accepts connections, eliminating post-start/restart race conditions."""
    eff_timeout = max(0.0, float(timeout_sec))
    eff_interval = max(0.01, float(interval_sec))
    probe = probe_fn or _default_socket_probe

    if probe(socket_path):
        return True
    if eff_timeout <= 0.0:
        return False

    if mono_fn is not None:
        deadline = mono_fn() + eff_timeout
        while mono_fn() < deadline:
            sleep_fn(eff_interval)
            if probe(socket_path):
                return True
        return False

    # Support deterministic virtual-sleep unit tests (`sleep_fn=sleeps.append`) without spinning forever
    elapsed = 0.0
    t_start = time.monotonic()
    while elapsed < eff_timeout and (time.monotonic() - t_start) < (eff_timeout + 1.0):
        step = min(eff_interval, max(0.01, eff_timeout - elapsed))
        sleep_fn(step)
        elapsed += step
        if probe(socket_path):
            return True
    return False


def build_plist_dict(
    *,
    wxclaw_bin: Path = DEFAULT_WXCLAW_BIN,
    log_path: Path = DEFAULT_LOG_PATH,
    label: str = LAUNCHD_LABEL,
    extra_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    local_bin = str(wxclaw_bin.parent)
    env_path = f"{local_bin}:/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin"
    env_vars: dict[str, str] = {"PATH": env_path}
    if extra_env:
        for k, v in extra_env.items():
            if k and v:
                env_vars[k] = v
    return {
        "Label": label,
        "ProgramArguments": [str(wxclaw_bin), "daemon"],
        "RunAtLoad": True,
        "KeepAlive": True,
        "ThrottleInterval": 10,
        "EnvironmentVariables": env_vars,
        "StandardOutPath": str(log_path),
        "StandardErrorPath": str(log_path),
    }


def render_plist_bytes(
    *,
    wxclaw_bin: Path = DEFAULT_WXCLAW_BIN,
    log_path: Path = DEFAULT_LOG_PATH,
    label: str = LAUNCHD_LABEL,
    extra_env: dict[str, str] | None = None,
) -> bytes:
    return plistlib.dumps(
        build_plist_dict(
            wxclaw_bin=wxclaw_bin,
            log_path=log_path,
            label=label,
            extra_env=extra_env,
        ),
        sort_keys=False,
    )


def _gui_domain(uid: int | None = None) -> str:
    effective_uid = os.getuid() if uid is None else uid
    return f"gui/{effective_uid}"


def is_service_loaded(
    *,
    label: str = LAUNCHD_LABEL,
    uid: int | None = None,
    runner: SubprocessRunner = subprocess.run,
) -> bool:
    domain_target = f"{_gui_domain(uid)}/{label}"
    try:
        proc = runner(
            ["launchctl", "print", domain_target],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return False
    return proc.returncode == 0


def _wait_until_unloaded(
    *,
    label: str,
    uid: int | None,
    runner: SubprocessRunner,
    sleep_fn: SleepFn,
    max_polls: int = BOOTOUT_WAIT_POLLS,
    interval_sec: float = BOOTOUT_POLL_INTERVAL_SEC,
) -> None:
    """Poll `launchctl print` after asynchronous `bootout` until teardown finishes."""
    for _ in range(max_polls):
        if not is_service_loaded(label=label, uid=uid, runner=runner):
            return
        sleep_fn(interval_sec)


def _is_transient_bootstrap_error(err_text: str) -> bool:
    lowered = err_text.lower()
    return any(marker in lowered for marker in _TRANSIENT_BOOTSTRAP_MARKERS)


def _bootstrap_with_retry(
    *,
    domain: str,
    plist_path: Path,
    runner: SubprocessRunner,
    sleep_fn: SleepFn,
    retry_delays: tuple[float, ...] = BOOTSTRAP_RETRY_DELAYS_SEC,
) -> None:
    """Run `launchctl bootstrap` with short backoff on macOS teardown race (`EIO / 5`)."""
    max_attempts = 1 + len(retry_delays)
    last_err = ""
    last_code = 1

    for attempt in range(max_attempts):
        proc = runner(
            ["launchctl", "bootstrap", domain, str(plist_path)],
            check=False,
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode == 0:
            return
        last_code = proc.returncode
        last_err = (proc.stderr or proc.stdout or "").strip()
        if attempt < len(retry_delays) and _is_transient_bootstrap_error(last_err):
            sleep_fn(retry_delays[attempt])
            continue
        break

    raise RuntimeError(f"launchctl bootstrap failed: {last_err or f'exit {last_code}'}")


def get_service_status(
    *,
    plist_path: Path | None = None,
    log_path: Path = DEFAULT_LOG_PATH,
    label: str = LAUNCHD_LABEL,
    uid: int | None = None,
    runner: SubprocessRunner = subprocess.run,
    outbox_socket_path: Path | None = None,
    socket_probe_fn: SocketProbeFn | None = None,
    socket_ready_known: bool | None = None,
) -> dict[str, Any]:
    eff_plist = plist_path if plist_path is not None else plist_path_for_label(label)
    status: dict[str, Any] = {
        "label": label,
        "plist_path": str(eff_plist),
        "plist_installed": eff_plist.is_file(),
        "launchd_loaded": is_service_loaded(label=label, uid=uid, runner=runner),
        "log_path": str(log_path),
    }
    if outbox_socket_path is not None:
        probe = socket_probe_fn or _default_socket_probe
        status["outbox_socket_path"] = str(outbox_socket_path)
        status["outbox_socket_ready"] = (
            socket_ready_known if socket_ready_known is not None else probe(outbox_socket_path)
        )
    return status


def install_service(
    *,
    plist_path: Path | None = None,
    wxclaw_bin: Path = DEFAULT_WXCLAW_BIN,
    log_path: Path = DEFAULT_LOG_PATH,
    label: str = LAUNCHD_LABEL,
    extra_env: dict[str, str] | None = None,
    start: bool = True,
    uid: int | None = None,
    runner: SubprocessRunner = subprocess.run,
    sleep_fn: SleepFn = time.sleep,
    outbox_socket_path: Path | None = None,
    wait_for_socket: bool = False,
    socket_wait_timeout: float = DEFAULT_SOCKET_WAIT_TIMEOUT_SEC,
    socket_poll_interval: float = DEFAULT_SOCKET_POLL_INTERVAL_SEC,
    socket_probe_fn: SocketProbeFn | None = None,
) -> dict[str, Any]:
    eff_plist = plist_path if plist_path is not None else plist_path_for_label(label)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(log_path.parent, 0o700)
    except OSError:
        pass

    eff_plist.parent.mkdir(parents=True, exist_ok=True)
    plist_bytes = render_plist_bytes(
        wxclaw_bin=wxclaw_bin,
        log_path=log_path,
        label=label,
        extra_env=extra_env,
    )
    eff_plist.write_bytes(plist_bytes)

    sock_verified = False
    if start:
        domain = _gui_domain(uid)
        runner(
            ["launchctl", "bootout", f"{domain}/{label}"],
            check=False,
            capture_output=True,
            text=True,
            timeout=10,
        )
        _wait_until_unloaded(label=label, uid=uid, runner=runner, sleep_fn=sleep_fn)
        _bootstrap_with_retry(
            domain=domain,
            plist_path=eff_plist,
            runner=runner,
            sleep_fn=sleep_fn,
        )
        if wait_for_socket or outbox_socket_path is not None:
            eff_sock = outbox_socket_path or (log_path.parent / "outbox.sock")
            if not wait_for_outbox_socket(
                eff_sock,
                timeout_sec=socket_wait_timeout,
                interval_sec=socket_poll_interval,
                probe_fn=socket_probe_fn,
                sleep_fn=sleep_fn,
            ):
                raise RuntimeError(
                    f"Daemon {label} started via launchd, but {eff_sock} did not become ready "
                    f"within {socket_wait_timeout:.1f}s (check {log_path})"
                )
            sock_verified = True

    return get_service_status(
        plist_path=eff_plist,
        log_path=log_path,
        label=label,
        uid=uid,
        runner=runner,
        outbox_socket_path=outbox_socket_path,
        socket_probe_fn=socket_probe_fn,
        socket_ready_known=True if sock_verified else None,
    )


def start_service(
    *,
    plist_path: Path | None = None,
    log_path: Path = DEFAULT_LOG_PATH,
    label: str = LAUNCHD_LABEL,
    uid: int | None = None,
    runner: SubprocessRunner = subprocess.run,
    sleep_fn: SleepFn = time.sleep,
    outbox_socket_path: Path | None = None,
    wait_for_socket: bool | None = None,
    socket_wait_timeout: float = DEFAULT_SOCKET_WAIT_TIMEOUT_SEC,
    socket_poll_interval: float = DEFAULT_SOCKET_POLL_INTERVAL_SEC,
    socket_probe_fn: SocketProbeFn | None = None,
) -> dict[str, Any]:
    """Start an installed LaunchAgent and wait until `outbox.sock` is connectable."""
    eff_plist = plist_path if plist_path is not None else plist_path_for_label(label)
    if not eff_plist.is_file():
        raise RuntimeError(f"Plist not found at {eff_plist}; run 'wxclaw service install' first")
    domain = _gui_domain(uid)
    if not is_service_loaded(label=label, uid=uid, runner=runner):
        _bootstrap_with_retry(
            domain=domain,
            plist_path=eff_plist,
            runner=runner,
            sleep_fn=sleep_fn,
        )

    eff_sock = outbox_socket_path or (log_path.parent / "outbox.sock")
    should_wait = (
        wait_for_socket
        if wait_for_socket is not None
        else (outbox_socket_path is not None or socket_probe_fn is not None or runner is subprocess.run)
    )
    if should_wait:
        if not wait_for_outbox_socket(
            eff_sock,
            timeout_sec=socket_wait_timeout,
            interval_sec=socket_poll_interval,
            probe_fn=socket_probe_fn,
            sleep_fn=sleep_fn,
        ):
            raise RuntimeError(
                f"Service {label} started, but {eff_sock} did not become connectable within {socket_wait_timeout:.1f}s "
                f"(check {log_path})"
            )

    return get_service_status(
        plist_path=eff_plist,
        log_path=log_path,
        label=label,
        uid=uid,
        runner=runner,
        outbox_socket_path=eff_sock if should_wait else outbox_socket_path,
        socket_probe_fn=socket_probe_fn,
        socket_ready_known=True if should_wait else None,
    )


def uninstall_service(
    *,
    plist_path: Path | None = None,
    log_path: Path = DEFAULT_LOG_PATH,
    label: str = LAUNCHD_LABEL,
    uid: int | None = None,
    runner: SubprocessRunner = subprocess.run,
    sleep_fn: SleepFn = time.sleep,
) -> dict[str, Any]:
    eff_plist = plist_path if plist_path is not None else plist_path_for_label(label)
    domain = _gui_domain(uid)
    runner(
        ["launchctl", "bootout", f"{domain}/{label}"],
        check=False,
        capture_output=True,
        text=True,
        timeout=10,
    )
    _wait_until_unloaded(label=label, uid=uid, runner=runner, sleep_fn=sleep_fn)
    eff_plist.unlink(missing_ok=True)
    return get_service_status(
        plist_path=eff_plist,
        log_path=log_path,
        label=label,
        uid=uid,
        runner=runner,
    )


def restart_service(
    *,
    plist_path: Path | None = None,
    log_path: Path = DEFAULT_LOG_PATH,
    label: str = LAUNCHD_LABEL,
    uid: int | None = None,
    runner: SubprocessRunner = subprocess.run,
    sleep_fn: SleepFn = time.sleep,
    outbox_socket_path: Path | None = None,
    wait_for_socket: bool | None = None,
    socket_wait_timeout: float = DEFAULT_SOCKET_WAIT_TIMEOUT_SEC,
    socket_poll_interval: float = DEFAULT_SOCKET_POLL_INTERVAL_SEC,
    socket_probe_fn: SocketProbeFn | None = None,
) -> dict[str, Any]:
    """Restart LaunchAgent and poll until `outbox.sock` is connectable (no post-restart race)."""
    eff_plist = plist_path if plist_path is not None else plist_path_for_label(label)
    if not eff_plist.is_file():
        raise RuntimeError(f"Plist not found at {eff_plist}; run 'wxclaw service install' first")

    eff_sock = outbox_socket_path or (log_path.parent / "outbox.sock")
    should_wait = (
        wait_for_socket
        if wait_for_socket is not None
        else (outbox_socket_path is not None or socket_probe_fn is not None or runner is subprocess.run)
    )

    domain = _gui_domain(uid)
    if is_service_loaded(label=label, uid=uid, runner=runner):
        # Remove stale socket path prior to kickstart -k so wait_for_outbox_socket never matches the dying socket!
        if should_wait and socket_probe_fn is None:
            eff_sock.unlink(missing_ok=True)
        proc = runner(
            ["launchctl", "kickstart", "-k", f"{domain}/{label}"],
            check=False,
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "").strip()
            raise RuntimeError(f"Failed to restart {label}: {err or f'exit {proc.returncode}'}")
    else:
        _bootstrap_with_retry(
            domain=domain,
            plist_path=eff_plist,
            runner=runner,
            sleep_fn=sleep_fn,
        )

    if should_wait:
        if not wait_for_outbox_socket(
            eff_sock,
            timeout_sec=socket_wait_timeout,
            interval_sec=socket_poll_interval,
            probe_fn=socket_probe_fn,
            sleep_fn=sleep_fn,
        ):
            raise RuntimeError(
                f"Restarted {label}, but {eff_sock} did not become connectable within "
                f"{socket_wait_timeout:.1f}s (check {log_path})"
            )

    return get_service_status(
        plist_path=eff_plist,
        log_path=log_path,
        label=label,
        uid=uid,
        runner=runner,
        outbox_socket_path=eff_sock if should_wait else outbox_socket_path,
        socket_probe_fn=socket_probe_fn,
        socket_ready_known=True if should_wait else None,
    )
