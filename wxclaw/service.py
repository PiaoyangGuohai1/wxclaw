"""macOS LaunchAgent (`io.wxclaw.daemon.plist`) generation and lifecycle commands."""

from __future__ import annotations

import os
import plistlib
import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from wxclaw.config import DEFAULT_LAUNCHD_LABEL
from wxclaw.state import DEFAULT_LOG_PATH

LAUNCHD_LABEL = DEFAULT_LAUNCHD_LABEL
DEFAULT_WXCLAW_BIN = Path.home() / ".local" / "bin" / "wxclaw"


def plist_path_for_label(label: str = LAUNCHD_LABEL, *, home: Path | None = None) -> Path:
    base = (home if home is not None else Path.home()).expanduser()
    return base / "Library" / "LaunchAgents" / f"{label}.plist"


DEFAULT_PLIST_PATH = plist_path_for_label(LAUNCHD_LABEL)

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
) -> dict[str, Any]:
    eff_plist = plist_path if plist_path is not None else plist_path_for_label(label)
    return {
        "label": label,
        "plist_path": str(eff_plist),
        "plist_installed": eff_plist.is_file(),
        "launchd_loaded": is_service_loaded(label=label, uid=uid, runner=runner),
        "log_path": str(log_path),
    }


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

    return get_service_status(
        plist_path=eff_plist,
        log_path=log_path,
        label=label,
        uid=uid,
        runner=runner,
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
) -> dict[str, Any]:
    eff_plist = plist_path if plist_path is not None else plist_path_for_label(label)
    if not eff_plist.is_file():
        raise RuntimeError(f"Plist not found at {eff_plist}; run 'wxclaw service install' first")
    domain = _gui_domain(uid)
    if is_service_loaded(label=label, uid=uid, runner=runner):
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
    return get_service_status(
        plist_path=eff_plist,
        log_path=log_path,
        label=label,
        uid=uid,
        runner=runner,
    )
