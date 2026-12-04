"""One-command self-updater (`wxclaw update`) using Python 3.12 stdlib only.

Supports:
- `--check`: read-only GitHub API query (`releases/latest` -> 404 fallback `commits/main`,
  bounded 5s/10s timeouts, clean User-Agent) compared against installed version / local git HEAD.
- Auto-detected install modes:
  1. Editable git checkout (`<source_dir>/.git` exists): fail-closed if `git status --porcelain`
     is non-empty; otherwise `git pull --ff-only` (or `git fetch --tags origin` + manual checkout
     guidance when `--ref` is provided).
  2. Packaged install: `uv tool install --force git+https://github.com/PiaoyangGuohai1/wxclaw[@ref]`,
     with clean `pipx` / `pip` fallback guidance if `uv` is not installed.
- Post-update orchestration (unless `--no-post` or `--check`):
  - Never modifies `~/.config/wxclaw/` or `~/.local/share/wxclaw/`.
  - Restarts LaunchAgent via `wxclaw service restart` (waits for `outbox.sock`) if plist is installed.
  - Runs `wxclaw doctor --json` summary check and prints an `orca plugin update` hint if Orca CLI is present.
"""

from __future__ import annotations

import importlib.metadata
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from wxclaw import __version__ as _FALLBACK_PACKAGE_VERSION
from wxclaw.approvals import resolve_orca_binary
from wxclaw.config import ConfigError, load_config
from wxclaw.secrets import redact_text

REPO_SLUG = "PiaoyangGuohai1/wxclaw"
DEFAULT_REPO_URL = f"https://github.com/{REPO_SLUG}"
GITHUB_API_BASE_URL = "https://api.github.com"
DEFAULT_BRANCH = "main"

DEFAULT_GIT_CHECK_TIMEOUT_SEC = 5.0
DEFAULT_API_TIMEOUT_SEC = 10.0
DEFAULT_GIT_SYNC_TIMEOUT_SEC = 60.0
DEFAULT_UV_INSTALL_TIMEOUT_SEC = 180.0
DEFAULT_POST_STEP_TIMEOUT_SEC = 30.0
MAX_API_RESPONSE_BYTES = 1_048_576

ORCA_PLUGIN_ID = "PiaoyangGuohai1.wxclaw"
ORCA_PLUGIN_UPDATE_CMD = f"orca plugin update {ORCA_PLUGIN_ID}"

_SAFE_GIT_REF_RE = re.compile(r"^[A-Za-z0-9._/-]{1,128}$")
_HEX_SHA_RE = re.compile(r"^[0-9a-fA-F]{7,40}$")
_SEMVER_RE = re.compile(
    r"^v?(?P<core>\d+(?:\.\d+)*)(?:[-._]?(?P<pre>[A-Za-z0-9.-]+))?(?:\+[A-Za-z0-9.-]+)?$"
)

SubprocessRunner = Callable[..., subprocess.CompletedProcess[str]]
HttpJsonFetcher = Callable[[str, dict[str, str], float], tuple[int, dict[str, Any]]]
WhichFn = Callable[[str], str | None]


class UpdateError(RuntimeError):
    """Raised when an update check or validation step fails."""

    def __init__(self, message: str, *, error_code: str = "update_error") -> None:
        super().__init__(message)
        self.error_code = error_code


@dataclass(frozen=True)
class InstallInfo:
    install_mode: str  # "editable_git" | "packaged"
    source_dir: Path
    installed_version: str
    local_commit: str | None = None


def validate_git_ref(ref: str) -> str:
    """Validate a user-supplied Git tag or branch name (blocks option/traversal injection)."""
    cleaned = ref.strip()
    if not cleaned:
        raise UpdateError("Git ref must be non-empty.", error_code="invalid_ref")
    if (
        cleaned.startswith("-")
        or cleaned.startswith("/")
        or cleaned.endswith("/")
        or cleaned.endswith(".lock")
        or ".." in cleaned
        or "@{" in cleaned
        or "//" in cleaned
        or not _SAFE_GIT_REF_RE.fullmatch(cleaned)
    ):
        raise UpdateError(
            f"Invalid Git ref {ref!r}; expected a clean tag or branch name (e.g. 'v0.2.0' or 'main').",
            error_code="invalid_ref",
        )
    return cleaned


def normalize_version(raw: str) -> str:
    """Strip leading 'v'/'V' prefix and whitespace from a version/tag string."""
    cleaned = raw.strip()
    if cleaned.startswith(("v", "V")) and len(cleaned) > 1 and cleaned[1].isdigit():
        return cleaned[1:]
    return cleaned


def _version_sort_key(ver: str) -> tuple[tuple[int, ...], int, str] | None:
    """Parse version string into a comparable key where final releases sort above pre-releases."""
    norm = normalize_version(ver)
    m = _SEMVER_RE.fullmatch(norm)
    if not m:
        return None
    core_nums = tuple(int(part) for part in m.group("core").split("."))
    # Pad trailing zeros to at least 3 components so `0.2` == `0.2.0`
    if len(core_nums) < 3:
        core_nums = core_nums + (0,) * (3 - len(core_nums))
    pre = (m.group("pre") or "").strip().lower()
    is_final = 1 if not pre else 0
    return (core_nums, is_final, pre)


def is_newer_version(remote_ver: str, local_ver: str) -> bool:
    """Return True if `remote_ver` is newer than `local_ver`."""
    r_key = _version_sort_key(remote_ver)
    l_key = _version_sort_key(local_ver)
    if r_key is not None and l_key is not None:
        return r_key > l_key
    r_norm = normalize_version(remote_ver)
    l_norm = normalize_version(local_ver)
    return bool(r_norm) and r_norm != l_norm


def _read_pyproject_version(source_root: Path) -> str | None:
    pyproject = source_root / "pyproject.toml"
    if not pyproject.is_file():
        return None
    try:
        parsed = tomllib.loads(pyproject.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return None
    project = parsed.get("project")
    if isinstance(project, dict):
        ver = str(project.get("version") or "").strip()
        if ver:
            return ver
    return None


def _read_packaged_direct_url_commit() -> str | None:
    """Read PEP 610 `direct_url.json` commit SHA if installed from Git via `uv tool` / `pip`."""
    try:
        dist = importlib.metadata.distribution("wxclaw")
        raw = dist.read_text("direct_url.json")
    except (importlib.metadata.PackageNotFoundError, FileNotFoundError, OSError):
        return None
    if not raw:
        return None
    try:
        data = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if not isinstance(data, dict):
        return None
    vcs_info = data.get("vcs_info")
    if isinstance(vcs_info, dict):
        cid = str(vcs_info.get("commit_id") or "").strip()
        if _HEX_SHA_RE.fullmatch(cid):
            return cid.lower()
    return None


def get_installed_version(source_root: Path | None = None) -> str:
    """Resolve current `wxclaw` version without modifying anything."""
    if source_root is not None:
        py_ver = _read_pyproject_version(source_root)
        if py_ver:
            return py_ver
    try:
        meta_ver = importlib.metadata.version("wxclaw").strip()
        if meta_ver:
            return meta_ver
    except importlib.metadata.PackageNotFoundError:
        pass
    if source_root is None:
        default_root = Path(__file__).resolve().parents[1]
        py_ver = _read_pyproject_version(default_root)
        if py_ver:
            return py_ver
    return _FALLBACK_PACKAGE_VERSION


def _get_git_head(
    source_root: Path,
    *,
    runner: SubprocessRunner = subprocess.run,
    timeout: float = DEFAULT_GIT_CHECK_TIMEOUT_SEC,
) -> str | None:
    try:
        proc = runner(
            ["git", "-C", str(source_root), "rev-parse", "HEAD"],
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return None
    if proc.returncode != 0:
        return None
    sha = (proc.stdout or "").strip()
    return sha.lower() if _HEX_SHA_RE.fullmatch(sha) else None


def _is_commit_ancestor(
    source_root: Path,
    ancestor_sha: str,
    descendant_sha: str,
    *,
    runner: SubprocessRunner = subprocess.run,
    timeout: float = DEFAULT_GIT_CHECK_TIMEOUT_SEC,
) -> bool:
    try:
        proc = runner(
            [
                "git",
                "-C",
                str(source_root),
                "merge-base",
                "--is-ancestor",
                ancestor_sha,
                descendant_sha,
            ],
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False
    return proc.returncode == 0


def detect_install_info(
    *,
    source_root: Path | None = None,
    runner: SubprocessRunner = subprocess.run,
) -> InstallInfo:
    """Auto-detect whether `wxclaw` is running from an editable Git checkout or a packaged install."""
    eff_root = (
        source_root.resolve()
        if source_root is not None
        else Path(__file__).resolve().parents[1]
    )
    has_git = (eff_root / ".git").exists()
    if has_git:
        ver = get_installed_version(eff_root)
        head = _get_git_head(eff_root, runner=runner)
        return InstallInfo(
            install_mode="editable_git",
            source_dir=eff_root,
            installed_version=ver,
            local_commit=head,
        )

    ver = get_installed_version(eff_root if (eff_root / "pyproject.toml").is_file() else None)
    pkg_commit = _read_packaged_direct_url_commit() if source_root is None else None
    return InstallInfo(
        install_mode="packaged",
        source_dir=eff_root,
        installed_version=ver,
        local_commit=pkg_commit,
    )


def build_github_headers(installed_version: str) -> dict[str, str]:
    """Return clean, non-identifying HTTP headers for GitHub REST API queries."""
    clean_ver = normalize_version(installed_version) or "0.2.0"
    return {
        "Accept": "application/vnd.github+json",
        "User-Agent": f"wxclaw/{clean_ver} (+{DEFAULT_REPO_URL})",
        "X-GitHub-Api-Version": "2022-11-28",
    }


def default_http_json_fetcher(
    url: str,
    headers: dict[str, str],
    timeout: float = DEFAULT_API_TIMEOUT_SEC,
) -> tuple[int, dict[str, Any]]:
    """Perform a GET request against GitHub API with bounded timeout; returns `(404, {})` on HTTP 404."""
    req = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = int(getattr(resp, "status", 200))
            raw = resp.read(MAX_API_RESPONSE_BYTES)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return 404, {}
        detail = ""
        try:
            err_body = exc.read(4096).decode("utf-8", errors="replace")
            parsed_err = json.loads(err_body)
            if isinstance(parsed_err, dict) and parsed_err.get("message"):
                detail = f": {parsed_err['message']}"
        except Exception:
            pass
        raise UpdateError(
            f"GitHub API returned HTTP {exc.code} for {url}{detail}",
            error_code="github_api_error",
        ) from exc
    except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as exc:
        raise UpdateError(
            f"Failed to reach GitHub API ({url}): {redact_text(str(exc))}",
            error_code="github_network_error",
        ) from exc

    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise UpdateError(
            f"Invalid JSON from GitHub API ({url}): {exc}",
            error_code="github_invalid_json",
        ) from exc

    if not isinstance(parsed, dict):
        raise UpdateError(
            f"Unexpected non-object JSON payload from GitHub API ({url})",
            error_code="github_invalid_json",
        )
    return status, parsed


def _compare_commits(
    *,
    remote_sha: str,
    info: InstallInfo,
    runner: SubprocessRunner,
) -> bool:
    """Return `update_available` when comparing a remote commit SHA against local install."""
    r_low = remote_sha.strip().lower()
    if not r_low:
        return False
    if not info.local_commit:
        return True
    l_low = info.local_commit.strip().lower()
    if l_low == r_low or l_low.startswith(r_low) or r_low.startswith(l_low):
        return False
    if info.install_mode == "editable_git" and _is_commit_ancestor(
        info.source_dir, r_low, l_low, runner=runner
    ):
        return False
    return True


def check_for_updates(
    *,
    ref: str | None = None,
    repo_slug: str = REPO_SLUG,
    repo_url: str = DEFAULT_REPO_URL,
    api_base_url: str = GITHUB_API_BASE_URL,
    api_timeout: float = DEFAULT_API_TIMEOUT_SEC,
    source_root: Path | None = None,
    http_fetcher: HttpJsonFetcher = default_http_json_fetcher,
    runner: SubprocessRunner = subprocess.run,
) -> dict[str, Any]:
    """Query GitHub API (`releases/latest`, falling back to `commits/main` on 404) without modifying anything."""
    clean_ref = validate_git_ref(ref) if ref else None
    info = detect_install_info(source_root=source_root, runner=runner)
    headers = build_github_headers(info.installed_version)
    api_root = api_base_url.rstrip("/")

    if clean_ref:
        quoted_ref = urllib.parse.quote(clean_ref, safe="")
        rel_url = f"{api_root}/repos/{repo_slug}/releases/tags/{quoted_ref}"
        commit_url = f"{api_root}/repos/{repo_slug}/commits/{quoted_ref}"
    else:
        rel_url = f"{api_root}/repos/{repo_slug}/releases/latest"
        commit_url = f"{api_root}/repos/{repo_slug}/commits/{DEFAULT_BRANCH}"

    status, data = http_fetcher(rel_url, headers, api_timeout)
    if status == 200:
        tag_name = str(data.get("tag_name") or "").strip()
        if not tag_name:
            raise UpdateError(
                f"GitHub release payload missing 'tag_name' ({rel_url})",
                error_code="github_invalid_payload",
            )
        latest_ver = normalize_version(tag_name)
        html_url = str(data.get("html_url") or repo_url)
        if clean_ref:
            update_avail = normalize_version(info.installed_version) != latest_ver
        else:
            update_avail = is_newer_version(latest_ver, info.installed_version)
        return {
            "ok": True,
            "mode": "check",
            "install_mode": info.install_mode,
            "repo": repo_slug,
            "repo_url": repo_url,
            "ref": clean_ref,
            "source_dir": str(info.source_dir),
            "installed_version": info.installed_version,
            "local_commit": info.local_commit,
            "remote_source": "release",
            "latest_tag": tag_name,
            "latest_version": latest_ver,
            "latest_commit": None,
            "published_at": data.get("published_at"),
            "html_url": html_url,
            "update_available": update_avail,
            "up_to_date": not update_avail,
        }

    if status != 404:
        raise UpdateError(
            f"Unexpected GitHub API status {status} from {rel_url}",
            error_code="github_api_error",
        )

    c_status, c_data = http_fetcher(commit_url, headers, api_timeout)
    if c_status != 200:
        target_label = clean_ref or DEFAULT_BRANCH
        raise UpdateError(
            f"GitHub ref '{target_label}' not found at {commit_url} (HTTP {c_status})",
            error_code="github_ref_not_found",
        )

    remote_sha = str(c_data.get("sha") or "").strip().lower()
    if not remote_sha:
        raise UpdateError(
            f"GitHub commit payload missing 'sha' ({commit_url})",
            error_code="github_invalid_payload",
        )
    commit_meta = c_data.get("commit") if isinstance(c_data.get("commit"), dict) else {}
    raw_msg = str(commit_meta.get("message") or "").strip()
    headline = raw_msg.splitlines()[0].strip() if raw_msg else ""
    html_url = str(c_data.get("html_url") or repo_url)
    update_avail = _compare_commits(remote_sha=remote_sha, info=info, runner=runner)

    return {
        "ok": True,
        "mode": "check",
        "install_mode": info.install_mode,
        "repo": repo_slug,
        "repo_url": repo_url,
        "ref": clean_ref or DEFAULT_BRANCH,
        "source_dir": str(info.source_dir),
        "installed_version": info.installed_version,
        "local_commit": info.local_commit,
        "remote_source": "commit",
        "latest_tag": None,
        "latest_version": None,
        "latest_commit": remote_sha,
        "latest_commit_short": remote_sha[:7],
        "latest_commit_summary": headline,
        "html_url": html_url,
        "update_available": update_avail,
        "up_to_date": not update_avail,
    }


def _resolve_wxclaw_cli_argv(
    *,
    which_fn: WhichFn = shutil.which,
    home: Path | None = None,
    config_path: str | Path | None = None,
    state_path: str | Path | None = None,
) -> list[str]:
    found = which_fn("wxclaw")
    if found:
        cmd = [found]
    else:
        eff_home = (home if home is not None else Path.home()).expanduser()
        local_bin = eff_home / ".local" / "bin" / "wxclaw"
        if local_bin.is_file() and os.access(local_bin, os.X_OK):
            cmd = [str(local_bin)]
        else:
            cmd = [sys.executable, "-m", "wxclaw.entrypoint"]

    if config_path is not None and str(config_path).strip():
        cmd.extend(["--config", str(config_path)])
    if state_path is not None and str(state_path).strip():
        cmd.extend(["--state-path", str(state_path)])
    return cmd


def _detect_orca_binary(
    *,
    which_fn: WhichFn = shutil.which,
    orca_detector: Callable[[], str | None] | None = None,
) -> str | None:
    if orca_detector is not None:
        return orca_detector()
    if which_fn is not shutil.which:
        return which_fn("orca")
    return resolve_orca_binary()


def _summarize_doctor_output(proc: subprocess.CompletedProcess[str]) -> dict[str, Any]:
    raw_out = (proc.stdout or "").strip()
    raw_err = (proc.stderr or "").strip()
    parsed: dict[str, Any] | None = None
    if raw_out:
        try:
            candidate = json.loads(raw_out)
            if isinstance(candidate, dict):
                parsed = candidate
        except json.JSONDecodeError:
            parsed = None

    if parsed is not None:
        checks = parsed.get("checks") if isinstance(parsed.get("checks"), list) else []
        ok_count = sum(1 for c in checks if isinstance(c, dict) and c.get("status") == "ok")
        warn_names = [
            str(c.get("name"))
            for c in checks
            if isinstance(c, dict) and c.get("status") == "warn" and c.get("name")
        ]
        fail_names = [
            str(c.get("name"))
            for c in checks
            if isinstance(c, dict) and c.get("status") == "fail" and c.get("name")
        ]
        doc_ok = bool(parsed.get("ok", proc.returncode == 0))
        doc_healthy = bool(parsed.get("healthy", doc_ok and not warn_names))
        if fail_names:
            summary = f"failed ({len(fail_names)} fail: {', '.join(fail_names)}; {len(warn_names)} warn; {ok_count} ok)"
        elif warn_names:
            summary = f"ok with warnings ({ok_count} ok, {len(warn_names)} warn: {', '.join(warn_names)})"
        else:
            summary = f"healthy ({ok_count} ok)"
        return {
            "ran": True,
            "ok": doc_ok,
            "healthy": doc_healthy,
            "ok_count": ok_count,
            "warn_count": len(warn_names),
            "fail_count": len(fail_names),
            "warn_checks": warn_names,
            "failed_checks": fail_names,
            "summary": summary,
        }

    doc_ok = proc.returncode == 0
    msg = redact_text(raw_err or raw_out or f"exit {proc.returncode}")
    return {
        "ran": True,
        "ok": doc_ok,
        "healthy": doc_ok,
        "ok_count": 0,
        "warn_count": 0,
        "fail_count": 0 if doc_ok else 1,
        "warn_checks": [],
        "failed_checks": [] if doc_ok else ["doctor"],
        "summary": "ok" if doc_ok else f"failed ({msg})",
    }


def _run_post_update_steps(
    *,
    config_path: str | Path | None = None,
    state_path: str | Path | None = None,
    plist_path: Path | None = None,
    home: Path | None = None,
    which_fn: WhichFn = shutil.which,
    orca_detector: Callable[[], str | None] | None = None,
    runner: SubprocessRunner = subprocess.run,
) -> dict[str, Any]:
    """Run post-update LaunchAgent restart (if plist installed), `wxclaw doctor`, and Orca hint.

    Strictly read-only with respect to `~/.config/wxclaw` and `~/.local/share/wxclaw`.
    """
    eff_plist: Path | None = plist_path
    launchd_label = "io.wxclaw.daemon"
    config_err: str | None = None
    if eff_plist is None:
        try:
            cfg = load_config(config_path, home=home)
            launchd_label = cfg.launchd_label
            eff_plist = cfg.plist_path(home=home)
        except ConfigError as exc:
            config_err = redact_text(str(exc))
            base = (home if home is not None else Path.home()).expanduser()
            eff_plist = base / "Library" / "LaunchAgents" / f"{launchd_label}.plist"

    plist_installed = eff_plist.is_file()
    wxclaw_cmd = _resolve_wxclaw_cli_argv(
        which_fn=which_fn,
        home=home,
        config_path=config_path,
        state_path=state_path,
    )

    if plist_installed:
        try:
            svc_proc = runner(
                [*wxclaw_cmd, "service", "restart"],
                check=False,
                capture_output=True,
                text=True,
                timeout=DEFAULT_POST_STEP_TIMEOUT_SEC,
            )
            svc_out = (svc_proc.stdout or "").strip()
            svc_err = (svc_proc.stderr or "").strip()
            svc_json: dict[str, Any] | None = None
            if svc_out:
                try:
                    parsed_svc = json.loads(svc_out)
                    if isinstance(parsed_svc, dict):
                        svc_json = parsed_svc
                except json.JSONDecodeError:
                    svc_json = None
            svc_ok = svc_proc.returncode == 0
            service_restart: dict[str, Any] = {
                "attempted": True,
                "plist_installed": True,
                "plist_path": str(eff_plist),
                "label": launchd_label,
                "ok": svc_ok,
                "outbox_socket_ready": (
                    bool(svc_json.get("outbox_socket_ready")) if svc_json is not None else svc_ok
                ),
            }
            if not svc_ok:
                service_restart["error"] = redact_text(
                    svc_err or svc_out or f"exit {svc_proc.returncode}"
                )
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
            service_restart = {
                "attempted": True,
                "plist_installed": True,
                "plist_path": str(eff_plist),
                "label": launchd_label,
                "ok": False,
                "outbox_socket_ready": False,
                "error": redact_text(str(exc)),
            }
    else:
        service_restart = {
            "attempted": False,
            "plist_installed": False,
            "plist_path": str(eff_plist),
            "label": launchd_label,
            "ok": True,
        }

    try:
        doc_proc = runner(
            [*wxclaw_cmd, "doctor", "--json"],
            check=False,
            capture_output=True,
            text=True,
            timeout=DEFAULT_POST_STEP_TIMEOUT_SEC,
        )
        doctor_info = _summarize_doctor_output(doc_proc)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        doctor_info = {
            "ran": True,
            "ok": False,
            "healthy": False,
            "ok_count": 0,
            "warn_count": 0,
            "fail_count": 1,
            "warn_checks": [],
            "failed_checks": ["doctor"],
            "summary": f"failed ({redact_text(str(exc))})",
        }

    orca_bin = _detect_orca_binary(which_fn=which_fn, orca_detector=orca_detector)
    orca_detected = bool(orca_bin)

    result: dict[str, Any] = {
        "skipped": False,
        "service_restart": service_restart,
        "doctor": doctor_info,
        "orca_cli_detected": orca_detected,
        "orca_bin": orca_bin,
        "orca_plugin_hint": ORCA_PLUGIN_UPDATE_CMD if orca_detected else None,
    }
    if config_err:
        result["config_warning"] = config_err
    return result


def run_update(
    *,
    check_only: bool = False,
    ref: str | None = None,
    no_post: bool = False,
    repo_slug: str = REPO_SLUG,
    repo_url: str = DEFAULT_REPO_URL,
    api_base_url: str = GITHUB_API_BASE_URL,
    api_timeout: float = DEFAULT_API_TIMEOUT_SEC,
    source_root: Path | None = None,
    config_path: str | Path | None = None,
    state_path: str | Path | None = None,
    plist_path: Path | None = None,
    home: Path | None = None,
    http_fetcher: HttpJsonFetcher = default_http_json_fetcher,
    which_fn: WhichFn = shutil.which,
    orca_detector: Callable[[], str | None] | None = None,
    runner: SubprocessRunner = subprocess.run,
) -> dict[str, Any]:
    """Execute `wxclaw update` (or `--check`) and return a structured result dictionary."""
    try:
        clean_ref = validate_git_ref(ref) if ref else None
    except UpdateError as exc:
        return {
            "ok": False,
            "mode": "check" if check_only else "update",
            "error_code": exc.error_code,
            "error": str(exc),
        }

    if check_only:
        try:
            return check_for_updates(
                ref=clean_ref,
                repo_slug=repo_slug,
                repo_url=repo_url,
                api_base_url=api_base_url,
                api_timeout=api_timeout,
                source_root=source_root,
                http_fetcher=http_fetcher,
                runner=runner,
            )
        except UpdateError as exc:
            info = detect_install_info(source_root=source_root, runner=runner)
            return {
                "ok": False,
                "mode": "check",
                "install_mode": info.install_mode,
                "repo": repo_slug,
                "repo_url": repo_url,
                "ref": clean_ref,
                "source_dir": str(info.source_dir),
                "installed_version": info.installed_version,
                "local_commit": info.local_commit,
                "error_code": exc.error_code,
                "error": str(exc),
            }

    info = detect_install_info(source_root=source_root, runner=runner)

    # Mode 1: Editable Git checkout (`<source_dir>/.git` exists)
    if info.install_mode == "editable_git":
        try:
            st_proc = runner(
                ["git", "-C", str(info.source_dir), "status", "--porcelain"],
                check=False,
                capture_output=True,
                text=True,
                timeout=DEFAULT_GIT_CHECK_TIMEOUT_SEC,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
            return {
                "ok": False,
                "mode": "update",
                "install_mode": "editable_git",
                "source_dir": str(info.source_dir),
                "installed_version": info.installed_version,
                "local_commit": info.local_commit,
                "updated": False,
                "error_code": "git_status_failed",
                "error": f"Failed to inspect git status in {info.source_dir}: {redact_text(str(exc))}",
            }

        if st_proc.returncode != 0:
            err_msg = (st_proc.stderr or st_proc.stdout or f"exit {st_proc.returncode}").strip()
            return {
                "ok": False,
                "mode": "update",
                "install_mode": "editable_git",
                "source_dir": str(info.source_dir),
                "installed_version": info.installed_version,
                "local_commit": info.local_commit,
                "updated": False,
                "error_code": "git_status_failed",
                "error": f"git status failed in {info.source_dir}: {redact_text(err_msg)}",
            }

        dirty_lines = [ln for ln in (st_proc.stdout or "").splitlines() if ln.strip()]
        if dirty_lines:
            return {
                "ok": False,
                "mode": "update",
                "install_mode": "editable_git",
                "source_dir": str(info.source_dir),
                "installed_version": info.installed_version,
                "local_commit": info.local_commit,
                "updated": False,
                "dirty": True,
                "dirty_entries": dirty_lines,
                "error_code": "dirty_worktree",
                "error": (
                    f"Refusing to update editable git checkout with uncommitted changes ({len(dirty_lines)} file(s) dirty in {info.source_dir}). "
                    "Commit or stash your work before running 'wxclaw update'."
                ),
            }

        if clean_ref:
            fetch_cmd = ["git", "-C", str(info.source_dir), "fetch", "--tags", "origin"]
            try:
                f_proc = runner(
                    fetch_cmd,
                    check=False,
                    capture_output=True,
                    text=True,
                    timeout=DEFAULT_GIT_SYNC_TIMEOUT_SEC,
                )
            except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
                return {
                    "ok": False,
                    "mode": "update",
                    "install_mode": "editable_git",
                    "source_dir": str(info.source_dir),
                    "ref": clean_ref,
                    "updated": False,
                    "error_code": "git_fetch_failed",
                    "error": f"git fetch failed in {info.source_dir}: {redact_text(str(exc))}",
                }

            if f_proc.returncode != 0:
                err_msg = (f_proc.stderr or f_proc.stdout or f"exit {f_proc.returncode}").strip()
                return {
                    "ok": False,
                    "mode": "update",
                    "install_mode": "editable_git",
                    "source_dir": str(info.source_dir),
                    "ref": clean_ref,
                    "updated": False,
                    "error_code": "git_fetch_failed",
                    "error": f"git fetch --tags origin failed: {redact_text(err_msg)}",
                }

            checkout_cmd = f"git -C {info.source_dir} checkout {clean_ref}"
            guidance = (
                f"Fetched tags and refs from origin. Editable git checkout left on its current branch; "
                f"to switch to '{clean_ref}', run:\n  {checkout_cmd}\n  wxclaw service restart"
            )
            return {
                "ok": True,
                "mode": "update",
                "install_mode": "editable_git",
                "repo": repo_slug,
                "repo_url": repo_url,
                "ref": clean_ref,
                "source_dir": str(info.source_dir),
                "before_version": info.installed_version,
                "after_version": info.installed_version,
                "before_commit": info.local_commit,
                "after_commit": info.local_commit,
                "updated": False,
                "fetched": True,
                "command": fetch_cmd,
                "guidance": guidance,
                "checkout_command": checkout_cmd,
                "post_update": {
                    "skipped": True,
                    "reason": "manual_checkout_required",
                },
            }

        pull_cmd = ["git", "-C", str(info.source_dir), "pull", "--ff-only"]
        try:
            p_proc = runner(
                pull_cmd,
                check=False,
                capture_output=True,
                text=True,
                timeout=DEFAULT_GIT_SYNC_TIMEOUT_SEC,
            )
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
            return {
                "ok": False,
                "mode": "update",
                "install_mode": "editable_git",
                "source_dir": str(info.source_dir),
                "before_version": info.installed_version,
                "before_commit": info.local_commit,
                "updated": False,
                "error_code": "git_pull_failed",
                "error": f"git pull --ff-only failed in {info.source_dir}: {redact_text(str(exc))}",
            }

        if p_proc.returncode != 0:
            err_msg = (p_proc.stderr or p_proc.stdout or f"exit {p_proc.returncode}").strip()
            return {
                "ok": False,
                "mode": "update",
                "install_mode": "editable_git",
                "source_dir": str(info.source_dir),
                "before_version": info.installed_version,
                "before_commit": info.local_commit,
                "updated": False,
                "error_code": "git_pull_failed",
                "error": f"git pull --ff-only failed: {redact_text(err_msg)}",
            }

        after_ver = get_installed_version(info.source_dir)
        after_commit = _get_git_head(info.source_dir, runner=runner)
        pull_stdout = (p_proc.stdout or "").strip()

        if no_post:
            post_info: dict[str, Any] = {
                "skipped": True,
                "reason": "no_post",
                "service_restart": {"attempted": False, "plist_installed": False},
                "doctor": {"ran": False},
                "orca_cli_detected": False,
                "orca_plugin_hint": None,
            }
        else:
            post_info = _run_post_update_steps(
                config_path=config_path,
                state_path=state_path,
                plist_path=plist_path,
                home=home,
                which_fn=which_fn,
                orca_detector=orca_detector,
                runner=runner,
            )

        svc_info = post_info.get("service_restart") or {}
        post_ok = not svc_info.get("attempted") or bool(svc_info.get("ok"))
        result_editable: dict[str, Any] = {
            "ok": post_ok,
            "mode": "update",
            "install_mode": "editable_git",
            "repo": repo_slug,
            "repo_url": repo_url,
            "ref": None,
            "source_dir": str(info.source_dir),
            "before_version": info.installed_version,
            "after_version": after_ver,
            "before_commit": info.local_commit,
            "after_commit": after_commit,
            "updated": True,
            "already_up_to_date": bool(
                (info.local_commit and after_commit and info.local_commit == after_commit)
                or "already up to date" in pull_stdout.lower()
            ),
            "command": pull_cmd,
            "git_output": pull_stdout,
            "post_update": post_info,
        }
        if not post_ok:
            result_editable["error_code"] = "service_restart_failed"
            result_editable["error"] = str(
                svc_info.get("error") or "Post-update service restart failed."
            )
        return result_editable

    # Mode 2: Packaged install (`uv tool install --force git+https://github.com/PiaoyangGuohai1/wxclaw[@ref]`)
    clean_repo_url = repo_url.rstrip("/")
    install_spec = f"git+{clean_repo_url}@{clean_ref}" if clean_ref else f"git+{clean_repo_url}"
    uv_bin = which_fn("uv")
    if not uv_bin:
        pipx_cmd = f"pipx install --force {install_spec}"
        pip_cmd = f"python3 -m pip install --upgrade {install_spec}"
        return {
            "ok": False,
            "mode": "update",
            "install_mode": "packaged",
            "repo": repo_slug,
            "repo_url": clean_repo_url,
            "ref": clean_ref,
            "installed_version": info.installed_version,
            "install_spec": install_spec,
            "updated": False,
            "error_code": "uv_not_found",
            "fallback_commands": [pipx_cmd, pip_cmd],
            "error": (
                f"'uv' was not found in PATH. Install uv (https://docs.astral.sh/uv/) or update manually with:\n"
                f"  {pipx_cmd}\n"
                f"  # or: {pip_cmd}"
            ),
        }

    uv_cmd = [uv_bin, "tool", "install", "--force", install_spec]
    try:
        u_proc = runner(
            uv_cmd,
            check=False,
            capture_output=True,
            text=True,
            timeout=DEFAULT_UV_INSTALL_TIMEOUT_SEC,
        )
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError) as exc:
        return {
            "ok": False,
            "mode": "update",
            "install_mode": "packaged",
            "repo": repo_slug,
            "repo_url": clean_repo_url,
            "ref": clean_ref,
            "installed_version": info.installed_version,
            "install_spec": install_spec,
            "updated": False,
            "error_code": "uv_install_failed",
            "error": f"uv tool install failed: {redact_text(str(exc))}",
        }

    if u_proc.returncode != 0:
        err_msg = (u_proc.stderr or u_proc.stdout or f"exit {u_proc.returncode}").strip()
        return {
            "ok": False,
            "mode": "update",
            "install_mode": "packaged",
            "repo": repo_slug,
            "repo_url": clean_repo_url,
            "ref": clean_ref,
            "installed_version": info.installed_version,
            "install_spec": install_spec,
            "updated": False,
            "error_code": "uv_install_failed",
            "error": f"uv tool install --force failed: {redact_text(err_msg)}",
        }

    if no_post:
        post_pkg: dict[str, Any] = {
            "skipped": True,
            "reason": "no_post",
            "service_restart": {"attempted": False, "plist_installed": False},
            "doctor": {"ran": False},
            "orca_cli_detected": False,
            "orca_plugin_hint": None,
        }
    else:
        post_pkg = _run_post_update_steps(
            config_path=config_path,
            state_path=state_path,
            plist_path=plist_path,
            home=home,
            which_fn=which_fn,
            orca_detector=orca_detector,
            runner=runner,
        )

    svc_pkg = post_pkg.get("service_restart") or {}
    post_pkg_ok = not svc_pkg.get("attempted") or bool(svc_pkg.get("ok"))
    result_pkg: dict[str, Any] = {
        "ok": post_pkg_ok,
        "mode": "update",
        "install_mode": "packaged",
        "repo": repo_slug,
        "repo_url": clean_repo_url,
        "ref": clean_ref,
        "before_version": info.installed_version,
        "install_spec": install_spec,
        "updated": True,
        "command": uv_cmd,
        "post_update": post_pkg,
    }
    if not post_pkg_ok:
        result_pkg["error_code"] = "service_restart_failed"
        result_pkg["error"] = str(
            svc_pkg.get("error") or "Post-update service restart failed."
        )
    return result_pkg
