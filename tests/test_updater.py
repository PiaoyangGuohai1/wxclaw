"""Unit tests for `wxclaw update` (`wxclaw/updater.py` and CLI wiring)."""

from __future__ import annotations

import io
import json
import subprocess
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import pytest

from wxclaw.cli import build_parser, cmd_update
from wxclaw.updater import (
    DEFAULT_API_TIMEOUT_SEC,
    DEFAULT_REPO_URL,
    ORCA_PLUGIN_UPDATE_CMD,
    REPO_SLUG,
    UpdateError,
    default_http_json_fetcher,
    is_newer_version,
    validate_git_ref,
)


def _make_editable_repo(root: Path, version: str = "0.2.0") -> Path:
    repo = root / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / "pyproject.toml").write_text(
        f'[project]\nname = "wxclaw"\nversion = "{version}"\n',
        encoding="utf-8",
    )
    return repo


def _make_packaged_dir(root: Path) -> Path:
    pkg = root / "site-packages"
    (pkg / "wxclaw").mkdir(parents=True)
    return pkg


def test_version_comparison_and_ref_validation() -> None:
    assert is_newer_version("v0.3.0", "0.2.0") is True
    assert is_newer_version("0.2.1", "0.2.0") is True
    assert is_newer_version("v0.2.0", "0.2.0") is False
    assert is_newer_version("v0.1.9", "0.2.0") is False
    assert is_newer_version("0.2.0", "0.2.0-beta.1") is True
    assert is_newer_version("0.2.0-beta.1", "0.2.0") is False

    assert validate_git_ref("v0.2.0") == "v0.2.0"
    assert validate_git_ref("main") == "main"
    assert validate_git_ref("feature/self-updater") == "feature/self-updater"

    for bad_ref in ("", "   ", "--upload-pack=evil", "-b", "a..b", "../main", "refs.lock", "a@{0}"):
        with pytest.raises(UpdateError) as exc_info:
            validate_git_ref(bad_ref)
        assert exc_info.value.error_code == "invalid_ref"


def test_default_http_json_fetcher_200_404_and_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    seen_req: dict[str, Any] = {}

    class _FakeResp:
        status = 200

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *_: Any) -> None:
            return None

        def read(self, _n: int = -1) -> bytes:
            return json.dumps({"tag_name": "v0.2.0"}).encode("utf-8")

    def fake_urlopen_ok(req: urllib.request.Request, timeout: float = 0.0) -> _FakeResp:
        seen_req["url"] = req.full_url
        seen_req["ua"] = req.get_header("User-agent")
        seen_req["timeout"] = timeout
        return _FakeResp()

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen_ok)
    status, payload = default_http_json_fetcher(
        "https://api.github.com/repos/PiaoyangGuohai1/wxclaw/releases/latest",
        {"User-Agent": "wxclaw/0.2.0"},
        timeout=DEFAULT_API_TIMEOUT_SEC,
    )
    assert status == 200
    assert payload["tag_name"] == "v0.2.0"
    assert seen_req["ua"] == "wxclaw/0.2.0"
    assert seen_req["timeout"] == 10.0

    def fake_urlopen_404(req: urllib.request.Request, timeout: float = 0.0) -> Any:
        raise urllib.error.HTTPError(req.full_url, 404, "Not Found", hdrs=None, fp=io.BytesIO(b"{}"))

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen_404)
    st_404, body_404 = default_http_json_fetcher(
        "https://api.github.com/repos/PiaoyangGuohai1/wxclaw/releases/latest",
        {"User-Agent": "wxclaw/0.2.0"},
    )
    assert st_404 == 404
    assert body_404 == {}

    def fake_urlopen_403(req: urllib.request.Request, timeout: float = 0.0) -> Any:
        err_fp = io.BytesIO(b'{"message": "API rate limit exceeded"}')
        raise urllib.error.HTTPError(req.full_url, 403, "Forbidden", hdrs=None, fp=err_fp)

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen_403)
    with pytest.raises(UpdateError, match="API rate limit exceeded") as exc_403:
        default_http_json_fetcher(
            "https://api.github.com/repos/PiaoyangGuohai1/wxclaw/releases/latest",
            {"User-Agent": "wxclaw/0.2.0"},
        )
    assert exc_403.value.error_code == "github_api_error"

    def fake_urlopen_timeout(_req: urllib.request.Request, timeout: float = 0.0) -> Any:
        raise urllib.error.URLError("timed out")

    monkeypatch.setattr(urllib.request, "urlopen", fake_urlopen_timeout)
    with pytest.raises(UpdateError, match="Failed to reach GitHub API") as exc_net:
        default_http_json_fetcher(
            "https://api.github.com/repos/PiaoyangGuohai1/wxclaw/releases/latest",
            {"User-Agent": "wxclaw/0.2.0"},
        )
    assert exc_net.value.error_code == "github_network_error"


def test_check_release_latest_and_404_commit_fallback(tmp_path: Path) -> None:
    repo = _make_editable_repo(tmp_path, version="0.2.0")
    local_sha = "d2f2d5f000000000000000000000000000000001"
    git_calls: list[list[str]] = []

    def fake_runner(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        git_calls.append(list(cmd))
        if cmd[-2:] == ["rev-parse", "HEAD"]:
            return subprocess.CompletedProcess(cmd, 0, stdout=f"{local_sha}\n", stderr="")
        if "merge-base" in cmd:
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")
        raise AssertionError(f"Unexpected subprocess in --check: {cmd}")

    api_calls: list[tuple[str, dict[str, str], float]] = []

    # 1) Newer GitHub Release available (`v0.3.0` > `0.2.0`)
    def fake_http_release(url: str, headers: dict[str, str], timeout: float) -> tuple[int, dict[str, Any]]:
        api_calls.append((url, dict(headers), timeout))
        return 200, {
            "tag_name": "v0.3.0",
            "html_url": f"{DEFAULT_REPO_URL}/releases/tag/v0.3.0",
            "published_at": "2026-12-04T12:00:00Z",
        }

    parser = build_parser()
    out_json = io.StringIO()
    rc = cmd_update(
        parser.parse_args(["update", "--check", "--json"]),
        source_root=repo,
        http_fetcher=fake_http_release,
        runner=fake_runner,
        out=out_json,
        err=io.StringIO(),
    )
    assert rc == 0
    res = json.loads(out_json.getvalue())
    assert res["ok"] is True
    assert res["mode"] == "check"
    assert res["install_mode"] == "editable_git"
    assert res["repo"] == REPO_SLUG
    assert res["remote_source"] == "release"
    assert res["installed_version"] == "0.2.0"
    assert res["latest_version"] == "0.3.0"
    assert res["update_available"] is True
    assert res["up_to_date"] is False
    assert len(api_calls) == 1
    assert api_calls[0][0].endswith("/repos/PiaoyangGuohai1/wxclaw/releases/latest")
    assert "wxclaw/0.2.0" in api_calls[0][1]["User-Agent"]
    assert api_calls[0][2] == DEFAULT_API_TIMEOUT_SEC
    # Verify zero mutating git commands ran
    assert all("pull" not in c and "fetch" not in c for c in git_calls)

    # 2) `releases/latest` returns 404 -> falls back to `commits/main` (matching local HEAD -> up to date)
    fallback_urls: list[str] = []

    def fake_http_fallback_same(url: str, _h: dict[str, str], _t: float) -> tuple[int, dict[str, Any]]:
        fallback_urls.append(url)
        if url.endswith("/releases/latest"):
            return 404, {}
        if url.endswith("/commits/main"):
            return 200, {
                "sha": local_sha,
                "html_url": f"{DEFAULT_REPO_URL}/commit/{local_sha}",
                "commit": {"message": "feat: current main head\n\ndetails"},
            }
        raise AssertionError(f"Unexpected URL: {url}")

    out_text = io.StringIO()
    rc2 = cmd_update(
        parser.parse_args(["update", "--check"]),
        source_root=repo,
        http_fetcher=fake_http_fallback_same,
        runner=fake_runner,
        out=out_text,
        err=io.StringIO(),
    )
    assert rc2 == 0
    assert len(fallback_urls) == 2
    assert "wxclaw is up to date." in out_text.getvalue()

    # 3) `releases/latest` 404 -> `commits/main` has newer SHA -> `update_available = True`
    remote_new_sha = "9999999000000000000000000000000000000999"

    def fake_http_fallback_newer(url: str, _h: dict[str, str], _t: float) -> tuple[int, dict[str, Any]]:
        if url.endswith("/releases/latest"):
            return 404, {}
        return 200, {
            "sha": remote_new_sha,
            "html_url": f"{DEFAULT_REPO_URL}/commit/{remote_new_sha}",
            "commit": {"message": "feat: add new feature"},
        }

    out_newer = io.StringIO()
    rc3 = cmd_update(
        parser.parse_args(["update", "--check", "--json"]),
        source_root=repo,
        http_fetcher=fake_http_fallback_newer,
        runner=fake_runner,
        out=out_newer,
        err=io.StringIO(),
    )
    assert rc3 == 0
    res3 = json.loads(out_newer.getvalue())
    assert res3["remote_source"] == "commit"
    assert res3["latest_commit"] == remote_new_sha
    assert res3["latest_commit_short"] == "9999999"
    assert res3["update_available"] is True


def test_editable_git_dirty_worktree_refuses_fail_closed(tmp_path: Path) -> None:
    repo = _make_editable_repo(tmp_path)
    fake_home = tmp_path / "home"
    plist = fake_home / "Library" / "LaunchAgents" / "io.wxclaw.daemon.plist"
    plist.parent.mkdir(parents=True)
    plist.write_bytes(b"plist")

    cmds: list[list[str]] = []

    def fake_runner(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        cmds.append(list(cmd))
        if cmd[-2:] == ["rev-parse", "HEAD"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="11111112222222\n", stderr="")
        if cmd[-2:] == ["status", "--porcelain"]:
            return subprocess.CompletedProcess(
                cmd, 0, stdout=" M wxclaw/cli.py\n?? notes.txt\n", stderr=""
            )
        raise AssertionError(f"Must not run pull/restart/doctor on dirty repo: {cmd}")

    parser = build_parser()
    out_buf = io.StringIO()
    rc = cmd_update(
        parser.parse_args(["update", "--json"]),
        source_root=repo,
        plist_path=plist,
        home=fake_home,
        runner=fake_runner,
        out=out_buf,
        err=io.StringIO(),
    )
    assert rc == 1
    payload = json.loads(out_buf.getvalue())
    assert payload["ok"] is False
    assert payload["dirty"] is True
    assert payload["error_code"] == "dirty_worktree"
    assert len(payload["dirty_entries"]) == 2
    assert not (fake_home / ".config" / "wxclaw").exists()
    assert not (fake_home / ".local" / "share" / "wxclaw").exists()


def test_editable_git_clean_pull_post_update_restart_doctor_and_orca_hint(tmp_path: Path) -> None:
    repo = _make_editable_repo(tmp_path, version="0.2.0")
    fake_home = tmp_path / "home"
    plist = fake_home / "Library" / "LaunchAgents" / "io.wxclaw.daemon.plist"
    plist.parent.mkdir(parents=True)
    plist.write_bytes(b"plist")

    head_commits = iter(
        [
            "1111111000000000000000000000000000000111",
            "2222222000000000000000000000000000000222",
        ]
    )
    executed: list[list[str]] = []

    def fake_runner(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        executed.append(list(cmd))
        if cmd[-2:] == ["rev-parse", "HEAD"]:
            return subprocess.CompletedProcess(cmd, 0, stdout=f"{next(head_commits)}\n", stderr="")
        if cmd[-2:] == ["status", "--porcelain"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if cmd[-2:] == ["pull", "--ff-only"]:
            # Simulate pyproject version bump pulled from origin
            (repo / "pyproject.toml").write_text(
                '[project]\nname = "wxclaw"\nversion = "0.2.1"\n', encoding="utf-8"
            )
            return subprocess.CompletedProcess(cmd, 0, stdout="Fast-forward\n", stderr="")
        if cmd == ["/opt/bin/wxclaw", "service", "restart"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=json.dumps({"label": "io.wxclaw.daemon", "outbox_socket_ready": True}),
                stderr="",
            )
        if cmd == ["/opt/bin/wxclaw", "doctor", "--json"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=json.dumps(
                    {
                        "ok": True,
                        "healthy": True,
                        "checks": [
                            {"name": "python_env", "status": "ok", "summary": "Python 3.12"},
                            {"name": "service", "status": "ok", "summary": "loaded"},
                            {"name": "outbox_socket", "status": "ok", "summary": "ready"},
                        ],
                    }
                ),
                stderr="",
            )
        raise AssertionError(f"Unexpected command: {cmd}")

    def fake_which(name: str) -> str | None:
        if name == "wxclaw":
            return "/opt/bin/wxclaw"
        if name == "orca":
            return "/opt/bin/orca"
        return None

    parser = build_parser()
    out_text = io.StringIO()
    rc = cmd_update(
        parser.parse_args(["update"]),
        source_root=repo,
        plist_path=plist,
        home=fake_home,
        which_fn=fake_which,
        runner=fake_runner,
        out=out_text,
        err=io.StringIO(),
    )
    assert rc == 0
    rendered = out_text.getvalue()
    assert "1111111 -> 2222222 (v0.2.1)" in rendered
    assert "Service restarted" in rendered
    assert "Doctor summary: healthy (3 ok)" in rendered
    assert ORCA_PLUGIN_UPDATE_CMD in rendered
    # Never touched ~/.config/wxclaw or ~/.local/share/wxclaw
    assert not (fake_home / ".config" / "wxclaw").exists()
    assert not (fake_home / ".local" / "share" / "wxclaw").exists()
    assert ["/opt/bin/wxclaw", "service", "restart"] in executed
    assert ["/opt/bin/wxclaw", "doctor", "--json"] in executed


def test_editable_git_with_ref_runs_fetch_tags_and_guidance(tmp_path: Path) -> None:
    repo = _make_editable_repo(tmp_path)
    fake_home = tmp_path / "home"
    executed: list[list[str]] = []

    def fake_runner(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        executed.append(list(cmd))
        if cmd[-2:] == ["rev-parse", "HEAD"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="abcdef1234567\n", stderr="")
        if cmd[-2:] == ["status", "--porcelain"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        if cmd[-3:] == ["fetch", "--tags", "origin"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        raise AssertionError(f"Unexpected command for editable --ref: {cmd}")

    parser = build_parser()
    out_json = io.StringIO()
    rc = cmd_update(
        parser.parse_args(["update", "--ref", "v0.2.0", "--json"]),
        source_root=repo,
        home=fake_home,
        runner=fake_runner,
        out=out_json,
        err=io.StringIO(),
    )
    assert rc == 0
    payload = json.loads(out_json.getvalue())
    assert payload["ok"] is True
    assert payload["fetched"] is True
    assert payload["updated"] is False
    assert f"git -C {repo} checkout v0.2.0" in payload["guidance"]
    assert payload["post_update"]["skipped"] is True


def test_packaged_uv_tool_install_force_ref_no_post_and_missing_uv_fallback(tmp_path: Path) -> None:
    pkg_dir = _make_packaged_dir(tmp_path)
    fake_home = tmp_path / "home"
    # Plist NOT installed in this test -> post-update skips `service restart` and still runs `doctor`
    executed: list[list[str]] = []

    def fake_runner(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        executed.append(list(cmd))
        if cmd[:4] == ["/opt/bin/uv", "tool", "install", "--force"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="Installed wxclaw\n", stderr="")
        if cmd == ["/opt/bin/wxclaw", "doctor", "--json"]:
            return subprocess.CompletedProcess(
                cmd,
                0,
                stdout=json.dumps(
                    {
                        "ok": True,
                        "healthy": False,
                        "checks": [
                            {"name": "python_env", "status": "ok", "summary": "ok"},
                            {"name": "service", "status": "warn", "summary": "not loaded"},
                        ],
                    }
                ),
                stderr="",
            )
        raise AssertionError(f"Unexpected subprocess call: {cmd}")

    def fake_which_with_uv(name: str) -> str | None:
        return {"uv": "/opt/bin/uv", "wxclaw": "/opt/bin/wxclaw"}.get(name)

    parser = build_parser()

    # 1) Packaged install with `--ref v0.2.0` + `--json` (plist absent, Orca absent)
    out1 = io.StringIO()
    rc1 = cmd_update(
        parser.parse_args(["update", "--ref", "v0.2.0", "--json"]),
        source_root=pkg_dir,
        home=fake_home,
        which_fn=fake_which_with_uv,
        runner=fake_runner,
        out=out1,
        err=io.StringIO(),
    )
    assert rc1 == 0
    res1 = json.loads(out1.getvalue())
    assert res1["ok"] is True
    assert res1["install_mode"] == "packaged"
    assert res1["install_spec"] == f"git+{DEFAULT_REPO_URL}@v0.2.0"
    assert res1["command"] == [
        "/opt/bin/uv",
        "tool",
        "install",
        "--force",
        f"git+{DEFAULT_REPO_URL}@v0.2.0",
    ]
    assert res1["post_update"]["service_restart"]["attempted"] is False
    assert res1["post_update"]["doctor"]["ran"] is True
    assert res1["post_update"]["doctor"]["warn_checks"] == ["service"]
    assert res1["post_update"]["orca_cli_detected"] is False
    assert res1["post_update"]["orca_plugin_hint"] is None

    # 2) Packaged install with `--no-post` skips both `service restart` and `doctor`
    executed.clear()
    out2 = io.StringIO()
    rc2 = cmd_update(
        parser.parse_args(["update", "--no-post", "--json"]),
        source_root=pkg_dir,
        home=fake_home,
        which_fn=fake_which_with_uv,
        runner=fake_runner,
        out=out2,
        err=io.StringIO(),
    )
    assert rc2 == 0
    res2 = json.loads(out2.getvalue())
    assert res2["command"] == [
        "/opt/bin/uv",
        "tool",
        "install",
        "--force",
        f"git+{DEFAULT_REPO_URL}",
    ]
    assert res2["post_update"]["skipped"] is True
    assert res2["post_update"]["reason"] == "no_post"
    assert len(executed) == 1

    # 3) Missing `uv` produces clean pipx/pip fallback message without crashing
    err3 = io.StringIO()
    rc3 = cmd_update(
        parser.parse_args(["update", "--ref", "main"]),
        source_root=pkg_dir,
        home=fake_home,
        which_fn=lambda _n: None,
        runner=fake_runner,
        out=io.StringIO(),
        err=err3,
    )
    assert rc3 == 1
    err_text = err3.getvalue()
    assert "pipx install --force git+https://github.com/PiaoyangGuohai1/wxclaw@main" in err_text
    assert "pip install --upgrade git+https://github.com/PiaoyangGuohai1/wxclaw@main" in err_text


def test_post_update_service_restart_failure_returns_nonzero(tmp_path: Path) -> None:
    pkg_dir = _make_packaged_dir(tmp_path)
    fake_home = tmp_path / "home"
    plist = fake_home / "Library" / "LaunchAgents" / "io.wxclaw.daemon.plist"
    plist.parent.mkdir(parents=True)
    plist.write_bytes(b"plist")

    def fake_runner(cmd: list[str], **_kw: Any) -> subprocess.CompletedProcess[str]:
        if cmd[:4] == ["/opt/bin/uv", "tool", "install", "--force"]:
            return subprocess.CompletedProcess(cmd, 0, stdout="ok\n", stderr="")
        if cmd == ["/opt/bin/wxclaw", "service", "restart"]:
            return subprocess.CompletedProcess(
                cmd, 1, stdout="", stderr="outbox.sock did not become connectable"
            )
        if cmd == ["/opt/bin/wxclaw", "doctor", "--json"]:
            return subprocess.CompletedProcess(
                cmd, 1, stdout=json.dumps({"ok": False, "healthy": False, "checks": []}), stderr=""
            )
        raise AssertionError(f"Unexpected cmd: {cmd}")

    parser = build_parser()
    out_json = io.StringIO()
    rc = cmd_update(
        parser.parse_args(["update", "--json"]),
        source_root=pkg_dir,
        plist_path=plist,
        home=fake_home,
        which_fn=lambda name: {"uv": "/opt/bin/uv", "wxclaw": "/opt/bin/wxclaw"}.get(name),
        runner=fake_runner,
        out=out_json,
        err=io.StringIO(),
    )
    assert rc == 1
    payload = json.loads(out_json.getvalue())
    assert payload["ok"] is False
    assert payload["error_code"] == "service_restart_failed"
    assert "outbox.sock" in payload["error"]
