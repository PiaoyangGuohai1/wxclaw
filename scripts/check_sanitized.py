#!/usr/bin/env python3
"""Scan repository files to verify zero personal identifiers, private paths, or leaked credentials."""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import subprocess
import sys
from pathlib import Path

_GUARD_KEY = b"wxclaw-oss-guard"

# Keyed BLAKE2s-128 digests of lowercased forbidden personal/org identifiers, grouped by length
# so the scanner itself never embeds plaintext personal names, emails, or internal org paths.
_FORBIDDEN_DIGESTS_BY_LEN: dict[int, frozenset[str]] = {
    2: frozenset(
        {
            "559f2939729793735efe937908368fe5",
            "f38d50c98ad5639fcafd00e0c4549817",
            "8e789aa1620e0099b09eb0609549c0d9",
            "4a97b70a8bff2947e1b46b1aa03fe996",
            "bf72de29eb639eb4666eab56020a6612",
        }
    ),
    5: frozenset({"ebaefd2a459f5fe432c31a2aa3ac40b8"}),
    6: frozenset({"11dfc0ca45cb13af8f8e6fd0d2aec51c"}),
    7: frozenset(
        {
            "0876af1009a669f3eacd6b59478ed8c1",
            "2baaa9a1dcc7bf9b63415d62eb8ffe8c",
        }
    ),
    8: frozenset({"700f16643601aacd8aa75d9ace22b267"}),
    11: frozenset(
        {
            "4242424768f557008f51a6e6b59fbccb",
            "2c30a717ef40f4138fa2fdaa6464ba3f",
        }
    ),
    12: frozenset({"35c256b8b006cc2aa0e449685d1f6ecc"}),
    15: frozenset({"97a21dae8290db8be57540d7d3fa2796"}),
    16: frozenset({"615a4868ad3db8ac81bfc7bc2d40ec28"}),
}
_ASCII_WINDOW_LENS: tuple[int, ...] = tuple(
    sorted(k for k in _FORBIDDEN_DIGESTS_BY_LEN if k > 2)
)

_ALLOWED_DOC_USERS = frozenset(
    {"alice", "bob", "user", "username", "yourname", "you", "runner", "example"}
)
_USER_HOME_PATH_RE = re.compile(r"/(?:Users|home)/([A-Za-z0-9._-]+)(?:/|\b)")
_PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")

_IGNORED_DIR_NAMES = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
    }
)
_IGNORED_FILE_NAMES = frozenset({".DS_Store", "secrets.env"})


def _digest_window(text_lower: str) -> str:
    return hashlib.blake2s(
        text_lower.encode("utf-8"),
        key=_GUARD_KEY,
        digest_size=16,
    ).hexdigest()


def iter_repo_files(root: Path) -> list[Path]:
    """List all non-ignored files under `root` (uses `git ls-files` when in a git worktree)."""
    resolved_root = root.resolve()
    git_dir = resolved_root / ".git"
    if git_dir.exists():
        proc = subprocess.run(
            ["git", "-C", str(resolved_root), "ls-files", "--cached", "--others", "--exclude-standard"],
            check=False,
            capture_output=True,
            text=True,
            timeout=15,
        )
        if proc.returncode == 0:
            files: list[Path] = []
            for rel in sorted(set(proc.stdout.splitlines())):
                if not rel.strip():
                    continue
                p = resolved_root / rel
                if p.is_file() and p.name not in _IGNORED_FILE_NAMES and not p.name.endswith(".env"):
                    files.append(p)
            return files

    walked: list[Path] = []
    for dirpath, dirnames, filenames in os.walk(resolved_root):
        dirnames[:] = [
            d
            for d in sorted(dirnames)
            if d not in _IGNORED_DIR_NAMES and not d.endswith(".egg-info")
        ]
        for fname in sorted(filenames):
            if fname in _IGNORED_FILE_NAMES or fname.endswith((".pyc", ".pyo", ".env")):
                continue
            fpath = Path(dirpath) / fname
            if fpath.is_file():
                walked.append(fpath)
    return walked


def scan_line(
    line: str,
    *,
    extra_patterns: tuple[str, ...] = (),
) -> list[str]:
    """Return finding descriptions for a single line of text."""
    findings: list[str] = []
    low = line.lower()
    n = len(low)

    # 1. Keyed digest scan for forbidden personal/org substrings
    cjk_set = _FORBIDDEN_DIGESTS_BY_LEN[2]
    for idx, ch in enumerate(low):
        code = ord(ch)
        if code >= 0x4E00 and idx + 2 <= n:
            if _digest_window(low[idx : idx + 2]) in cjk_set:
                findings.append(f"forbidden personal CJK identifier at col {idx + 1}")
        elif ("a" <= ch <= "z") or ("0" <= ch <= "9"):
            for wlen in _ASCII_WINDOW_LENS:
                if idx + wlen <= n:
                    if _digest_window(low[idx : idx + wlen]) in _FORBIDDEN_DIGESTS_BY_LEN[wlen]:
                        findings.append(
                            f"forbidden personal ASCII identifier (len={wlen}) at col {idx + 1}"
                        )

    # 2. Structural home-directory path check (`/Users/<realname>` or `/home/<realname>`)
    for m in _USER_HOME_PATH_RE.finditer(line):
        uname = m.group(1)
        if uname.lower() not in _ALLOWED_DOC_USERS:
            findings.append(f"hardcoded user path '/Users/{uname}' or '/home/{uname}'")

    # 3. Private key header check
    if _PRIVATE_KEY_RE.search(line):
        findings.append("PEM private key header detected")

    # 4. Caller-supplied extra literal patterns
    for pat in extra_patterns:
        if pat and pat.lower() in low:
            findings.append(f"forbidden custom pattern matched ({len(pat)} chars)")

    return findings


def scan_repository(
    root: Path,
    *,
    extra_patterns: tuple[str, ...] = (),
) -> tuple[int, list[str]]:
    """Scan all non-ignored files in `root`, returning `(scanned_file_count, violations)`."""
    files = iter_repo_files(root)
    violations: list[str] = []
    seen_line_cache: dict[str, list[str]] = {}

    for fpath in files:
        rel = fpath.relative_to(root.resolve())
        try:
            raw = fpath.read_bytes()
        except OSError as exc:
            violations.append(f"{rel}:0: unreadable file ({exc})")
            continue

        if b"\x00" in raw:
            # Skip binary blobs
            continue

        text = raw.decode("utf-8", errors="replace")
        for lineno, line in enumerate(text.splitlines(), start=1):
            if not line.strip():
                continue
            cached = seen_line_cache.get(line)
            if cached is None:
                cached = scan_line(line, extra_patterns=extra_patterns)
                seen_line_cache[line] = cached
            for reason in cached:
                violations.append(f"{rel}:{lineno}: {reason}")

    return len(files), violations


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Verify repository files contain zero personal identifiers or leaked secrets.",
    )
    parser.add_argument(
        "--root",
        default=str(Path(__file__).resolve().parents[1]),
        help="Repository root directory to scan (default: repo root).",
    )
    parser.add_argument(
        "--pattern",
        action="append",
        default=[],
        help="Additional case-insensitive literal substring to forbid (repeatable).",
    )
    args = parser.parse_args(argv)

    env_extra = [
        p.strip()
        for p in os.environ.get("WXCLAW_EXTRA_FORBIDDEN", "").split(",")
        if p.strip()
    ]
    extra_patterns = tuple(p for p in (*args.pattern, *env_extra) if p)

    root = Path(args.root).resolve()
    count, violations = scan_repository(root, extra_patterns=extra_patterns)
    if violations:
        sys.stderr.write(
            f"FAILED: {len(violations)} sanitization violation(s) across {count} scanned files:\n"
        )
        for v in violations:
            sys.stderr.write(f"  - {v}\n")
        return 1

    sys.stdout.write(
        f"OK: scanned {count} files in {root.name} — 0 forbidden personal patterns found.\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
