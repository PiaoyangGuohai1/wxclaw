"""Non-secret Bot enum registry, Orca target mapping, and WeChat auto-header helpers."""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from wxclaw.config import default_state_dir, load_config

DEFAULT_BOTS_CONFIG_PATH = default_state_dir() / "bots.json"
DEFAULT_TASK_TITLE_MAX_LEN = 16

_STRIP_TITLE_RE = re.compile(r"[\x00-\x1f\x7f【】]+")
_COLLAPSE_WS_RE = re.compile(r"\s+")


@dataclass(frozen=True)
class BotProfile:
    slug: str
    display: str
    orca_target: str
    auto_header: bool
    aliases: tuple[str, ...] = ()


DEFAULT_BOT_PROFILES: dict[str, BotProfile] = {
    "front": BotProfile(
        slug="front",
        display="Front",
        orca_target="bot:front-desk",
        auto_header=False,
        aliases=("front-desk", "bot:front-desk"),
    ),
    "assistant": BotProfile(
        slug="assistant",
        display="Assistant",
        orca_target="bot:assistant",
        auto_header=True,
        aliases=("bot:assistant",),
    ),
    "work": BotProfile(
        slug="work",
        display="Work",
        orca_target="bot:work-assistant",
        auto_header=True,
        aliases=("bot:work-assistant",),
    ),
}

_REGISTRY_CACHE: dict[str, tuple[int | None, dict[str, BotProfile]]] = {}


def _merge_bot_entry(
    slug: str,
    raw_entry: dict[str, Any],
    base: BotProfile | None,
) -> BotProfile:
    clean_slug = slug.strip().lower()
    if not clean_slug:
        raise ValueError("Bot slug in bots.json must be non-empty")

    display = str(
        raw_entry.get("display") if "display" in raw_entry else (base.display if base else clean_slug)
    ).strip()
    orca_target = str(
        raw_entry.get("orca_target")
        if "orca_target" in raw_entry
        else (base.orca_target if base else "")
    ).strip()
    auto_header = bool(
        raw_entry["auto_header"]
        if "auto_header" in raw_entry
        else (base.auto_header if base else True)
    )
    if "aliases" in raw_entry:
        raw_aliases = raw_entry.get("aliases") or ()
        if not isinstance(raw_aliases, list):
            raise ValueError(f"Bot '{clean_slug}' aliases in bots.json must be a list")
        aliases = tuple(str(a).strip() for a in raw_aliases if str(a).strip())
    elif base is not None:
        aliases = base.aliases
    else:
        aliases = tuple(x for x in (display, orca_target) if x)

    return BotProfile(
        slug=clean_slug,
        display=display or clean_slug,
        orca_target=orca_target,
        auto_header=auto_header,
        aliases=aliases,
    )


def load_bot_registry(config_path: Path | None = None) -> dict[str, BotProfile]:
    """Load default bot profiles merged with (or replaced by) `<state_dir>/bots.json`."""
    target = (
        Path(config_path).expanduser()
        if config_path is not None
        else load_config().bots_path
    )
    cache_key = str(target)

    try:
        st = target.stat()
        mtime_ns: int | None = st.st_mtime_ns
    except FileNotFoundError:
        cached = _REGISTRY_CACHE.get(cache_key)
        if cached is not None and cached[0] is None:
            return dict(cached[1])
        fresh = dict(DEFAULT_BOT_PROFILES)
        _REGISTRY_CACHE[cache_key] = (None, fresh)
        return dict(fresh)

    cached = _REGISTRY_CACHE.get(cache_key)
    if cached is not None and cached[0] == mtime_ns:
        return dict(cached[1])

    raw_data = json.loads(target.read_text(encoding="utf-8"))
    if not isinstance(raw_data, dict):
        raise ValueError(f"Expected JSON object in {target}")

    replace_defaults = bool(raw_data.get("replace_defaults", False))
    if isinstance(raw_data.get("bots"), dict):
        entries_obj: dict[str, Any] = raw_data["bots"]
    else:
        entries_obj = {k: v for k, v in raw_data.items() if k != "replace_defaults"}

    merged: dict[str, BotProfile] = {} if replace_defaults else dict(DEFAULT_BOT_PROFILES)
    for raw_slug, raw_entry in entries_obj.items():
        if not isinstance(raw_entry, dict):
            continue
        clean_slug = str(raw_slug).strip().lower()
        merged[clean_slug] = _merge_bot_entry(clean_slug, raw_entry, merged.get(clean_slug))

    if not merged:
        raise ValueError(f"Bot registry in {target} must define at least one bot profile")

    _REGISTRY_CACHE[cache_key] = (mtime_ns, merged)
    return dict(merged)


def resolve_bot(raw: str, *, config_path: Path | None = None) -> BotProfile:
    """Resolve a bot slug or alias to its `BotProfile`, or raise `ValueError` listing allowed slugs."""
    registry = load_bot_registry(config_path)
    allowed_str = "|".join(registry.keys())
    candidate = (raw or "").strip()
    if not candidate:
        raise ValueError(f"--from-bot is required (allowed: {allowed_str})")

    cand_lower = candidate.lower()
    direct = registry.get(cand_lower)
    if direct is not None:
        return direct

    for profile in registry.values():
        if candidate == profile.display or cand_lower == profile.orca_target.lower():
            return profile
        for alias in profile.aliases:
            if candidate == alias or cand_lower == alias.lower():
                return profile

    raise ValueError(f"Unknown --from-bot {candidate!r}; allowed bots: {allowed_str}")


def sanitize_task_title(raw: str, max_len: int = DEFAULT_TASK_TITLE_MAX_LEN) -> str:
    """Strip newlines/control chars/`【`/`】`, collapse spaces, and cap at `max_len` chars."""
    if max_len <= 0:
        return ""
    cleaned = _COLLAPSE_WS_RE.sub(" ", raw or "")
    cleaned = _STRIP_TITLE_RE.sub("", cleaned)
    cleaned = _COLLAPSE_WS_RE.sub(" ", cleaned).strip()
    if len(cleaned) > max_len:
        cleaned = cleaned[:max_len].rstrip()
    return cleaned


def apply_auto_header(
    text: str,
    bot: BotProfile,
    task_title: str,
    *,
    no_header: bool = False,
) -> str:
    """Prepend `【{bot.display}｜{clean_title}】\\n` once before chunking when applicable."""
    if no_header or not bot.auto_header or not (text or "").strip():
        return text
    if text.lstrip().startswith(f"【{bot.display}"):
        return text
    clean_title = sanitize_task_title(task_title)
    header = f"【{bot.display}｜{clean_title}】\n" if clean_title else f"【{bot.display}】\n"
    return f"{header}{text}"


def render_starter_bots_json() -> str:
    """Render starter `<state_dir>/bots.json` created by `wxclaw init`."""
    payload = {
        "replace_defaults": False,
        "bots": {
            slug: {
                "display": profile.display,
                "orca_target": profile.orca_target,
                "auto_header": profile.auto_header,
                "aliases": list(profile.aliases),
            }
            for slug, profile in DEFAULT_BOT_PROFILES.items()
        },
    }
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"
