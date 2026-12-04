"""Ultra-fast CLI entrypoint (`<25ms` stdlib fast-path for `wxclaw guard-hook`)."""

from __future__ import annotations

import sys


def main(argv: list[str] | None = None) -> int:
    eff = sys.argv[1:] if argv is None else list(argv)
    if eff == ["guard-hook"]:
        from wxclaw.guard import main_guard_hook

        return main_guard_hook()

    from wxclaw.cli import main as cli_main

    return cli_main(eff)


if __name__ == "__main__":
    raise SystemExit(main())
