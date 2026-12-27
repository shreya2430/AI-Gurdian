"""Claude Code PreToolUse hook entry point, started by hooks/guard."""

from __future__ import annotations

import sys


def main() -> int:
    """Read the hook payload and print nothing: no opinion yet."""
    sys.stdin.read()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
