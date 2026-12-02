"""What the agents of the current scan have actually done, by tool.

The finish gate reads it to tell a deep scan from a shallow one: a scan that
never fingerprinted versions, never opened a page and never touched half the
bug classes it set out to test is not finished, however confident the root
agent sounds. One scan runs per process; :func:`reset` starts a new tally.
"""

from __future__ import annotations

import threading
from collections import Counter


_lock = threading.Lock()
_tools: Counter[str] = Counter()
_finish_refusals = 0


def reset() -> None:
    global _finish_refusals  # noqa: PLW0603
    with _lock:
        _tools.clear()
        _finish_refusals = 0


def record_tool(name: str) -> None:
    with _lock:
        _tools[name] += 1


def tool_count(*names: str) -> int:
    with _lock:
        return sum(_tools[n] for n in names)


def prefix_count(prefix: str) -> int:
    with _lock:
        return sum(count for name, count in _tools.items() if name.startswith(prefix))


def snapshot() -> dict[str, int]:
    with _lock:
        return dict(_tools)


def note_finish_refusal() -> int:
    """Count a refused ``finish_scan``; returns how many there have been."""
    global _finish_refusals  # noqa: PLW0603
    with _lock:
        _finish_refusals += 1
        return _finish_refusals


def finish_refusals() -> int:
    with _lock:
        return _finish_refusals
