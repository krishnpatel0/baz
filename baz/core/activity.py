"""What the agents of the current scan have actually done, by tool and by agent.

Two readers: the finish gate (a scan that never fingerprinted versions, never
opened a page and never consulted prior art is not finished) and the root
agent's supervision view (``view_agent_graph``: which agent is idle, which one
keeps hitting tool errors, which one has gone quiet). One scan runs per
process; :func:`reset` starts a new tally.
"""

from __future__ import annotations

import threading
import time
from collections import Counter
from dataclasses import dataclass, field


_lock = threading.Lock()
_tools: Counter[str] = Counter()
_finish_refusals = 0


@dataclass
class AgentActivity:
    calls: int = 0
    failures: int = 0
    failure_streak: int = 0
    last_tool: str = ""
    last_at: float = 0.0
    recent_errors: list[str] = field(default_factory=list)


_agents: dict[str, AgentActivity] = {}


def reset() -> None:
    global _finish_refusals  # noqa: PLW0603
    with _lock:
        _tools.clear()
        _agents.clear()
        _finish_refusals = 0


def record_tool(
    name: str, *, agent_id: str | None = None, failed: bool = False, error: str = ""
) -> None:
    with _lock:
        _tools[name] += 1
        if not agent_id:
            return
        record = _agents.setdefault(agent_id, AgentActivity())
        record.calls += 1
        record.last_tool = name
        record.last_at = time.time()
        if failed:
            record.failures += 1
            record.failure_streak += 1
            record.recent_errors = [*record.recent_errors[-2:], f"{name}: {error[:160]}"]
        else:
            record.failure_streak = 0


def looks_failed(result: object) -> tuple[bool, str]:
    """Whether a tool result reads as an error, and its first line."""
    if not isinstance(result, str):
        return False, ""
    head = result[:400]
    lowered = head.lower()
    failed = (
        lowered.startswith(("an error occurred", "error:", "exec_command:"))
        or '"success": false' in lowered
        or '"error":' in lowered
    )
    return failed, head.splitlines()[0] if failed and head else ""


def agent_health(agent_id: str) -> dict[str, object]:
    with _lock:
        record = _agents.get(agent_id)
        if record is None:
            return {"calls": 0}
        idle = int(time.time() - record.last_at) if record.last_at else None
        return {
            "calls": record.calls,
            "failures": record.failures,
            "failure_streak": record.failure_streak,
            "last_tool": record.last_tool,
            "idle_seconds": idle,
            "recent_errors": list(record.recent_errors),
        }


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
