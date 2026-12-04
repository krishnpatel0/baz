"""Session history rewrites (compaction) are atomic and never clobber new turns.

- a history rewrite commits in one SQLite transaction — the old
  ``clear_session`` + per-item ``add_items`` could leave an agent with an empty
  or half-written history if interrupted;
- a rewrite is skipped when a turn was appended while it was computing.
"""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any

import pytest

from baz.core.sessions import open_agent_session, replace_session_items


if TYPE_CHECKING:
    from pathlib import Path


def _result(text: str, call: str) -> dict[str, Any]:
    return {"type": "function_call_output", "call_id": call, "output": text}


def _note(call: str) -> dict[str, Any]:
    return {"type": "function_call", "call_id": call, "name": "create_note", "arguments": "{}"}


def _big(tag: str) -> str:
    return "\n".join(f"{tag} line {i} " + "x" * 80 for i in range(400))


def test_replace_is_one_transaction(tmp_path: Path) -> None:
    # Baz's session subclass; open_agent_session is typed as the SDK base class.
    session: Any = open_agent_session("a1", tmp_path / "agents.db")

    async def scenario() -> list[Any]:
        await session.add_items([{"role": "user", "content": "keep me"}])
        bad = [{"role": "user", "content": "new"}, {"unserialisable": object()}]
        with pytest.raises(TypeError):
            await session.replace_all_items(bad)  # fails mid-insert
        return list(await session.get_items())

    items = asyncio.run(scenario())
    session.close()
    assert items == [{"role": "user", "content": "keep me"}]  # rolled back, not emptied


def test_rewrite_is_skipped_when_a_turn_arrived_meanwhile(tmp_path: Path) -> None:
    session = open_agent_session("a1", tmp_path / "agents.db")

    async def scenario() -> tuple[bool, int]:
        await session.add_items(
            [{"role": "user", "content": "1"}, {"role": "user", "content": "2"}]
        )
        changed = await replace_session_items(
            session, [{"role": "user", "content": "rewritten"}], expected_len=1
        )
        return changed, len(await session.get_items())

    changed, count = asyncio.run(scenario())
    session.close()
    assert not changed
    assert count == 2
