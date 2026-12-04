"""Shell command logging and the autopilot that resumes a parked root."""

from __future__ import annotations

import logging
import types

import pytest

from baz.agents.factory import _log_shell_command
from baz.core import execution
from baz.core.agents import AgentCoordinator
from baz.recon import inventory


# --- shell commands are logged ----------------------------------------------


def test_shell_commands_reach_the_scan_log(caplog: pytest.LogCaptureFixture) -> None:
    ctx = types.SimpleNamespace(context={"agent_id": "abc123"})
    with caplog.at_level(logging.INFO, logger="baz.agents.factory"):
        _log_shell_command(ctx, {"cmd": "nmap -sV\n  example.com"})
    assert "exec_command agent=abc123: nmap -sV example.com" in caplog.text


@pytest.mark.asyncio
async def test_autopilot_resumes_a_root_that_still_owes_work() -> None:
    inventory.reset()
    coordinator = AgentCoordinator()
    coordinator.statuses["root"] = "waiting"
    context = {"parent_id": None, "scan_mode": "deep", "scan_targets": ["*.example.com"]}
    note = await execution._autopilot_note(coordinator, "root", context)
    assert note is not None
    assert note.startswith("[AUTOPILOT]")
    assert "Recon has not recorded anything" in note

    coordinator.statuses["root"] = "completed"
    assert await execution._autopilot_note(coordinator, "root", context) is None
    coordinator.statuses["root"] = "waiting"
    assert (
        await execution._autopilot_note(coordinator, "root", dict(context, parent_id="p")) is None
    )
    # A child still working wakes the root itself; no timer meanwhile.
    coordinator.statuses["child"] = "running"
    assert await execution._autopilot_note(coordinator, "root", context) is None
    coordinator.statuses["child"] = "completed"
    assert await execution._autopilot_note(coordinator, "root", context) is not None
