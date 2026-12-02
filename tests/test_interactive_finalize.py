"""Quitting the TUI must never start end-of-scan work.

An interactive root parks after ``finish_scan``; quitting cancels the park,
which returns normally. Finalization (a fresh verification container plus
model calls) used to run at that moment, after the TUI had left the screen:
the terminal hung, a new container appeared, and a second Ctrl-C stranded both.
"""

from __future__ import annotations

import asyncio
from typing import Any

import pytest

from baz.core import runner
from baz.core.agents import AgentCoordinator
from baz.evidence import run_verify
from baz.runtime import session_manager
from tests.test_runner_interrupt import _wire_runner


def _finalize_recorder(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    calls: list[str] = []

    async def _finalize(**kwargs: Any) -> None:
        calls.append(kwargs["scan_id"])

    monkeypatch.setattr(runner, "_finalize_findings", _finalize)
    return calls


@pytest.mark.asyncio
async def test_quitting_an_interactive_scan_does_not_finalize(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    _wire_runner(monkeypatch, tmp_path)
    calls = _finalize_recorder(monkeypatch)

    async def _parked_then_quit(*_args: Any, **_kwargs: Any) -> None:
        return None  # what a parked root does when the TUI cancels it

    monkeypatch.setattr(runner, "run_agent_loop", _parked_then_quit)
    await runner.run_baz_scan(
        scan_config={"targets": [], "scan_mode": "deep"},
        scan_id="scan-test",
        image="img",
        coordinator=AgentCoordinator(),
        interactive=True,
    )
    assert calls == []


@pytest.mark.asyncio
async def test_headless_scan_still_finalizes(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Any
) -> None:
    _wire_runner(monkeypatch, tmp_path)
    calls = _finalize_recorder(monkeypatch)

    async def _finished(*_args: Any, **_kwargs: Any) -> None:
        return None

    monkeypatch.setattr(runner, "run_agent_loop", _finished)
    await runner.run_baz_scan(
        scan_config={"targets": [], "scan_mode": "deep"},
        scan_id="scan-test",
        image="img",
        coordinator=AgentCoordinator(),
        interactive=False,
    )
    assert calls == ["scan-test"]


@pytest.mark.asyncio
async def test_interactive_root_finishing_finalizes_once_while_the_tui_is_up(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = _finalize_recorder(monkeypatch)
    coordinator = AgentCoordinator()
    coordinator.statuses["root"] = "running"

    watch = asyncio.create_task(
        runner._finalize_when_root_completes(
            coordinator=coordinator,
            root_id="root",
            scan_id="scan-test",
            image="img",
            status_sink=None,
            sandbox_session=None,
            verify=True,
            poll_seconds=0.01,
        )
    )
    await asyncio.sleep(0.05)
    assert calls == []
    coordinator.statuses["root"] = "completed"
    await asyncio.sleep(0.05)
    assert calls == ["scan-test"]  # once, not on every poll
    coordinator.statuses["root"] = "running"  # the user messaged it
    await asyncio.sleep(0.05)
    coordinator.statuses["root"] = "completed"
    await asyncio.sleep(0.05)
    assert calls == ["scan-test", "scan-test"]
    watch.cancel()
    with pytest.raises(asyncio.CancelledError):
        await watch


@pytest.mark.asyncio
async def test_verifier_container_is_removed_by_label_even_when_cancelled(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    reaped: list[str] = []
    started = asyncio.Event()

    async def _cleanup(_scan_id: str) -> None:
        return None  # never cached: cancelled while starting

    def _reap(scan_id: str | None = None) -> int:
        reaped.append(str(scan_id))
        return 1

    async def _verify_forever(*_args: Any, **_kwargs: Any) -> list[Any]:
        started.set()
        await asyncio.sleep(3600)
        return []

    monkeypatch.setattr(session_manager, "cleanup", _cleanup)
    monkeypatch.setattr(session_manager, "reap_stale_containers", _reap)
    monkeypatch.setattr(run_verify, "verify_findings", _verify_forever)

    class _State:
        def get_existing_vulnerabilities(self) -> list[dict[str, Any]]:
            return [{"id": "vuln-0001", "reproduction": {"script": "true"}}]

    task = asyncio.create_task(
        run_verify.run_verification_pass(scan_id="scan-test", image="img", report_state=_State())
    )
    await started.wait()
    task.cancel()
    with pytest.raises(asyncio.CancelledError):
        await task
    assert reaped == ["scan-test-verify"]
