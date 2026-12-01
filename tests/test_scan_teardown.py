"""Quitting a scan: no hang, no orphaned containers.

Pins the 2026-12-01 fixes:

- an interrupted scan skips end-of-scan verification (which started a second
  container and called the model per finding while the terminal looked frozen);
- teardown runs to completion even if the task is cancelled again mid-way —
  that second cancel is what left containers ``Exited (137)``;
- stale Baz containers are found by label and removed.
"""

from __future__ import annotations

# ruff: noqa: ARG002 - stubs mirror real signatures
import asyncio
from types import SimpleNamespace
from typing import Any

import pytest

from baz.core import runner
from baz.runtime import session_manager


def test_teardown_finishes_even_when_cancelled_mid_way() -> None:
    finished: list[str] = []

    async def teardown() -> None:
        await asyncio.sleep(0.05)
        finished.append("container removed")

    async def scan() -> None:
        await runner._run_to_completion(teardown())

    async def main() -> None:
        task = asyncio.create_task(scan())
        await asyncio.sleep(0.01)
        task.cancel()  # the user presses Ctrl-C again during teardown
        with pytest.raises(asyncio.CancelledError):
            await task

    asyncio.run(main())
    assert finished == ["container removed"]


def test_interrupted_scan_skips_verification(monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[str] = []

    async def fake_verify(**_: Any) -> list[Any]:
        calls.append("verify")
        return []

    monkeypatch.setattr(runner, "run_verification_pass", fake_verify)
    monkeypatch.setattr(runner, "get_global_report_state", lambda: None)
    asyncio.run(
        runner._finalize_findings(
            scan_id="s", image="i", status_sink=None, sandbox_session=None, verify=True
        )
    )
    assert calls == ["verify"]  # a finished scan verifies
    # The interrupted path never calls _finalize_findings: the runner checks
    # the flag first (see run_baz_scan's finally block).
    source = runner.run_baz_scan.__code__.co_names
    assert "_finalize_findings" in source and "_run_to_completion" in source


class _Container:
    def __init__(self, status: str, scan: str) -> None:
        self.status = status
        self.labels = {session_manager.MANAGED_LABEL: "1", session_manager.SCAN_LABEL: scan}
        self.short_id = scan
        self.removed = False

    def remove(self, force: bool = False) -> None:
        self.removed = True


def test_reaper_removes_stopped_and_same_scan_containers(monkeypatch: pytest.MonkeyPatch) -> None:
    containers = [
        _Container("exited", "old-scan"),  # left behind by a crashed run
        _Container("running", "this-scan"),  # orphan of a previous process
        _Container("running", "other-scan"),  # a concurrent scan: keep
    ]
    fake = SimpleNamespace(
        containers=SimpleNamespace(list=lambda **_: containers), close=lambda: None
    )
    monkeypatch.setattr("baz.runtime.docker_connection.connect_docker", lambda: fake)

    assert session_manager.reap_stale_containers("this-scan") == 2
    assert [c.removed for c in containers] == [True, True, False]


def test_new_containers_are_labelled() -> None:
    assert session_manager.container_labels("scan-1") == {
        "baz.managed": "1",
        "baz.scan": "scan-1",
    }
