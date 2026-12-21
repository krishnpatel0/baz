"""Reports filed while a duplicate check runs are checked too (port of Strix 7c19539)."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING, Any

from baz.tools.reporting import tool


if TYPE_CHECKING:
    import pytest


class _State:
    def __init__(self) -> None:
        self.reports: list[dict[str, Any]] = [{"id": "a", "title": "IDOR on orders"}]

    def get_existing_vulnerabilities(self) -> list[dict[str, Any]]:
        return list(self.reports)


def test_report_filed_during_the_check_is_checked_too(monkeypatch: pytest.MonkeyPatch) -> None:
    state = _State()
    calls: list[list[str]] = []

    async def fake_check(
        _candidate: dict[str, Any], existing: list[dict[str, Any]]
    ) -> dict[str, Any]:
        calls.append([r["id"] for r in existing])
        if len(calls) == 1:
            # Another agent files the same bug while this check is running.
            state.reports.append({"id": "b", "title": "IDOR on orders export"})
            return {"is_duplicate": False}
        return {"is_duplicate": True, "duplicate_id": "b", "confidence": 0.9}

    monkeypatch.setattr("baz.report.dedupe.check_duplicate", fake_check)
    dedupe, existing, _ = asyncio.run(tool._check_duplicate_of_filed(state, {"title": "IDOR"}))
    assert calls == [["a"], ["b"]]  # the second pass looks only at the new report
    assert dedupe["is_duplicate"] and dedupe["duplicate_id"] == "b"
    refusal = tool._duplicate_refusal(dedupe, existing)
    assert refusal["success"] is False and "IDOR on orders export" in refusal["error"]


def test_a_later_call_skips_reports_already_checked(monkeypatch: pytest.MonkeyPatch) -> None:
    state = _State()
    seen_batches: list[list[str]] = []

    async def fake_check(
        _candidate: dict[str, Any], existing: list[dict[str, Any]]
    ) -> dict[str, Any]:
        seen_batches.append([r["id"] for r in existing])
        return {"is_duplicate": False}

    monkeypatch.setattr("baz.report.dedupe.check_duplicate", fake_check)
    _, _, checked = asyncio.run(tool._check_duplicate_of_filed(state, {"title": "x"}))
    asyncio.run(tool._check_duplicate_of_filed(state, {"title": "x"}, checked))
    assert seen_batches == [["a"]]  # nothing new was filed, so no second check
