"""The ``memory`` tool: shared, evidence-gated memory across runs and targets."""

from __future__ import annotations

import json
import shlex
from typing import Any

from agents import RunContextWrapper, function_tool

from baz.memory import store
from baz.report.state import get_global_report_state
from baz.tools.recon.sandbox import sandbox_exec


def _inner(ctx: RunContextWrapper) -> dict[str, Any]:
    return ctx.context if isinstance(ctx.context, dict) else {}


def _run_name() -> str:
    state = get_global_report_state()
    if state is None:
        return ""
    try:
        return state.get_run_dir().name
    except Exception:  # noqa: BLE001 - the run name is a label only
        return ""


def _report(report_id: str) -> dict[str, Any] | None:
    state = get_global_report_state()
    if state is None:
        return None
    return next((r for r in state.vulnerability_reports if str(r.get("id")) == report_id), None)


async def _file_ok(path: str) -> bool:
    if not path.startswith("/workspace/") or ".." in path:
        return False
    out = await sandbox_exec(f"test -s {shlex.quote(path)} && echo present", timeout=10)
    return "present" in out


async def _gate(refs: list[tuple[str, str]], *, need_report: bool) -> tuple[list[str], list[str]]:
    """(accepted refs, problems). Patterns need a filed finding; facts any proof."""
    accepted: list[str] = []
    problems: list[str] = []
    for kind, value in refs:
        if kind == "report":
            why = store.check_report(_report(value))
            if why:
                problems.append(f"report:{value}: {why}")
            else:
                accepted.append(f"report:{value}")
        elif kind == "file":
            if await _file_ok(value):
                accepted.append(f"file:{value}")
            else:
                problems.append(f"file:{value}: not a non-empty file under /workspace")
    if need_report and not any(a.startswith("report:") for a in accepted):
        problems.append("a pattern needs a filed finding as evidence (report:<id>)")
    if not accepted:
        problems.append("no usable evidence: cite report:<id> or file:/workspace/<path>")
    return accepted, problems


def _origin(inner: dict[str, Any], evidence: list[str]) -> dict[str, Any]:
    return {
        "target": store.target_key(inner),
        "run": _run_name(),
        "agent": str(inner.get("agent_name") or inner.get("agent_id") or ""),
        "date": store._now(),
        "evidence": evidence,
    }


def _out(payload: dict[str, Any]) -> str:
    return json.dumps(payload, indent=1, ensure_ascii=False)


@function_tool(timeout=60)
async def memory(  # noqa: PLR0911, PLR0912 - one branch per action
    ctx: RunContextWrapper,
    action: str = "recall",
    kind: str = "",
    title: str = "",
    bug_class: str = "",
    signature: str = "",
    test: str = "",
    text: str = "",
    control: str = "",
    dies_when: str = "",
    evidence: list[str] | None = None,
    entry_id: str = "",
    reason: str = "",
    query: str = "",
    include_dead: bool = False,
) -> str:
    """Shared memory across every run and target: proven bug patterns and target facts.

    Nothing enters without proof and every entry says when it stops being true.
    Load the skill ``shared_memory`` before writing.

    - ``recall``: live patterns from all targets plus this target's facts, best first,
      each with its hit rate and whether it was tested here (filter with ``query``,
      ``bug_class``, ``kind``).
    - ``remember``: store a ``pattern`` (a bug re-testable on other targets; evidence
      must include ``report:<id>`` of a finding the reviewers did not reject) or a
      ``fact`` about this target (evidence ``report:<id>`` or ``file:/workspace/...``).
      ``signature``, ``test``, ``control`` and ``dies_when`` are required. Patterns
      are generic: no hostnames, IDs or tokens of this target in signature or test.
    - ``confirm``: the pattern ``entry_id`` was found again here (evidence ``report:<id>``).
    - ``miss``: the pattern was tested here and is not present (``reason`` says what was
      tried; a ``file:`` with the responses helps).
    - ``kill``: its ``dies_when`` happened (fixed, behaviour changed, was a false
      positive): ``reason`` plus evidence. Dead entries are no longer recalled.

    Args:
        action: recall, remember, confirm, miss or kill.
        kind: pattern or fact (remember; optional filter for recall).
        title: One line naming the bug or fact.
        bug_class: idor, ssrf, xss, auth, business_logic, waf, ... (lower case).
        signature: What tells an agent the same bug may exist on another target (tech,
            endpoint shape, parameter, header, flow), or for a fact, what it is about.
        test: The exact steps and requests that prove it, with placeholders.
        text: Anything else worth knowing: why it worked, what blocked it at first.
        control: The normal behaviour it was measured against.
        dies_when: What would make it false (patched, header added, different response).
        evidence: Refs: ``report:<id>``, ``file:/workspace/<path>``.
        entry_id: The memory entry for confirm, miss and kill.
        reason: Why (miss, kill).
        query: Words to match for recall.
        include_dead: Recall dead entries too.
    """
    if not store.enabled():
        return _out({"error": "shared memory is disabled (BAZ_MEMORY=off)"})
    inner = _inner(ctx)
    target = store.target_key(inner)
    action = action.strip().lower()
    refs = store.parse_refs(evidence or [])

    if action == "recall":
        rows = store.recall(
            target=target,
            query=query,
            bug_class=bug_class,
            kind=kind.strip().lower(),
            include_dead=include_dead,
        )
        return _out({"target": target, "count": len(rows), "entries": rows})

    if action == "remember":
        kind = kind.strip().lower()
        if kind not in store.KINDS:
            return _out({"error": "kind must be pattern or fact"})
        missing = [
            name
            for name, value in (
                ("title", title),
                ("signature", signature),
                ("test", test),
                ("control", control),
                ("dies_when", dies_when),
            )
            if not value.strip()
        ]
        if missing:
            return _out({"error": f"missing: {', '.join(missing)}", "stored": False})
        accepted, problems = await _gate(refs, need_report=kind == "pattern")
        has_report = any(a.startswith("report:") for a in accepted)
        if not accepted or (kind == "pattern" and not has_report):
            return _out({"stored": False, "rejected": problems})
        new_entry: dict[str, Any] = {
            "kind": kind,
            "target": target,
            "bug_class": store.clean(bug_class, 60).lower(),
            "title": store.clean(title, 200),
            "signature": store.clean(signature),
            "test": store.clean(test),
            "text": store.clean(text),
            "control": store.clean(control, 600),
            "dies_when": store.clean(dies_when, 600),
            "origin": _origin(inner, accepted),
        }
        saved, created = store.remember(new_entry)
        result: dict[str, Any] = {
            "stored": True,
            "id": saved["id"],
            "new": created,
            "note": "new entry"
            if created
            else "same signature already live: added as a confirmation",
        }
        if problems:
            result["ignored_refs"] = problems
        return _out(result)

    if action in {"confirm", "miss", "kill"}:
        entry = store.get(entry_id.strip())
        if entry is None:
            return _out({"error": f"no memory entry {entry_id!r}"})
        if action == "confirm":
            accepted, problems = await _gate(refs, need_report=True)
            if not any(a.startswith("report:") for a in accepted):
                return _out({"updated": False, "rejected": problems})
            record = _origin(inner, accepted)
            added: list[bool] = []
            store.update(
                entry["id"], lambda e: added.append(store._add_once(e, "confirmations", record))
            )
        elif action == "miss":
            if not reason.strip():
                return _out({"error": "say what was tested in reason"})
            accepted, _ = await _gate(refs, need_report=False) if refs else ([], [])
            record = {**_origin(inner, accepted), "note": store.clean(reason, 600)}
            added = []
            store.update(entry["id"], lambda e: added.append(store._add_once(e, "misses", record)))
        else:
            if not reason.strip():
                return _out({"error": "kill needs a reason: which dies_when condition happened"})
            accepted, problems = await _gate(refs, need_report=False)
            if not accepted:
                return _out({"updated": False, "rejected": problems})
            death = {**_origin(inner, accepted), "reason": store.clean(reason, 600)}

            def _kill(e: dict[str, Any]) -> None:
                e["status"] = "dead"
                e["death"] = death

            store.update(entry["id"], _kill)
            return _out({"updated": True, "id": entry["id"], "status": "dead"})
        fresh = store.get(entry["id"]) or entry
        return _out(
            {
                "updated": bool(added and added[0]),
                "id": entry["id"],
                "note": "recorded" if added and added[0] else "already recorded for this target",
                "hit_rate": store.summary(fresh, target)["hit_rate"],
            }
        )

    return _out({"error": "action must be recall, remember, confirm, miss or kill"})
