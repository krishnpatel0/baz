"""File-time evidence: capture the confirmed proof once, store it, seal it.

Called when a confirmed finding is filed (and by ``capture_evidence`` to add to
one). Nothing is gathered while the agent explores; everything here comes from
the moment the bug is known to work:

1. the agent's ``evidence_steps`` — re-run once by the harness and rendered as
   the terminal / request-response / browser screenshots a triager expects
   (see :mod:`baz.evidence.capture`);
2. without steps, the reproduction the gate just ran becomes step 1 — its
   script and terminal output rendered the same way — plus the proxy exchanges
   for the finding's endpoint;
3. the payloads and impact sample the agent supplied, and any files it names;
4. the seal — one record of what the finding is and what proves it.

Nothing in here may raise into the caller: an artifact that could not be
written is a packaging gap, reported back as a warning.
"""

from __future__ import annotations

import logging
from typing import TYPE_CHECKING, Any

from baz.evidence import render
from baz.evidence.capture import StepResult, capture_steps, excerpt
from baz.evidence.gather import (
    capture_http_exchange,
    capture_recent_exchanges,
    copy_evidence_files,
)
from baz.evidence.repro import clean_script


if TYPE_CHECKING:
    from pathlib import Path

logger = logging.getLogger(__name__)


async def attach_finding_evidence(
    bundle: Any,
    *,
    bundle_dir: Path,
    report_state: Any,
    report_id: str,
    title: str,
    severity: str,
    cvss_score: float,
    target: str,
    endpoint: str | None,
    method: str | None,
    cwe: str | None,
    cve: str | None,
    impact: str,
    http_exchange_ids: list[str] | None,
    evidence_files: list[str] | None,
    sandbox_session: Any,
    payloads: list[dict[str, Any]] | None = None,
    impact_samples: list[Any] | None = None,
    impact_total_seen: int | None = None,
    agent_id: str | None = None,
    repro_script: str | None = None,
    repro_result: Any = None,
    evidence_steps: list[dict[str, Any]] | None = None,
    step_results: list[StepResult] | None = None,
    browser_runtime: Any = None,
    gather_defaults: bool = True,
) -> tuple[list[str], list[str]]:
    """Record, capture and seal one finding's evidence.

    Returns ``(artifact_paths, warnings)``. Step outcomes accumulate in
    ``step_results`` when given; steps already captured by the caller are
    passed in there pre-filled and are not re-run.
    """
    warnings = _store_artifacts(
        bundle,
        payloads=payloads,
        impact_samples=impact_samples,
        impact_total_seen=impact_total_seen,
    )
    results = step_results if step_results is not None else []
    if evidence_steps:
        start = 1 + max((r.number for r in results), default=0)
        results.extend(
            await capture_steps(
                bundle,
                evidence_steps,
                sandbox_session=sandbox_session,
                browser_runtime=browser_runtime,
                agent_id=agent_id or "agent",
                start_number=start,
            )
        )
    if gather_defaults and not results:
        repro_step = _repro_as_step(bundle, repro_script, repro_result)
        if repro_step is not None:
            results.append(repro_step)
    cited = [i.strip() for i in http_exchange_ids or [] if isinstance(i, str) and i.strip()]
    for exchange_id in cited:
        try:
            await capture_http_exchange(bundle, exchange_id)
        except Exception:
            logger.exception("could not capture HTTP exchange %s", exchange_id)
            warnings.append(f"HTTP exchange {exchange_id} could not be captured.")
    if gather_defaults and not cited and not any(r.kind == "http" for r in results):
        try:
            await capture_recent_exchanges(bundle, target=target, endpoint=endpoint)
        except Exception:  # noqa: BLE001 - the proxy is optional evidence
            logger.debug("automatic exchange capture failed", exc_info=True)
    warnings.extend(
        await copy_evidence_files(bundle, sandbox_session=sandbox_session, paths=evidence_files)
    )
    warnings.extend(_step_warnings(results))
    warnings.extend(_coverage_warnings(bundle, results, impact=impact, severity=severity))
    _seal(
        bundle,
        steps=results,
        report_id=report_id,
        title=title,
        severity=severity,
        cvss_score=cvss_score,
        target=target,
        endpoint=endpoint,
        method=method,
        cwe=cwe,
        cve=cve,
        impact=impact,
        http_exchange_ids=http_exchange_ids,
        evidence_files=evidence_files,
    )
    _record_on_report(report_state, report_id, bundle_dir, results)
    return [capture.path for capture in bundle.captures], warnings


def _repro_as_step(bundle: Any, script: str | None, result: Any) -> StepResult | None:
    """Turn the gate's own reproduction run into step 1, without re-running it."""
    if not script or not str(script).strip() or result is None:
        return None
    body = clean_script(str(script))
    output = "\n".join(
        part for part in (getattr(result, "stdout", ""), getattr(result, "stderr", "")) if part
    )
    is_python = body.lstrip().startswith(("import ", "from ", "#!/usr/bin/env python"))
    script_name = "poc.py" if is_python else "poc.sh"
    step = StepResult(
        number=1,
        title="Reproduction script run by the harness",
        kind="command",
        command=f"{'python3' if is_python else 'bash'} {script_name}",
        ok=str(getattr(result, "verdict", "")) == "reproduced",
        shows="the PoC script and its terminal output",
        observed=excerpt(output, None),
    )
    try:
        image = render.render_terminal(
            step.command,
            output or "(no output)",
            title=f"Step 1 · {step.title}",
            exit_code=getattr(result, "exit_code", None),
        )
        for name, data, kind, caption in (
            ("01-reproduction.png", image, "screenshot", step.shows),
            (script_name, body.encode("utf-8") + b"\n", "payload", "PoC script"),
        ):
            target = bundle.root / name
            target.write_bytes(data)
            bundle.register(target, kind=kind, label=caption, step=1)
            step.artifacts.append({"file": name, "caption": caption})
    except (OSError, ValueError):
        logger.exception("could not render the reproduction step")
    return step


def _step_warnings(results: list[StepResult]) -> list[str]:
    warnings = []
    for result in results:
        if result.ok:
            continue
        reason = result.error or (
            f"expected text {result.expect!r} not found" if result.expect else "step failed"
        )
        warnings.append(
            f"Step {result.number} ({result.title}) did not reproduce: {reason}. "
            "It is kept as a record but not cited as proof; fix it and call capture_evidence."
        )
    return warnings


_DATA_EXPOSURE_WORDS = (
    "pii",
    "personal",
    "leak",
    "exposure",
    "exposed",
    "disclos",
    "dump",
    "idor",
    "bola",
    "email",
    "phone",
    "customer",
    "user data",
)


def _coverage_warnings(
    bundle: Any, results: list[StepResult], *, impact: str, severity: str
) -> list[str]:
    """Tell the agent which proof a triager will ask for and is not here yet."""
    kinds = {capture.kind for capture in bundle.captures}
    warnings: list[str] = []
    text = (impact or "").lower()
    has_data = bool(kinds & {"impact", "file"})
    if any(word in text for word in _DATA_EXPOSURE_WORDS) and not has_data:
        warnings.append(
            "This reads as a data-exposure finding but carries no data sample. Add "
            "impact_samples (10-20 real records) + impact_total_seen, or an 'http' / 'file' "
            "evidence step that saves the leaked export, via capture_evidence."
        )
    proving = [r for r in results if r.ok and not r.control]
    if str(severity).lower() in {"high", "critical"} and not proving:
        warnings.append(
            "A high/critical finding with no passing evidence step will be asked for proof. "
            "Call capture_evidence with the steps that reproduce it."
        )
    return warnings


def _store_artifacts(
    bundle: Any,
    *,
    # Agent-supplied JSON: entries are checked one by one below.
    payloads: list[Any] | None,
    impact_samples: list[Any] | None,
    impact_total_seen: int | None,
) -> list[str]:
    """Write the exact payloads and the bounded impact sample."""
    warnings: list[str] = []
    for index, entry in enumerate(payloads or [], start=1):
        if not isinstance(entry, dict):
            continue
        content = entry.get("content")
        if not isinstance(content, str) or not content.strip():
            continue
        try:
            bundle.record_payload(
                content,
                label=str(entry.get("label") or f"payload-{index}"),
                step=index,
                language=entry.get("language"),
                produced=str(entry.get("produced") or ""),
            )
        except (OSError, ValueError):
            logger.exception("could not store payload %d", index)
            warnings.append(f"Payload {index} could not be stored.")

    if impact_samples:
        try:
            bundle.record_impact(impact_samples, total_seen=impact_total_seen)
        except (OSError, ValueError):
            logger.exception("could not store impact sample")
            warnings.append("The impact sample could not be stored.")
    return warnings


def _seal(bundle: Any, *, steps: list[StepResult], **record: Any) -> None:
    """Write the ``finding.json`` the report renders from."""
    try:
        bundle.seal(
            {
                "id": record["report_id"],
                "title": record["title"],
                "severity": record["severity"],
                "cvss": record["cvss_score"],
                "target": record["target"],
                "endpoint": record["endpoint"],
                "method": record["method"],
                "cwe": record["cwe"],
                "cve": record["cve"],
                "impact": record["impact"],
                "http_exchange_ids": record.get("http_exchange_ids") or [],
                "evidence_files": list(record.get("evidence_files") or []),
                "evidence_steps": [step.to_record() for step in steps],
            }
        )
    except (OSError, ValueError):
        logger.exception("could not seal evidence bundle")


def _record_on_report(
    report_state: Any, report_id: str, bundle_dir: Path, steps: list[StepResult]
) -> None:
    """Point the finding at its bundle and its steps so the report renders them."""
    if report_state is None:
        return
    try:
        report_state.attach_evidence_bundle(report_id, str(bundle_dir))
        report_state.set_evidence_steps(report_id, [step.to_record() for step in steps])
    except Exception:  # noqa: BLE001 - losing the pointer must not lose the finding
        logger.debug("could not record evidence for %s", report_id, exc_info=True)
