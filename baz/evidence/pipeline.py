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
import re
from dataclasses import dataclass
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
    from collections.abc import Callable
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
    warnings.extend(class_evidence_warnings(bundle, results, title=title, cwe=cwe))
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
            prompt=f"pentester@baz-sandbox:~/{bundle.root.name}$ ",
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


@dataclass(frozen=True, slots=True)
class EvidenceNeed:
    """One piece of proof a triager expects for a bug class."""

    shows: str
    """What the screenshot must show, as told to the agent."""
    met: Callable[[list[StepResult], set[str]], bool]
    """Whether the passing steps / folder already show it."""


_SAME_PROOF = {"http": {"http", "exchange"}, "browser": {"browser", "screenshot"}}


def _passing(results: list[StepResult], kind: str | None = None) -> list[StepResult]:
    """Passing steps; a history exchange counts as `http`, a live shot as `browser`."""
    kinds = _SAME_PROOF.get(kind or "", {kind})
    return [r for r in results if r.ok and (kind is None or r.kind in kinds)]


def _seen(results: list[StepResult], pattern: str, kind: str | None = None) -> bool:
    regex = re.compile(pattern, re.IGNORECASE | re.MULTILINE)
    return any(
        regex.search(f"{r.observed}\n{r.request}\n{r.command}\n{r.url}\n{r.script}")
        for r in _passing(results, kind)
    )


def _has_control(results: list[StepResult]) -> bool:
    return any(r.control and r.ok for r in results)


_REQUEST_SHOT = (
    "the raw request and its response (an `http` step, or `curl -i` in a `command` step)"
)

# (class name, title/CWE pattern, what a triager needs to see). Checked at
# filing; a missing item comes back as a warning naming the exact step to add.
CLASS_EVIDENCE: tuple[tuple[str, str, tuple[EvidenceNeed, ...]], ...] = (
    (
        "open redirect",
        r"open.?redirect|unvalidated redirect|cwe-601",
        (
            EvidenceNeed(
                "the request with the attacker URL and the 30x response showing "
                "`Location: https://<attacker host>` (an `http` step; curl does not follow it)",
                lambda r, _f: (
                    _seen(r, r"HTTP/[\d.]+\s+30[1278][\s\S]*^location:", "http")
                    or _seen(r, r"^<?\s*location:\s*https?://", "command")
                ),
            ),
            EvidenceNeed(
                "a `screenshot` step that opens the crafted link and lands on the attacker "
                "domain, with the address bar showing it",
                lambda r, _f: bool(_passing(r, "browser")),
            ),
        ),
    ),
    (
        "XSS",
        r"\bxss\b|cross.?site scripting|cwe-79\b",
        (
            EvidenceNeed(
                "the request that stores or reflects the payload, with the payload visible "
                "unescaped in the response",
                lambda r, _f: bool(_passing(r, "http") or _passing(r, "command")),
            ),
            EvidenceNeed(
                "a `screenshot` step on the victim-side page whose `script` reads proof of "
                "execution (e.g. `() => window.__xss_marker || document.title`), with the "
                "page and address bar visible",
                lambda r, _f: bool(_passing(r, "browser")),
            ),
        ),
    ),
    (
        "access-control / IDOR",
        r"idor|insecure direct object|bola|broken (object|function).level|"
        r"privilege escalation|authori[sz]ation bypass|access control|"
        r"cwe-(639|284|285|862|863|269)\b",
        (
            EvidenceNeed(
                "a control step (`control: true`): the owner/admin reading the object, or the "
                "attacker refused on an object or action they should not reach",
                lambda r, _f: _has_control(r),
            ),
            EvidenceNeed(
                "the attacker's own session doing it: the request carrying the attacker's "
                "token/cookie and the victim's id, and the victim's data or the change in the "
                "response",
                lambda r, _f: len([x for x in _passing(r) if not x.control]) >= 1,
            ),
            EvidenceNeed(
                "for a write/delete: a final step re-reading the object as the victim/owner "
                "showing it changed",
                lambda r, _f: len(_passing(r)) >= 3,
            ),
        ),
    ),
    (
        "SSRF",
        r"\bssrf\b|server.?side request forgery|cwe-918",
        (
            EvidenceNeed(
                _REQUEST_SHOT + " with your URL in the parameter",
                lambda r, _f: bool(_passing(r, "http") or _passing(r, "command")),
            ),
            EvidenceNeed(
                "proof the server fetched it: the internal response body (metadata, internal "
                "page), or your listener's log of the incoming request from the target's IP "
                "(a `command` step printing it)",
                lambda r, _f: (
                    _seen(
                        r,
                        r"ami-id|instance-id|computeMetadata|169\.254|"
                        r"interactsh|oast|collaborator|received|user-agent:.*(python|java|go-http|curl)",
                    )
                    or len(_passing(r)) >= 2
                ),
            ),
        ),
    ),
    (
        "SQL injection",
        r"sql.?injection|\bsqli\b|cwe-89\b",
        (
            EvidenceNeed(
                "two contrasting responses side by side: a true vs false condition, or a "
                "`SLEEP(5)` vs `SLEEP(0)` timing (show the elapsed time), or a database "
                "error naming the engine",
                lambda r, _f: len(_passing(r)) >= 2,
            ),
            EvidenceNeed(
                "a harmless extraction proving control: `version()`, `current_user`, or the "
                "database name returned by the injection",
                lambda r, _f: _seen(
                    r,
                    r"version|current_user|user\(\)|database\(\)|"
                    r"@@|pg_|sqlite_|information_schema",
                ),
            ),
        ),
    ),
    (
        "CSRF",
        r"\bcsrf\b|cross.?site request forgery|cwe-352",
        (
            EvidenceNeed(
                "the attacker's HTML PoC page attached (`file` step or evidence_files .html)",
                lambda _r, f: any(name.endswith((".html", ".htm")) for name in f),
            ),
            EvidenceNeed(
                "a `screenshot` step where the victim's logged-in browser opens that page, then "
                "a step showing the victim's account changed",
                lambda r, _f: bool(_passing(r, "browser")) and len(_passing(r)) >= 2,
            ),
        ),
    ),
    (
        "CORS",
        r"\bcors\b|cross.?origin resource|cwe-942|cwe-346",
        (
            EvidenceNeed(
                "a request with `Origin: https://attacker.example` and the response with "
                "`Access-Control-Allow-Origin: https://attacker.example` and "
                "`Access-Control-Allow-Credentials: true` plus sensitive data",
                lambda r, _f: _seen(r, r"access-control-allow-origin:\s*https?://"),
            ),
            EvidenceNeed(
                "a `screenshot` step on an attacker-origin page whose script fetches the data "
                "with credentials and prints it",
                lambda r, _f: bool(_passing(r, "browser")),
            ),
        ),
    ),
    (
        "account takeover",
        r"account takeover|\bato\b|password reset|reset token|session hijack",
        (
            EvidenceNeed(
                "the attacker's request(s) that hijack the account (reset, email change, "
                "token use)",
                lambda r, _f: bool(_passing(r, "http") or _passing(r, "command")),
            ),
            EvidenceNeed(
                "the end state: a `screenshot` step logged in as the victim account (its "
                "email/name visible), or the victim's profile API returning to the attacker",
                lambda r, _f: bool(_passing(r, "browser")) or len(_passing(r)) >= 3,
            ),
        ),
    ),
    (
        "file upload",
        r"file upload|unrestricted upload|upload.*(rce|xss|bypass)|cwe-434",
        (
            EvidenceNeed(
                "the upload request with the crafted file and the server accepting it",
                lambda r, _f: bool(_passing(r, "http") or _passing(r, "command")),
            ),
            EvidenceNeed(
                "fetching the stored file from its public URL showing it is served (and "
                "executed/rendered) from the target's origin — `http` or `browser` step",
                lambda r, _f: len(_passing(r)) >= 2,
            ),
        ),
    ),
    (
        "subdomain takeover",
        r"subdomain takeover|dangling (cname|dns)",
        (
            EvidenceNeed(
                "DNS proof: `dig CNAME <sub>` (a `command` step) showing the dangling target",
                lambda r, _f: _seen(r, r"\bdig\b|cname|nslookup|host ", "command"),
            ),
            EvidenceNeed(
                "a `screenshot` step on the subdomain serving your own harmless claim page",
                lambda r, _f: bool(_passing(r, "browser")),
            ),
        ),
    ),
    (
        "clickjacking",
        r"clickjack|ui redress|cwe-1021",
        (
            EvidenceNeed(
                "the HTML PoC page that frames the sensitive action, attached",
                lambda _r, f: any(name.endswith((".html", ".htm")) for name in f),
            ),
            EvidenceNeed(
                "a `screenshot` step showing the target framed inside the attacker page with "
                "the sensitive button under the decoy",
                lambda r, _f: bool(_passing(r, "browser")),
            ),
        ),
    ),
    (
        "race condition",
        r"race condition|toctou|limit overrun|cwe-362",
        (
            EvidenceNeed(
                "the parallel burst (a `command` step running the race PoC) with each "
                "response's status printed",
                lambda r, _f: bool(_passing(r, "command")),
            ),
            EvidenceNeed(
                "the resulting state read back once afterwards (balance, count, coupon uses) "
                "showing the limit exceeded, plus a sequential control",
                lambda r, _f: len(_passing(r)) >= 2,
            ),
        ),
    ),
    (
        "information disclosure",
        r"information disclosure|exposure of sensitive|data exposure|leak|cwe-200|cwe-532",
        (
            EvidenceNeed(
                _REQUEST_SHOT + " with the sensitive data visible in the response",
                lambda r, _f: bool(_passing(r, "http") or _passing(r, "command")),
            ),
        ),
    ),
)


def class_evidence_warnings(
    bundle: Any, results: list[StepResult], *, title: str, cwe: str | None
) -> list[str]:
    """The screenshots a triager expects for this bug class that are not here yet."""
    text = f"{title or ''} {cwe or ''}".lower()
    files = {capture.path for capture in bundle.captures}
    for name, pattern, needs in CLASS_EVIDENCE:
        if not re.search(pattern, text):
            continue
        missing = [need.shows for need in needs if not need.met(results, files)]
        if not missing:
            return []
        items = "; ".join(f"({i}) {item}" for i, item in enumerate(missing, start=1))
        return [
            f"Evidence for a {name} finding is incomplete. A triager needs to see: {items}. "
            "Add these with capture_evidence (each becomes a screenshot in the report)."
        ]
    return []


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
