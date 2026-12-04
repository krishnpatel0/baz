"""Cold review of a filed finding by two independent reviewers.

The reviewers share nothing with the agent that wrote the report: their own
system prompts, none of the writer's instructions or history, only the finding
as filed (and the program's rules when there is a program). A reviewer handed
the writer's instructions rewrites the report instead of judging it; these read
it the way a triager does. One judges it as a bug bounty triager, the other as a
skeptical engineer trying to explain it away.

Verdicts are stamped on the finding (``reviews`` and ``review_status``) and
returned to the agent that filed it, so it can fix what they list. A finding
both reject is kept, visibly marked, never silently dropped.
``BAZ_REVIEW=off`` disables the reviews.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from pathlib import Path
from typing import Any

from agents.models.interface import ModelTracing

from baz.config import load_settings
from baz.config.models import configure_sdk_model_defaults
from baz.report.dedupe import _dedupe_model_settings, _extract_text, resolve_dedupe_model
from baz.report.state import get_global_report_state


logger = logging.getLogger(__name__)

VERDICTS = ("accept", "revise", "reject")
_FIELDS = (
    "title",
    "severity",
    "cvss",
    "cvss_breakdown",
    "target",
    "endpoint",
    "method",
    "cwe",
    "cve",
    "description",
    "impact",
    "technical_analysis",
    "poc_description",
    "poc_script_code",
    "evidence",
    "assumptions",
    "counterevidence",
    "confidence",
    "severity_change_conditions",
)
_FIELD_LIMIT = 6000
_POLICY_LIMIT = 8000

_OUTPUT_RULES = """
Respond with a single JSON object and nothing else:

{
  "verdict": "accept" | "revise" | "reject",
  "severity": "critical" | "high" | "medium" | "low" | "informational",
  "reasons": ["the specific reasons for the verdict"],
  "missing": ["what the report must add or prove to be accepted (empty if nothing)"]
}

- accept: a real, in-scope vulnerability with its impact demonstrated by the evidence.
- revise: probably real, but the report does not yet prove it or overstates it.
- reject: not a vulnerability, not in scope, not reproducible from what is shown,
  or a class the program does not pay for.
- severity is your own rating of what the evidence proves, not the reporter's.
Output ONLY the JSON object, no prose, no code fences."""

REVIEWERS: dict[str, str] = {
    "triager": (
        "You are a senior triager on a bug bounty platform. You read a researcher's "
        "report cold and decide whether you would accept it. You have seen thousands of "
        "reports; most are closed as informative, not applicable or duplicates of known "
        "behaviour.\n\n"
        "Check, in this order:\n"
        "1. Is there a real security consequence (data another user should not see, an "
        "action they should not be able to take, code execution, account takeover), not "
        "a theoretical one?\n"
        "2. Does the evidence in the report itself prove it: requests and responses, a "
        "control showing the normal behaviour, the impact actually reached? A claim the "
        "evidence does not show does not count.\n"
        "3. Could another triager reproduce it from the steps alone?\n"
        "4. Is the severity justified by what was proven, not by the worst case?\n"
        "5. Is it in scope and not on the program's non-qualifying list (rules below when "
        "given): self-XSS, missing headers, version banners, clickjacking on non-sensitive "
        "pages, CSRF on session-less actions, CORS without a credentialed read, rate "
        "limits without impact, and the like.\n" + _OUTPUT_RULES
    ),
    "skeptic": (
        "You are a skeptical security engineer at the company that received this report. "
        "Your job is to find the most plausible innocent explanation before anyone pays "
        "for it.\n\n"
        "Look for: behaviour that is intended or documented; test setup mistakes (the "
        "researcher's own session, cached responses, an account they control on both "
        "sides); data that is public anyway; a missing negative control; impact that "
        "depends on an unproven precondition (a stolen token, a victim action, a "
        "man-in-the-middle position); a payload that never executed in a real browser; a "
        "response that merely echoes input without consequence. If, after trying, you "
        "cannot explain it away and the evidence holds, accept it.\n" + _OUTPUT_RULES
    ),
}


def enabled() -> bool:
    value = os.environ.get("BAZ_REVIEW", "on").strip().lower()
    return value not in {"0", "off", "false", "no"}


def _clip(value: Any, limit: int = _FIELD_LIMIT) -> Any:
    if isinstance(value, str) and len(value) > limit:
        return value[:limit] + " [...]"
    return value


def review_input(report: dict[str, Any], policy: str = "") -> str:
    """What a reviewer sees: the finding as filed, its evidence results, the program rules."""
    finding = {k: _clip(report.get(k)) for k in _FIELDS if report.get(k) not in (None, "", [])}
    steps = report.get("evidence_steps") or report.get("steps") or []
    if isinstance(steps, list) and steps:
        finding["evidence_step_results"] = [
            {
                k: v
                for k, v in {
                    "title": s.get("title"),
                    "control": s.get("control"),
                    "shows": s.get("shows"),
                    "passed": s.get("ok", s.get("passed")),
                    "request": _clip(s.get("request") or s.get("command") or s.get("url"), 1500),
                    "observed": _clip(s.get("observed"), 1500),
                    "error": s.get("error"),
                }.items()
                if v not in (None, "", [])
            }
            for s in steps[:12]
            if isinstance(s, dict)
        ]
    parts = [
        "Review this vulnerability report as filed:\n",
        json.dumps(finding, indent=2, ensure_ascii=False, default=str),
    ]
    if policy.strip():
        parts.append("\n\nThe program's rules (scope, exclusions, non-qualifying issues):\n")
        parts.append(_clip(policy, _POLICY_LIMIT))
    parts.append("\n\nRespond with ONLY the JSON object described in the system prompt.")
    return "".join(parts)


def parse_verdict(content: str) -> dict[str, Any]:
    text = content.strip()
    start, end = text.find("{"), text.rfind("}")
    if start == -1 or end <= start:
        raise ValueError(f"no JSON object in review: {content[:300]}")
    parsed = json.loads(text[start : end + 1])
    verdict = str(parsed.get("verdict") or "").strip().lower()
    if verdict not in VERDICTS:
        raise ValueError(f"unknown verdict {verdict!r}")
    return {
        "verdict": verdict,
        "severity": str(parsed.get("severity") or "").strip().lower()[:20],
        "reasons": [str(r)[:400] for r in (parsed.get("reasons") or [])][:6],
        "missing": [str(m)[:400] for m in (parsed.get("missing") or [])][:6],
    }


def combine(reviews: list[dict[str, Any]]) -> str:
    """accepted (all accept), rejected (all reject), otherwise needs_work."""
    verdicts = [r.get("verdict") for r in reviews if r.get("verdict") in VERDICTS]
    if not verdicts:
        return "unreviewed"
    if all(v == "accept" for v in verdicts):
        return "accepted"
    if all(v == "reject" for v in verdicts):
        return "rejected"
    return "needs_work"


async def _one_review(name: str, prompt: str, user_msg: str) -> dict[str, Any]:
    settings = load_settings()
    dedupe = settings.dedupe
    model_name = ((dedupe.model or "").strip() or settings.llm.model or "").strip()
    if not model_name:
        return {"reviewer": name, "error": "no model configured"}
    try:
        configure_sdk_model_defaults(settings)
        model = resolve_dedupe_model(dedupe, model_name)
        response = await model.get_response(
            system_instructions=prompt,
            input=user_msg,
            model_settings=_dedupe_model_settings(dedupe, model_name, settings.llm.timeout),
            tools=[],
            output_schema=None,
            handoffs=[],
            tracing=ModelTracing.DISABLED,
            previous_response_id=None,
            conversation_id=None,
            prompt=None,
        )
        report_state = get_global_report_state()
        if report_state is not None:
            report_state.record_sdk_usage(
                agent_id=f"review-{name}",
                agent_name=f"review-{name}",
                model=model_name,
                usage=response.usage,
            )
        return {"reviewer": name, **parse_verdict(_extract_text(response))}
    except Exception as exc:  # noqa: BLE001 - a failed review never blocks a finding
        logger.warning("review by %s failed: %s", name, exc)
        return {"reviewer": name, "error": str(exc)[:300]}


def program_policy(context: dict[str, Any]) -> str:
    directory = str((context.get("program") or {}).get("dir") or "")
    if not directory:
        return ""
    try:
        return (Path(directory) / "policy.md").read_text(encoding="utf-8")
    except OSError:
        return ""


async def review_report(report_id: str, context: dict[str, Any]) -> dict[str, Any] | None:
    """Run both reviewers on a filed finding, stamp the result, and return it."""
    if not enabled():
        return None
    report_state = get_global_report_state()
    if report_state is None:
        return None
    report = next(
        (r for r in report_state.vulnerability_reports if str(r.get("id")) == report_id), None
    )
    if report is None:
        return None
    user_msg = review_input(report, program_policy(context))
    reviews = list(
        await asyncio.gather(*(_one_review(n, p, user_msg) for n, p in REVIEWERS.items()))
    )
    status = combine(reviews)
    report["reviews"] = reviews
    report["review_status"] = status
    try:
        report_state.refresh_vulnerability_report(report_id)
    except Exception:  # noqa: BLE001 - the stamp is in memory; rendering is best-effort
        logger.debug("could not re-render %s after review", report_id, exc_info=True)
    logger.info("review %s: %s (%s)", report_id, status, [r.get("verdict") for r in reviews])
    return {
        "status": status,
        "reviewers": [
            {
                k: r.get(k)
                for k in ("reviewer", "verdict", "severity", "reasons", "missing", "error")
                if r.get(k)
            }
            for r in reviews
        ],
        "next": {
            "accepted": "Both independent reviewers accept it.",
            "needs_work": "Before your next test: fix what the reviewers list "
            "(update_vulnerability_report re-runs the review), or downgrade the severity "
            "they dispute.",
            "rejected": "Resolve this now, before any other work: both reviewers reject it. "
            "Re-test it once; if they are right, delete it with "
            "delete_vulnerability_report; if they missed something, add the proof with "
            "update_vulnerability_report or capture_evidence. A rejected finding must not "
            "stay open while you move on.",
            "unreviewed": "The reviewers could not run; the finding stands as filed.",
        }[status],
    }
