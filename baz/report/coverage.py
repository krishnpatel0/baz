"""``coverage.json`` — the negative space of a scan, with provenance.

A findings list answers "what is wrong". It cannot answer "what did you
check", and in a compliance context that second question is the one that
decides whether a clean result means anything: an auditor reading zero SQL
injection findings cannot tell "tested fourteen endpoints, all parameterized"
apart from "never looked".

This module assembles the artifact that answers it. Two kinds of statement go
in, and they are kept apart on purpose:

- ``agent_reported`` — the coverage ledger (:mod:`baz.tools.coverage.tools`).
  Rich and specific, but it is an agent's account of its own work.
- ``machine_observed`` — facts the runtime recorded regardless of what any
  agent claimed: which agents ran and how they terminated, which skills they
  carried, how many findings were filed, whether the run finished or was cut
  short.

A coverage claim is an attestation, so conflating the two would be the worst
possible failure: a hallucinated "tested and clean" is strictly less honest
than no coverage record at all. Every entry therefore carries its ``source``,
and machine-observed facts contradict rather than confirm — an agent that
carried the ``sql_injection`` skill and recorded nothing about SQL injection
shows up under ``gaps``, and a run that hit its budget ceiling is stamped
``complete: false`` no matter how tidy the ledger looks.
"""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from baz.report.writer import atomic_write_text
from baz.skills import get_available_skills


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

COVERAGE_FILENAME = "coverage.json"
COVERAGE_SCHEMA_VERSION = 1

#: Ledger outcomes rendered for a reader who has never seen our enum.
OUTCOME_LABELS: dict[str, str] = {
    "reported": "Finding reported",
    "no_issue_found": "No issue identified",
    "ruled_out": "Ruled out",
    "not_applicable": "Not applicable",
    "needs_follow_up": "Requires further review",
}

#: Statuses that mean the agent stopped early rather than finishing its task.
_INCOMPLETE_AGENT_STATUSES = frozenset({"crashed", "stopped", "running", "waiting"})

#: Run statuses that mean the scan itself did not run to completion.
_INCOMPLETE_RUN_STATUSES = frozenset({"failed", "interrupted", "stopped", "running"})

#: Only this skill category names a vulnerability class. ``tooling`` and
#: ``reconnaissance`` skills describe how an agent works, not what it hunts,
#: so holding one implies no coverage obligation.
_RISK_SKILL_CATEGORY = "vulnerabilities"

#: How each vulnerability skill can legitimately appear in a ledger row.
#:
#: Matching a skill to a row is textual, and a skill's filename is not how a
#: pentester writes the class down: an agent carrying ``path_traversal_lfi_rfi``
#: records "Path Traversal", and one carrying ``weak_password_detection``
#: records "weak password policy". A row matches when it contains every word
#: of *any one* phrasing here. Skills absent from this map fall back to their
#: own words, so a new skill is merely matched strictly, never crashed on —
#: but add an entry, because a false gap asserts something untrue in a report.
_SKILL_PHRASINGS: dict[str, tuple[str, ...]] = {
    "account_takeover": (
        "account takeover",
        "password reset",
        "email change",
        "pre account",
    ),
    "agentic_system_security": (
        "agentic",
        "agent tool",
        "mcp",
        "confused deputy",
        "tool invocation",
    ),
    "argument_injection": ("argument injection", "option injection", "argv"),
    "authentication_jwt": ("authentication", "jwt", "session"),
    "broken_function_level_authorization": (
        "function level authorization",
        "authorization",
        "access control",
        "privilege escalation",
    ),
    "browser_security": (
        "browser",
        "postmessage",
        "xs leak",
        "service worker",
        "cross origin state",
    ),
    "business_logic": ("business logic", "logic flaw"),
    "client_side_path_traversal": ("client side path traversal", "cspt", "fetch path traversal"),
    "csrf": ("csrf", "cross site request forgery"),
    "clickjacking": ("clickjacking", "ui redress", "framing", "frame ancestors"),
    "application_dos": ("denial of service", "dos", "redos", "resource exhaustion"),
    "html_and_email_injection": ("html injection", "email injection", "content spoofing"),
    "cryptographic_failures": ("cryptograph", "signature forgery", "padding oracle", "weak secret"),
    "rate_limit_bypass": ("rate limit", "brute force", "throttl"),
    "postmessage_and_window_attacks": ("postmessage", "tabnabbing", "cross-window"),
    "import_export_features": ("import", "export"),
    "team_and_invitation_flows": ("invitation", "team", "organisation", "organization", "role"),
    "cors_misconfiguration": ("cors", "cross origin resource sharing", "origin reflection"),
    "dns_rebinding": ("dns rebinding", "rebind"),
    "session_management": (
        "session management",
        "session fixation",
        "session invalidation",
        "session not invalidated",
        "cookie tossing",
        "refresh token reuse",
    ),
    "webauthn_passkeys": ("webauthn", "passkey", "fido2", "fido u2f", "security key"),
    "parameter_pollution": (
        "parameter pollution",
        "hpp",
        "duplicate parameter",
        "server-side parameter",
        "server side parameter",
        "query string injection",
        "internal api",
    ),
    "unsafe_api_consumption": (
        "unsafe consumption",
        "third-party api",
        "third party api",
        "upstream api",
        "malicious server",
        "fake server",
        "dummy server",
        "link preview",
        "oauth provider",
    ),
    "webhooks": ("webhook", "callback url", "hmac", "x-hub-signature", "stripe signature"),
    "dangling_markup": ("dangling markup", "html injection", "css injection", "scriptless"),
    "xs_leaks": (
        "xs leak",
        "xsleak",
        "cross site leak",
        "xs search",
        "frame counting",
        "side channel oracle",
    ),
    "css_injection": (
        "css injection",
        "style injection",
        "attribute selector",
        "css exfiltration",
        "scriptless exfiltration",
    ),
    "csp_bypass": (
        "csp bypass",
        "content security policy bypass",
        "strict dynamic",
        "nonce reuse",
        "script gadget",
    ),
    "esi_ssi_injection": (
        "edge side include",
        "esi injection",
        "ssi injection",
        "server side include",
    ),
    "header_injection": ("header injection", "host header", "crlf"),
    "http_request_smuggling": ("request smuggling", "desync"),
    "api_authz_matrices": (
        "bola",
        "bfla",
        "authorization matrix",
        "object level",
        "role",
    ),
    "cache_poisoning": (
        "cache poisoning",
        "cache deception",
        "web cache",
        "unkeyed header",
    ),
    "graphql_security": (
        "graphql",
        "introspection",
        "batching",
        "alias",
        "graphiql",
    ),
    "http2_desync": (
        "http/2",
        "h2c",
        "cl.te",
        "te.cl",
        "content-length",
        "transfer-encoding",
    ),
    "ldap_injection": ("ldap", "directory", "dn injection", "xpath"),
    "query_language_injection": (
        "query language",
        "jsonpath",
        "jmespath",
        "odata",
        "lucene",
        "cypher",
        "filter expression",
    ),
    "subdomain_takeover_verification": (
        "subdomain takeover",
        "dangling dns",
        "cname",
        "dangling record",
    ),
    "idor": ("idor", "object level authorization", "bola", "direct object reference"),
    "information_disclosure": (
        "information disclosure",
        "information leak",
        "sensitive data",
        "data exposure",
    ),
    "insecure_deserialization": ("deserialization",),
    "insecure_file_uploads": ("file upload",),
    "insecure_randomness": (
        "randomness",
        "predictable token",
        "predictable id",
        "weak token",
        "uuid",
    ),
    "jndi_injection": ("jndi", "log4j", "log4shell", "lookup injection"),
    "llm_prompt_injection": ("prompt injection",),
    "mass_assignment": ("mass assignment", "parameter binding"),
    "markup_rendering": ("markdown", "markup", "wiki", "mermaid", "renderer"),
    "mfa_bypass": ("mfa", "2fa", "two factor", "one time password", "otp bypass", "multi factor"),
    "nosql_injection": ("nosql",),
    "open_redirect": ("redirect",),
    "orm_leak": ("orm leak", "orm injection", "filter injection", "relational filter"),
    "path_traversal_lfi_rfi": (
        "path traversal",
        "directory traversal",
        "file inclusion",
        "lfi",
        "rfi",
    ),
    "prototype_pollution": ("prototype pollution",),
    "proxy_path_confusion": (
        "403 bypass",
        "path normalization",
        "reverse proxy",
        "alias traversal",
        "acl bypass",
        "path confusion",
    ),
    "race_conditions": ("race condition", "toctou"),
    "rce": ("rce", "remote code execution", "code execution", "command injection"),
    "semantic_confusion": (
        "semantic confusion",
        "parser differential",
        "normalization",
        "validator sink mismatch",
    ),
    "server_side_rendering": (
        "pdf",
        "html rendering",
        "html to pdf",
        "export renderer",
        "headless browser",
    ),
    "sql_injection": ("sql injection", "sqli"),
    "ssrf": ("ssrf", "server side request forgery"),
    "ssti": ("ssti", "template injection"),
    "subdomain_takeover": ("subdomain takeover",),
    "type_juggling": ("type juggling", "loose comparison", "type confusion", "magic hash"),
    "weak_password_detection": ("password", "credential", "brute force"),
    "xss": ("xss", "cross site scripting", "script injection"),
    "xxe": ("xxe", "xml external entity", "xml entity"),
}


def read_agent_graph(state_dir: Path) -> dict[str, Any]:
    """Load the coordinator's snapshot, or ``{}`` when it isn't readable.

    The snapshot is the runtime's own record of the agent tree, written on
    every graph mutation. Reading it here (rather than holding a coordinator
    reference) keeps artifact assembly usable from a finished or resumed run,
    where the live coordinator is gone but the file is still on disk.
    """
    path = state_dir / "agents.json"
    if not path.is_file():
        return {}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        logger.warning("agent graph snapshot at %s is unreadable", path, exc_info=True)
        return {}
    return data if isinstance(data, dict) else {}


def _normalized(text: str) -> str:
    """Lowercase *text* with punctuation flattened to spaces, for matching."""
    return "".join(char if char.isalnum() else " " for char in text.lower())


def _skill_leaf(skill: str) -> str:
    return skill.rsplit("/", maxsplit=1)[-1].strip().lower()


def _risk_skill_names() -> frozenset[str]:
    """Bare names of every skill that denotes a vulnerability class."""
    try:
        entries = get_available_skills().get(_RISK_SKILL_CATEGORY, [])
        return frozenset(entry["name"] for entry in entries if entry.get("name"))
    except OSError:
        logger.warning("could not enumerate skills for coverage gaps", exc_info=True)
        return frozenset()


def agents_from_graph(graph: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten the coordinator snapshot into one record per agent."""
    statuses = graph.get("statuses")
    if not isinstance(statuses, dict):
        return []
    raw_names = graph.get("names")
    names: dict[str, Any] = raw_names if isinstance(raw_names, dict) else {}
    raw_metadata = graph.get("metadata")
    metadata: dict[str, Any] = raw_metadata if isinstance(raw_metadata, dict) else {}
    raw_parents = graph.get("parent_of")
    parents: dict[str, Any] = raw_parents if isinstance(raw_parents, dict) else {}
    # Only an unambiguous root earns the exemption below. A snapshot with no
    # parent links at all makes every agent look parentless, and excusing all
    # of them would silently delete the silent-agent check.
    parentless = [agent_id for agent_id in statuses if not parents.get(agent_id)]
    root_id = parentless[0] if len(parentless) == 1 else None

    agents: list[dict[str, Any]] = []
    for agent_id, status in statuses.items():
        raw_meta = metadata.get(agent_id)
        meta: dict[str, Any] = raw_meta if isinstance(raw_meta, dict) else {}
        raw_skills = meta.get("skills")
        skills: list[Any] = raw_skills if isinstance(raw_skills, list) else []
        agents.append(
            {
                "agent_id": agent_id,
                "agent_name": names.get(agent_id) or agent_id,
                "status": str(status),
                "skills": [str(skill) for skill in skills],
                "task": str(meta.get("task") or ""),
                "is_root": agent_id == root_id,
            }
        )
    agents.sort(key=lambda agent: str(agent["agent_name"]))
    return agents


def _skill_phrasings(skill: str) -> list[list[str]]:
    """Word lists that would each count as a ledger row naming *skill*."""
    phrasings = _SKILL_PHRASINGS.get(skill) or (skill,)
    return [terms for phrase in phrasings if (terms := _normalized(phrase).split())]


def _entry_is_about(entry: dict[str, Any], phrasings: list[list[str]]) -> bool:
    """True when a ledger row plausibly concerns any phrasing of a risk class."""
    haystack = _normalized(f"{entry.get('risk_area', '')} {entry.get('surface', '')}")
    return any(all(term in haystack for term in terms) for terms in phrasings)


def skill_coverage_gaps(
    entries: list[dict[str, Any]], agents: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Vulnerability classes an agent was equipped for but never recorded.

    A skill assigned to an agent is a declaration of intent that the runtime
    observed independently of anything the agent later said. When no ledger
    row mentions that class, the class is unaccounted for — which is a very
    different report line from "tested, nothing found".
    """
    risk_skills = _risk_skill_names()
    if not risk_skills:
        return []

    carriers: dict[str, list[str]] = {}
    for agent in agents:
        for skill in agent["skills"]:
            leaf = _skill_leaf(skill)
            if leaf in risk_skills:
                carriers.setdefault(leaf, []).append(str(agent["agent_name"]))

    gaps: list[dict[str, Any]] = []
    for skill, agent_names in sorted(carriers.items()):
        phrasings = _skill_phrasings(skill)
        if any(_entry_is_about(entry, phrasings) for entry in entries):
            continue
        gaps.append(
            {
                "kind": "unrecorded_risk_class",
                "risk_area": skill.replace("_", " "),
                "detail": (
                    f"Agent(s) {', '.join(sorted(set(agent_names)))} were assigned the "
                    f"'{skill}' skill, but no coverage entry records this class being "
                    "assessed. Treat it as unexamined, not as clean."
                ),
            }
        )
    return gaps


def _silent_agent_gaps(
    entries: list[dict[str, Any]], agents: list[dict[str, Any]]
) -> list[dict[str, Any]]:
    """Agents that ran and recorded nothing at all.

    The root agent is exempt while it has children: it delegates and
    reconciles rather than testing, so flagging it on every clean scan would
    put a permanent false line in the report and teach readers to skip the
    section. A root that ran alone tested alone, and is held to the rule.
    """
    recorded_ids = {str(entry.get("agent_id")) for entry in entries if entry.get("agent_id")}
    delegated = len(agents) > 1
    gaps: list[dict[str, Any]] = []
    for agent in agents:
        if agent["agent_id"] in recorded_ids or (agent["is_root"] and delegated):
            continue
        gaps.append(
            {
                "kind": "agent_recorded_no_coverage",
                "agent_name": agent["agent_name"],
                "detail": (
                    f"{agent['agent_name']} ran (status: {agent['status']}) without "
                    "recording any coverage. Whatever it examined is absent from this "
                    "record."
                ),
            }
        )
    return gaps


def _unresolved_gaps(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Ledger rows the agents themselves left open."""
    return [
        {
            "kind": "needs_follow_up",
            "surface": entry.get("surface", ""),
            "risk_area": entry.get("risk_area", ""),
            "detail": str(entry.get("evidence") or "Left open without a stated reason."),
        }
        for entry in entries
        if entry.get("outcome") == "needs_follow_up"
    ]


def _completeness(
    run_record: dict[str, Any],
    agents: list[dict[str, Any]],
    exit_reason: str | None,
) -> dict[str, Any]:
    """Whether this record can be read as a complete account of the scan.

    Any of these makes it partial, and the caveats say which: the run did not
    reach ``completed``, an agent was still live or died when the scan ended,
    or the run stopped for a reason other than the root agent deciding it was
    done (budget ceilings are the common case).
    """
    status = str(run_record.get("status") or "unknown")
    caveats: list[str] = []

    if status in _INCOMPLETE_RUN_STATUSES:
        caveats.append(
            f"The scan ended with status '{status}' rather than completing, so coverage "
            "reflects only the work finished before it stopped."
        )
    unfinished = [agent for agent in agents if agent["status"] in _INCOMPLETE_AGENT_STATUSES]
    if unfinished:
        names = ", ".join(sorted(str(agent["agent_name"]) for agent in unfinished))
        caveats.append(
            f"{len(unfinished)} agent(s) did not finish cleanly ({names}); any surface they "
            "held is under-covered."
        )
    if exit_reason and exit_reason not in {"finished_by_tool", "completed"}:
        caveats.append(
            f"The run terminated via '{exit_reason}' rather than the root agent finishing, "
            "so remaining scope was not reached."
        )

    return {
        "complete": not caveats,
        "scan_status": status,
        "exit_reason": exit_reason,
        "caveats": caveats,
    }


def _outcome_counts(entries: list[dict[str, Any]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for entry in entries:
        outcome = str(entry.get("outcome", ""))
        counts[outcome] = counts.get(outcome, 0) + 1
    return {label: counts[label] for label in OUTCOME_LABELS if label in counts}


def build_coverage_document(
    *,
    run_record: dict[str, Any],
    entries: list[dict[str, Any]],
    agent_graph: dict[str, Any],
    vulnerability_reports: list[dict[str, Any]],
    exit_reason: str | None = None,
) -> dict[str, Any]:
    """Assemble the ``coverage.json`` document."""
    agents = agents_from_graph(agent_graph)
    skills_exercised = sorted(
        {_skill_leaf(skill) for agent in agents for skill in agent["skills"] if skill}
    )

    ledger = [
        {
            "surface": entry.get("surface", ""),
            "risk_area": entry.get("risk_area", ""),
            "outcome": entry.get("outcome", ""),
            "outcome_label": OUTCOME_LABELS.get(str(entry.get("outcome", "")), ""),
            "evidence": entry.get("evidence", ""),
            "recorded_by": entry.get("agent_name", ""),
            "recorded_at": entry.get("created_at", ""),
            "updated_at": entry.get("updated_at", ""),
            "previous_outcomes": [
                str(previous.get("outcome", ""))
                for previous in entry.get("history", [])
                if isinstance(previous, dict)
            ],
            "source": "agent_reported",
        }
        for entry in entries
    ]

    gaps = [
        *_unresolved_gaps(entries),
        *skill_coverage_gaps(entries, agents),
        *_silent_agent_gaps(entries, agents),
    ]

    return {
        "schema_version": COVERAGE_SCHEMA_VERSION,
        "generated_at": datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC"),
        "run_id": run_record.get("run_id"),
        "run_name": run_record.get("run_name"),
        "scope": {
            "targets": run_record.get("targets_info") or [],
            "scan_mode": run_record.get("scan_mode"),
            "scope_mode": run_record.get("scope_mode"),
            "diff_scope": run_record.get("diff_scope"),
            "instruction": run_record.get("instruction") or "",
        },
        "summary": {
            "surfaces_reviewed": len(ledger),
            "outcomes": _outcome_counts(entries),
            "findings_filed": len(vulnerability_reports),
            "gaps": len(gaps),
        },
        "machine_observed": {
            "agents": agents,
            "skills_exercised": skills_exercised,
            "findings_filed": len(vulnerability_reports),
            "source": "runtime",
        },
        "completeness": _completeness(run_record, agents, exit_reason),
        "entries": ledger,
        "gaps": gaps,
    }


def write_coverage(run_dir: Path, document: dict[str, Any]) -> Path:
    """Write ``coverage.json`` into the run directory and return its path."""
    path = run_dir / COVERAGE_FILENAME
    atomic_write_text(path, json.dumps(document, ensure_ascii=False, indent=2, default=str))
    logger.info(
        "Saved coverage record to: %s (%d surface(s), %d gap(s))",
        path,
        len(document.get("entries", [])),
        len(document.get("gaps", [])),
    )
    return path
