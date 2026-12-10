"""Shared memory across runs: evidence-gated, with death conditions.

Two kinds of entries, kept in ``~/.baz/memory/memory.json``:

- **pattern**: a bug that was proven on one target, written so it can be
  re-tested on any other (the signature that says the same bug may be there,
  and the exact test). Patterns drive campaigns: every later scan, on any
  target, re-tests the live patterns whose signature matches.
- **fact**: something true about one target (a WAF rule and what passes it, an
  auth flow quirk, an endpoint that needs a header, a dead end) so the next scan
  of that target starts where this one stopped.

Nothing enters without evidence: a pattern cites a filed finding
(``report:<id>``) that the reviewers did not reject and verification did not
fail; a fact cites a finding or a non-empty file under ``/workspace``. Every
entry carries a ``control`` (the normal behaviour it was measured against) and a
``dies_when`` (what would make it false). An entry is killed, with the reason
and proof, when that happens; dead entries stay for the record but are not
recalled.

Campaign bookkeeping: ``confirm`` records the pattern found again on another
target (with its finding), ``miss`` records that it was tested there and not
present. Recall shows each pattern's hit rate, so patterns that keep missing
sink and patterns that keep paying rise.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from baz.knowledge.redact import redact
from baz.recon.inventory import apex_of, host_of


KINDS = ("pattern", "fact")
_lock = threading.Lock()
_TEXT_LIMIT = 2000
_REF = re.compile(r"^(report|file):(\S+)$")


def memory_dir() -> Path:
    override = os.environ.get("BAZ_MEMORY_DIR", "").strip()
    return Path(override) if override else Path.home() / ".baz" / "memory"


def enabled() -> bool:
    return os.environ.get("BAZ_MEMORY", "on").strip().lower() not in {"0", "off", "false", "no"}


def _path() -> Path:
    return memory_dir() / "memory.json"


def load() -> list[dict[str, Any]]:
    try:
        data = json.loads(_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [e for e in data if isinstance(e, dict)] if isinstance(data, list) else []


def _save(entries: list[dict[str, Any]]) -> None:
    path = _path()
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_suffix(".tmp")
    tmp.write_text(json.dumps(entries, indent=1, ensure_ascii=False), encoding="utf-8")
    tmp.replace(path)


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%d")


def target_key(context: dict[str, Any]) -> str:
    """The program (``hackerone-whatnot``) or the apex of the first target (``example.com``)."""
    program = context.get("program") or {}
    if program.get("platform") and program.get("handle"):
        return f"{program['platform']}-{program['handle']}".lower()
    for target in context.get("scan_targets") or []:
        host = host_of(str(target))
        if host and _is_local(host):
            # Every port on a local or private host is usually a different app
            # (dev servers, CTF challenges): sharing one memory across them
            # feeds one app's leads to another.
            port = _port_of(str(target))
            return f"{host}-{port}" if port else host
        if host and "." in host and not host.replace(".", "").isdigit():
            return apex_of(host)
        if host:
            return host
    return "local"


_LOCAL_NAMES = ("localhost", "host.docker.internal", "gateway.docker.internal")
_LOCAL_SUFFIXES = (".localhost", ".local", ".test", ".internal")


def _is_local(host: str) -> bool:
    if host in _LOCAL_NAMES or host.endswith(_LOCAL_SUFFIXES):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return address.is_private or address.is_loopback or address.is_link_local


def _port_of(target: str) -> int | None:
    raw = target.strip().split()[0] if target.strip() else ""
    try:
        return urlsplit(raw if "://" in raw else f"//{raw}").port
    except ValueError:
        return None


def clean(text: Any, limit: int = _TEXT_LIMIT) -> str:
    """Secrets redacted, whitespace trimmed, length capped."""
    value, _ = redact(str(text or "").strip())
    return value[:limit]


def parse_refs(evidence: list[str] | str) -> list[tuple[str, str]]:
    items = [evidence] if isinstance(evidence, str) else list(evidence or [])
    refs: list[tuple[str, str]] = []
    for raw in items:
        for part in str(raw).replace(",", " ").split():
            match = _REF.match(part.strip())
            if match:
                refs.append((match[1], match[2]))
    return refs


def check_report(report: dict[str, Any] | None) -> str:
    """Why a filed finding cannot back a memory entry, or "" when it can."""
    if report is None:
        return "no such finding in this run"
    if report.get("review_status") == "rejected":
        return "both reviewers rejected it"
    verification = report.get("verification") or {}
    if isinstance(verification, dict) and verification.get("outcome") == "not_reproduced":
        return "verification could not reproduce it"
    return ""


def _signature_key(entry: dict[str, Any]) -> str:
    target = entry.get("target") if entry.get("kind") == "fact" else ""
    text = f"{entry.get('kind')}|{entry.get('bug_class')}|{entry.get('signature')}|{target}"
    return re.sub(r"\W+", " ", text.lower()).strip()


def remember(entry: dict[str, Any]) -> tuple[dict[str, Any], bool]:
    """Store an entry already past the evidence gate. Returns (entry, created).

    A live entry with the same kind, class and signature (and target, for facts)
    gets this evidence as a confirmation instead of a duplicate.
    """
    with _lock:
        entries = load()
        key = _signature_key(entry)
        for existing in entries:
            if existing.get("status") == "live" and _signature_key(existing) == key:
                _add_once(existing, "confirmations", entry["origin"])
                _save(entries)
                return existing, False
        entry["id"] = f"m-{secrets.token_hex(3)}"
        entry["status"] = "live"
        entry.setdefault("confirmations", [])
        entry.setdefault("misses", [])
        entries.append(entry)
        _save(entries)
        return entry, True


def _add_once(entry: dict[str, Any], field: str, record: dict[str, Any]) -> bool:
    """One confirmation or miss per target: a re-run on the same target does not count twice."""
    rows = entry.setdefault(field, [])
    if (
        record.get("target") == (entry.get("origin") or {}).get("target")
        and field == "confirmations"
    ):
        return False
    if any(r.get("target") == record.get("target") for r in rows):
        return False
    rows.append(record)
    return True


def update(entry_id: str, mutate: Any) -> dict[str, Any] | None:
    with _lock:
        entries = load()
        for entry in entries:
            if entry.get("id") == entry_id:
                mutate(entry)
                _save(entries)
                return entry
    return None


def get(entry_id: str) -> dict[str, Any] | None:
    return next((e for e in load() if e.get("id") == entry_id), None)


def hit_rate(entry: dict[str, Any]) -> tuple[int, int]:
    """(targets where it was found, targets where it was tested), origin included."""
    hits = 1 + len(entry.get("confirmations") or [])
    return hits, hits + len(entry.get("misses") or [])


def _tested_on(entry: dict[str, Any], target: str) -> str:
    origin = (entry.get("origin") or {}).get("target")
    if origin == target or any(c.get("target") == target for c in entry.get("confirmations") or []):
        return "found"
    if any(m.get("target") == target for m in entry.get("misses") or []):
        return "missed"
    return ""


def recall(
    *,
    target: str,
    query: str = "",
    bug_class: str = "",
    kind: str = "",
    include_dead: bool = False,
    limit: int = 20,
) -> list[dict[str, Any]]:
    """Live patterns from every target, and this target's facts, best first."""
    words = [w for w in re.split(r"\W+", query.lower()) if len(w) > 2]
    rows: list[tuple[float, dict[str, Any]]] = []
    for entry in load():
        if entry.get("status") != "live" and not include_dead:
            continue
        if kind and entry.get("kind") != kind:
            continue
        if entry.get("kind") == "fact" and entry.get("target") != target:
            continue
        if bug_class and bug_class.lower() not in str(entry.get("bug_class", "")).lower():
            continue
        haystack = " ".join(
            str(entry.get(k, "")) for k in ("title", "bug_class", "signature", "text", "test")
        ).lower()
        matched = sum(1 for w in words if w in haystack)
        if words and not matched:
            continue
        hits, tested = hit_rate(entry)
        score = matched * 2 + hits / max(1, tested) + (1 if entry.get("kind") == "fact" else 0)
        rows.append((score, entry))
    rows.sort(key=lambda r: -r[0])
    return [summary(e, target) for _, e in rows[:limit]]


def summary(entry: dict[str, Any], target: str) -> dict[str, Any]:
    hits, tested = hit_rate(entry)
    origin = entry.get("origin") or {}
    out = {
        "id": entry.get("id"),
        "kind": entry.get("kind"),
        "status": entry.get("status"),
        "bug_class": entry.get("bug_class"),
        "title": entry.get("title"),
        "signature": entry.get("signature"),
        "test": entry.get("test"),
        "control": entry.get("control"),
        "dies_when": entry.get("dies_when"),
        "text": entry.get("text"),
        "learned": f"{origin.get('target')} on {origin.get('date')}",
        "hit_rate": f"found on {hits} of {tested} targets tested",
        "here": _tested_on(entry, target) or "not tested here yet",
    }
    if entry.get("death"):
        out["death"] = entry["death"]
    return {k: v for k, v in out.items() if v not in (None, "", [])}


def note_for_task(target: str) -> str:
    """A few lines for the root task: what memory holds for this scan."""
    if not enabled():
        return ""
    live = [e for e in load() if e.get("status") == "live"]
    patterns = [e for e in live if e.get("kind") == "pattern"]
    facts = [e for e in live if e.get("kind") == "fact" and e.get("target") == target]
    untested = [p for p in patterns if not _tested_on(p, target)]
    if not patterns and not facts:
        return (
            "SHARED MEMORY is empty. Before finishing, have a scribe agent store every "
            "proven finding as a pattern and the target facts worth keeping "
            "(skill shared_memory)."
        )
    classes: dict[str, int] = {}
    for p in untested:
        cls = str(p.get("bug_class") or "other")
        classes[cls] = classes.get(cls, 0) + 1
    by_class = ", ".join(f"{c} {n}" for c, n in sorted(classes.items(), key=lambda x: -x[1])[:8])
    lines = [
        f"SHARED MEMORY (key `{target}`): {len(patterns)} live bug patterns from earlier runs, "
        f"{len(untested)} not yet tested here" + (f" ({by_class})" if by_class else "") + "; "
        f"{len(facts)} facts about this target.",
    ]
    if untested:
        lines.append(
            "Spawn a campaign agent at the start (skill shared_memory): it re-tests "
            "every untested pattern whose signature fits this target and records confirm/miss."
        )
    if facts:
        lines.append(
            "Read this target's facts with memory(action='recall', kind='fact') before planning."
        )
    lines.append("Before finishing, a scribe agent stores new proven findings and facts.")
    return "\n".join(lines)
