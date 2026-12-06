"""The scan's attack-surface inventory: every host, endpoint and lead recon found.

Recon used to end up in free-text notes and files in the sandbox, so nothing
could answer "which of the 400 live hosts has nobody tested for SSRF?". This is
the structured record the recon tools write and the coverage gate reads:

- **host** — one per hostname: how it was found, whether it answers, what it
  runs, and its *tier* (``app`` gets every bug class, ``static`` a baseline
  review, ``redirect`` / ``dead`` / ``out_of_scope`` nothing).
- **endpoint** — a URL worth testing (parameters, API routes, sensitive files,
  JavaScript), with the bug-class categories its shape suggests.
- **lead** — anything else worth a look: an archived ``.env``, a dork hit, a
  secret in JavaScript, a listable bucket.

Bulk lists (hundreds of thousands of archived URLs) stay in files in the
sandbox; only what an agent should act on is recorded here. Mirrored to
``{state_dir}/surfaces.json`` so a resumed scan keeps it.
"""

from __future__ import annotations

import json
import logging
import re
import tempfile
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit


logger = logging.getLogger(__name__)

KINDS = ("host", "endpoint", "lead")
# ``duplicate``: the same application as another in-scope host (same title,
# size, stack and backend), tested through that host rather than cell by cell.
TIERS = ("unknown", "app", "static", "redirect", "duplicate", "dead", "out_of_scope")
# Tiers that still owe testing, and what they owe.
TESTED_TIERS = ("app", "static")

_lock = threading.RLock()
_items: dict[str, dict[str, dict[str, Any]]] = {kind: {} for kind in KINDS}
_path: Path | None = None
_MAX_ENDPOINTS = 20_000
# A host name or IP address as urlsplit returns it (IPv6 without brackets).
_HOST_RE = re.compile(r"[a-z0-9_.:-]+")
_MAX_LEADS = 5_000
# Program scope rules (``--program``): host patterns (``host`` or ``*.domain``).
_includes: list[str] = []
_excludes: list[str] = []
_program_assets: list[dict[str, str]] = []


def _now() -> str:
    return datetime.now(UTC).isoformat(timespec="seconds")


def host_of(value: str) -> str:
    """Lower-case hostname of a URL or bare host (``*.`` and ports stripped).

    Only the first word counts: agents paste httpx lines such as
    ``data.mona.co (status=200 title="" server=cloudflare)``, and keeping the
    rest made 240 hosts of one scan unmatchable against scope, so they were
    never required to be tested. Anything that is not a valid host name gives "".
    """
    words = value.strip().split()
    if not words:
        return ""
    raw = words[0].strip("()<>,;'\"`")
    if "://" not in raw:
        raw = "http://" + raw
    try:
        host = urlsplit(raw).hostname or ""
    except ValueError:
        return ""
    host = host.lower().removeprefix("*.").strip(".")
    return host if _HOST_RE.fullmatch(host) else ""


def apex_of(host: str) -> str:
    parts = host.split(".")
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in {"co", "com", "ac", "gov", "org"}:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


# --- program scope rules ----------------------------------------------------------


_INNER_WILDCARD = re.compile(r"^(?:[a-z0-9-]+\.)+\*(?:\.[a-z0-9-]+)+$")


def _rule_score(pattern: str, host: str) -> int:
    """How specifically ``pattern`` names ``host``; -1 when it does not match.

    An exact host beats any wildcard; an inner wildcard (``status.*.example.com``)
    beats a leading one, since it pins labels on both sides; a longer leading
    wildcard beats a shorter one.
    """
    if pattern.startswith("*."):
        base = pattern[2:]
        return len(base) if host == base or host.endswith("." + base) else -1
    if "*" in pattern:
        regex = re.escape(pattern).replace(r"\*", r"[a-z0-9-]+(?:\.[a-z0-9-]+)*")
        return 500 + len(pattern) if re.fullmatch(regex, host) else -1
    return 1000 + len(pattern) if host == pattern else -1


def host_pattern(value: str) -> str:
    """``host``, ``*.domain`` or ``a.*.domain`` for a host, wildcard or URL; "" otherwise."""
    raw = value.strip().lower()
    bare = raw.split("://", 1)[-1].split("/", 1)[0].split(":", 1)[0]
    if _INNER_WILDCARD.match(bare):
        return bare
    wildcard = raw.startswith("*.") or "://*." in raw
    name = host_of(raw)
    return f"*.{name}" if wildcard and name else name


def excluded_by(host: str, includes: list[str], excludes: list[str]) -> bool:
    """Whether the most specific rule naming ``host`` puts it out of scope (ties exclude)."""
    name = host_of(host)
    best_exclude = max((_rule_score(host_pattern(p), name) for p in excludes), default=-1)
    if best_exclude < 0:
        return False
    best_include = max((_rule_score(host_pattern(p), name) for p in includes), default=-1)
    return best_exclude >= best_include


def set_program_assets(assets: list[dict[str, str]]) -> None:
    """In-scope, bounty-eligible program assets that are not web targets.

    Apps, contracts, source and named APIs (``kind``, ``identifier``). The
    coverage matrix owes each one a row: one scan was briefed on six of them
    and started testing none.
    """
    with _lock:
        _program_assets[:] = [dict(a) for a in assets]


def program_assets() -> list[dict[str, str]]:
    with _lock:
        return [dict(a) for a in _program_assets]


def set_scope_rules(includes: list[str], excludes: list[str]) -> None:
    """Install the program's in-scope and out-of-scope host patterns for this scan."""
    with _lock:
        _includes[:] = [p for p in (host_pattern(v) for v in includes) if p]
        _excludes[:] = [p for p in (host_pattern(v) for v in excludes) if p]


SCOPE_FILE = "scope.json"
# Sites that hold other people's assets: a link with a path on one of them names
# a repository, app, package or contract there, never the site itself.
SHARED_HOSTS = {
    "github.com", "gitlab.com", "bitbucket.org", "play.google.com", "apps.apple.com",
    "chromewebstore.google.com", "chrome.google.com", "addons.mozilla.org",
    "microsoftedge.microsoft.com", "marketplace.visualstudio.com", "www.npmjs.com",
    "npmjs.com", "pypi.org", "hub.docker.com", "etherscan.io", "bscscan.com",
    "polygonscan.com", "arbiscan.io", "basescan.org", "solscan.io",
}  # fmt: skip


def names_shared_asset(value: str) -> bool:
    """Whether ``value`` is a link to something hosted on a shared site (a repo, an app)."""
    raw = value.strip().lower()
    rest = raw.split("://", 1)[-1]
    host, _, path = rest.partition("/")
    return host.removeprefix("www.") in {h.removeprefix("www.") for h in SHARED_HOSTS} and bool(
        path.strip("/")
    )


def read_saved_scope(directory: str | Path) -> tuple[list[str], list[str]]:
    """The in/out-of-scope patterns an agent saved for a self-hosted program ([] if none)."""
    if not str(directory).strip():
        return [], []
    try:
        data = json.loads((Path(directory) / SCOPE_FILE).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return [], []
    if not isinstance(data, dict):
        return [], []
    return (
        [str(p) for p in data.get("in_scope") or [] if str(p).strip()],
        [str(p) for p in data.get("out_of_scope") or [] if str(p).strip()],
    )


def selfhosted_scope_missing(program: dict[str, Any] | None) -> str:
    """Why a self-hosted scan must not record hosts or spawn agents yet ("" when it may).

    A self-hosted program has no scope until the root agent reads the policy and
    calls set_program_scope; before that nothing would keep agents in scope.
    """
    if (program or {}).get("platform") != "selfhosted":
        return ""
    with _lock:
        if _includes:
            return ""
    return (
        "Self-hosted program without a scope yet: read the whole policy, write "
        "/workspace/program/policy.md, then call set_program_scope(in_scope, out_of_scope, "
        "source_urls, notes). Hosts are recorded and agents spawned only after that."
    )


def is_excluded(host: str) -> bool:
    with _lock:
        return bool(_excludes) and excluded_by(host, _includes, _excludes)


def in_program_scope(host: str) -> bool | None:
    """Whether a program's scope table puts ``host`` in scope; ``None`` without a program.

    A program lists exact hosts (``og.com``, ``merchant.crypto.com``) and
    wildcards (``*.mona.co``). Only a wildcard covers subdomains: treating a bare
    host as a wildcard sent testers to ``chat.og.com`` when the program names
    only ``og.com``.
    """
    with _lock:
        if not _includes:
            return None
        name = host_of(host)
        if max((_rule_score(p, name) for p in _includes), default=-1) < 0:
            return False
        return not (_excludes and excluded_by(name, _includes, _excludes))


# --- persistence --------------------------------------------------------------


def hydrate(state_dir: Path) -> None:
    global _path  # noqa: PLW0603
    _path = state_dir / "surfaces.json"
    with _lock:
        for kind in KINDS:
            _items[kind].clear()
        if not _path.exists():
            return
        try:
            data = json.loads(_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            logger.exception("surfaces.json at %s is unreadable; starting empty", _path)
            return
        for kind in KINDS:
            entries = data.get(kind) if isinstance(data, dict) else None
            if isinstance(entries, dict):
                _items[kind].update({k: v for k, v in entries.items() if isinstance(v, dict)})
        # Older runs stored pasted probe lines as host names; key them by the host.
        for key in list(_items["host"]):
            name = host_of(key)
            if name == key:
                continue
            record = _items["host"].pop(key)
            if name and "." in name and name not in _items["host"]:
                record["host"] = name
                record["apex"] = apex_of(name)
                _items["host"][name] = record


def reset() -> None:
    """Forget everything (tests, and a fresh scan without a state dir)."""
    global _path  # noqa: PLW0603
    with _lock:
        for kind in KINDS:
            _items[kind].clear()
        _includes.clear()
        _excludes.clear()
        _program_assets.clear()
        _path = None


def _persist() -> None:
    path = _path
    if path is None:
        return
    try:
        with _lock:
            payload = json.dumps(_items, ensure_ascii=False, default=str)
        path.parent.mkdir(parents=True, exist_ok=True)
        with tempfile.NamedTemporaryFile(
            "w", encoding="utf-8", dir=str(path.parent), prefix=".surfaces.", delete=False
        ) as tmp:
            tmp.write(payload)
        Path(tmp.name).replace(path)
    except Exception:
        logger.exception("surfaces persist to %s failed", path)


# --- writes -------------------------------------------------------------------


def _merge(existing: dict[str, Any], new: dict[str, Any]) -> bool:
    changed = False
    for key, value in new.items():
        if value in (None, "", [], {}):
            continue
        if isinstance(value, list):
            merged = list(existing.get(key) or [])
            for item in value:
                if item not in merged:
                    merged.append(item)
                    changed = True
            existing[key] = merged
        elif existing.get(key) != value:
            existing[key] = value
            changed = True
    return changed


def upsert_host(host: str, *, persist: bool = True, **fields: Any) -> dict[str, Any] | None:
    name = host_of(host)
    if not name or "." not in name:
        return None
    with _lock:
        record = _items["host"].get(name)
        if record is None:
            record = {
                "host": name,
                "apex": apex_of(name),
                "tier": "unknown",
                "sources": [],
                "first_seen": _now(),
            }
            _items["host"][name] = record
        _merge(record, fields)
        if is_excluded(name):
            # The program puts it out of scope: it is never probed or tested.
            record["tier"] = "out_of_scope"
            record["probed"] = True
            record.setdefault("tier_reason", "out of scope in the program rules")
    if persist:
        _persist()
    return record


def upsert_endpoint(url: str, *, persist: bool = True, **fields: Any) -> dict[str, Any] | None:
    key = url.strip()
    host = host_of(key)
    if not host or is_excluded(host):
        return None
    with _lock:
        record = _items["endpoint"].get(key)
        if record is None:
            if len(_items["endpoint"]) >= _MAX_ENDPOINTS:
                return None
            record = {"url": key, "host": host, "categories": [], "sources": []}
            _items["endpoint"][key] = record
        _merge(record, fields)
        if host not in _items["host"]:
            upsert_host(host, persist=False, sources=list(fields.get("sources") or []))
    if persist:
        _persist()
    return record


def add_lead(
    kind: str,
    value: str,
    *,
    host: str = "",
    detail: str = "",
    source: str = "",
    persist: bool = True,
) -> dict[str, Any] | None:
    key = f"{kind}:{value.strip()}"
    with _lock:
        if key in _items["lead"]:
            return _items["lead"][key]
        if len(_items["lead"]) >= _MAX_LEADS:
            return None
        record = {
            "kind": kind,
            "value": value.strip(),
            "host": host_of(host or value),
            "detail": detail,
            "source": source,
            "status": "open",
            "first_seen": _now(),
        }
        _items["lead"][key] = record
    if persist:
        _persist()
    return record


def set_tier(host: str, tier: str, reason: str = "") -> dict[str, Any] | None:
    if tier not in TIERS:
        raise ValueError(f"tier must be one of {TIERS}")
    return upsert_host(host, tier=tier, tier_reason=reason)


def set_lead_status(value: str, status: str, note: str = "") -> int:
    """Set the status of every lead with this value; returns how many changed."""
    changed = 0
    with _lock:
        for record in _items["lead"].values():
            if record["value"] == value.strip():
                record["status"] = status
                record["note"] = note
                changed += 1
    if changed:
        _persist()
    return changed


def flush() -> None:
    _persist()


# --- reads --------------------------------------------------------------------


def get_host(host: str) -> dict[str, Any] | None:
    with _lock:
        record = _items["host"].get(host_of(host))
        return dict(record) if record is not None else None


def hosts(*, tier: str | None = None, apex: str | None = None) -> list[dict[str, Any]]:
    with _lock:
        out = [dict(h) for h in _items["host"].values()]
    if tier:
        out = [h for h in out if h.get("tier") == tier]
    if apex:
        out = [h for h in out if h.get("apex") == apex or h["host"].endswith("." + apex)]
    return sorted(out, key=lambda h: h["host"])


def endpoints(*, host: str | None = None, category: str | None = None) -> list[dict[str, Any]]:
    with _lock:
        out = [dict(e) for e in _items["endpoint"].values()]
    if host:
        out = [e for e in out if e["host"] == host_of(host)]
    if category:
        out = [e for e in out if category in (e.get("categories") or [])]
    return out


def leads(*, kind: str | None = None, status: str | None = None) -> list[dict[str, Any]]:
    with _lock:
        out = [dict(lead) for lead in _items["lead"].values()]
    if kind:
        out = [x for x in out if x["kind"] == kind]
    if status:
        out = [x for x in out if x.get("status") == status]
    return out


def summary() -> dict[str, Any]:
    with _lock:
        host_list = list(_items["host"].values())
        tiers: dict[str, int] = {}
        for h in host_list:
            tiers[h.get("tier", "unknown")] = tiers.get(h.get("tier", "unknown"), 0) + 1
        categories: dict[str, int] = {}
        for e in _items["endpoint"].values():
            for c in e.get("categories") or []:
                categories[c] = categories.get(c, 0) + 1
        lead_kinds: dict[str, int] = {}
        for x in _items["lead"].values():
            lead_kinds[x["kind"]] = lead_kinds.get(x["kind"], 0) + 1
        return {
            "hosts": len(host_list),
            "host_tiers": tiers,
            "endpoints": len(_items["endpoint"]),
            "endpoint_categories": categories,
            "leads": len(_items["lead"]),
            "lead_kinds": lead_kinds,
        }
