"""Import a bug bounty program (``--program URL``): scope, rules and targets.

Supports HackerOne (hacker API: ``H1_API_USERNAME`` + ``H1_API_TOKEN``),
Bugcrowd (the engagement brief JSON; ``BUGCROWD_SESSION`` for private ones),
Intigriti (the public program API) and YesWeHack (the program API;
``YESWEHACK_TOKEN`` for private ones).

Every platform is normalised into one :class:`Program`:

- in-scope, bounty-eligible web assets (URLs, domains, wildcards, IPs) become
  scan targets;
- other in-scope assets (Android/iOS apps, smart contracts, source code, CIDRs,
  anything whose identifier is not a clean host) are listed for the agents;
- out-of-scope hosts become exclusions the surface inventory enforces;
- the policy text and the full scope table are saved under
  ``~/.baz/programs/<platform>-<handle>/`` and placed in the sandbox at
  ``/workspace/program/``.
"""

from __future__ import annotations

import html
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

import httpx

from baz.config import load_settings
from baz.interface.utils import resolve_workspace_files
from baz.recon.inventory import apex_of, excluded_by, read_saved_scope


if TYPE_CHECKING:
    import argparse

    from baz.config.settings import IntegrationSettings


PROGRAMS_DIR = Path.home() / ".baz" / "programs"
_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) baz-program-import"
_TIMEOUT = 45.0

# Research email aliases: each forwards to the researcher's own mailbox.
ALIAS_DOMAINS = {
    "hackerone": "wearehackerone.com",
    "bugcrowd": "bugcrowdninja.com",
    "intigriti": "intigriti.me",
    "yeswehack": "yeswehack.ninja",
}
PLATFORM_NAMES = {
    "hackerone": "HackerOne",
    "bugcrowd": "Bugcrowd",
    "intigriti": "Intigriti",
    "yeswehack": "YesWeHack",
}
# Asset kinds that become scan targets.
WEB_KINDS = ("web", "wildcard", "ip")


class ProgramImportError(ValueError):
    """The program could not be imported; the message says why and what to set."""


@dataclass
class Asset:
    kind: str  # web, wildcard, ip, cidr, android, ios, contract, source, executable, other
    identifier: str
    in_scope: bool = True
    bounty: bool = True
    severity: str = ""
    notes: str = ""


@dataclass
class Program:
    platform: str
    handle: str
    name: str
    url: str
    offers_bounty: bool
    policy: str
    assets: list[Asset] = field(default_factory=list)
    # Out-of-scope statements as the program wrote them (hosts and free text).
    out_of_scope: list[str] = field(default_factory=list)
    requirements: list[str] = field(default_factory=list)

    @property
    def key(self) -> str:
        return f"{self.platform}-{re.sub(r'[^a-z0-9_.-]+', '-', self.handle.lower()).strip('-')}"


# --- URL parsing -----------------------------------------------------------------


def parse_program_url(url: str) -> tuple[str, str]:
    """``(platform, handle)`` for a program page URL; Intigriti handles are ``company/program``."""
    raw = url.strip()
    if "://" not in raw:
        raw = "https://" + raw
    parts = urlsplit(raw)
    host = (parts.hostname or "").lower().removeprefix("www.")
    segs = [s for s in parts.path.split("/") if s]
    if host == "hackerone.com" and segs:
        return "hackerone", segs[0]
    if host == "bugcrowd.com" and segs:
        if segs[0] == "engagements" and len(segs) > 1:
            return "bugcrowd", segs[1]
        return "bugcrowd", segs[0]
    if host == "app.intigriti.com":
        if segs and segs[0] == "researcher":
            segs = segs[1:]
        if len(segs) >= 3 and segs[0] == "programs":
            return "intigriti", f"{segs[1]}/{segs[2]}"
    if host == "yeswehack.com" and len(segs) >= 2 and segs[0] == "programs":
        return "yeswehack", segs[1]
    raise ProgramImportError(
        f"Unrecognised program URL: {url}. Expected a HackerOne, Bugcrowd, Intigriti or "
        "YesWeHack program page, e.g. https://hackerone.com/<handle>, "
        "https://bugcrowd.com/engagements/<handle>, "
        "https://app.intigriti.com/programs/<company>/<program>/detail or "
        "https://yeswehack.com/programs/<slug>."
    )


# --- identifiers -----------------------------------------------------------------

_HOST_RE = re.compile(r"^(\*\.)?([a-z0-9_-]+\.)+[a-z][a-z0-9-]{1,62}$")
_GROUP_RE = re.compile(r"\(([^()]*\|[^()]*)\)|\[([^\[\]]*\|[^\[\]]*)\]")
_MAX_EXPANSIONS = 64


def expand_identifier(identifier: str) -> list[str]:
    """Split an asset identifier into candidates and expand ``(a|b)`` / ``[a | b]`` groups.

    ``https://www.decathlon.(fr|ch)`` -> two URLs; ``"url1  url2"`` -> two items. Groups
    are expanded before splitting, since ``[it | fr]`` holds spaces. An option such as
    ``…`` survives as a candidate that names no host, so the asset is also listed for
    the agents to read in full.
    """
    expanded: list[str] = []
    pending = [identifier.strip()]
    while pending and len(expanded) < _MAX_EXPANSIONS:
        item = pending.pop(0)
        match = _GROUP_RE.search(item)
        if not match:
            expanded.append(item)
            continue
        options = (match.group(1) or match.group(2) or "").split("|")
        pending.extend(
            item[: match.start()] + opt.strip() + item[match.end() :]
            for opt in options
            if opt.strip()
        )
    out: list[str] = []
    for item in expanded:
        out.extend(p for p in re.split(r"[\s,]+", item) if p and p not in out)
    return out[:_MAX_EXPANSIONS]


# The first label of a host the program means as "your own" one, not a real host:
# your-store.myshopify.com, yourcompany.atlassian.net, example.okta.com.
_PLACEHOLDER_LABEL = re.compile(
    r"(?i)^(?:your|yours)(?:[-_]?[a-z0-9]+)*$|^(?:[a-z0-9]+[-_])+your(?:[-_][a-z0-9]+)*$"
    r"|^(?:example|placeholder|sample|x{3,})$"
)


def is_placeholder(identifier: str) -> bool:
    """Whether an identifier names a host only as a pattern for the researcher's own."""
    raw = identifier.strip()
    if re.search(r"[<>{}%#]|\[[^\]]*\]", raw):
        return True
    host = (urlsplit(raw if "://" in raw else "https://" + raw).hostname or "").lower()
    labels = host.removeprefix("*.").split(".")
    # Only a subdomain stands in for "your own": example.com itself is a real domain.
    return len(labels) >= 3 and bool(_PLACEHOLDER_LABEL.match(labels[0]))


_INNER_WILDCARD = re.compile(r"^(?:[a-z0-9-]+\.)+\*(?:\.[a-z0-9-]+)*\.[a-z][a-z0-9-]{1,62}$")


def is_inner_wildcard(host: str) -> bool:
    """``api.*.example.com``: a wildcard in the middle of a host name.

    The ``*`` stands for one or more labels. Recon enumerates the hosts under
    the domain after it, and only the hosts matching the whole pattern are in
    scope (the surface inventory enforces it).
    """
    return bool(_INNER_WILDCARD.match(host.lower()))


def inner_wildcard_base(pattern: str) -> str:
    """The domain an inner wildcard enumerates under: ``api.*.example.com`` -> ``example.com``."""
    return pattern.rsplit("*.", 1)[-1]


def target_for(identifier: str) -> str | None:  # noqa: PLR0911
    """A clean scan target (host, ``*.domain``, IP or URL) for one candidate, or None."""
    raw = identifier.strip().strip("'\"<>")
    if not raw or is_placeholder(raw):
        return None
    # ``*ubereats.com`` means every host under ubereats.com.
    raw = re.sub(r"^\*(?=[a-z0-9])", "*.", raw, flags=re.IGNORECASE)
    has_scheme = "://" in raw
    try:
        parts = urlsplit(raw if has_scheme else "https://" + raw)
        host = (parts.hostname or "").lower().strip(".")
    except ValueError:  # brackets and other text that is not a URL
        return None
    if not host:
        return None
    if _is_ip(host):
        return host if not parts.path.strip("/*") else f"{parts.scheme}://{host}{parts.path}"
    if is_inner_wildcard(host):
        return host  # api.*.example.com: a wildcard, it covers every path
    if not _HOST_RE.match(host) or "*" in host[2:]:
        return None
    path = parts.path.rstrip("*.")
    if host.startswith("*."):
        return host  # a wildcard covers every path
    if has_scheme and path.strip("/"):
        return f"{parts.scheme}://{host}{path}"
    return host


def _is_ip(value: str) -> bool:
    return bool(re.fullmatch(r"\d{1,3}(\.\d{1,3}){3}", value)) and all(
        int(p) < 256 for p in value.split(".")
    )


def exclusion_patterns(program: Program) -> list[str]:
    """Host patterns (``host`` or ``*.domain``) the program puts out of scope.

    Only web assets and statements that are a host or URL count. An app
    package (``com.defi.wallet``) or a named product ("Crypto.com Wallet
    Extension") is not a host: read as one, the extension excluded
    ``crypto.com`` and with it the in-scope ``*.crypto.com`` wildcard.
    """
    statements = [s for s in program.out_of_scope if _is_host_statement(s)]
    statements.extend(
        a.identifier for a in program.assets if not a.in_scope and a.kind in WEB_KINDS
    )
    patterns: list[str] = []
    for statement in statements:
        for candidate in expand_identifier(statement):
            target = target_for(candidate)
            if target is None or "/" in target:
                continue
            if target not in patterns:
                patterns.append(target)
    return patterns


def _targetable(program: Program, asset: Asset) -> bool:
    """An in-scope web asset that pays, or any in-scope web asset of a program
    that pays nothing (a disclosure program: nothing there is bounty-eligible)."""
    return (
        asset.in_scope and asset.kind in WEB_KINDS and (asset.bounty or not program.offers_bounty)
    )


def scan_targets(program: Program) -> list[str]:
    """In-scope, bounty-eligible web assets as ``--target`` strings."""
    targets: list[str] = []
    for asset in program.assets:
        if not _targetable(program, asset):
            continue
        for candidate in expand_identifier(asset.identifier):
            target = target_for(candidate)
            if target and target not in targets:
                targets.append(target)
    if not targets:
        targets = _wildcards_in_notes(program)
    excludes = exclusion_patterns(program)
    return [t for t in targets if not _excluded_target(t, targets, excludes)]


_NOTE_WILDCARD = re.compile(r"\*\.[a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,}", re.IGNORECASE)


def _wildcards_in_notes(program: Program) -> list[str]:
    """Wildcards an in-scope asset names only in its note ("IBM Websites": ``*.ibm.com``).

    The last resort when no asset identifier is a host. Only wildcards: a note
    also names hosts to stay away from or to report elsewhere.
    """
    found: list[str] = []
    for asset in program.assets:
        if not asset.in_scope or not (asset.bounty or not program.offers_bounty):
            continue
        for match in _NOTE_WILDCARD.findall(asset.notes):
            target = target_for(match.lower())
            if target and target not in found:
                found.append(target)
    return found


def _is_host_statement(statement: str) -> bool:
    """A statement naming hosts or URLs (``a.com``, ``https://x/y``, ``(a|b).com``), not prose."""
    text = statement.strip()
    return bool(text) and (not re.search(r"\s", text) or bool(_GROUP_RE.search(text)))


def _excluded_target(target: str, includes: list[str], excludes: list[str]) -> bool:
    """Whether an exclusion removes a scan target.

    A wildcard or a URL with a path is more specific about what the program
    wants tested than a bare-host exclusion of its apex; only an excluding
    wildcard that covers its host removes it.
    """
    if not excluded_by(target, includes, excludes):
        return False
    parts = urlsplit(target if "://" in target else "https://" + target)
    if not (target.startswith("*.") or parts.path.strip("/")):
        return True
    host = (parts.hostname or "").lower().removeprefix("*.")
    return any(
        p.startswith("*.") and (host == p[2:] or host.endswith("." + p[2:])) for p in excludes
    )


def unresolved_assets(program: Program) -> list[Asset]:
    """In-scope assets that are not scan targets: apps, contracts, code, odd identifiers."""
    rest: list[Asset] = []
    for asset in program.assets:
        if not asset.in_scope:
            continue
        if _targetable(program, asset):
            candidates = expand_identifier(asset.identifier)
            if candidates and all(target_for(c) for c in candidates):
                continue
        rest.append(asset)
    return rest


# --- platforms ---------------------------------------------------------------------


def _get_json(client: httpx.Client, url: str, **kwargs: Any) -> Any:
    try:
        response = client.get(url, **kwargs)
    except httpx.HTTPError as exc:
        raise ProgramImportError(f"Could not reach {url}: {exc}") from exc
    if response.status_code in (401, 403):
        raise ProgramImportError(f"{url} refused the request ({response.status_code}).")
    if response.status_code == 404:
        raise ProgramImportError(f"{url}: program not found (404), or it is private.")
    if response.status_code >= 400:
        raise ProgramImportError(f"{url} returned HTTP {response.status_code}.")
    try:
        return response.json()
    except ValueError as exc:
        raise ProgramImportError(f"{url} did not return JSON.") from exc


_H1_KINDS = {
    "URL": "web",
    "DOMAIN": "web",
    "WILDCARD": "wildcard",
    "IP_ADDRESS": "ip",
    "CIDR": "cidr",
    "GOOGLE_PLAY_APP_ID": "android",
    "OTHER_APK": "android",
    "APPLE_STORE_APP_ID": "ios",
    "OTHER_IPA": "ios",
    "TESTFLIGHT": "ios",
    "SMART_CONTRACT": "contract",
    "SOURCE_CODE": "source",
    "DOWNLOADABLE_EXECUTABLES": "executable",
    "WINDOWS_APP_STORE_APP_ID": "executable",
}


def _hackerone(handle: str, settings: IntegrationSettings, client: httpx.Client) -> Program:
    if not (settings.hackerone_username and settings.hackerone_api_token):
        raise ProgramImportError(
            "HackerOne needs H1_API_USERNAME and H1_API_TOKEN (HackerOne -> Settings -> API "
            "token) in the environment or ~/.baz/cli-config.json."
        )
    auth = (settings.hackerone_username, settings.hackerone_api_token)
    base = f"https://api.hackerone.com/v1/hackers/programs/{handle}"
    data = _get_json(client, base, auth=auth)
    attrs = data.get("attributes") or {}
    offers = bool(attrs.get("offers_bounties"))
    scopes: list[dict[str, Any]] = []
    next_url: str | None = f"{base}/structured_scopes?page%5Bsize%5D=100"
    while next_url:
        page = _get_json(client, next_url, auth=auth)
        scopes.extend(page.get("data") or [])
        next_url = (page.get("links") or {}).get("next")
    assets = []
    for item in scopes:
        a = item.get("attributes") or {}
        assets.append(
            Asset(
                kind=_H1_KINDS.get(str(a.get("asset_type") or ""), "other"),
                identifier=str(a.get("asset_identifier") or ""),
                in_scope=bool(a.get("eligible_for_submission")),
                bounty=offers and bool(a.get("eligible_for_bounty")),
                severity=str(a.get("max_severity") or ""),
                notes=str(a.get("instruction") or ""),
            )
        )
    return Program(
        platform="hackerone",
        handle=handle,
        name=str(attrs.get("name") or handle),
        url=f"https://hackerone.com/{handle}",
        offers_bounty=offers,
        policy=str(attrs.get("policy") or ""),
        assets=assets,
    )


_BC_KINDS = {"website": "web", "api": "web", "android": "android", "ios": "ios", "network": "ip"}


def _strip_html(text: str) -> str:
    text = re.sub(r"<br\s*/?>|</p>|</li>|</h\d>", "\n", text or "", flags=re.IGNORECASE)
    text = re.sub(r"<li[^>]*>", "- ", text, flags=re.IGNORECASE)
    text = re.sub(r"<[^>]+>", "", text)
    return re.sub(r"\n{3,}", "\n\n", html.unescape(text)).strip()


def _bugcrowd_note(group: dict[str, Any], target: dict[str, Any], identifier: str) -> str:
    """The scope group and the target's own description, without repeating the identifier."""
    parts = []
    group_name = str(group.get("name") or "").strip()
    if group_name and group_name.lower() not in identifier.lower():
        parts.append(f"[{group_name}]")
    name = str(target.get("name") or "").strip()
    if name and name != identifier.strip():
        parts.append(name)
    description = str(target.get("description") or "").strip()
    if description:
        parts.append(description)
    return _strip_html(" ".join(parts))


def _bugcrowd(handle: str, settings: IntegrationSettings, client: httpx.Client) -> Program:
    session = settings.bugcrowd_session
    cookies = {"Cookie": f"_bugcrowd_session={session}"} if session else {}
    page_url = f"https://bugcrowd.com/engagements/{handle}"
    try:
        page = client.get(page_url, headers=cookies)
    except httpx.HTTPError as exc:
        raise ProgramImportError(f"Could not reach {page_url}: {exc}") from exc
    if page.status_code >= 400:
        raise ProgramImportError(
            f"{page_url} returned HTTP {page.status_code}"
            + ("" if cookies else " (a private engagement needs BUGCROWD_SESSION)")
        )
    brief_path = None
    for raw in re.findall(r'data-api-endpoints="([^"]*)"', page.text):
        try:
            endpoints = json.loads(html.unescape(raw))
        except ValueError:
            continue
        brief_path = (endpoints.get("engagementBriefApi") or {}).get("getBriefVersionDocument")
        if brief_path:
            break
    if not brief_path:
        raise ProgramImportError(
            f"{page_url}: no program brief found"
            + ("" if cookies else " (a private engagement needs BUGCROWD_SESSION)")
        )
    doc = _get_json(
        client,
        f"https://bugcrowd.com{brief_path}.json",
        headers={**cookies, "Accept": "application/json"},
    )
    data = doc.get("data") or {}
    brief = data.get("brief") or {}
    assets: list[Asset] = []
    out_of_scope: list[str] = []
    any_paid = False
    for group in data.get("scope") or []:
        reward = group.get("rewardRange") or {}
        paid = any(v for k, v in reward.items() if k.endswith("Cents"))
        any_paid = any_paid or paid
        in_scope = bool(group.get("inScope"))
        for target in group.get("targets") or []:
            identifier = str(
                target.get("uri") or target.get("ipAddress") or target.get("name") or ""
            )
            if not identifier.strip():
                continue
            if not in_scope:
                out_of_scope.append(identifier)
            kind = _BC_KINDS.get(str(target.get("category") or ""), "other")
            if kind == "web" and "*" in identifier:
                kind = "wildcard"
            assets.append(
                Asset(
                    kind=kind,
                    identifier=identifier,
                    in_scope=in_scope,
                    bounty=paid,
                    severity="",
                    notes=_bugcrowd_note(group, target, identifier),
                )
            )
    policy = "\n\n".join(
        _strip_html(str(brief.get(k) or ""))
        for k in ("description", "targetsOverview", "additionalInformation")
        if brief.get(k)
    )
    return Program(
        platform="bugcrowd",
        handle=handle,
        name=str(brief.get("name") or handle),
        url=page_url,
        offers_bounty=any_paid,
        policy=policy,
        assets=assets,
        out_of_scope=out_of_scope,
    )


_IT_KINDS = {1: "web", 2: "android", 3: "ios", 4: "cidr", 5: "other", 6: "other", 7: "wildcard"}
_IT_OUT_OF_SCOPE_TIER = 5


def _latest(versions: Any) -> Any:
    items = [v for v in versions or [] if isinstance(v, dict)]
    if not items:
        return {}
    return max(items, key=lambda v: v.get("createdAt") or 0).get("content") or {}


def _intigriti(handle: str, settings: IntegrationSettings, client: httpx.Client) -> Program:
    company, _, program = handle.partition("/")
    headers = {"Accept": "application/json"}
    if settings.intigriti_api_token:
        headers["Authorization"] = f"Bearer {settings.intigriti_api_token}"
    url = f"https://app.intigriti.com/api/core/public/programs/{company}/{program}"
    data = _get_json(client, url, headers=headers)
    paid_tiers = {
        row.get("bountyTierId")
        for row in (_latest(data.get("bountyTables")).get("bountyRows") or [])
        if isinstance(row, dict)
    }
    assets: list[Asset] = []

    def add(item: dict[str, Any], *, group_out: bool) -> None:
        tier = item.get("bountyTierId")
        out = group_out or tier == _IT_OUT_OF_SCOPE_TIER
        assets.append(
            Asset(
                kind=_IT_KINDS.get(int(item.get("typeId") or 6), "other"),
                identifier=str(item.get("name") or ""),
                in_scope=not out,
                bounty=(not out) and tier in paid_tiers,
                severity=f"tier {tier}" if tier is not None else "",
                notes=str(item.get("description") or ""),
            )
        )

    for entry in _latest(data.get("assetsCollection")).get("assetsAndGroups") or []:
        if entry.get("discriminator") == 2:  # a group of assets
            group_out = "out of scope" in str(entry.get("name") or "").lower()
            for item in entry.get("assets") or []:
                add(item, group_out=group_out)
        else:
            add(entry, group_out=False)

    roe = _latest(data.get("rulesOfEngagements"))
    rules = roe.get("content") if isinstance(roe.get("content"), dict) else roe
    requirements: list[str] = []
    testing = (rules or {}).get("testingRequirements") or {}
    username = settings.intigriti_username or settings.hackerone_username or "<username>"
    if testing.get("requestHeader"):
        requirements.append(
            "Send this header on every request: "
            + str(testing["requestHeader"]).replace("{Username}", username)
        )
    if testing.get("userAgent"):
        requirements.append(f"User agent: {testing['userAgent']}")
    if testing.get("intigritiMe"):
        requirements.append("Accounts must use an @intigriti.me email alias.")
    sections = [
        str(data.get("description") or ""),
        str((rules or {}).get("description") or ""),
        _section_text(_latest(data.get("inScopes"))),
        _section_text(_latest(data.get("outOfScopes"))),
    ]
    return Program(
        platform="intigriti",
        handle=handle,
        name=str(data.get("name") or program),
        url=f"https://app.intigriti.com/programs/{company}/{program}/detail",
        offers_bounty=bool(paid_tiers),
        policy="\n\n".join(s for s in sections if s.strip()),
        assets=assets,
        requirements=requirements,
    )


def _section_text(content: Any) -> str:
    inner = content.get("content") if isinstance(content, dict) else content
    return str(inner or "")


_YWH_KINDS = {
    "web-application": "web",
    "api": "web",
    "wildcard": "wildcard",
    "ip-address": "ip",
    "mobile-application-android": "android",
    "mobile-application-ios": "ios",
    "mobile-application": "other",
    "application": "executable",
    "smart-contract": "contract",
}


def _yeswehack(handle: str, settings: IntegrationSettings, client: httpx.Client) -> Program:
    headers = {"Accept": "application/json"}
    if settings.yeswehack_token:
        headers["Authorization"] = f"Bearer {settings.yeswehack_token}"
    data = _get_json(client, f"https://api.yeswehack.com/programs/{handle}", headers=headers)
    offers = bool(data.get("bounty"))
    assets = []
    for scope in data.get("scopes") or []:
        identifier = str(scope.get("scope") or "")
        kind = _YWH_KINDS.get(str(scope.get("scope_type") or ""), "other")
        if kind == "web" and "*" in identifier:
            kind = "wildcard"
        assets.append(
            Asset(
                kind=kind,
                identifier=identifier,
                bounty=offers,
                severity=str(scope.get("asset_value") or ""),
            )
        )
    requirements = []
    if data.get("user_agent"):
        requirements.append(f"User agent / header: {data['user_agent']}")
    sections = [str(data.get("rules") or "")]
    if data.get("account_access"):
        sections.append("## Account access\n" + str(data["account_access"]))
    if data.get("qualifying_vulnerability"):
        sections.append(
            "## Qualifying vulnerabilities\n"
            + "\n".join(f"- {v}" for v in data["qualifying_vulnerability"])
        )
    if data.get("non_qualifying_vulnerability"):
        sections.append(
            "## Non-qualifying vulnerabilities\n"
            + "\n".join(f"- {v}" for v in data["non_qualifying_vulnerability"])
        )
    return Program(
        platform="yeswehack",
        handle=handle,
        name=str(data.get("title") or handle),
        url=f"https://yeswehack.com/programs/{handle}",
        offers_bounty=offers,
        policy="\n\n".join(s for s in sections if s.strip()),
        assets=assets,
        out_of_scope=[str(x) for x in data.get("out_of_scope") or []],
        requirements=requirements,
    )


_FETCHERS = {
    "hackerone": _hackerone,
    "bugcrowd": _bugcrowd,
    "intigriti": _intigriti,
    "yeswehack": _yeswehack,
}


# A page on one of these hosts is the app, extension or code it lists, never a
# web target: the host belongs to someone else (a bare ``github.com`` in GitHub's
# own program has no path and stays a target).
_HOSTED_KINDS = {
    "play.google.com": "android",
    "apps.apple.com": "ios",
    "itunes.apple.com": "ios",
    "testflight.apple.com": "ios",
    "chromewebstore.google.com": "extension",
    "chrome.google.com": "extension",
    "addons.mozilla.org": "extension",
    "microsoftedge.microsoft.com": "extension",
    "marketplace.visualstudio.com": "extension",
    "github.com": "source",
    "gitlab.com": "source",
    "bitbucket.org": "source",
    "www.npmjs.com": "source",
    "pypi.org": "source",
}


def _hosted_kind(identifier: str) -> str | None:
    raw = identifier.strip()
    if "://" not in raw or re.search(r"\s", raw):
        return None
    parts = urlsplit(raw)
    if not parts.path.strip("/*"):
        return None
    return _HOSTED_KINDS.get((parts.hostname or "").lower())


def _normalise_kinds(program: Program) -> None:
    """Name each asset by what its identifier is, not only by the platform's label.

    Programs file wildcards and hosts as "Other" (``*.base.org``,
    ``*ubereats.com``) or a wildcard as a plain domain; those are web targets
    all the same. Only bare hosts and wildcards are promoted: an "Other" URL is
    often a store page or repository on someone else's site.
    """
    for asset in program.assets:
        if asset.kind not in ("web", "wildcard", "other"):
            continue
        hosted = _hosted_kind(asset.identifier)
        if hosted:
            asset.kind = hosted
            continue
        targets = [target_for(c) for c in expand_identifier(asset.identifier)]
        if not targets or not all(targets):
            continue
        if asset.kind == "other" and any("/" in str(t) for t in targets):
            continue
        asset.kind = "wildcard" if any("*" in str(t) for t in targets) else "web"


def fetch_program(
    url: str, settings: IntegrationSettings, client: httpx.Client | None = None
) -> Program:
    platform, handle = parse_program_url(url)
    own = client is None
    http = client or httpx.Client(
        timeout=_TIMEOUT, follow_redirects=True, headers={"User-Agent": _UA}
    )
    try:
        program = _FETCHERS[platform](handle, settings, http)
    finally:
        if own:
            http.close()
    _normalise_kinds(program)
    return program


# --- output ---------------------------------------------------------------------------


def email_alias(platform: str, settings: IntegrationSettings) -> str | None:
    username = {
        "hackerone": settings.hackerone_username,
        "bugcrowd": settings.bugcrowd_username,
        "intigriti": settings.intigriti_username,
        "yeswehack": settings.yeswehack_username,
    }.get(platform) or settings.hackerone_username
    domain = ALIAS_DOMAINS.get(platform)
    return f"{username}@{domain}" if username and domain else None


def save_program(program: Program, root: Path | None = None) -> Path:
    """Write policy.md and scope.json under the program's directory; returns the directory."""
    directory = (root or PROGRAMS_DIR) / program.key
    directory.mkdir(parents=True, exist_ok=True)
    header = f"# {program.name} ({PLATFORM_NAMES[program.platform]})\n\n{program.url}\n\n"
    (directory / "policy.md").write_text(header + program.policy.strip() + "\n", encoding="utf-8")
    scope = {
        "platform": program.platform,
        "handle": program.handle,
        "name": program.name,
        "url": program.url,
        "offers_bounty": program.offers_bounty,
        "requirements": program.requirements,
        "out_of_scope": program.out_of_scope,
        "assets": [asdict(a) for a in program.assets],
        "scan_targets": scan_targets(program),
        "exclusions": exclusion_patterns(program),
    }
    (directory / "scope.json").write_text(json.dumps(scope, indent=2), encoding="utf-8")
    # One host pattern per line, for agents to filter recon output with
    # (wildcards become a "." suffix match: *.example.com -> .example.com).
    # Inner wildcards (status.*.example.com) cannot be a fixed string; the brief
    # lists them and the surface inventory enforces them.
    exclusions = [
        p.removeprefix("*") for p in exclusion_patterns(program) if "*" not in p.removeprefix("*.")
    ]
    (directory / "exclusions.txt").write_text(
        "".join(f"{p}\n" for p in exclusions), encoding="utf-8"
    )
    return directory


_KIND_HINTS = {
    "android": "an agent with skills `asset_acquisition`, `android_apps`: fetch the APK "
    "(official Google Play first with the configured GOOGLE_PLAY_* account; only if it is "
    "not offered there, the vendor's own download, F-Droid, then APKPure, each checked "
    "against the company's signing certificate), "
    "then static analysis only (no device or emulator) and the backend APIs it calls",
    "ios": "NOT tested by Baz (an iOS app needs an Apple ID and a jailbroken device): spawn "
    "no agent for it; its backend APIs are covered by the web targets",
    "contract": "an agent with skills `asset_acquisition`, `smart_contract_audit`: verified "
    "source from Blockscout or Sourcify (no key), the implementation behind a proxy",
    "source": "clone and review it (white-box skills)",
    "cidr": "enumerate live hosts in the range at a low rate, then test them as targets",
    "executable": "an agent with skills `asset_acquisition`, `desktop_applications`: fetch it "
    "(vendor download, npm, PyPI, VS Code gallery), unpack and review it, never run it",
    "extension": "an agent with skills `asset_acquisition`, `browser_extensions`: fetch it "
    "from its store, unpack and review it, then test the backend APIs it calls",
}


def _cell(text: str, limit: int = 140) -> str:
    flat = " ".join(str(text).split()).replace("|", "/")
    return flat if len(flat) <= limit else flat[: limit - 3] + "..."


def _unresolved_line(asset: Asset) -> str:
    """One brief line for an in-scope asset that is not a scan target."""
    if is_placeholder(asset.identifier):
        hint = (
            "a placeholder for your own instance: create one as the program says "
            "(account agent), then test that one, never a guessed real host"
        )
    else:
        hint = _KIND_HINTS.get(asset.kind, "interpret the identifier, then test what it names")
    bounty = "bounty" if asset.bounty else "no bounty"
    note = f" Program note: {_cell(asset.notes, 200)}" if asset.notes.strip() else ""
    return f"- [{asset.kind}, {bounty}] {_cell(asset.identifier, 120)}: {hint}.{note}"


def _out_of_scope_lines(program: Program) -> list[str]:
    """The brief's out-of-scope section: excluded hosts, then everything else excluded.

    Apps, repositories, extensions and products count too: a source-review
    agent working through github.com/org/* must skip the excluded repositories.
    """
    excluded = exclusion_patterns(program)
    other = [s for s in program.out_of_scope if not target_for(s) and s not in excluded]
    other.extend(
        a.identifier
        for a in program.assets
        if not a.in_scope and a.kind not in WEB_KINDS and a.identifier.strip()
    )
    other = list(dict.fromkeys(other))
    if not (excluded or other):
        return []
    return [
        "\nOut of scope: never send traffic to these, never download, review or test them. "
        "Filter every host list before probing: grep -v -F -f "
        "/workspace/program/exclusions.txt (an inner wildcard such as status.*.example.com "
        "matches any label in its place: filter those too)",
        *(f"- {x}" for x in excluded),
        *(f"- {_cell(x, 200)}" for x in other),
    ]


def program_brief(program: Program, settings: IntegrationSettings) -> str:
    """The program block put in front of the scan instruction."""
    platform = PLATFORM_NAMES[program.platform]
    lines = [
        f"BUG BOUNTY PROGRAM: {program.name} on {platform} ({program.url}). "
        + (
            "Bounties: yes."
            if program.offers_bounty
            else "Bounties: none, it is a vulnerability disclosure program (VDP): every "
            "in-scope asset is a target and gets the full test, bounty or not."
        ),
        "The full rules are in /workspace/program/policy.md and the whole scope table in "
        "/workspace/program/scope.json. Read the policy before any testing; where it is "
        "stricter than a general rule (rate limits, banned techniques, account rules, "
        "excluded vulnerability types, required headers), the policy wins.",
    ]
    targets = scan_targets(program)
    if targets:
        paid = " with bounty" if program.offers_bounty else ""
        lines.append(f"\nIn scope{paid} (these are the scan targets):")
        by_target: dict[str, Asset] = {}
        for asset in program.assets:
            if _targetable(program, asset):
                for candidate in expand_identifier(asset.identifier):
                    t = target_for(candidate)
                    if t:
                        by_target.setdefault(t, asset)
        lines.append("| Asset | Type | Max severity | Notes |")
        lines.append("|---|---|---|---|")
        for t in targets:
            # A target taken from a note ("IBM Websites": *.ibm.com) shows that asset.
            a = by_target.get(t) or next(
                (x for x in program.assets if x.in_scope and t in x.notes.lower()), None
            )
            how = (
                f"Inner wildcard: enumerate hosts under {inner_wildcard_base(t)}, then test only "
                f"those matching {t} (the rest of {inner_wildcard_base(t)} is not in scope). "
                if is_inner_wildcard(t)
                else ""
            )
            lines.append(
                f"| {t} | {a.kind if a else ''} | {a.severity if a else ''} | "
                f"{how}{_cell(a.notes) if a else ''} |"
            )
    rest = unresolved_assets(program)
    if rest:
        lines.append("\nOther in-scope assets (not auto-targeted; handle as noted):")
        lines.extend(_unresolved_line(a) for a in rest)
    lines.extend(_out_of_scope_lines(program))
    alias = email_alias(program.platform, settings)
    if program.requirements:
        lines.append("\nTesting requirements:")
        lines.extend(f"- {r}" for r in program.requirements)
        if alias:
            lines.append(f"- Your {platform} username: {alias.partition('@')[0]}")
    # The signup identities (this alias and the research mailbox) follow in the
    # RESEARCH IDENTITIES block the runner adds to every root task.
    return "\n".join(lines)


SELFHOSTED_DIR = PROGRAMS_DIR / "selfhosted"
# Sites that host other companies' documents: their name says nothing about
# whose program it is, so the program is named by the page's path instead.
_DOC_HOSTS = {
    "notion.site", "notion.so", "github.com", "github.io", "gitlab.com", "gitbook.io",
    "google.com", "medium.com", "atlassian.net", "zendesk.com", "freshdesk.com",
    "intercom.help", "helpscoutdocs.com", "readme.io", "substack.com",
}  # fmt: skip


def selfhosted_handle(url: str) -> str:
    """A stable short name for a self-hosted program (``readme.com``, ``notion.site-acme-bug``)."""
    parts = urlsplit(url)
    host = (parts.hostname or "").lower()
    apex = apex_of(host)
    if apex not in _DOC_HOSTS:
        return apex
    path = re.sub(r"[^a-z0-9]+", "-", parts.path.lower()).strip("-")
    return f"{apex}-{path}"[:80].strip("-")


def selfhosted_brief(url: str, includes: list[str], excludes: list[str]) -> str:
    """The task block for a self-hosted program: the agents read the policy themselves."""
    saved = ""
    if includes:
        saved = (
            "\nAn earlier scan of this program saved this scope (installed now; read the "
            "policy again and call set_program_scope if it changed):\n"
            + "".join(f"- in scope: {p}\n" for p in includes)
            + "".join(f"- out of scope: {p}\n" for p in excludes)
        )
    return f"""SELF-HOSTED BUG BOUNTY PROGRAM: {url}
The company runs this program itself: no platform, no API, no scope table. Nothing about
it is known yet. You extract everything from its own pages before anything is tested.
{saved}
Step 1, yourself, before spawning any agent or testing anything: read the program.
- Read {url} as text first: curl it and extract the text (python3 with BeautifulSoup).
  Use the browser only when that text lacks the policy (a JavaScript shell, a challenge
  page), and then read it with a snapshot or the page text; if the site shows a human
  challenge, read the newest web.archive.org copy and note its date. Do not click
  through tabs, "Learn more" buttons or dialogs: take each link's href and fetch that URL
  the same way; a cookie or consent dialog is declined or ignored, never fought. Follow
  every link that is part of the policy: scope,
  rules, rewards, exclusions, FAQ, hall of fame, "how to report", terms, plus
  /.well-known/security.txt on the company's main domain. Stay on the company's own
  documentation; do not log in anywhere yet.
- Extract: in-scope assets (hosts, wildcards, URLs, apps with their package ids,
  contracts, repositories, desktop apps, extensions), out-of-scope assets, vulnerability
  types that are excluded or not paid, reward table, testing rules (rate limits, banned
  tools or techniques, required header or user agent, account rules such as "only your
  own accounts" or a required email format, no testing of other customers),
  where and how to report (email, form, required fields, encryption key), disclosure
  rules, and whether it pays at all (a page that only thanks is a VDP: say so).
- Write /workspace/program/policy.md: the program name and URL, every page you read with
  its URL, the policy text copied in full (not summarised), then your structured
  extraction of the points above.
- Call set_program_scope(in_scope, out_of_scope, source_urls, notes) with the hosts
  and wildcards exactly as the policy names them, and write the exclusions it returns to
  /workspace/program/exclusions.txt. This is the only call that installs the scope (the
  proxy's scope_rules and set_host_tier do not): record_surface and create_agent are
  refused until it is made.
- Scope rules: test only what the policy names. When it names products or "our
  services" instead of hosts, the scope is the company's own domains as wildcards
  (*.example.com, not just example.com and the page's host) plus its official apps and
  software; the products in its own list of paid reports are in scope. Never
  third-party services it uses (helpdesk, status page, payment or auth vendors, CDNs,
  hosted docs) unless the policy names them: list those in notes, by name.
- Exclusions that depend on each host ("subdomains that are CNAMEs to third parties",
  "customer instances", "hosts run by partners") cannot be installed as hosts: put them in
  the rules note and tell every recon agent to check each host before recording it
  (dig CNAME, ownership) and to set_host_tier(out_of_scope) the ones that match. The program page's
  own host is in scope only if the policy says so. When the scope is truly unclear, ask
  the user with wait_for_user, giving your best reading, and keep reading the policy
  while you wait.
- Reward table and excluded classes decide priority: hunt what pays, skip what the
  policy says it does not reward.
- If the page redirects to a bug bounty platform (BugBase, HackerOne, Bugcrowd, ...),
  the steps stay the same: read the program there, call set_program_scope, and name
  that platform as the only place to submit.
- Read the scope table to its last row: every asset row's domain goes in in_scope (a
  row named "Mutual Fund" whose asset is *growwmf.in means growwmf.in and *.growwmf.in).
- If the URL is not a security or bug bounty policy, or the program says it is closed
  or paused, stop: finish with a note saying so.

Step 2: hunt as for any BUG BOUNTY PROGRAM in your task: write the "program rules" note
every agent reads, pass the rules and the out-of-scope list in every child's task,
record the in-scope hosts with record_surface, give apps, contracts and other assets
their own agents (asset_acquisition first), and spawn the account agent.

Reports: write them with the normal reporting tools. Baz never submits anything: in each
report, follow the program's required report format, and say where it is submitted
(the email address or form from the policy) so the user can send it."""


def apply_selfhosted(args: argparse.Namespace) -> None:
    """Start a scan from a self-hosted program page (``--selfhosted URL``).

    No API exists for these programs: the agents read the page and set the
    scope themselves (``set_program_scope``). The page's URL is the only seed
    target; ``args.program_info`` marks the run as self-hosted, so a scope an
    earlier scan saved is installed again.
    """
    url = (args.selfhosted or "").strip()
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ProgramImportError(f"{url!r} is not an http(s) URL of the program's page.")
    handle = selfhosted_handle(url)
    directory = SELFHOSTED_DIR / handle
    directory.mkdir(parents=True, exist_ok=True)
    includes, excludes = read_saved_scope(directory)

    given = list(args.target or [])
    args.target = given if url in given else [*given, url]
    brief = selfhosted_brief(url, includes, excludes)
    args.instruction = f"{brief}\n\n{args.instruction}" if args.instruction else brief
    args.program_info = {
        "platform": "selfhosted",
        "handle": handle,
        "name": handle,
        "url": url,
        "dir": str(directory),
        "includes": includes,
        "excludes": excludes,
        "email_alias": "",
    }


def apply_program(args: argparse.Namespace) -> Program:
    """Import ``args.program`` into the run: targets, sandbox files, brief, scope rules.

    Sets ``args.program_info`` (persisted in run.json, so ``--resume`` keeps the
    scope rules) and prepends the program brief to ``args.instruction``.
    """
    settings = load_settings().integrations
    program = fetch_program(args.program, settings)
    targets = scan_targets(program)
    if not targets and not unresolved_assets(program):
        raise ProgramImportError(f"{program.url} lists no in-scope assets.")
    directory = save_program(program)

    given = list(args.target or [])
    args.target = given + [t for t in targets if t not in given]
    args.workspace_files = [
        *(getattr(args, "workspace_files", None) or []),
        *resolve_workspace_files(
            [
                f"{directory / 'policy.md'}:program/policy.md",
                f"{directory / 'scope.json'}:program/scope.json",
                f"{directory / 'exclusions.txt'}:program/exclusions.txt",
            ]
        ),
    ]
    brief = program_brief(program, settings)
    args.instruction = f"{brief}\n\n{args.instruction}" if args.instruction else brief
    args.program_info = {
        "platform": program.platform,
        "handle": program.handle,
        "name": program.name,
        "url": program.url,
        "dir": str(directory),
        "includes": targets,
        "excludes": exclusion_patterns(program),
        "email_alias": email_alias(program.platform, settings) or "",
    }
    return program
