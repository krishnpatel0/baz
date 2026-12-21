"""Agent tools over the local knowledge library (disclosed reports, payload references).

Each call returns a few kilobytes at most: the right passage of the right
report or payload section, not the corpus.
"""

from __future__ import annotations

import asyncio

from agents import RunContextWrapper, function_tool

from baz.knowledge import store


_MAX_OUTPUT = store.DEFAULT_MAX_CHARS


def _clip(text: str, limit: int = _MAX_OUTPUT) -> str:
    if len(text) <= limit:
        return text
    return text[:limit].rstrip() + "\n\n[… output trimmed; narrow the query or lower limit]"


def _money(value: float) -> str:
    return f"${value:,.0f}" if value else "no bounty"


def _format_reports(hits: list[store.ReportHit], query: str, vuln_class: str) -> str:
    if not hits:
        scope = f" in class '{vuln_class}'" if vuln_class else ""
        return (
            f"No disclosed reports matched '{query}'{scope}. Try fewer or broader terms, "
            "or drop vuln_class."
        )
    blocks = []
    for hit in hits:
        meta = ", ".join(
            part
            for part in (
                hit.program,
                hit.vuln_type,
                hit.severity,
                f"{hit.upvotes} upvotes",
                _money(hit.bounty),
            )
            if part
        )
        passage = hit.passage or "(no public write-up text; title and metadata only)"
        blocks.append(f"### [{hit.id}] {hit.title}\n{meta} — {hit.url}\n\n{passage}")
    footer = (
        "\n\nRead one in full with get_disclosed_report(report_id). Use these as patterns "
        "to try against this target, not as evidence about it."
    )
    return _clip("\n\n---\n\n".join(blocks) + footer)


@function_tool(timeout=20)
async def search_disclosed_reports(
    ctx: RunContextWrapper,
    query: str,
    vuln_class: str = "",
    program: str = "",
    limit: int = 5,
) -> str:
    """Search ~11k real disclosed bug-bounty reports and researcher write-ups.

    Full-text HackerOne reports plus research notes from other platforms and
    blogs (Intigriti, Bugcrowd, YesWeHack, cloud, Android and sandbox-escape
    research; their ids start with ``ext-``).

    Use it to learn how a bug class was actually found and proven on real
    programs: which parameter or feature was vulnerable, what the payload or
    request sequence was, how impact was demonstrated, and what got paid. Good
    moments to call it: before working a class you have a foothold in ("idor"
    on an export endpoint), when a technique stalls and you need variants, and
    when judging whether a finding is the kind programs accept.

    Each hit is the most relevant passage of the write-up (~900 chars) plus
    title, program, weakness, upvotes and bounty. Results are patterns to try,
    never evidence about the current target.

    Args:
        query: Free text — feature, parameter, technology or technique, e.g.
            "password reset token host header", "graphql batching rate limit",
            "s3 bucket takeover cname".
        vuln_class: Optional class to restrict to. The library's classes:
            xss, information_disclosure, access_control, idor,
            business_logic, authentication (JWT, OAuth, SAML, MFA, sessions),
            account_takeover, rce, ssrf, sql_injection, path_traversal,
            open_redirect, csrf, clickjacking, header_injection,
            request_smuggling, cache_poisoning, cors, race_conditions,
            deserialization, xxe, file_upload, subdomain_takeover, graphql,
            ldap_injection, crypto, denial_of_service, memory_safety,
            misconfiguration, cloud, android, sandbox_escape. Empty searches
            every class; a class with no match falls back to all classes.
            Free text usually beats the filter.
        program: Optional program name filter (substring), e.g. "shopify".
        limit: Number of reports, 1-10 (default 5).
    """
    hits = await asyncio.to_thread(
        store.search_reports,
        query,
        vuln_class=vuln_class or None,
        program=program or None,
        limit=max(1, min(limit, 10)),
    )
    if hits is None:
        return store.NOT_BUILT
    if not hits and vuln_class:
        # Many classes are filed under a broader one (jwt under authentication):
        # an empty filtered search retries across every class.
        hits = await asyncio.to_thread(
            store.search_reports,
            query,
            vuln_class=None,
            program=program or None,
            limit=max(1, min(limit, 10)),
        )
        if hits is None:
            return store.NOT_BUILT
        return _format_reports(hits or [], query, "")
    return _format_reports(hits, query, vuln_class)


@function_tool(timeout=20)
async def get_disclosed_report(ctx: RunContextWrapper, report_id: str) -> str:
    """Read one disclosed report's write-up (up to ~12 KB).

    Use after search_disclosed_reports when a hit looks close to what you are
    testing and you need its exact reproduction steps, requests and impact
    argument.

    Args:
        report_id: The id from a search hit (e.g. "1069854" or "ext-effa50552c34")
            or the report URL.
    """
    report = await asyncio.to_thread(store.get_report, report_id)
    if report is None:
        return store.NOT_BUILT
    if not report:
        return f"No report {report_id} in the library."
    header = (
        f"# [{report['id']}] {report['title']}\n"
        f"Program: {report['program']} | Weakness: {report['vuln_type']} | "
        f"Severity: {report['severity'] or 'n/a'} | {report['upvotes']} upvotes | "
        f"{_money(report['bounty'])}\nAsset: {report['asset'] or 'n/a'} | {report['url']}\n\n"
    )
    body = report["writeup"] or "(No public write-up text for this report; metadata only.)"
    return header + body


@function_tool(timeout=20)
async def search_payload_reference(
    ctx: RunContextWrapper,
    query: str,
    topic: str = "",
    limit: int = 3,
) -> str:
    """Search the payload reference (PayloadsAllTheThings) for techniques and payloads.

    Returns heading-sized sections — payload lists, bypass tricks, tool
    commands — for exactly the situation you name. Use it when you need the
    concrete variant for a context: a filter that blocks `<script>`, a WAF in
    front of SQLi, an SSRF allowlist, a specific template engine, a JWT
    library quirk. Payloads still have to be adapted and proven on the target.

    Args:
        query: What you need, e.g. "angular sandbox escape", "ssrf bypass
            localhost decimal ip", "jinja2 rce without quotes",
            "mysql error based extractvalue".
        topic: Optional Baz topic to restrict to, e.g. xss, sql_injection,
            ssrf, ssti, xxe, rce, path_traversal, file_upload, jwt, oauth,
            saml, cors, csrf, open_redirect, request_smuggling,
            cache_poisoning, race_conditions, prototype_pollution, graphql,
            deserialization, account_takeover, websocket, type_juggling,
            dom_clobbering, client_side_path_traversal, xs_leaks,
            dns_rebinding, orm_leak, reverse_proxy, api_key_leaks,
            hidden_parameters, nosql_injection, ldap_injection.
        limit: Number of sections, 1-6 (default 3).
    """
    hits = await asyncio.to_thread(
        store.search_payloads, query, topic=topic or None, limit=max(1, min(limit, 6))
    )
    if hits is None:
        return store.NOT_BUILT
    if not hits:
        return f"No payload reference matched '{query}'. Try other terms or drop topic."
    blocks = [f"### {hit.heading}\n({hit.file})\n\n{hit.body}" for hit in hits]
    return _clip("\n\n---\n\n".join(blocks) + "\n\nSource: PayloadsAllTheThings (MIT).")
