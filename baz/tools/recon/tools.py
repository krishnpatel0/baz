"""Intel lookups agents cannot do from a prose skill.

- **`tech_detect`** — the software stack and versions in a response.
- **`cve_queue`** — components already fingerprinted, matched to CVEs and
  ordered by what is exploitable now.

Recon itself (subdomains, probing, URL history, crawling, dorks) is run by the
agents with the sandbox tools, from the reconnaissance skills.
"""

from __future__ import annotations

import asyncio
import json
import shlex
from typing import Any

from agents import RunContextWrapper, function_tool

from baz.intel.cve_match import (
    CveRecord,
    match_components,
    parse_cvemap_output,
    prioritise,
)
from baz.intel.fingerprint import Component, Source
from baz.intel.tech import detect, summary, to_components
from baz.tools.recon.sandbox import sandbox_exec


@function_tool(timeout=20)
async def tech_detect(
    ctx: RunContextWrapper,
    headers_json: str,
    body: str = "",
    remember: bool = True,
) -> str:
    """Identify the software stack from a response, with version claims.

    Give it what the target already sent — response headers as a JSON object,
    and optionally the response body. It returns components with a confidence
    and, where the target disclosed one, a version with the signal it came from.

    Feeds version-level hunting: components that carry a version go straight
    into `cve_queue`. A product with no version is still reported, because
    "they run WordPress, version hidden" is a real finding shape — probe for the
    version rather than assuming one.

    Two independent signals are what make a claim strong; a lone `Server: nginx`
    header is weak and comes back weak, so do not treat a low confidence as a
    confirmed stack.

    Args:
        headers_json: Response headers as a JSON object, e.g.
            ``{"server": "nginx/1.18.0", "x-powered-by": "PHP/7.4.3"}``.
            Lowercase keys are fine; matching is case-insensitive.
        body: Response body, ideally the first ~256 KB. Asset paths, generator
            meta tags and framework markers are all near the top of a page, so a
            truncated body loses little.
        remember: Keep the detected components for this scan so `cve_queue` can
            match them later without you re-supplying them.
    """
    try:
        raw = json.loads(headers_json)
    except json.JSONDecodeError as exc:
        return json.dumps({"error": f"headers_json is not valid JSON: {exc}"})
    if not isinstance(raw, dict):
        return json.dumps({"error": "headers_json must be an object of header: value"})

    techs = detect(headers={str(k): str(v) for k, v in raw.items()}, body=body)
    components = to_components(techs)
    if remember:
        _REMEMBERED.extend(components)

    return json.dumps(
        {
            "count": len(techs),
            "summary": summary(techs),
            "components": [t.to_wire() for t in techs],
            "versioned": [c["product"] for c in components if c["version"]],
            "next": (
                "call cve_queue for versioned components; probe for the version on the rest"
                if components
                else "no components identified — fetch the page and try again with its body"
            ),
        },
        ensure_ascii=False,
    )


_REMEMBERED: list[dict[str, str]] = []
"""Components seen this scan, so cve_queue can match without re-supplying them.

Process-local and append-only; a scan is one process, so its lifetime is right.
"""


_QUEUE_HEAD = 40


@function_tool(timeout=150)
async def cve_queue(components_json: str = "", use_detected: bool = True) -> str:
    """Match fingerprinted components against known CVEs and order the work.

    Args:
        components_json: JSON list of ``{"product": "...", "version": "..."}``
            entries — what you fingerprinted. Cast a wide net: headers, asset
            versions, lockfiles, changelogs. May be omitted when
            ``tech_detect`` has already run for this scan.
        use_detected: When ``components_json`` is empty, fall back to the
            components ``tech_detect`` remembered for this scan.

    Returns a prioritised queue. Ordering is KEV first, then whether a public
    PoC exists, then EPSS, then CVSS: a medium with a public exploit and EPSS 90
    outranks a critical with neither. Each entry carries the preconditions to
    confirm before spending a turn — a version match is not a finding.
    """
    raw: Any
    if not components_json.strip() and use_detected:
        raw = [c for c in _REMEMBERED if c.get("version")]
        if not raw:
            return json.dumps(
                {
                    "error": "no components supplied and none detected with a version",
                    "next": "run tech_detect on the target's response first",
                }
            )
    else:
        try:
            raw = json.loads(components_json)
        except json.JSONDecodeError as exc:
            return json.dumps({"error": f"components_json is not valid JSON: {exc}"})

    if not isinstance(raw, list):
        return json.dumps({"error": "components_json must be a list"})

    components = [
        Component(
            product=str(item.get("product", "")),
            version=str(item.get("version", "")),
            source=Source(item.get("source", "guessed")) if item.get("source") else Source.GUESSED,
            evidence=str(item.get("evidence", "")),
        )
        for item in raw
        if isinstance(item, dict) and item.get("product")
    ]
    if not components:
        return json.dumps({"error": "no components with a product name"})

    # CVEs come from the sandbox's vulnx; without them the queue is empty rather
    # than fabricated. The agent runs vulnx and re-calls with the records.
    # Pull live records from the sandbox's vulnx, one query per versioned
    # component. The sandbox call is best-effort: a network failure or a rate
    # limit yields an empty queue, never a fabricated one.
    records = await _cvemax_lookup([c for c in components if c.version])
    matches = prioritise(match_components(components, records)) if records else []

    return json.dumps(
        {
            "components": [c.to_wire() for c in components],
            # The queue is ordered; the head is what to work now. The rest are
            # listed by id so nothing is lost (vulnx id <cve> for details).
            "matches": [m.to_wire() for m in matches[:_QUEUE_HEAD]],
            "total_matches": len(matches),
            "more": [m.record.cve_id for m in matches[_QUEUE_HEAD : _QUEUE_HEAD + 200]],
            "next": (
                "run `vulnx search --json 'affected_products.product:<product>'` in the "
                "sandbox for each component, then confirm the range and preconditions "
                "from the advisory before testing"
                if not matches
                else "per match, in order: confirm range and preconditions; `nuclei -id <cve>` "
                "when nuclei_template is true; otherwise `poc_sources <cve>`, `poc_fetch`, "
                "`poc-vet` and adapt the PoC (skill version_1day)"
            ),
        },
        ensure_ascii=False,
    )


async def _cvemax_lookup(components: list[Any]) -> list[CveRecord]:
    """Query vulnx for each versioned component via the scan's sandbox.

    Uses vulnx's structured field syntax, not free text: a bare
    `vulnx search "nginx 1.18.0"` returns *zero* records, while
    `affected_products.product:nginx` returns the real nginx CVEs. Getting this
    wrong is why the queue was silently empty.

    Records are then kept only when their description actually names the
    product. vulnx's ranking brings in neighbours — a query for nginx returned
    Traefik and Cloud Controller results — and a queue full of other products'
    bugs is worse than an empty one, because an agent will chase them.

    Best-effort throughout: a network failure, a rate limit or a missing
    sandbox yields a shorter queue, never a fabricated one.
    """
    products = list(
        dict.fromkeys(c.product.strip().lower() for c in components[:12] if c.product.strip())
    )
    # Concurrent but bounded: vulnx is rate-limited without a PDCP key, and the
    # whole lookup must finish well inside the tool's timeout.
    limit = asyncio.Semaphore(4)

    async def lookup(product: str) -> tuple[str, str]:
        query = f"affected_products.product:{shlex.quote(product)}"
        async with limit:
            # Default is 10 results in relevance order; take the 50 most likely
            # to be exploited so a busy product's KEV entries are not cut off.
            text = await sandbox_exec(
                f"vulnx search --json --silent -n 50 --sort-desc epss_score {query} 2>/dev/null",
                timeout=40,
            )
        return product, text

    records: list[CveRecord] = []
    seen: set[str] = set()
    for product, text in await asyncio.gather(*(lookup(p) for p in products)):
        if not text:
            continue
        for record in parse_cvemap_output(text):
            if record.cve_id in seen:
                continue
            if not _mentions_product(record, product):
                continue
            seen.add(record.cve_id)
            records.append(record)
    return records


def _mentions_product(record: Any, product: str) -> bool:
    """Whether the advisory text actually names the product.

    Checked against summary and affected-range text, not the parsed `product`
    field, because extraction from a free-text description is best-effort and
    a false negative here is cheap while a false positive is not.
    """
    haystack = f"{record.product} {record.summary} {record.affected}".lower()
    return product.split(maxsplit=1)[0] in haystack
