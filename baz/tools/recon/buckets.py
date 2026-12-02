"""``bucket_hunt`` — guess a brand's cloud storage buckets and probe them.

Wires :mod:`baz.recon.storage` (name generation + response classification) to
the sandbox: names are generated on the host, probed from the sandbox (where
the scan's network egress lives), and classified back on the host. Only the
buckets that matter come back, so a 300-probe sweep costs one short result.
"""

from __future__ import annotations

import base64
import json
import shlex

from agents import RunContextWrapper, function_tool

from baz.recon.storage import BucketState, Provider, classify, generate, is_finding, next_action
from baz.tools.recon.sandbox import sandbox_exec


_PROBE = r"""
import base64, json, sys
from concurrent.futures import ThreadPoolExecutor
import requests
urls = json.loads(base64.b64decode(sys.argv[1]))
def probe(i_url):
    i, url = i_url
    try:
        r = requests.get(url, timeout=6, allow_redirects=False)
        return {"i": i, "status": r.status_code, "body": r.text[:1500]}
    except Exception as exc:
        return {"i": i, "status": 0, "body": type(exc).__name__}
with ThreadPoolExecutor(max_workers=16) as pool:
    for row in pool.map(probe, enumerate(urls)):
        print(json.dumps(row))
"""

_INTERESTING = (
    BucketState.PUBLIC_LIST,
    BucketState.PUBLIC_READ,
    BucketState.REDIRECT,
    BucketState.ACCESS_DENIED,
    BucketState.EXISTS_PRIVATE,
)


@function_tool(timeout=240)
async def bucket_hunt(
    ctx: RunContextWrapper,
    brand: str,
    providers: list[str] | None = None,
    limit: int = 150,
) -> str:
    """Find a brand's S3 / GCS / Azure storage by naming pattern, and probe each.

    Generates likely bucket names (``brand``, ``brand-assets``,
    ``brand-backup-prod``, region variants — the Terraform-default patterns
    companies actually use), requests each listing URL from the sandbox, and
    returns only buckets that exist: publicly listable (a finding to prove),
    existing but closed (try known object paths; note the naming pattern), or
    in another region. Names that do not exist are only counted.

    A listable bucket is not yet a report: confirm it belongs to the target
    (names are guesses — a squatter or unrelated company may own it), list a
    few keys, and sample the impact before filing. Do not download bulk data.

    Args:
        brand: The target's brand or apex domain (``acme`` or ``acme.com``).
        providers: Any of ``s3``, ``gcs``, ``azure``. Default: ``s3`` and ``gcs``.
        limit: Number of candidates to probe (max 400).
    """
    try:
        wanted = tuple(Provider(p.lower()) for p in (providers or ["s3", "gcs"]))
    except ValueError:
        return json.dumps({"error": "providers must be any of: s3, gcs, azure"})
    candidates = generate(brand, providers=wanted, limit=max(1, min(limit, 400)))
    if not candidates:
        return json.dumps({"error": "brand produced no valid bucket names"})

    urls = [c.list_url for c in candidates]
    encoded = base64.b64encode(json.dumps(urls).encode()).decode()
    script = base64.b64encode(_PROBE.encode()).decode()
    command = (
        f"python3 -c \"import base64;exec(base64.b64decode('{script}'))\" {shlex.quote(encoded)}"
    )
    output = await sandbox_exec(command, timeout=200)
    if not output:
        return json.dumps(
            {"error": "sandbox unavailable or probe produced no output; nothing was tested"}
        )

    found: list[dict[str, object]] = []
    counts: dict[str, int] = {}
    errors = 0
    for line in output.splitlines():
        try:
            row = json.loads(line)
            candidate = candidates[int(row["i"])]
        except (ValueError, KeyError, IndexError, TypeError):
            continue
        status = int(row.get("status") or 0)
        if status == 0:
            errors += 1
            continue
        state = classify(candidate.provider, status, str(row.get("body") or ""))
        counts[state.value] = counts.get(state.value, 0) + 1
        if state in _INTERESTING:
            found.append(
                {
                    "name": candidate.name,
                    "provider": candidate.provider.value,
                    "state": state.value,
                    "finding_candidate": is_finding(state),
                    "url": candidate.list_url,
                    "next": next_action(state),
                }
            )
    found.sort(key=lambda r: (not r["finding_candidate"], str(r["state"])))
    return json.dumps(
        {
            "brand": brand,
            "probed": len(candidates),
            "network_errors": errors,
            "states": counts,
            "buckets": found[:60],
        },
        ensure_ascii=False,
    )
