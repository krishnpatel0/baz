"""Recon sweep tools: subdomains, live probing, URL history, crawling, JavaScript.

Each tool runs the real scanner in the sandbox (where the scan's egress is),
keeps the bulk output in ``/workspace/recon/<domain>/``, writes what matters
into the attack-surface inventory (``baz.recon.inventory``), and returns a
short summary. Every tool that touches the target is rate-limited and works
in batches: call it again until it reports nothing ``remaining``. Archive
sources (Wayback, Common Crawl, OTX, urlscan, crt.sh) never touch the target.
"""

from __future__ import annotations

import base64
import json
import logging
import shlex
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

from agents import RunContextWrapper, function_tool

from baz.recon import inventory
from baz.tools.recon.sandbox import sandbox_exec


logger = logging.getLogger(__name__)

RECON_ROOT = "/workspace/recon"
_SCRIPT_DIR = "/workspace/.baz"
_URLS_SOURCE = (Path(__file__).resolve().parents[2] / "recon" / "urls.py").read_text(
    encoding="utf-8"
)
_SKIP_EXT = "png,jpg,jpeg,gif,svg,ico,webp,css,woff,woff2,ttf,eot,otf,mp4,mp3,webm,avi,mov"


def _domain(value: str) -> str:
    return inventory.host_of(value)


def _q(value: str) -> str:
    return shlex.quote(value)


async def _install(name: str, source: str) -> str:
    """Write a helper script into the sandbox once; returns its path."""
    path = f"{_SCRIPT_DIR}/{name}"
    await _write_file(path, source)
    return path


async def _write_file(path: str, content: str, chunk: int = 6000) -> None:
    """Write text into the sandbox in small base64 chunks (command lines stay short)."""
    encoded = base64.b64encode(content.encode()).decode()
    staging = f"{path}.b64"
    await sandbox_exec(f"bash -c {_q(f'mkdir -p $(dirname {path}) && : > {staging}')}", timeout=30)
    for start in range(0, len(encoded), chunk):
        piece = encoded[start : start + chunk]
        await sandbox_exec(f"bash -c {_q(f'printf %s {piece} >> {staging}')}", timeout=30)
    await sandbox_exec(
        f"bash -c {_q(f'base64 -d {staging} > {path} && rm -f {staging}')}", timeout=30
    )


def _last_json(output: str) -> dict[str, Any] | None:
    for raw in reversed(output.strip().splitlines()):
        line = raw.strip()
        if line.startswith("{"):
            try:
                parsed = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, dict):
                return parsed
    return None


def _json_lines(output: str) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for raw in output.splitlines():
        line = raw.strip()
        if not line.startswith("{"):
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row, dict):
            rows.append(row)
    return rows


def _int_tail(output: str) -> int:
    tail = output.strip().splitlines()[-1].strip() if output.strip() else ""
    return int(tail) if tail.isdigit() else 0


def _unavailable(what: str) -> str:
    return json.dumps(
        {"error": f"{what}: sandbox unavailable or the tool produced no output; nothing ran"}
    )


# --- subdomains -----------------------------------------------------------------


@function_tool(timeout=2400)
async def recon_subdomains(
    ctx: RunContextWrapper,
    domain: str,
    bruteforce: bool = False,
) -> str:
    """Enumerate and resolve a domain's subdomains into the surface inventory.

    Passive sources first: subfinder (all its sources) and certificate
    transparency (crt.sh). With ``bruteforce=true`` it also resolves a
    wordlist of common names through public resolvers (skipped automatically
    when the domain has wildcard DNS). Every name is resolved with dnsx; names
    that resolve are recorded as hosts (tier ``unknown`` until probed).

    Run this first for every apex domain in scope, then ``probe_hosts``.

    Args:
        domain: Apex domain, e.g. ``example.com`` (``*.example.com`` is fine).
        bruteforce: Also try /opt/wordlists/dns/medium.txt (slower, more names).
    """
    apex = _domain(domain)
    if not apex:
        return json.dumps({"error": "domain is not a hostname"})
    out = f"{RECON_ROOT}/{apex}"
    passive = await sandbox_exec(
        f"bash -c {_q(f'mkdir -p {out} && subfinder -d {apex} -all -silent -max-time 6 2>/dev/null | sort -u | tee {out}/subfinder.txt | wc -l')}",
        timeout=480,
    )
    if not passive.strip():
        return _unavailable("recon_subdomains")
    escaped = apex.replace(".", r"\.")
    crt_count = _int_tail(
        await sandbox_exec(
            "bash -c "
            + _q(
                f"curl -s -m 90 'https://crt.sh/?q=%25.{apex}&output=json' "
                f"| jq -r '.[].name_value' 2>/dev/null | tr 'A-Z' 'a-z' | sed 's/^\\*\\.//' "
                f"| grep -E '(^|\\.){escaped}$' | sort -u > {out}/crtsh.txt; wc -l < {out}/crtsh.txt"
            ),
            timeout=150,
        )
    )
    brute_note = ""
    if bruteforce:
        wildcard = await sandbox_exec(
            f"bash -c {_q(f'dnsx -silent -a -resp-only <<< baz-wildcard-probe-7f3a.{apex}')}",
            timeout=30,
        )
        if wildcard.strip():
            brute_note = "skipped: wildcard DNS"
        else:
            await sandbox_exec(
                f"bash -c {_q(f'dnsx -d {apex} -w /opt/wordlists/dns/medium.txt -silent -rl 80 -t 20 > {out}/brute.txt 2>/dev/null')}",
                timeout=900,
            )
            brute_note = "done"
    resolved = await sandbox_exec(
        f"bash -c {_q(f'cat {out}/subfinder.txt {out}/crtsh.txt {out}/brute.txt 2>/dev/null | sort -u | grep -v "^\\*" > {out}/names.txt; dnsx -l {out}/names.txt -silent -a -cname -json -rl 100 -t 25 2>/dev/null | tee {out}/resolved.jsonl')}",
        timeout=1800,
    )
    rows = _json_lines(resolved)
    for row in rows:
        host = str(row.get("host") or "")
        inventory.upsert_host(
            host,
            persist=False,
            sources=["subdomains"],
            ips=[str(ip) for ip in row.get("a") or []][:8],
            cname=[str(c) for c in row.get("cname") or []][:4],
        )
    inventory.upsert_host(apex, persist=False, sources=["scope"])
    inventory.flush()
    inventory.mark_recon(apex, "subdomains")
    cnames = sorted(
        {str(c) for row in rows for c in row.get("cname") or []},
    )
    return json.dumps(
        {
            "domain": apex,
            "passive_names": _int_tail(passive),
            "crtsh_names": crt_count,
            "bruteforce": brute_note or "off",
            "resolved_hosts": len(rows),
            "sample": [r.get("host") for r in rows[:40]],
            "dangling_cname_candidates": [c for c in cnames if _third_party(c)][:40],
            "files": out,
            "next": "probe_hosts(domain) until remaining=0; check dangling CNAMEs for takeover "
            "(subzy, subdomain_takeover skill).",
        }
    )


_TAKEOVER_SUFFIXES = (
    "amazonaws.com",
    "cloudfront.net",
    "azurewebsites.net",
    "cloudapp.net",
    "trafficmanager.net",
    "blob.core.windows.net",
    "herokuapp.com",
    "herokudns.com",
    "github.io",
    "netlify.app",
    "vercel.app",
    "pantheonsite.io",
    "zendesk.com",
    "readme.io",
    "ghost.io",
    "surge.sh",
    "bitbucket.io",
    "shopify.com",
    "fastly.net",
    "wpengine.com",
    "statuspage.io",
    "helpscoutdocs.com",
    "webflow.io",
    "unbouncepages.com",
)


def _third_party(cname: str) -> bool:
    return cname.rstrip(".").endswith(_TAKEOVER_SUFFIXES)


# --- probing --------------------------------------------------------------------


def _tier(results: list[dict[str, Any]], host: str) -> tuple[str, str]:
    """Tier a host from its httpx rows across ports."""
    if not results:
        return "dead", "no HTTP response on the probed ports"
    statuses = [int(r.get("status_code") or 0) for r in results]
    for r in results:
        status = int(r.get("status_code") or 0)
        if status in (200, 201, 204, 401, 403, 405) or 500 <= status < 600:
            return "app", f"HTTP {status} on {r.get('url')}"
    redirects = [r for r in results if 300 <= int(r.get("status_code") or 0) < 400]
    if redirects and len(redirects) == len(results):
        target = inventory.host_of(str(redirects[0].get("location") or ""))
        if target and target != host:
            return "redirect", f"redirects to {target}"
        return "app", "redirects within the host"
    return "static", f"HTTP {statuses[0]} at the root"


@function_tool(timeout=900)
async def probe_hosts(
    ctx: RunContextWrapper,
    domain: str = "",
    hosts: list[str] | None = None,
    ports: str = "80,443,8080,8443",
    rate: int = 10,
    limit: int = 150,
) -> str:
    """Probe hosts for live web services and tier them (app / static / redirect / dead).

    Takes ``hosts`` or, by default, every not-yet-probed host of ``domain`` in
    the inventory, ``limit`` at a time; call again until ``remaining`` is 0.
    Records status, title, server, technologies (with versions), CDN and
    redirect target per host. ``app`` hosts get every bug class in the
    coverage matrix, ``static`` a baseline review.

    Args:
        domain: Apex domain whose unprobed hosts to probe.
        hosts: Explicit hostnames or URLs instead.
        ports: Ports to try (comma-separated).
        rate: Requests per second across all hosts (keep it low; max 30).
        limit: Hosts per call.
    """
    rate = max(1, min(int(rate), 30))
    if hosts:
        batch = [inventory.host_of(h) for h in hosts if inventory.host_of(h)]
    else:
        apex = _domain(domain)
        batch = [h["host"] for h in inventory.hosts(apex=apex) if not h.get("probed")]
    remaining = max(0, len(batch) - limit)
    batch = batch[:limit]
    if not batch:
        return json.dumps({"probed": 0, "remaining": 0, "note": "nothing left to probe"})
    listing = base64.b64encode("\n".join(batch).encode()).decode()
    out = await sandbox_exec(
        "bash -c "
        + _q(
            f"echo {listing} | base64 -d > /tmp/baz-probe.txt; httpx -l /tmp/baz-probe.txt "
            f"-ports {_q(ports)} -silent -json -sc -title -td -server -cdn -location -cl -ip "
            f"-rl {rate} -t 10 -timeout 8 -retries 1 2>/dev/null"
        ),
        timeout=880,
    )
    rows = _json_lines(out)
    by_host: dict[str, list[dict[str, Any]]] = {h: [] for h in batch}
    for row in rows:
        host = inventory.host_of(str(row.get("input") or row.get("url") or ""))
        by_host.setdefault(host, []).append(row)
    versioned: dict[str, str] = {}
    tiers: dict[str, int] = {}
    apps: list[str] = []
    for host, results in by_host.items():
        tier, reason = _tier(results, host)
        current = inventory.get_host(host) or {}
        if current.get("tier") == "out_of_scope":
            tier = "out_of_scope"
        tech = sorted({str(t) for r in results for t in r.get("tech") or []})
        for t in tech:
            if ":" in t:
                name, version = t.split(":", 1)
                versioned[name.strip()] = version.strip()
        inventory.upsert_host(
            host,
            persist=False,
            probed=True,
            tier=tier,
            tier_reason=reason,
            urls=[str(r.get("url")) for r in results][:6],
            status=[int(r.get("status_code") or 0) for r in results][:6],
            title=str(next((r.get("title") for r in results if r.get("title")), ""))[:120],
            server=str(next((r.get("webserver") for r in results if r.get("webserver")), "")),
            tech=tech[:25],
            cdn=str(next((r.get("cdn_name") for r in results if r.get("cdn_name")), "")),
        )
        tiers[tier] = tiers.get(tier, 0) + 1
        if tier == "app":
            apps.append(host)
    inventory.flush()
    if not hosts and remaining == 0:
        inventory.mark_recon(_domain(domain), "probe")
    return json.dumps(
        {
            "probed": len(batch),
            "remaining": remaining,
            "tiers": tiers,
            "app_hosts_sample": apps[:40],
            "versioned_components": [{"product": k, "version": v} for k, v in versioned.items()],
            "next": (
                "call again (remaining>0); "
                if remaining
                else "cve_queue(components_json=<versioned_components>), url_harvest(domain), "
                "crawl_hosts(domain), js_harvest(domain); "
            )
            + "fix a wrong tier with set_host_tier.",
        }
    )


# --- URL history ------------------------------------------------------------------


async def _classify_in_sandbox(
    raw_file: str, outdir: str, sample: int = 300
) -> dict[str, Any] | None:
    script = await _install("urls.py", _URLS_SOURCE)
    output = await sandbox_exec(
        f"python3 {script} {_q(raw_file)} {_q(outdir)} {int(sample)}", timeout=600
    )
    return _last_json(output)


def _record_classified(summary: dict[str, Any], source: str, per_category: int = 300) -> int:
    recorded = 0
    for host in summary.get("host_list") or []:
        inventory.upsert_host(host, persist=False, sources=[source])
    for category, urls in (summary.get("samples") or {}).items():
        for url in list(urls)[:per_category]:
            if category == "sensitive_file":
                inventory.add_lead(
                    "archived_sensitive_file",
                    url,
                    detail="seen in URL history; check whether it is still served (and the "
                    "archived copy via web.archive.org/web/2/<url>)",
                    source=source,
                    persist=False,
                )
            if inventory.upsert_endpoint(
                url, persist=False, categories=[category], sources=[source]
            ):
                recorded += 1
    inventory.flush()
    return recorded


@function_tool(timeout=2400)
async def url_harvest(
    ctx: RunContextWrapper,
    domain: str,
    include_subdomains: bool = True,
) -> str:
    """Collect a domain's historical URLs and sort them by what to test.

    Pulls every URL the archives know — Wayback Machine, Common Crawl,
    AlienVault OTX, urlscan (``gau`` + ``waybackurls``) — without sending a
    single request to the target. De-duplicates by URL shape and parameter
    names, then classifies: sensitive files (backups, dumps, configs, keys,
    ``.git``), JavaScript, API routes, auth/admin pages, upload handlers, and
    parameters by the bug class their names suggest (redirect, ssrf, lfi,
    sqli, xss, idor, rce, ssti, debug). New hostnames found in the history are
    added to the inventory.

    Full lists stay in ``/workspace/recon/<domain>/urls/`` (``urls.txt``,
    ``params.txt``, ``ssrf.txt``, ``js.txt``, ...) for the testing agents.

    Args:
        domain: Apex domain.
        include_subdomains: Include every subdomain's history (default).
    """
    apex = _domain(domain)
    if not apex:
        return json.dumps({"error": "domain is not a hostname"})
    out = f"{RECON_ROOT}/{apex}"
    subs = "--subs " if include_subdomains else ""
    wb_target = apex if include_subdomains else f"-no-subs {apex}"
    # One source at a time: an outage at one archive must not empty the others.
    steps = [
        f"timeout 420 gau {subs}--threads 3 --blacklist {_SKIP_EXT} --providers {p} {apex} "
        f"2>/dev/null > {out}/raw_{p}.txt; echo {p} $(wc -l < {out}/raw_{p}.txt)"
        for p in ("wayback", "commoncrawl", "otx", "urlscan")
    ]
    steps.append(
        f"timeout 420 waybackurls {wb_target} 2>/dev/null > {out}/raw_waybackurls.txt; "
        f"echo waybackurls $(wc -l < {out}/raw_waybackurls.txt)"
    )
    counts_out = await sandbox_exec(
        "bash -c "
        + _q(
            f"mkdir -p {out}; " + "; ".join(steps) + f"; cat {out}/raw_*.txt | head -n 3000000 "
            f"> {out}/urls_raw.txt"
        ),
        timeout=2300,
    )
    sources: dict[str, int] = {}
    for line in counts_out.splitlines():
        name, _, count = line.strip().partition(" ")
        if count.strip().isdigit():
            sources[name] = int(count)
    if not sources:
        return _unavailable("url_harvest")
    if sum(sources.values()) == 0:
        return json.dumps(
            {
                "domain": apex,
                "sources": sources,
                "error": "every archive source returned nothing (an archive outage, or no "
                "history). Not marked done: retry url_harvest later.",
            }
        )
    summary = await _classify_in_sandbox(f"{out}/urls_raw.txt", f"{out}/urls")
    if summary is None:
        return _unavailable("url_harvest")
    recorded = _record_classified(summary, "url_history")
    inventory.mark_recon(apex, "urls")
    samples = summary.get("samples") or {}
    return json.dumps(
        {
            "domain": apex,
            "sources": sources,
            "raw_urls": summary.get("raw"),
            "unique_shapes": summary.get("unique"),
            "hosts_in_history": summary.get("hosts"),
            "categories": summary.get("categories"),
            "sensitive_files": (samples.get("sensitive_file") or [])[:25],
            "api": (samples.get("api") or [])[:15],
            "ssrf_params": (samples.get("ssrf") or [])[:10],
            "redirect_params": (samples.get("redirect") or [])[:10],
            "recorded_endpoints": recorded,
            "files": summary.get("files"),
            "next": "probe_hosts for new hosts; check sensitive files (live and archived); "
            "hand each category file to the matching specialist; js_harvest(domain).",
        }
    )


# --- crawling -------------------------------------------------------------------


@function_tool(timeout=1200)
async def crawl_hosts(
    ctx: RunContextWrapper,
    domain: str = "",
    hosts: list[str] | None = None,
    depth: int = 3,
    rate: int = 5,
    limit: int = 5,
) -> str:
    """Crawl live app hosts (katana, JavaScript-aware) and record what they link to.

    Finds the endpoints, forms, parameters and scripts the archives do not
    know about. Takes ``hosts`` or the next ``limit`` uncrawled ``app`` hosts
    of ``domain``; call again until ``remaining`` is 0.

    Args:
        domain: Apex domain whose uncrawled app hosts to crawl.
        hosts: Explicit hosts or URLs instead.
        depth: Crawl depth (2-5).
        rate: Requests per second (max 15).
        limit: Hosts per call.
    """
    rate = max(1, min(int(rate), 15))
    depth = max(2, min(int(depth), 5))
    if hosts:
        batch = [h if "://" in h else f"https://{h}" for h in hosts]
    else:
        apex = _domain(domain)
        pending = [h for h in inventory.hosts(apex=apex, tier="app") if not h.get("crawled")]
        batch = [(h.get("urls") or [f"https://{h['host']}"])[0] for h in pending]
    remaining = max(0, len(batch) - limit)
    batch = batch[:limit]
    if not batch:
        return json.dumps({"crawled": 0, "remaining": 0, "note": "no uncrawled app hosts"})
    apex = _domain(domain) or inventory.apex_of(inventory.host_of(batch[0]))
    out = f"{RECON_ROOT}/{apex}"
    listing = base64.b64encode("\n".join(batch).encode()).decode()
    await sandbox_exec(
        "bash -c "
        + _q(
            f"mkdir -p {out}; echo {listing} | base64 -d > /tmp/baz-crawl.txt; "
            f"katana -list /tmp/baz-crawl.txt -d {depth} -jc {'-kf all ' if depth >= 3 else ''}"
            f"-rl {rate} -c 3 -p 2 -timeout 10 -ct 4m -silent 2>/dev/null > {out}/crawl_raw.txt"
        ),
        timeout=1150,
    )
    summary = await _classify_in_sandbox(f"{out}/crawl_raw.txt", f"{out}/crawl", sample=400)
    if summary is None:
        return _unavailable("crawl_hosts")
    recorded = _record_classified(summary, "crawl", per_category=400)
    for url in batch:
        inventory.upsert_host(url, persist=False, crawled=True)
    inventory.flush()
    return json.dumps(
        {
            "crawled": len(batch),
            "remaining": remaining,
            "unique_shapes": summary.get("unique"),
            "categories": summary.get("categories"),
            "recorded_endpoints": recorded,
            "files": summary.get("files"),
        }
    )


# --- JavaScript ---------------------------------------------------------------------

_JS_SCRIPT = r'''
import json, re, sys, time
import requests
urls = [u.strip() for u in open(sys.argv[1]) if u.strip()]
rate = float(sys.argv[2])
ENDPOINT = re.compile(r"""["'`]((?:https?://[a-zA-Z0-9.-]+)?/[a-zA-Z0-9_\-./{}:%?=&]{2,200})["'`]""")
SECRETS = {
  "aws_access_key": r"AKIA[0-9A-Z]{16}",
  "google_api_key": r"AIza[0-9A-Za-z_\-]{35}",
  "github_token": r"gh[pousr]_[0-9A-Za-z]{36,}",
  "slack_token": r"xox[abpors]-[0-9A-Za-z-]{10,}",
  "stripe_live_key": r"(?:sk|rk)_live_[0-9a-zA-Z]{20,}",
  "private_key": r"-----BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY-----",
  "jwt": r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
  "sendgrid_key": r"SG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}",
  "twilio_key": r"SK[0-9a-fA-F]{32}",
  "mailgun_key": r"key-[0-9a-zA-Z]{32}",
  "azure_sas": r"sig=[0-9A-Za-z%]{30,}",
  "generic_secret": r"""(?i)(?:api[_-]?key|secret|access[_-]?token|client[_-]?secret|password)["'\s]*[:=]\s*["'][0-9A-Za-z_\-./+=]{12,}["']""",
  "firebase": r"[a-z0-9-]+\.firebaseio\.com|[a-z0-9-]+\.firebaseapp\.com",
  "bucket": r"[a-z0-9.-]+\.s3[.-][a-z0-9-]*\.?amazonaws\.com|storage\.googleapis\.com/[a-z0-9._-]+|[a-z0-9]+\.blob\.core\.windows\.net",
}
compiled = {k: re.compile(v) for k, v in SECRETS.items()}
endpoints, secrets, fetched = {}, [], 0
for url in urls:
    try:
        r = requests.get(url, timeout=12, headers={"User-Agent": "Mozilla/5.0"})
        fetched += 1
    except Exception:
        continue
    body = r.text[:3_000_000]
    for m in ENDPOINT.finditer(body):
        p = m.group(1)
        if p.startswith("//") or p.endswith((".png", ".svg", ".css", ".jpg", ".gif", ".woff")):
            continue
        endpoints.setdefault(p, url)
    for kind, rx in compiled.items():
        for m in rx.finditer(body):
            secrets.append({"kind": kind, "value": m.group(0)[:200], "file": url})
    time.sleep(1.0 / rate)
print(json.dumps({"fetched": fetched, "endpoints": [[p, s] for p, s in list(endpoints.items())[:3000]], "secrets": secrets[:300]}))
'''


@function_tool(timeout=900)
async def js_harvest(
    ctx: RunContextWrapper,
    domain: str = "",
    js_urls: list[str] | None = None,
    rate: int = 3,
    limit: int = 40,
) -> str:
    """Mine JavaScript files for hidden endpoints and leaked secrets.

    Fetches the inventory's not-yet-mined ``js`` endpoints of ``domain`` (or
    ``js_urls``), ``limit`` per call, and extracts API paths, full URLs and
    secrets (cloud keys, tokens, private keys, JWTs, Firebase projects, bucket
    names). Endpoints are recorded for testing; secrets as leads to validate
    (``reconnaissance/secret_validation``) — never use a key beyond proving
    what it grants.

    Args:
        domain: Apex domain whose collected JavaScript to mine.
        js_urls: Explicit script URLs instead.
        rate: Fetches per second (max 10).
        limit: Files per call.
    """
    rate = max(1, min(int(rate), 10))
    if js_urls:
        batch = list(js_urls)
    else:
        apex = _domain(domain)
        batch = [
            e["url"]
            for e in inventory.endpoints(category="js")
            if not e.get("mined") and (not apex or e["host"].endswith(apex))
        ]
    remaining = max(0, len(batch) - limit)
    batch = batch[:limit]
    if not batch:
        return json.dumps({"mined": 0, "remaining": 0, "note": "no unmined JavaScript"})
    script = await _install("js_harvest.py", _JS_SCRIPT)
    listing = base64.b64encode("\n".join(batch).encode()).decode()
    output = await sandbox_exec(
        "bash -c "
        + _q(
            f"echo {listing} | base64 -d > /tmp/baz-js.txt; python3 {script} /tmp/baz-js.txt {rate}"
        ),
        timeout=880,
    )
    result = _last_json(output)
    if result is None:
        return _unavailable("js_harvest")
    recorded = 0
    for path, source in result.get("endpoints") or []:
        absolute = path if path.startswith("http") else urljoin(source, path)
        cats = ["api"] if any(h in path for h in ("/api", "/v1", "/v2", "graphql")) else []
        if inventory.upsert_endpoint(
            absolute, persist=False, categories=cats or ["js_endpoint"], sources=["js"]
        ):
            recorded += 1
    for secret in result.get("secrets") or []:
        inventory.add_lead(
            f"secret:{secret['kind']}",
            secret["value"],
            host=secret["file"],
            detail=f"found in {secret['file']}",
            source="js",
            persist=False,
        )
    for url in batch:
        inventory.upsert_endpoint(url, persist=False, mined=True)
    inventory.flush()
    return json.dumps(
        {
            "mined": result.get("fetched"),
            "remaining": remaining,
            "endpoints_found": len(result.get("endpoints") or []),
            "recorded_endpoints": recorded,
            "secrets": (result.get("secrets") or [])[:30],
            "next": "validate secrets (secret_validation skill); test new API endpoints.",
        }
    )
