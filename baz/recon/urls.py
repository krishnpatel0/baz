"""Classify harvested URLs (Wayback, Common Crawl, OTX, urlscan, crawler).

Standard library only: this file is shipped into the sandbox and run there by
``url_harvest`` / ``crawl_hosts`` (``python3 urls.py <in> <outdir>``), because
an archive sweep of a large organisation is hundreds of thousands of URLs and
should never travel through the model or the host. It writes the full,
de-duplicated lists to files and prints a compact JSON summary: what exists,
grouped by what an attacker would do with it.

De-duplication follows ``uro``: one URL per (host, path shape, parameter-name
set). ``/item/1043?id=7`` and ``/item/88?id=9`` are one test, not two.

Categories (a URL may have several):

- ``sensitive_file`` — backups, dumps, configs, keys, logs, VCS metadata
- ``js`` — JavaScript to mine for endpoints and secrets
- ``api`` — API routes, GraphQL, OpenAPI/Swagger, WordPress REST
- ``auth`` — login, SSO, OAuth, password reset, registration, admin
- ``upload`` — upload handlers
- ``redirect`` / ``ssrf`` / ``lfi`` / ``sqli`` / ``xss`` / ``idor`` / ``rce`` /
  ``ssti`` / ``debug`` — parameter names that historically carry that class
  (the ``gf`` pattern idea)
- ``params`` — any URL with a query string
"""

from __future__ import annotations

import json
import re
import sys
from collections import defaultdict
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit


SKIP_EXT = frozenset(
    [
        "png",
        "jpg",
        "jpeg",
        "gif",
        "svg",
        "ico",
        "webp",
        "bmp",
        "tif",
        "tiff",
        "css",
        "woff",
        "woff2",
        "ttf",
        "eot",
        "otf",
        "mp4",
        "mp3",
        "m4a",
        "wav",
        "avi",
        "mov",
        "webm",
        "ogg",
        "flv",
        "swf",
        "map",
    ]
)
SENSITIVE_EXT = frozenset(
    [
        "env",
        "sql",
        "bak",
        "old",
        "backup",
        "orig",
        "save",
        "swp",
        "swo",
        "tmp",
        "zip",
        "tar",
        "gz",
        "tgz",
        "rar",
        "7z",
        "log",
        "conf",
        "config",
        "cfg",
        "ini",
        "yml",
        "yaml",
        "toml",
        "db",
        "sqlite",
        "sqlite3",
        "mdb",
        "pem",
        "key",
        "p12",
        "pfx",
        "jks",
        "keystore",
        "crt",
        "csr",
        "ovpn",
        "kdbx",
        "git",
        "svn",
        "htpasswd",
        "htaccess",
        "ds_store",
        "xls",
        "xlsx",
        "csv",
        "dump",
        "sh",
        "bash",
        "ps1",
        "bat",
        "py",
        "rb",
        "pl",
        "properties",
        "inc",
        "asa",
        "jsp~",
        "php~",
        "phps",
    ]
)
SENSITIVE_NAMES = (
    "/.git/",
    "/.svn/",
    "/.env",
    "/.ds_store",
    "web.config",
    "wp-config",
    "phpinfo",
    "/server-status",
    "/actuator",
    "/.aws/",
    "id_rsa",
    "/debug",
    "/backup",
    "/dump",
    "/.well-known/security.txt",
    "/config.",
    "/credentials",
    "/secrets",
    "/.npmrc",
    "/.dockerenv",
    "docker-compose",
    "/heapdump",
    "/trace.axd",
    "elmah.axd",
)
API_HINTS = (
    "/api/",
    "/api.",
    "/v1/",
    "/v2/",
    "/v3/",
    "/rest/",
    "/graphql",
    "/gql",
    "/swagger",
    "/openapi",
    "/api-docs",
    "/wp-json/",
    "/odata",
    "/rpc",
    "/soap",
    ".wsdl",
    "/services/",
)
AUTH_HINTS = (
    "login",
    "signin",
    "sign-in",
    "logon",
    "/sso",
    "saml",
    "oauth",
    "/oidc",
    "/authorize",
    "/token",
    "register",
    "signup",
    "sign-up",
    "password",
    "reset",
    "forgot",
    "/admin",
    "/account",
    "/profile",
    "/dashboard",
    "/mfa",
    "/2fa",
    "/session",
    "/logout",
)
PARAM_CLASSES: dict[str, frozenset[str]] = {
    "redirect": frozenset(
        [
            "url",
            "redirect",
            "redirect_uri",
            "redirect_url",
            "redirecturl",
            "return",
            "return_to",
            "returnto",
            "returnurl",
            "return_url",
            "next",
            "goto",
            "dest",
            "destination",
            "continue",
            "r",
            "u",
            "to",
            "out",
            "view",
            "target",
            "rurl",
            "redir",
            "callback_url",
            "forward",
            "forward_url",
            "success_url",
            "fail_url",
            "back",
        ]
    ),
    "ssrf": frozenset(
        [
            "url",
            "uri",
            "dest",
            "host",
            "domain",
            "site",
            "feed",
            "fetch",
            "proxy",
            "callback",
            "webhook",
            "image",
            "img",
            "image_url",
            "src",
            "source",
            "load",
            "link",
            "request",
            "remote",
            "endpoint",
            "server",
            "target",
            "u",
            "to",
            "path",
            "page",
            "html",
            "data",
            "reference",
            "ref",
            "file_url",
            "pdf_url",
            "avatar_url",
        ]
    ),
    "lfi": frozenset(
        [
            "file",
            "path",
            "page",
            "template",
            "include",
            "inc",
            "doc",
            "document",
            "folder",
            "dir",
            "download",
            "filename",
            "filepath",
            "pdf",
            "read",
            "view",
            "style",
            "lang",
            "language",
            "layout",
            "module",
            "conf",
            "config",
            "root",
            "location",
            "show",
            "content",
        ]
    ),
    "sqli": frozenset(
        [
            "id",
            "uid",
            "user",
            "userid",
            "user_id",
            "item",
            "item_id",
            "cat",
            "category",
            "cid",
            "order",
            "sort",
            "sortby",
            "orderby",
            "search",
            "query",
            "q",
            "keyword",
            "filter",
            "where",
            "report",
            "column",
            "col",
            "table",
            "pid",
            "page_id",
            "product",
            "product_id",
            "num",
            "year",
            "month",
            "type",
        ]
    ),
    "xss": frozenset(
        [
            "q",
            "s",
            "search",
            "query",
            "keyword",
            "term",
            "name",
            "message",
            "msg",
            "comment",
            "title",
            "text",
            "callback",
            "jsonp",
            "lang",
            "error",
            "err",
            "description",
            "redirect",
            "return",
            "url",
            "html",
            "body",
        ]
    ),
    "idor": frozenset(
        [
            "id",
            "uid",
            "user_id",
            "userid",
            "account",
            "account_id",
            "acct",
            "order",
            "order_id",
            "invoice",
            "invoice_id",
            "doc",
            "doc_id",
            "document_id",
            "file_id",
            "profile",
            "profile_id",
            "customer",
            "customer_id",
            "member",
            "member_id",
            "report_id",
            "ticket",
            "ticket_id",
            "number",
            "no",
        ]
    ),
    "rce": frozenset(
        [
            "cmd",
            "exec",
            "command",
            "execute",
            "ping",
            "host",
            "ip",
            "daemon",
            "process",
            "run",
            "code",
            "shell",
            "func",
            "function",
            "arg",
            "option",
            "payload",
        ]
    ),
    "ssti": frozenset(
        ["template", "tpl", "preview", "name", "content", "page", "view", "message", "render"]
    ),
    "debug": frozenset(
        [
            "debug",
            "test",
            "admin",
            "dev",
            "env",
            "config",
            "verbose",
            "trace",
            "show_errors",
            "log",
            "mode",
        ]
    ),
}

_NUMERIC = re.compile(r"^\d+$|^[0-9a-f]{8,}$|^[0-9a-f-]{32,36}$", re.IGNORECASE)


def _ext(path: str) -> str:
    leaf = path.rsplit("/", 1)[-1]
    return leaf.rsplit(".", 1)[-1].lower() if "." in leaf else ""


def shape_key(url: str) -> str | None:
    """The uro-style identity of a URL: host, path shape, sorted parameter names."""
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return None
    host = (parts.hostname or "").lower()
    if not host:
        return None
    segments = ["{n}" if _NUMERIC.match(s) else s for s in parts.path.split("/")]
    names = sorted({k.lower() for k, _ in parse_qsl(parts.query, keep_blank_values=True)})
    return f"{host}{'/'.join(segments)}?{'&'.join(names)}"


def classify(url: str) -> list[str]:
    try:
        parts = urlsplit(url)
    except ValueError:
        return []
    path = parts.path.lower()
    ext = _ext(path)
    cats: list[str] = []
    if ext in SENSITIVE_EXT or any(n in path for n in SENSITIVE_NAMES):
        cats.append("sensitive_file")
    if ext in {"js", "mjs"}:
        cats.append("js")
    if any(h in path for h in API_HINTS) or ext in {"json", "wsdl"}:
        cats.append("api")
    if any(h in path for h in AUTH_HINTS):
        cats.append("auth")
    if "upload" in path:
        cats.append("upload")
    params = {k.lower() for k, _ in parse_qsl(parts.query, keep_blank_values=True)}
    if params:
        cats.append("params")
        for name, words in PARAM_CLASSES.items():
            if params & words:
                cats.append(name)
    return cats


def process(lines: list[str] | Any, outdir: Path, sample: int = 40) -> dict[str, Any]:
    outdir.mkdir(parents=True, exist_ok=True)
    seen: set[str] = set()
    kept: list[str] = []
    by_cat: dict[str, list[str]] = defaultdict(list)
    hosts: dict[str, int] = defaultdict(int)
    total = 0
    for raw in lines:
        url = raw.strip()
        if not url.startswith(("http://", "https://")):
            continue
        total += 1
        path = urlsplit(url).path.lower() if "://" in url else ""
        if _ext(path) in SKIP_EXT:
            continue
        key = shape_key(url)
        if key is None or key in seen:
            continue
        seen.add(key)
        kept.append(url)
        hosts[key.split("/", 1)[0].split("?", 1)[0]] += 1
        for cat in classify(url):
            by_cat[cat].append(url)

    (outdir / "urls.txt").write_text("\n".join(kept) + "\n", encoding="utf-8")
    (outdir / "hosts.txt").write_text("\n".join(sorted(hosts)) + "\n", encoding="utf-8")
    for cat, urls in by_cat.items():
        (outdir / f"{cat}.txt").write_text("\n".join(urls) + "\n", encoding="utf-8")
    return {
        "raw": total,
        "unique": len(kept),
        "hosts": len(hosts),
        "host_list": sorted(hosts, key=lambda h: -hosts[h])[:500],
        "categories": {cat: len(urls) for cat, urls in sorted(by_cat.items())},
        "samples": {cat: urls[:sample] for cat, urls in by_cat.items() if cat not in {"params"}},
        "files": str(outdir),
    }


def main(argv: list[str]) -> int:
    if len(argv) < 3:
        print("usage: urls.py <input> <outdir> [sample]", file=sys.stderr)
        return 2
    sample = int(argv[3]) if len(argv) > 3 else 40
    with Path(argv[1]).open(encoding="utf-8", errors="replace") as fh:
        summary = process(fh, Path(argv[2]), sample=sample)
    print(json.dumps(summary))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
