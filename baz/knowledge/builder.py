"""Build the knowledge library from public sources, locally.

Sources:

* HackerOne disclosed-report index (``reddelexc/hackerone-reports`` data.csv):
  ~15k reports with title, program, weakness and bounty.
* Report write-ups: the public ``hackerone.com/reports/<id>.json`` text of the
  most valuable reports, fetched politely (one request per second) or imported
  from a directory of previously fetched JSON files.
* PayloadsAllTheThings (MIT): split into heading-sized sections per topic.

Everything lands in one SQLite file under ``library_dir()``. Nothing from here
is committed to the repository.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import subprocess
import time
import urllib.error
import urllib.request
from collections import defaultdict
from collections.abc import Callable, Iterable
from typing import TYPE_CHECKING, Any

from baz.knowledge.classes import classify_payload_dir, classify_report
from baz.knowledge.redact import redact
from baz.knowledge.store import built_db_path, connect, library_dir


if TYPE_CHECKING:
    from pathlib import Path


CSV_URL = "https://raw.githubusercontent.com/reddelexc/hackerone-reports/master/data.csv"
REPORT_URL = "https://hackerone.com/reports/{id}.json"
PAYLOADS_REPO = "https://github.com/swisskyrepo/PayloadsAllTheThings.git"
USER_AGENT = "baz-knowledge"

SECTION_MAX = 3500
_SKIP_PAYLOAD_DIRS = {"_template_vuln", "_LEARNING_AND_SOCIALS", "Images", ".github"}
_SKIP_PAYLOAD_FILES = {"CONTRIBUTING.md", "DISCLAIMER.md", "LICENSE", "mkdocs.yml"}
_HEADING = re.compile(r"^(#{1,4})\s+(.+?)\s*#*\s*$")

Log = Callable[[str], None]


def report_id(link: str) -> str:
    return link.strip().rstrip("/").rsplit("/", 1)[-1]


def _get(url: str, timeout: int = 60) -> bytes:
    # Fixed https constants only (CSV_URL, REPORT_URL); never a caller-supplied scheme.
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})  # noqa: S310
    with urllib.request.urlopen(request, timeout=timeout) as response:  # noqa: S310
        data: bytes = response.read()
        return data


# --------------------------------------------------------------------- reports


def load_index(csv_path: Path | None, log: Log) -> list[dict[str, Any]]:
    if csv_path is not None:
        text = csv_path.read_text(encoding="utf-8")
    else:
        log(f"downloading report index {CSV_URL}")
        text = _get(CSV_URL).decode("utf-8")
        (library_dir() / "sources").mkdir(parents=True, exist_ok=True)
        (library_dir() / "sources" / "hackerone-reports.csv").write_text(text, encoding="utf-8")
    return [
        {
            "id": report_id(row["link"]),
            "title": row["title"],
            "program": row["program"],
            "vuln_type": row["vuln_type"],
            "upvotes": int(row["upvotes"] or 0),
            "bounty": float(row["bounty"] or 0),
        }
        for row in csv.DictReader(io.StringIO(text))
    ]


def select_for_writeups(
    rows: Iterable[dict[str, Any]], per_class: int, min_upvotes: int
) -> list[dict[str, Any]]:
    """The most useful reports: top ``per_class`` per weakness plus every popular one."""
    by_class: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for row in rows:
        if row["vuln_type"]:
            by_class[row["vuln_type"]].append(row)
    chosen: dict[str, dict[str, Any]] = {}
    for items in by_class.values():
        items.sort(key=lambda r: -r["upvotes"])
        for row in items[:per_class]:
            chosen[row["id"]] = row
        for row in items:
            if row["upvotes"] >= min_upvotes:
                chosen[row["id"]] = row
    return sorted(chosen.values(), key=lambda r: -r["upvotes"])


def _full_text(raw: dict[str, Any]) -> str:
    """The report as a hunter reads it: the write-up, then the disclosed summaries.

    Many reports have an empty write-up but a researcher or team summary that
    holds the steps and payloads; others have both.
    """
    parts = [str(raw.get("vulnerability_information") or "").strip()]
    for summary in raw.get("summaries") or []:
        content = str(summary.get("content") or "").strip()
        if content and content not in parts[0]:
            who = summary.get("category") or "summary"
            parts.append(f"## {str(who).title()} summary\n\n{content}")
    return "\n\n".join(p for p in parts if p)


def _slim(raw: dict[str, Any], row: dict[str, Any]) -> dict[str, Any]:
    scope = raw.get("structured_scope") or {}
    weakness = raw.get("weakness") or {}
    return {
        "id": row["id"],
        "title": raw.get("title") or row["title"],
        "severity": raw.get("severity_rating") or "",
        "asset": scope.get("asset_identifier") or "",
        "asset_type": scope.get("asset_type") or "",
        "weakness": weakness.get("name") or "",
        "cve_ids": raw.get("cve_ids") or [],
        "disclosed_at": raw.get("disclosed_at") or "",
        "writeup": _full_text(raw),
    }


def fetch_writeups(rows: list[dict[str, Any]], cache: Path, log: Log, delay: float = 1.0) -> None:
    """Fetch public write-ups into ``cache`` (resumable, one request per ``delay``)."""
    cache.mkdir(parents=True, exist_ok=True)
    todo = [r for r in rows if not (cache / f"{r['id']}.json").exists()]
    minutes = len(todo) * delay / 60
    log(f"fetching {len(todo)} write-ups ({len(rows) - len(todo)} cached), ~{minutes:.0f} min")
    for index, row in enumerate(todo, 1):
        target = cache / f"{row['id']}.json"
        try:
            raw = json.loads(_get(REPORT_URL.format(id=row["id"]), timeout=30))
            target.write_text(json.dumps(_slim(raw, row), ensure_ascii=False), encoding="utf-8")
        except urllib.error.HTTPError as exc:
            if exc.code in (403, 404):
                target.write_text(json.dumps({"id": row["id"], "unavailable": exc.code}))
        except (OSError, ValueError):
            pass
        time.sleep(delay)
        if index % 100 == 0:
            log(f"  {index}/{len(todo)}")


def load_writeups(directory: Path) -> dict[str, dict[str, Any]]:
    found: dict[str, dict[str, Any]] = {}
    if not directory.is_dir():
        return found
    for path in directory.glob("*.json"):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if data.get("writeup"):
            found[str(data["id"])] = data
    return found


def _report_markdown(row: dict[str, Any], writeup: str) -> str:
    link = row.get("url") or f"https://hackerone.com/reports/{row['id']}"
    head = [
        f"# {row.get('title') or row['id']}",
        "",
        f"- Report: {link}",
        f"- Program: {row.get('program') or ''}",
        f"- Weakness: {row.get('vuln_type') or ''} (class `{row.get('baz_class') or ''}`)",
        f"- Severity: {row.get('severity') or ''}  Bounty: {row.get('bounty') or 0}  "
        f"Upvotes: {row.get('upvotes') or 0}",
        f"- Asset: {row.get('asset') or ''}",
        f"- Disclosed: {row.get('disclosed_at') or ''}",
        "",
    ]
    return "\n".join(head) + writeup.strip() + "\n"


def enrich_library(
    log: Log = print,
    *,
    delay: float = 1.0,
    limit: int | None = None,
    min_chars: int = 200,
    export: bool = True,
) -> dict[str, int]:
    """Fill in the full text of every report the built library holds only a title for.

    Updates the existing library in place (the write-ups it already has are
    kept), fetching ``hackerone.com/reports/<id>.json`` politely, one request
    per ``delay`` seconds, most-upvoted first. Every fetch is cached under
    ``sources/writeups`` so an interrupted run resumes where it stopped. With
    ``export``, each report with text is also written as markdown to
    ``reports/<class>/<id>.md`` for reading by class.
    """
    path = built_db_path()
    conn = connect(path)
    if conn is None:
        raise RuntimeError("Build the library first: baz knowledge build")
    cache = library_dir() / "sources" / "writeups"
    cache.mkdir(parents=True, exist_ok=True)
    rows = [
        dict(r)
        for r in conn.execute(
            "SELECT id, title, program, vuln_type, baz_class, severity, upvotes, bounty, asset, "
            "url, disclosed_at, writeup FROM reports ORDER BY upvotes DESC"
        )
    ]
    todo = [r for r in rows if len(r.get("writeup") or "") < min_chars]
    if limit is not None:
        todo = todo[:limit]
    minutes = len(todo) * delay / 60
    log(f"library: {len(rows)} reports, {len(todo)} without full text, ~{minutes:.0f} min")
    stats = {"fetched": 0, "filled": 0, "unavailable": 0, "empty": 0, "errors": 0}
    for index, row in enumerate(todo, 1):
        target = cache / f"{row['id']}.json"
        if not target.exists():
            stats[_fetch_one(row, target, log)] += 1
            time.sleep(delay)
        stats["filled" if _store_one(conn, row, target) else "empty"] += 1
        if index % 200 == 0:
            with conn:
                conn.execute("INSERT INTO reports_fts(reports_fts) VALUES ('rebuild')")
            log(f"  {index}/{len(todo)} {stats}")
    with conn:
        conn.execute("INSERT INTO reports_fts(reports_fts) VALUES ('rebuild')")
    if export:
        stats["exported"] = export_reports(conn)
    conn.close()
    log(f"done: {stats}")
    return stats


def _fetch_one(row: dict[str, Any], target: Path, log: Log, retries: int = 3) -> str:
    """Fetch one report into the cache; returns the stats key for what happened."""
    for _ in range(retries):
        try:
            raw = json.loads(_get(REPORT_URL.format(id=row["id"]), timeout=30))
        except urllib.error.HTTPError as exc:
            if exc.code == 429:
                log("  rate limited; pausing 5 minutes")
                time.sleep(300)
                continue
            if exc.code in (403, 404, 410):
                target.write_text(json.dumps({"id": row["id"], "unavailable": exc.code}))
                return "unavailable"
            return "errors"
        except (OSError, ValueError):
            return "errors"
        target.write_text(json.dumps(_slim(raw, row), ensure_ascii=False), encoding="utf-8")
        return "fetched"
    return "errors"


def _store_one(conn: Any, row: dict[str, Any], target: Path) -> bool:
    """Write a cached report's text into the library; False when it has none."""
    try:
        extra = json.loads(target.read_text(encoding="utf-8")) if target.exists() else {}
    except (OSError, ValueError):
        extra = {}
    writeup, _ = redact(extra.get("writeup") or "")
    if not writeup.strip():
        return False
    with conn:
        conn.execute(
            "UPDATE reports SET writeup=?, severity=COALESCE(NULLIF(?, ''), severity), "
            "asset=COALESCE(NULLIF(?, ''), asset), "
            "disclosed_at=COALESCE(NULLIF(?, ''), disclosed_at) WHERE id=?",
            (
                writeup,
                extra.get("severity") or "",
                extra.get("asset") or "",
                extra.get("disclosed_at") or "",
                row["id"],
            ),
        )
    return True


def export_reports(conn: Any, root: Path | None = None) -> int:
    """Write every report with text to ``<root>/<class>/<id>.md``; returns the count."""
    root = root or library_dir() / "reports"
    count = 0
    for record in conn.execute(
        "SELECT id, title, program, vuln_type, baz_class, severity, upvotes, bounty, asset, "
        "url, disclosed_at, writeup FROM reports WHERE length(writeup) >= 200"
    ):
        row = dict(record)
        folder = root / (row.get("baz_class") or "other")
        folder.mkdir(parents=True, exist_ok=True)
        (folder / f"{row['id']}.md").write_text(
            _report_markdown(row, row["writeup"]), encoding="utf-8"
        )
        count += 1
    return count


# ------------------------------------------------------------- external notes

_NOTE_FIELD = re.compile(r"^-\s*(Source|Platform|Class|Severity|Bounty|Date)\s*:\s*(.*)$", re.I)


def parse_external_note(text: str, default_class: str) -> dict[str, Any] | None:
    """Parse one external write-up note; ``None`` when it lacks a title, source or body.

    Format (written by research agents)::

        # <title>
        - Source: <url>
        - Platform: <Intigriti | Bugcrowd | YesWeHack | blog name | ...>
        - Class: <baz class, e.g. ssrf>
        - Severity: <critical|high|medium|low>   (optional)
        - Bounty: <number>                        (optional)
        - Date: <YYYY-MM-DD>                      (optional)
        ---
        <technique notes: setup, steps/PoC, payloads, signal, why it worked>
    """
    head, sep, body = text.partition("\n---")
    if not sep or len(body.strip()) < 200:
        return None
    lines = head.strip().splitlines()
    if not lines or not lines[0].startswith("# "):
        return None
    fields: dict[str, str] = {}
    for line in lines[1:]:
        match = _NOTE_FIELD.match(line.strip())
        if match:
            fields[match.group(1).lower()] = match.group(2).strip()
    source = fields.get("source", "")
    if not source.startswith(("http://", "https://")):
        return None
    try:
        bounty = float(re.sub(r"[^\d.]", "", fields.get("bounty", "")) or 0)
    except ValueError:
        bounty = 0.0
    writeup, _ = redact(body.strip())
    cls = (fields.get("class") or default_class or "other").strip().lower().replace(" ", "_")
    return {
        "id": "ext-" + hashlib.sha1(source.encode()).hexdigest()[:12],  # noqa: S324 - an id, not a secret
        "title": lines[0][2:].strip(),
        "program": fields.get("platform", ""),
        "vuln_type": cls,
        "baz_class": cls,
        "severity": fields.get("severity", "").lower(),
        "upvotes": 0,
        "bounty": bounty,
        "asset": "",
        "url": source,
        "disclosed_at": fields.get("date", ""),
        "writeup": writeup,
    }


def ingest_external(
    log: Log = print, *, root: Path | None = None, export: bool = True
) -> dict[str, int]:
    """Load research notes from ``external/<class>/*.md`` into the report library.

    Each note becomes a searchable report (id ``ext-<hash of its source URL>``),
    so re-ingesting updates rather than duplicates. Agents find them through
    the same ``search_disclosed_reports`` tool as HackerOne reports.
    """
    conn = connect(built_db_path())
    if conn is None:
        raise RuntimeError("Build the library first: baz knowledge build")
    root = root or library_dir() / "external"
    stats = {"added": 0, "skipped": 0}
    columns = (
        "id, title, program, vuln_type, baz_class, severity, upvotes, bounty, asset, url, "
        "disclosed_at, writeup"
    )
    with conn:
        for path in sorted(root.glob("*/*.md")):
            text = path.read_text(encoding="utf-8", errors="replace")
            row = parse_external_note(text, path.parent.name)
            if row is None:
                stats["skipped"] += 1
                log(f"  skipped (missing title, source or body): {path.name}")
                continue
            conn.execute(
                f"INSERT OR REPLACE INTO reports ({columns}) VALUES ({', '.join('?' * 12)})",  # noqa: S608 - fixed column list
                tuple(row[c.strip()] for c in columns.split(",")),
            )
            stats["added"] += 1
        conn.execute("INSERT INTO reports_fts(reports_fts) VALUES ('rebuild')")
    if export:
        stats["exported"] = export_reports(conn)
    conn.close()
    log(f"ingested external notes: {stats}")
    return stats


# -------------------------------------------------------------------- payloads


def sync_payloads(log: Log) -> Path:
    target = library_dir() / "sources" / "PayloadsAllTheThings"
    if (target / ".git").is_dir():
        log("updating PayloadsAllTheThings")
        # Fixed arguments: git on PATH, our own library directory.
        subprocess.run(  # noqa: S603
            ["git", "-C", str(target), "pull", "-q", "--ff-only"],  # noqa: S607
            check=False,
        )
    else:
        log(f"cloning {PAYLOADS_REPO}")
        target.parent.mkdir(parents=True, exist_ok=True)
        subprocess.run(  # noqa: S603
            ["git", "clone", "-q", "--depth", "1", PAYLOADS_REPO, str(target)],  # noqa: S607
            check=True,
        )
    return target


_NOISE_HEADINGS = {"summary", "references", "labs", "table of contents", "contents", "thanks to"}
_SHORT_SECTION = 300


def split_sections(text: str, file_label: str) -> list[tuple[str, str]]:  # noqa: PLR0912
    """Split markdown into (heading path, body) sections of at most SECTION_MAX chars.

    Sections break at H1-H3; deeper headings stay inside their parent's body.
    A short parent is folded into its first child (its payloads usually live
    there), and navigation-only sections (summary, references) are dropped.
    """
    raw: list[tuple[list[str], str]] = []
    trail: list[str] = []
    body: list[str] = []
    in_code = False
    for line in text.splitlines():
        if line.lstrip().startswith("```"):
            in_code = not in_code
        match = None if in_code else _HEADING.match(line)
        if match and len(match.group(1)) <= 3:
            raw.append((trail, "\n".join(body).strip()))
            body = []
            level = len(match.group(1))
            trail = [*trail[: max(0, level - 2)], match.group(2).strip()] if level > 1 else []
            continue
        body.append(line)
    raw.append((trail, "\n".join(body).strip()))

    merged: list[tuple[list[str], str]] = []
    carry: tuple[list[str], str] | None = None
    for path, section in raw:
        if path and path[-1].lower() in _NOISE_HEADINGS:
            continue
        content = section
        if carry is not None:
            parent, parent_text = carry
            carry = None
            if path[: len(parent)] == parent and len(path) > len(parent):
                content = f"{parent_text}\n\n**{path[-1]}**\n{content}".strip()
            elif len(parent_text) >= 40:
                merged.append((parent, parent_text))
        if len(content) < _SHORT_SECTION:
            carry = (path, content)
            continue
        merged.append((path, content))
    if carry is not None and len(carry[1]) >= 40:
        merged.append(carry)

    sections: list[tuple[str, str]] = []
    for path, content in merged:
        heading = " > ".join([file_label, *path]) if path else file_label
        rest = content
        while rest:
            piece, rest = rest[:SECTION_MAX], rest[SECTION_MAX:]
            if rest:
                cut = piece.rfind("\n\n")
                if cut > SECTION_MAX // 2:
                    rest = piece[cut:] + rest
                    piece = piece[:cut]
            sections.append((heading, piece.strip()))
    return sections


def payload_sections(root: Path) -> Iterable[tuple[str, str, str, str, str]]:
    """(topic dir, baz class, file, heading, body) for every section."""
    for directory in sorted(p for p in root.iterdir() if p.is_dir()):
        if directory.name.startswith(".") or directory.name in _SKIP_PAYLOAD_DIRS:
            continue
        baz_class = classify_payload_dir(directory.name)
        for path in sorted(directory.rglob("*.md")):
            if path.name in _SKIP_PAYLOAD_FILES or any(
                part in _SKIP_PAYLOAD_DIRS for part in path.relative_to(root).parts
            ):
                continue
            relative = path.relative_to(root).as_posix()
            label = (
                directory.name if path.name == "README.md" else f"{directory.name} / {path.stem}"
            )
            text = path.read_text(encoding="utf-8", errors="replace")
            for heading, body in split_sections(text, label):
                yield directory.name, baz_class, relative, heading, body


# ----------------------------------------------------------------------- build


def build(
    *,
    csv_path: Path | None = None,
    writeups_dir: Path | None = None,
    payloads_dir: Path | None = None,
    fetch: bool = True,
    per_class: int = 40,
    min_upvotes: int = 50,
    log: Log = print,
) -> dict[str, int]:
    rows = load_index(csv_path, log)
    log(f"report index: {len(rows)} reports")

    cache = library_dir() / "sources" / "writeups"
    if fetch:
        fetch_writeups(select_for_writeups(rows, per_class, min_upvotes), cache, log)
    writeups = load_writeups(cache)
    if writeups_dir is not None:
        writeups.update(load_writeups(writeups_dir))
    log(f"write-ups available: {len(writeups)}")

    payload_root = payloads_dir or sync_payloads(log)

    target = built_db_path()
    staging = target.with_suffix(".building")
    staging.unlink(missing_ok=True)
    conn = connect(staging, create=True)
    assert conn is not None
    redacted = 0
    with conn:
        for row in rows:
            extra = writeups.get(row["id"], {})
            title, n_title = redact(extra.get("title") or row["title"])
            writeup, n_writeup = redact(extra.get("writeup") or "")
            redacted += n_title + n_writeup
            conn.execute(
                "INSERT OR REPLACE INTO reports (id, title, program, vuln_type, baz_class, "
                "severity, upvotes, bounty, asset, url, disclosed_at, writeup) "
                "VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    row["id"],
                    title,
                    row["program"],
                    row["vuln_type"],
                    classify_report(row["vuln_type"], row["title"]),
                    extra.get("severity") or "",
                    row["upvotes"],
                    row["bounty"],
                    extra.get("asset") or "",
                    f"https://hackerone.com/reports/{row['id']}",
                    extra.get("disclosed_at") or "",
                    writeup,
                ),
            )
        conn.execute("INSERT INTO reports_fts(reports_fts) VALUES ('rebuild')")
        sections = 0
        for topic, baz_class, file, heading, raw_body in payload_sections(payload_root):
            # Payload examples keep illustrative tokens; real provider formats go.
            body, n_body = redact(raw_body, generic=False)
            redacted += n_body
            conn.execute(
                "INSERT INTO payload_sections (topic, baz_class, file, heading, body) "
                "VALUES (?,?,?,?,?)",
                (topic, baz_class, file, heading, body),
            )
            sections += 1
        conn.execute("INSERT INTO payload_fts(payload_fts) VALUES ('rebuild')")
        conn.execute(
            "INSERT OR REPLACE INTO meta VALUES ('built_at', ?)",
            (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),),
        )
    conn.close()
    staging.replace(target)
    result = {
        "reports": len(rows),
        "writeups": len(writeups),
        "payload_sections": sections,
        "redacted_secrets": redacted,
    }
    log(f"built {target}: {result}")
    return result
