"""The knowledge library: disclosed reports and payload references, searchable.

One SQLite file (``~/.baz/knowledge/knowledge.db`` or ``$BAZ_KNOWLEDGE_DIR``)
with FTS5 indexes. Built locally by ``baz knowledge build`` from public sources
and never committed: report write-ups belong to their authors.

Searches return bounded excerpts — a few kilobytes — never whole corpora, so an
agent can consult thousands of real bugs without filling its context window.
"""

from __future__ import annotations

import os
import re
import sqlite3
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any

from baz.knowledge.classes import (
    SKILL_ALIASES,
    TITLE_HINTS,
    normalize,
    payload_dirs,
    report_patterns,
)


if TYPE_CHECKING:
    from collections.abc import Iterator


DEFAULT_MAX_CHARS = 6000
PASSAGE_CHARS = 900

_SCHEMA = """
CREATE TABLE IF NOT EXISTS reports (
    id TEXT PRIMARY KEY, title TEXT, program TEXT, vuln_type TEXT, baz_class TEXT,
    severity TEXT, upvotes INTEGER, bounty REAL, asset TEXT, url TEXT,
    disclosed_at TEXT, writeup TEXT
);
CREATE VIRTUAL TABLE IF NOT EXISTS reports_fts USING fts5(
    title, writeup, content='reports', content_rowid='rowid', tokenize='porter unicode61'
);
CREATE TABLE IF NOT EXISTS payload_sections (
    id INTEGER PRIMARY KEY, topic TEXT, baz_class TEXT, file TEXT, heading TEXT, body TEXT
);
CREATE VIRTUAL TABLE IF NOT EXISTS payload_fts USING fts5(
    heading, body, content='payload_sections', content_rowid='id', tokenize='porter unicode61'
);
CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT);
"""


def library_dir() -> Path:
    configured = os.environ.get("BAZ_KNOWLEDGE_DIR")
    return Path(configured).expanduser() if configured else Path.home() / ".baz" / "knowledge"


BUNDLED_DB = Path(__file__).resolve().parent / "data" / "knowledge.db"


def built_db_path() -> Path:
    """Where ``baz knowledge build`` writes the library."""
    return library_dir() / "knowledge.db"


def db_path() -> Path:
    """The library searches read: a locally built one, else the bundled copy.

    An explicit ``BAZ_KNOWLEDGE_DIR`` is honoured exactly, with no fallback.
    """
    built = built_db_path()
    if built.is_file() or os.environ.get("BAZ_KNOWLEDGE_DIR"):
        return built
    return BUNDLED_DB


def connect(path: Path | None = None, *, create: bool = False) -> sqlite3.Connection | None:
    target = path or db_path()
    if not create and not target.is_file():
        return None
    target.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(target))
    conn.row_factory = sqlite3.Row
    if create:
        conn.executescript(_SCHEMA)
    return conn


@contextmanager
def _opened(conn: sqlite3.Connection | None) -> Iterator[sqlite3.Connection | None]:
    """Use ``conn`` if given, else open the library read-only for one call."""
    if conn is not None:
        yield conn
        return
    own = connect()
    try:
        yield own
    finally:
        if own is not None:
            own.close()


NOT_BUILT = (
    "The knowledge library is not built on this machine. Run `baz knowledge build` "
    "(public disclosed reports + PayloadsAllTheThings, built locally), then retry."
)

_WORD = re.compile(r"[A-Za-z0-9_]{2,}")


_SYNONYMS = {
    "rce": ("remote", "command", "execution"),
    "sqli": ("sql", "injection"),
    "ssti": ("template", "injection"),
    "lfi": ("file", "inclusion", "traversal"),
    "ato": ("account", "takeover"),
    "idor": ("insecure", "direct", "object"),
    "bola": ("idor", "authorization"),
    "xxe": ("external", "entity"),
    "csrf": ("forgery",),
    "ssrf": ("forgery", "request"),
    "2fa": ("mfa", "otp"),
    "mfa": ("2fa", "otp"),
}


def _fts_query(text: str) -> str:
    """Turn free text into a forgiving FTS5 query: any term (plus common expansions), quoted."""
    terms: list[str] = []
    for term in _WORD.findall(text)[:12]:
        for item in (term, *_SYNONYMS.get(term.lower(), ())):
            if item.lower() not in (t.lower() for t in terms):
                terms.append(item)
    return " OR ".join(f'"{t}"' for t in terms)


def _passage(text: str, query: str, size: int = PASSAGE_CHARS) -> str:
    """The window of ``text`` densest in query terms."""
    if len(text) <= size:
        return text.strip()
    terms = {t.lower() for t in _WORD.findall(query)}
    lowered = text.lower()
    best, best_score = 0, -1
    step = max(1, size // 4)
    for start in range(0, max(1, len(text) - size), step):
        window = lowered[start : start + size]
        score = sum(window.count(t) for t in terms)
        if score > best_score:
            best, best_score = start, score
    chunk = text[best : best + size].strip()
    return ("… " if best else "") + chunk + (" …" if best + size < len(text) else "")


@dataclass(slots=True)
class ReportHit:
    id: str
    title: str
    program: str
    vuln_type: str
    severity: str
    upvotes: int
    bounty: float
    url: str
    passage: str


def search_reports(
    query: str,
    *,
    vuln_class: str | None = None,
    program: str | None = None,
    limit: int = 5,
    conn: sqlite3.Connection | None = None,
) -> list[ReportHit] | None:
    with _opened(conn) as db:
        return None if db is None else _search_reports(db, query, vuln_class, program, limit)


def _search_reports(
    conn: sqlite3.Connection, query: str, vuln_class: str | None, program: str | None, limit: int
) -> list[ReportHit]:
    where, params = [], []
    fts = _fts_query(query)
    if vuln_class:
        clauses = []
        cls = normalize(vuln_class)
        for name in (cls, *SKILL_ALIASES.get(cls, ())):
            clauses.append("r.baz_class = ?")
            params.append(name)
        for needle in report_patterns(vuln_class):
            clauses.append("lower(r.vuln_type) LIKE ?")
            params.append(f"%{needle}%")
        for needle in TITLE_HINTS.get(cls, ()):
            clauses.append("lower(r.title) LIKE ?")
            params.append(f"%{needle.strip()}%")
        where.append("(" + " OR ".join(clauses) + ")")
    if program:
        where.append("lower(r.program) LIKE ?")
        params.append(f"%{program.lower()}%")
    if fts:
        sql = (
            "SELECT r.*, bm25(reports_fts, 4.0, 1.0) AS rank FROM reports_fts "
            "JOIN reports r ON r.rowid = reports_fts.rowid WHERE reports_fts MATCH ?"
        )
        params = [fts, *params]
        if where:
            sql += " AND " + " AND ".join(where)
        # Lower bm25 is better; prefer popular reports and ones with readable steps.
        sql += (
            " ORDER BY rank - (r.upvotes / 400.0)"
            " - (CASE WHEN length(r.writeup) > 0 THEN 4.0 ELSE 0 END) LIMIT ?"
        )
    else:
        sql = "SELECT r.* FROM reports r"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY (length(r.writeup) > 0) DESC, r.upvotes DESC LIMIT ?"
    rows = conn.execute(sql, [*params, max(1, min(limit, 20))]).fetchall()
    return [
        ReportHit(
            id=row["id"],
            title=row["title"],
            program=row["program"] or "",
            vuln_type=row["vuln_type"] or "",
            severity=row["severity"] or "",
            upvotes=row["upvotes"] or 0,
            bounty=row["bounty"] or 0.0,
            url=row["url"],
            passage=_passage(row["writeup"] or "", query or row["title"]),
        )
        for row in rows
    ]


def get_report(report_id: str, *, max_chars: int = 12000) -> dict[str, Any] | None:
    with _opened(None) as conn:
        return None if conn is None else _get_report(conn, report_id, max_chars)


def _get_report(conn: sqlite3.Connection, report_id: str, max_chars: int) -> dict[str, Any]:
    rid = report_id.strip().rstrip("/").rsplit("/", 1)[-1]
    row = conn.execute("SELECT * FROM reports WHERE id = ?", (rid,)).fetchone()
    if row is None:
        return {}
    writeup = row["writeup"] or ""
    truncated = len(writeup) > max_chars
    return {
        "id": row["id"],
        "title": row["title"],
        "program": row["program"],
        "vuln_type": row["vuln_type"],
        "severity": row["severity"],
        "upvotes": row["upvotes"],
        "bounty": row["bounty"],
        "asset": row["asset"],
        "url": row["url"],
        "disclosed_at": row["disclosed_at"],
        "writeup": writeup[:max_chars] + ("\n\n[… truncated]" if truncated else ""),
    }


@dataclass(slots=True)
class PayloadHit:
    topic: str
    file: str
    heading: str
    body: str


def search_payloads(
    query: str, *, topic: str | None = None, limit: int = 4, conn: sqlite3.Connection | None = None
) -> list[PayloadHit] | None:
    with _opened(conn) as db:
        return None if db is None else _search_payloads(db, query, topic, limit)


def _search_payloads(
    conn: sqlite3.Connection, query: str, topic: str | None, limit: int
) -> list[PayloadHit]:
    where, params = [], []
    if topic:
        dirs = payload_dirs(topic)
        clauses = ["p.baz_class = ?"]
        params.append(normalize(topic))
        for d in dirs:
            clauses.append("p.topic = ?")
            params.append(d)
        where.append("(" + " OR ".join(clauses) + ")")
    fts = _fts_query(query)
    if fts:
        sql = (
            "SELECT p.*, bm25(payload_fts, 3.0, 1.0) AS rank FROM payload_fts "
            "JOIN payload_sections p ON p.id = payload_fts.rowid WHERE payload_fts MATCH ?"
        )
        params = [fts, *params]
        if where:
            sql += " AND " + " AND ".join(where)
        sql += " ORDER BY rank LIMIT ?"
    else:
        sql = "SELECT p.* FROM payload_sections p"
        if where:
            sql += " WHERE " + " AND ".join(where)
        sql += " ORDER BY p.id LIMIT ?"
    rows = conn.execute(sql, [*params, max(1, min(limit, 10))]).fetchall()
    return [PayloadHit(row["topic"], row["file"], row["heading"], row["body"]) for row in rows]


def class_counts() -> list[tuple[str, int]] | None:
    with _opened(None) as conn:
        if conn is None:
            return None
        return [
            (row[0] or "other", row[1])
            for row in conn.execute(
                "SELECT baz_class, count(*) FROM reports GROUP BY baz_class ORDER BY 2 DESC"
            )
        ]


def stats() -> dict[str, int] | None:
    with _opened(None) as conn:
        if conn is None:
            return None
        return {
            "reports": conn.execute("SELECT count(*) FROM reports").fetchone()[0],
            "reports_with_writeup": conn.execute(
                "SELECT count(*) FROM reports WHERE length(writeup) > 0"
            ).fetchone()[0],
            "payload_sections": conn.execute("SELECT count(*) FROM payload_sections").fetchone()[0],
        }
