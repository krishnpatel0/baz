"""The knowledge library: class mapping, section splitting, build, search and tools."""

from __future__ import annotations

import asyncio
import json
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from baz.knowledge import builder, store
from baz.knowledge.builder import build, select_for_writeups, split_sections
from baz.knowledge.classes import classify_report, payload_dirs, report_patterns
from baz.knowledge.redact import redact
from baz.tools.knowledge import (
    get_disclosed_report,
    search_disclosed_reports,
    search_payload_reference,
)


if TYPE_CHECKING:
    from pathlib import Path


CSV = (
    "program,title,link,upvotes,bounty,vuln_type\n"
    "Acme,Password reset link hijack via Host header,hackerone.com/reports/101,"
    "120,1500.0,Improper Authentication - Generic\n"
    "Acme,Stored XSS in markdown preview,hackerone.com/reports/102,"
    "40,500.0,Cross-site Scripting (XSS) - Stored\n"
    "Beta,IDOR on invoice export lets any user read invoices,hackerone.com/reports/103,"
    "75,2000.0,Insecure Direct Object Reference (IDOR)\n"
    "Beta,Subdomain takeover of status.beta.com,hackerone.com/reports/104,5,0.0,\n"
)

PAYLOAD_MD = """# Server Side Template Injection

## Summary

* [Jinja2](#jinja2)

## Jinja2

Jinja2 is used by Flask.

### Jinja2 - Remote Command Execution

#### Forcing output

```python
{{ cycler.__init__.__globals__.os.popen('id').read() }}
```

Use this when the output is reflected; for blind cases combine it with a time delay or an
out-of-band callback so that execution can be proven without visible output in the page.
Remember to URL-encode braces when the template parameter travels in a query string.

## References

- https://example.com
"""


@pytest.fixture
def library(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    monkeypatch.setenv("BAZ_KNOWLEDGE_DIR", str(tmp_path / "kb"))
    csv_path = tmp_path / "data.csv"
    csv_path.write_text(CSV, encoding="utf-8")
    writeups = tmp_path / "writeups"
    writeups.mkdir()
    (writeups / "101.json").write_text(
        json.dumps(
            {
                "id": "101",
                "title": "Password reset link hijack via Host header",
                "severity": "high",
                "writeup": "Send the reset request with Host: attacker.example. The emailed "
                "link points at attacker.example and leaks the reset token.",
            }
        ),
        encoding="utf-8",
    )
    payloads = tmp_path / "payloads"
    (payloads / "Server Side Template Injection").mkdir(parents=True)
    (payloads / "Server Side Template Injection" / "Python.md").write_text(
        PAYLOAD_MD, encoding="utf-8"
    )
    build(
        csv_path=csv_path,
        writeups_dir=writeups,
        payloads_dir=payloads,
        fetch=False,
        log=lambda _msg: None,
    )
    return tmp_path


def _invoke(tool: Any, args: dict[str, Any]) -> str:
    ctx = ToolContext(context=None, tool_name=tool.name, tool_call_id="call-1", tool_arguments="{}")
    return str(asyncio.run(tool.on_invoke_tool(ctx, json.dumps(args))))


def test_class_mapping() -> None:
    assert classify_report("Cross-site Scripting (XSS) - Reflected") == "xss"
    assert classify_report("Insecure Direct Object Reference (IDOR)") == "idor"
    assert classify_report("", "Subdomain takeover of foo") == "subdomain_takeover"
    assert classify_report("Phishing") == ""
    assert "server-side request forgery" in report_patterns("SSRF")
    assert payload_dirs("ssti") == ("Server Side Template Injection",)


def test_split_sections_folds_parents_and_drops_navigation() -> None:
    sections = split_sections(PAYLOAD_MD, "SSTI / Python")
    headings = [h for h, _ in sections]
    assert not any(h.endswith(("Summary", "References")) for h in headings)
    joined = "\n".join(body for _, body in sections)
    assert "Jinja2 is used by Flask." in joined
    assert "cycler.__init__" in joined
    assert any("Remote Command Execution" in h for h in headings)


def test_select_for_writeups_takes_top_per_class_and_popular() -> None:
    rows = [{"id": str(i), "vuln_type": "XSS", "upvotes": i} for i in range(10)] + [
        {"id": "big", "vuln_type": "IDOR", "upvotes": 500}
    ]
    chosen = {r["id"] for r in select_for_writeups(rows, per_class=2, min_upvotes=8)}
    assert chosen == {"9", "8", "big"}


@pytest.mark.usefixtures("library")
def test_search_reports_by_class_and_text() -> None:
    hits = store.search_reports("password reset host header")
    assert hits and hits[0].id == "101"
    assert "attacker.example" in hits[0].passage
    idor = store.search_reports("", vuln_class="idor")
    assert idor is not None
    assert [h.id for h in idor] == ["103"]
    takeover = store.search_reports("", vuln_class="subdomain_takeover")
    assert takeover is not None
    assert [h.id for h in takeover] == ["104"]


@pytest.mark.usefixtures("library")
def test_tools_return_bounded_text() -> None:
    out = _invoke(search_disclosed_reports, {"query": "invoice export", "vuln_class": "idor"})
    assert "[103]" in out and "hackerone.com/reports/103" in out
    assert len(out) <= store.DEFAULT_MAX_CHARS + 200

    full = _invoke(get_disclosed_report, {"report_id": "https://hackerone.com/reports/101"})
    assert "leaks the reset token" in full
    assert "No report" in _invoke(get_disclosed_report, {"report_id": "999"})

    payload = _invoke(search_payload_reference, {"query": "jinja2 rce", "topic": "ssti"})
    assert "popen" in payload and "PayloadsAllTheThings" in payload


def test_tools_explain_when_library_missing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("BAZ_KNOWLEDGE_DIR", str(tmp_path / "missing"))
    assert _invoke(search_disclosed_reports, {"query": "xss"}) == store.NOT_BUILT
    assert _invoke(search_payload_reference, {"query": "xss"}) == store.NOT_BUILT
    assert not (tmp_path / "missing").exists()


def test_bundled_library_used_when_none_built(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("BAZ_KNOWLEDGE_DIR", raising=False)
    monkeypatch.setattr("baz.knowledge.store.Path.home", lambda: tmp_path)
    assert store.db_path() == store.BUNDLED_DB
    built = tmp_path / ".baz" / "knowledge" / "knowledge.db"
    built.parent.mkdir(parents=True)
    built.write_bytes(b"")
    assert store.db_path() == built


def test_redact_removes_credentials_but_keeps_prose() -> None:
    text = (
        "Found " + "waka" + "_00000000-1111-2222-3333-444444444444 and AKIAIOSFODNN7EXAMPLE; "
        "sent Authorization: Bearer abcdefghijklmnopqrstuvwxyz123 with "
        "curl -u admin:hunter22 and token ca84774a88598f639b174d498c219163e04adbb2. "
        "The password reset endpoint /api/v1/password_reset_confirmation was vulnerable."
    )
    out, count = redact(text)
    assert count == 5
    for secret in ("waka_", "AKIA", "abcdefghijklmnop", "hunter22", "ca84774a"):
        assert secret not in out
    assert "/api/v1/password_reset_confirmation" in out
    example_jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0In0.abcdefghijk"
    assert redact(example_jwt, generic=False) == (example_jwt, 0)


NOTE = """# Cache deception via path confusion on a CDN
- Source: https://example.com/blog/cache-deception
- Platform: Example Blog
- Class: cache_poisoning
- Severity: high
- Bounty: $2,500
---
The CDN caches anything ending in .css while the origin ignores the suffix, so
/account/settings/x.css returns the victim's settings page and the CDN stores it.
Signal: X-Cache: HIT on the second request from a logged-out browser showing the
victim's email. Works because the origin routes on prefix and the CDN on extension.
"""


def test_parse_external_note_reads_header_and_body() -> None:
    row = builder.parse_external_note(NOTE, "other")
    assert row is not None
    assert row["id"].startswith("ext-")
    assert row["baz_class"] == "cache_poisoning"
    assert row["program"] == "Example Blog"
    assert row["bounty"] == 2500.0
    assert row["url"] == "https://example.com/blog/cache-deception"
    assert builder.parse_external_note("# no source\n---\n" + "x" * 300, "other") is None
    assert builder.parse_external_note(NOTE.split("---", maxsplit=1)[0], "other") is None


def test_ingest_external_makes_notes_searchable(library: Path) -> None:
    folder = library / "kb" / "external" / "cache_poisoning"
    folder.mkdir(parents=True)
    (folder / "cdn.md").write_text(NOTE, encoding="utf-8")
    (folder / "junk.md").write_text("not a note", encoding="utf-8")
    stats = builder.ingest_external(lambda _msg: None)
    assert stats["added"] == 1
    assert stats["skipped"] == 1
    hits = store.search_reports("cache deception css suffix")
    assert hits and hits[0].url == "https://example.com/blog/cache-deception"
    builder.ingest_external(lambda _msg: None)
    again = store.search_reports("cache deception css suffix")
    assert again is not None
    assert len([h for h in again if h.id.startswith("ext-")]) == 1
    exported = library / "kb" / "reports" / "cache_poisoning"
    texts = [f.read_text(encoding="utf-8") for f in exported.glob("ext-*.md")]
    assert any("https://example.com/blog/cache-deception" in t for t in texts)
