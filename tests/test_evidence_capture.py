"""Evidence capture at confirmation time, the shared browser, and the report format.

Pins the 2026-12-01 redesign:

- evidence is captured once, when a confirmed finding is filed, by re-running
  the agent's ``evidence_steps`` — never collected while exploring;
- each step renders the picture a triager expects (terminal, request/response,
  browser page with address bar) from the real output, and a step whose
  ``expect`` text is absent is not cited as proof;
- the report reads like a submission: header, Summary, Steps to Reproduce with
  an ``**Evidence:**`` line per step, and an evidence table;
- files leave the sandbox from any directory; the report ``.md`` lives inside
  its finding folder; withdrawn findings move aside;
- the browser keeps each agent in its own tab.
"""

from __future__ import annotations

# ruff: noqa: S108, ARG002 - sandbox paths, not host temp files; stubs mirror real signatures
import asyncio
import base64
import io
import json
import shlex
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

from PIL import Image

from baz.browser.runtime import BrowserRuntime, parse_tabs
from baz.browser.stack import PAC_URL, selected_page_id, start_script
from baz.evidence import open_bundle, reopen_bundle
from baz.evidence.artifacts import MAX_IMPACT_BYTES, capture_impact, sensitive_field_summary
from baz.evidence.capture import (
    capture_steps,
    excerpt,
    normalize_steps,
    parse_raw_request,
    summarize_file,
)
from baz.evidence.gather import exchange_filter, read_any_from_sandbox
from baz.evidence.pipeline import attach_finding_evidence
from baz.evidence.render import render_browser, render_http_pair, render_terminal, window
from baz.evidence.repro import ReproRequest, clean_script, is_sandbox_destructive
from baz.evidence.store import bundle_record_file, curate_for_submission, raw_evidence_dir
from baz.report.writer import render_vulnerability_md, write_vulnerabilities


if TYPE_CHECKING:
    from pathlib import Path

    import pytest


def _png() -> bytes:
    buf = io.BytesIO()
    Image.new("RGB", (40, 30), (200, 10, 10)).save(buf, "PNG")
    return buf.getvalue()


def _is_png(data: bytes) -> bool:
    return data.startswith(b"\x89PNG")


class SandboxStub:
    """``read`` reaches /workspace only (like the SDK); ``exec`` runs canned shells."""

    def __init__(
        self, files: dict[str, bytes] | None = None, outputs: dict[str, str] | None = None
    ):
        self.files = dict(files or {})
        self.outputs = outputs or {}
        self.commands: list[str] = []

    async def read(self, path: Any, **_: Any) -> io.BytesIO:
        key = str(path)
        if not key.startswith("/workspace/"):
            raise ValueError(f"manifest path must be relative: {key}")
        if key not in self.files:
            raise FileNotFoundError(key)
        return io.BytesIO(self.files[key])

    async def exec(self, *args: str, **_: Any) -> SimpleNamespace:
        command = args[-1]
        self.commands.append(command)
        if "base64 -w0" in command:
            path = shlex.split(command.rsplit("-- ", 1)[1])[0]
            if path in self.files:
                return SimpleNamespace(exit_code=0, stdout=base64.b64encode(self.files[path]))
            return SimpleNamespace(exit_code=1, stdout=b"")
        for needle, output in self.outputs.items():
            if needle in command:
                return SimpleNamespace(exit_code=0, stdout=output.encode())
        return SimpleNamespace(exit_code=0, stdout=b"")


# -- step validation ------------------------------------------------------------------


def test_steps_are_validated_per_kind() -> None:
    steps, errors = normalize_steps(
        [
            {"kind": "http", "request": "GET / HTTP/1.1\nHost: a"},
            {"kind": "command"},
            {"kind": "teleport"},
            {"kind": "browser"},
            "nope",
        ]
    )
    assert len(steps) == 1
    assert any("'command' is required" in e for e in errors)
    assert any("kind must be one of" in e for e in errors)
    assert any("give 'url', 'script', or both" in e for e in errors)
    assert any("must be an object" in e for e in errors)


def test_raw_request_parsing_builds_the_url_from_host() -> None:
    parsed = parse_raw_request('POST /api/x?y=1 HTTP/2\nHost: t.example\nX-A: 1\n\n{"a":1}')
    assert parsed["url"] == "https://t.example/api/x?y=1"
    assert parsed["method"] == "POST"
    assert parsed["body"] == '{"a":1}'


# -- step capture ---------------------------------------------------------------------


def test_command_step_renders_a_terminal_and_attaches_the_poc_script(tmp_path: Path) -> None:
    session = SandboxStub(
        files={"/workspace/poc.py": b"print('leaked: a@corp.io')\n"},
        outputs={"poc.py": "[*] export 200\nleaked: a@corp.io\n"},
    )
    bundle = open_bundle(tmp_path, "vuln-0001", "PII")
    [result] = asyncio.run(
        capture_steps(
            bundle,
            [
                {
                    "kind": "command",
                    "title": "PoC dumps emails",
                    "command": "python3 /workspace/poc.py",
                    "expect": "@corp.io",
                }
            ],
            sandbox_session=session,
        )
    )
    assert result.ok
    files = [a["file"] for a in result.artifacts]
    assert files[0] == "01-poc-dumps-emails.png"
    assert _is_png((bundle.root / files[0]).read_bytes())
    assert "poc.py" in files
    assert "leaked: a@corp.io" in result.observed


def test_step_without_its_expected_text_fails(tmp_path: Path) -> None:
    session = SandboxStub(outputs={"curl": "HTTP/1.1 403 Forbidden\n"})
    bundle = open_bundle(tmp_path, "vuln-0001", "x")
    [result] = asyncio.run(
        capture_steps(
            bundle,
            [
                {
                    "kind": "command",
                    "title": "t",
                    "command": "curl -i https://t/",
                    "expect": "200 OK",
                }
            ],
            sandbox_session=session,
        )
    )
    assert not result.ok


def test_http_step_saves_a_binary_body_as_the_downloaded_file(tmp_path: Path) -> None:
    workbook = b"PK\x03\x04\x00\x00binary-xlsx-bytes"
    headers = (
        b"HTTP/2 200\r\ncontent-type: application/vnd.openxmlformats-officedocument."
        b"spreadsheetml.sheet\r\ncontent-disposition: attachment; filename=export.xlsx\r\n\r\n"
    )
    session = SandboxStub(
        files={
            "/tmp/baz-ev-1/headers": headers,
            "/tmp/baz-ev-1/body": workbook,
            "/tmp/baz-ev-1/err": b"",
        },
    )
    bundle = open_bundle(tmp_path, "vuln-0001", "x")
    [result] = asyncio.run(
        capture_steps(
            bundle,
            [
                {
                    "kind": "http",
                    "title": "Unauthenticated export",
                    "request": "POST /api/export HTTP/1.1\nHost: t.example\n\n{}",
                    "expect": "filename=export.xlsx",
                }
            ],
            sandbox_session=session,
        )
    )
    assert result.ok
    files = {a["file"] for a in result.artifacts}
    assert {"01-unauthenticated-export.png", "export.xlsx"} <= files
    assert not any(name.endswith(".http") for name in files)  # no raw .http files anywhere
    assert (bundle.root / "export.xlsx").read_bytes() == workbook


class BrowserStub:
    def __init__(self) -> None:
        self.calls: list[tuple[str, str]] = []

    async def navigate(self, agent_id: str, url: str) -> str:
        self.calls.append(("navigate", url))
        return ""

    async def wait_for_text(self, agent_id: str, text: str, seconds: float = 10) -> bool:
        return True

    async def evaluate(self, agent_id: str, function: str) -> str:
        self.calls.append(("evaluate", function))
        return '"XSS_PROVEN_BY_RESEARCHER"' if "title" in function else "page text"

    async def screenshot(self, agent_id: str | None = None, **_: Any) -> bytes:
        return _png()

    async def current_url(self, agent_id: str) -> str:
        return "https://bin.example/raw/1"


def test_browser_step_runs_in_the_agents_tab_and_renders_the_console(tmp_path: Path) -> None:
    runtime = BrowserStub()
    bundle = open_bundle(tmp_path, "vuln-0001", "XSS")
    [result] = asyncio.run(
        capture_steps(
            bundle,
            [
                {
                    "kind": "browser",
                    "title": "Payload executes",
                    "url": "https://bin.example/raw/1",
                    "script": "() => document.title",
                    "expect": "XSS_PROVEN",
                }
            ],
            sandbox_session=None,
            browser_runtime=runtime,
            agent_id="a1",
        )
    )
    assert result.ok
    assert runtime.calls[0] == ("navigate", "https://bin.example/raw/1")
    assert _is_png((bundle.root / result.artifacts[0]["file"]).read_bytes())


def test_file_step_copies_from_tmp_with_a_summary(tmp_path: Path) -> None:
    session = SandboxStub(files={"/tmp/users.csv": b"id,email\n1,a@b.c\n2,d@e.f\n"})
    bundle = open_bundle(tmp_path, "vuln-0001", "x")
    [result] = asyncio.run(
        capture_steps(
            bundle,
            [{"kind": "file", "title": "export", "path": "/tmp/users.csv"}],
            sandbox_session=session,
        )
    )
    assert result.ok
    assert (bundle.root / "users.csv").is_file()
    assert "2 data rows" in result.observed


def test_one_broken_step_does_not_lose_the_others(tmp_path: Path) -> None:
    session = SandboxStub(outputs={"curl": "HTTP/1.1 200 OK\n"})
    bundle = open_bundle(tmp_path, "vuln-0001", "x")
    results = asyncio.run(
        capture_steps(
            bundle,
            [
                {"kind": "browser", "title": "needs a browser", "url": "https://t/"},
                {
                    "kind": "command",
                    "title": "curl",
                    "command": "curl -i https://t/",
                    "expect": "200",
                },
            ],
            sandbox_session=session,
        )
    )
    assert [r.ok for r in results] == [False, True]
    assert results[0].error == "no browser in this run"


# -- pipeline ----------------------------------------------------------------------------


def test_without_steps_the_gate_run_becomes_step_one(tmp_path: Path) -> None:
    bundle = open_bundle(tmp_path, "vuln-0001", "x")
    result = SimpleNamespace(
        verdict="reproduced", exit_code=0, stdout="HTTP/1.1 200\nsecret=1", stderr=""
    )
    steps: list[Any] = []
    artifacts, _ = asyncio.run(
        attach_finding_evidence(
            bundle,
            bundle_dir=bundle.root,
            report_state=None,
            report_id="vuln-0001",
            title="x",
            severity="low",
            cvss_score=3.0,
            target="t",
            endpoint=None,
            method=None,
            cwe=None,
            cve=None,
            impact="i",
            http_exchange_ids=None,
            evidence_files=None,
            sandbox_session=None,
            repro_script="```\ncurl -i https://t/\n```",
            repro_result=result,
            step_results=steps,
        )
    )
    assert "01-reproduction.png" in artifacts
    assert (bundle.root / "poc.sh").read_text(encoding="utf-8").strip() == "curl -i https://t/"
    assert steps[0].ok and steps[0].kind == "command"
    sealed = json.loads(bundle_record_file(bundle.root, "finding.json").read_text(encoding="utf-8"))
    assert sealed["evidence_steps"][0]["title"] == "Reproduction script run by the harness"


def test_data_exposure_without_a_sample_warns(tmp_path: Path) -> None:
    bundle = open_bundle(tmp_path, "vuln-0001", "x")
    _, warnings = asyncio.run(
        attach_finding_evidence(
            bundle,
            bundle_dir=bundle.root,
            report_state=None,
            report_id="vuln-0001",
            title="x",
            severity="high",
            cvss_score=7.5,
            target="t",
            endpoint=None,
            method=None,
            cwe=None,
            cve=None,
            impact="Leaks PII of every customer",
            http_exchange_ids=None,
            evidence_files=None,
            sandbox_session=None,
        )
    )
    assert any("data sample" in w for w in warnings)
    assert any("high/critical" in w for w in warnings)


# -- rendering ----------------------------------------------------------------------------


def test_renderers_produce_pngs() -> None:
    assert _is_png(
        render_terminal("curl -i x", "HTTP/1.1 200 OK\nsecret", title="t", expect="secret")
    )
    assert _is_png(
        render_http_pair("GET / HTTP/1.1\nHost: a", "HTTP/1.1 200 OK\n\nbody", title="t")
    )
    assert _is_png(
        render_browser(
            _png(), url="https://a/", title="t", console_code="() => 1", console_result="1"
        )
    )
    assert _is_png(render_browser(None, url="https://a/", title="t"))


def test_long_output_is_windowed_around_the_proof() -> None:
    lines = [f"line {i}" for i in range(500)]
    lines[400] = "the SECRET is here"
    kept = window(lines, "secret", limit=40)
    assert len(kept) <= 40
    assert "the SECRET is here" in kept
    assert kept[0].startswith("… ") and "omitted" in kept[0]
    assert "the SECRET is here" in excerpt("\n".join(lines), "secret")


# -- report format -------------------------------------------------------------------------


def test_report_reads_like_a_submission(tmp_path: Path) -> None:
    bundle = open_bundle(tmp_path, "vuln-0001", "Unauthenticated PII export")
    shot = bundle.root / "01-export.png"
    shot.write_bytes(_png())
    bundle.register(shot, kind="screenshot", label="request and response", step=1)
    bundle.seal({"id": "vuln-0001"})
    md = render_vulnerability_md(
        {
            "id": "vuln-0001",
            "title": "Unauthenticated PII export",
            "severity": "medium",
            "cvss": 5.3,
            "cvss_breakdown": {
                "attack_vector": "N",
                "attack_complexity": "L",
                "privileges_required": "N",
                "user_interaction": "N",
                "scope": "U",
                "confidentiality": "L",
                "integrity": "N",
                "availability": "N",
            },
            "cwe": "CWE-862",
            "target": "https://gsa.example.com",
            "endpoint": "/api/export",
            "method": "POST",
            "timestamp": "2026-12-01T00:00:00Z",
            "description": "The export needs no authentication.",
            "impact": "Names and emails of 1,664 participants.",
            "counterevidence": "No account takeover was demonstrated.",
            "evidence_bundle": str(bundle.root),
            "evidence_steps": [
                {
                    "number": 1,
                    "title": "Unauthenticated export returns the workbook",
                    "kind": "http",
                    "ok": True,
                    "request": "POST /api/export HTTP/1.1\nHost: gsa.example.com",
                    "observed": "HTTP/1.1 200 OK",
                    "artifacts": [{"file": "01-export.png", "caption": "request and response"}],
                },
                {
                    "number": 2,
                    "title": "Same request with a session",
                    "kind": "http",
                    "control": True,
                    "ok": True,
                    "request": "POST /api/export HTTP/1.1",
                },
            ],
        }
    )
    assert "**Severity:** Medium" in md
    assert "**CVSS v3.1:** 5.3 (`CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N`)" in md
    assert "**Affected endpoint:** `POST /api/export`" in md
    assert md.index("## Summary") < md.index("## Steps to Reproduce") < md.index("## Impact")
    assert "### 1. Unauthenticated export returns the workbook" in md
    assert "**Evidence:** `01-export.png` — request and response" in md
    assert "### 2. Same request with a session (control)" in md
    # Ready to paste: no analyst sections to strip before submitting.
    assert "## Testing Boundary" not in md
    assert "Analyst Notes" not in md
    assert "| [`01-export.png`](01-export.png) | request and response |" in md


def test_finding_folder_keeps_only_what_a_hunter_submits(tmp_path: Path) -> None:
    bundle = open_bundle(tmp_path, "vuln-0002", "Token leak")
    root = bundle.root
    for name in (
        "vuln-0002.md",
        "01-leak.png",
        "02-control.png",
        "01-leak-request.http",
        "01-leak-response.http",
        "01-sample-records.json",
        "leak_scan.py",
        "poc_masked.py",
        "poc.py",
        "manifest.json",
        "csrf.html",
    ):
        (root / name).write_text("x", encoding="utf-8")
    bundle.seal({"id": "vuln-0002"})

    moved = curate_for_submission(root)

    kept = sorted(path.name for path in root.iterdir())
    assert kept == ["01-leak.png", "02-control.png", "csrf.html", "poc.py", "vuln-0002.md"]
    raw = raw_evidence_dir(root)
    for name in (
        "01-leak-request.http",
        "01-sample-records.json",
        "leak_scan.py",
        "poc_masked.py",
        "manifest.json",
    ):
        assert name in moved
        assert (raw / name).is_file()
    assert (raw / "finding.json").is_file()
    assert (raw / "timeline.md").is_file()
    # Reopening after curation still finds the sealed record.
    assert bundle_record_file(root, "finding.json") == raw / "finding.json"


# -- browser runtime -------------------------------------------------------------------------


def test_tab_listing_and_devtools_page_parsing() -> None:
    tabs = parse_tabs(
        "### Result\n- 0: [Example](https://a/)\n- 1: (current) [Login [beta]](https://b/x)\n"
    )
    assert [(t.index, t.current, t.url) for t in tabs] == [
        (0, False, "https://a/"),
        (1, True, "https://b/x"),
    ]
    assert selected_page_id("## Pages\n1: A (https://a/)\n2: B (https://b/) [selected]") == 2
    # Tabs in a named isolated context carry a suffix and must still be listed.
    isolated = parse_tabs(
        "### Result\n- 0: [](about:blank)\n"
        "- 2: (current) [App (beta)](http://localhost:8000/a?b=(c)) [isolatedContext: attacker]\n"
    )
    assert [(t.index, t.current, t.url, t.context) for t in isolated] == [
        (0, False, "about:blank", ""),
        (2, True, "http://localhost:8000/a?b=(c)", "attacker"),
    ]


class RegistryStub:
    """Fake Playwright server: a list of tabs and one global "current"."""

    def __init__(self) -> None:
        self.tabs: list[str] = ["about:blank"]
        self.current = 0
        self.calls: list[tuple[str, dict[str, Any]]] = []

    def get(self, name: str) -> Any:
        return self

    async def ensure_connected(self) -> Any:
        return self

    def _listing(self) -> dict[str, Any]:
        lines = [
            f"- {i}: {'(current) ' if i == self.current else ''}[t]({url})"
            for i, url in enumerate(self.tabs)
        ]
        return {"content": [{"type": "text", "text": "### Result\n" + "\n".join(lines)}]}

    async def dispatch(self, tool: str, arguments: dict[str, Any], **kwargs: Any) -> Any:
        self.calls.append((tool, arguments))
        if tool == "browser_tabs":
            action = arguments["action"]
            if action == "new":
                self.tabs.append("about:blank")
                self.current = len(self.tabs) - 1
            elif action == "select":
                self.current = int(arguments["index"])
            result = self._listing()
        elif tool == "browser_navigate":
            self.tabs[self.current] = arguments["url"]
            result = {"content": [{"type": "text", "text": "ok"}]}
        else:
            result = {"content": [{"type": "text", "text": f"on {self.tabs[self.current]}"}]}
        transform = kwargs.get("result_transform")
        return transform("x", result) if transform else result


def test_each_agent_works_in_its_own_tab() -> None:
    registry = RegistryStub()
    runtime = BrowserRuntime(session=None, registry=registry)

    async def scenario() -> list[Any]:
        loop = asyncio.get_running_loop()
        ready: Any = loop.create_future()  # browser already up
        ready.set_result(SimpleNamespace())
        runtime._task = ready
        await runtime.call("alice", "browser_navigate", {"url": "https://a/"})
        await runtime.call("bob", "browser_navigate", {"url": "https://b/"})
        first = await runtime.call("alice", "browser_snapshot", {})
        second = await runtime.call("bob", "browser_snapshot", {})
        return [first, second]

    alice_view, bob_view = asyncio.run(scenario())
    assert "https://a/" in json.dumps(alice_view)
    assert "https://b/" in json.dumps(bob_view)
    assert registry.tabs.count("https://a/") == 1 and registry.tabs.count("https://b/") == 1


def test_browser_start_script_is_safe_and_falls_back_to_direct() -> None:
    script = start_script()
    assert "pkill" not in script  # pkill -f kills the shell running it
    assert "fuser -k" in script
    decoded = base64.b64decode(PAC_URL.split(",", 1)[1]).decode()
    assert "PROXY 127.0.0.1:48080; DIRECT" in decoded


# -- kept from the first pass --------------------------------------------------------------


def test_files_outside_the_workspace_are_read_through_exec() -> None:
    session = SandboxStub(files={"/tmp/users.csv": b"id,email\n"})
    assert asyncio.run(read_any_from_sandbox(session, "/tmp/users.csv")) == b"id,email\n"
    assert asyncio.run(read_any_from_sandbox(session, "/tmp/missing")) is None


def test_exchange_filter_targets_the_finding_endpoint() -> None:
    assert exchange_filter("https://app.example.com", "/admin") == (
        'req.host.eq:"app.example.com" AND req.path.cont:"/admin"'
    )
    assert exchange_filter('evil" OR 1', None) is None


def test_impact_sample_previews_five_and_writes_all_to_a_file(tmp_path: Path) -> None:
    records = [{"id": i, "full_name": f"U{i}", "email": f"u{i}@corp.example"} for i in range(50)]
    evidence = capture_impact(tmp_path, records, total_seen=5000)
    assert evidence is not None
    body = json.loads((tmp_path / evidence.note).read_text(encoding="utf-8"))
    assert len(body["records"]) == 5
    assert body["_sensitive_fields"]["email"] == 5
    full = tmp_path / body["_full_data"]["file"]
    assert body["_full_data"]["records"] == 50
    assert full.read_text(encoding="utf-8").count("\n") == 51


def test_oversized_impact_sample_stays_valid_json(tmp_path: Path) -> None:
    evidence = capture_impact(tmp_path, [{"blob": "x" * 40_000} for _ in range(20)])
    assert evidence is not None
    raw = (tmp_path / evidence.note).read_text(encoding="utf-8")
    assert len(raw) <= MAX_IMPACT_BYTES + 1
    assert json.loads(raw)["records"]


def test_sensitive_field_summary_by_key_and_value() -> None:
    assert sensitive_field_summary([{"aadhaar": "1234", "contact": "x@y.io"}]) == {
        "email": 1,
        "government_id": 1,
    }


def test_markdown_fences_are_stripped_from_repro_scripts() -> None:
    fenced = "```bash\ncurl -s https://t/ | grep secret\n```"
    assert clean_script(fenced) == "curl -s https://t/ | grep secret"
    assert ReproRequest(script=fenced).script == "curl -s https://t/ | grep secret"


def test_file_summaries() -> None:
    assert "JSON array of 2 records" in summarize_file("a.json", b"[1,2]")
    assert "CSV, 1 data rows" in summarize_file("a.csv", b"h\n1\n")


def test_report_is_written_inside_its_folder(tmp_path: Path) -> None:
    flat = tmp_path / "vulnerabilities" / "vuln-0001.md"
    flat.parent.mkdir(parents=True)
    flat.write_text("old", encoding="utf-8")
    write_vulnerabilities(
        tmp_path,
        [
            {
                "id": "vuln-0001",
                "title": "t",
                "severity": "low",
                "timestamp": "2026-12-01",
                "description": "d",
                "impact": "i",
            }
        ],
        set(),
    )
    assert (tmp_path / "vulnerabilities" / "vuln-0001" / "vuln-0001.md").is_file()
    assert not flat.exists()


def test_reopened_bundle_continues_numbering(tmp_path: Path) -> None:
    bundle = open_bundle(tmp_path, "vuln-0001", "x")
    bundle.capture_screenshot(_png(), label="before")
    bundle.seal({"id": "vuln-0001"})
    again = reopen_bundle(tmp_path, "vuln-0001", "x")
    assert again.capture_screenshot(_png(), label="after").startswith("02-")


def test_only_sandbox_destroying_commands_block_a_repro() -> None:
    for command in ("rm -rf /", "sudo rm -rf /workspace", "rm -rf ~", "rm -fr /etc", "mkfs.ext4 x"):
        assert is_sandbox_destructive(command), command
    # Routine PoC cleanup used to get the whole finding refused.
    for command in ("rm -f /tmp/cookies.txt", "rm -rf /tmp/poc", "rm -f /workspace/out.json"):
        assert not is_sandbox_destructive(command), command


# -- PoC script fidelity and class evidence ------------------------------------------------


def test_run_script_is_attached_as_poc_and_screenshot_runs_that_name(tmp_path: Path) -> None:
    script = b"import sys\nprint('ASSERT_OK', sys.argv[1:])\n"
    session = SandboxStub(
        files={"/workspace/pocs/scope_conf_447.py": script},
        outputs={"poc.py": "ASSERT_OK ['--control']\n"},
    )
    bundle = open_bundle(tmp_path, "vuln-0001", "scope")
    steps = [
        {
            "kind": "command",
            "title": "control",
            "command": (
                "KEY=$(cat /workspace/pocs/.k) python3 /workspace/pocs/scope_conf_447.py --control"
            ),
            "expect": "ASSERT_OK",
            "control": True,
        },
        {
            "kind": "command",
            "title": "attack",
            "command": "python3 /workspace/pocs/scope_conf_447.py",
            "expect": "ASSERT_OK",
        },
    ]
    first, second = asyncio.run(capture_steps(bundle, steps, sandbox_session=session))
    assert first.ok and second.ok
    assert first.command == "KEY=$(cat /workspace/pocs/.k) python3 poc.py --control"
    assert second.command == "python3 poc.py"
    assert (bundle.root / "poc.py").read_bytes() == script
    assert not list(bundle.root.glob("scope_conf*")) and not (bundle.root / "poc_2.py").exists()
    ran = [c for c in session.commands if "timeout" in c]
    assert all(c.startswith("cd /workspace/.findings/vuln-0001 && ") for c in ran)
    assert sum(1 for c in bundle.captures if c.path == "poc.py") == 1


def test_two_different_scripts_get_poc_and_poc_2(tmp_path: Path) -> None:
    session = SandboxStub(
        files={"/workspace/a.py": b"print(1)\n", "/workspace/b.py": b"print(2)\n"},
        outputs={"poc": "ok\n"},
    )
    bundle = open_bundle(tmp_path, "vuln-0002", "x")
    steps = [
        {"kind": "command", "title": "one", "command": "python3 /workspace/a.py", "expect": "ok"},
        {"kind": "command", "title": "two", "command": "python3 /workspace/b.py", "expect": "ok"},
    ]
    one, two = asyncio.run(capture_steps(bundle, steps, sandbox_session=session))
    assert one.command == "python3 poc.py"
    assert two.command == "python3 poc_2.py"
    assert (bundle.root / "poc_2.py").read_bytes() == b"print(2)\n"


def test_open_redirect_filing_names_the_missing_shots(tmp_path: Path) -> None:
    from baz.evidence.capture import StepResult  # noqa: PLC0415
    from baz.evidence.pipeline import class_evidence_warnings  # noqa: PLC0415

    bundle = open_bundle(tmp_path, "vuln-0003", "Open redirect")
    only_cmd = [StepResult(number=1, title="t", kind="command", ok=True, observed="200 OK")]
    [warning] = class_evidence_warnings(bundle, only_cmd, title="Open Redirect in /go", cwe=None)
    assert "Location:" in warning and "screenshot" in warning
    complete = [
        StepResult(
            number=1,
            title="t",
            kind="http",
            ok=True,
            observed="HTTP/1.1 302 Found\nLocation: https://attacker.example/",
        ),
        StepResult(number=2, title="b", kind="browser", ok=True, url="https://attacker.example/"),
    ]
    assert class_evidence_warnings(bundle, complete, title="Open redirect", cwe="CWE-601") == []
    assert class_evidence_warnings(bundle, only_cmd, title="Weird thing", cwe=None) == []


def test_report_poc_section_shows_the_attached_file_not_free_text(tmp_path: Path) -> None:
    root = tmp_path / "vulnerabilities" / "vuln-0004"
    root.mkdir(parents=True)
    (root / "poc.py").write_text("print('the real file')\n", encoding="utf-8")
    report = {
        "id": "vuln-0004",
        "title": "x",
        "severity": "high",
        "description": "d",
        "poc_script_code": "print('a different draft')",
        "evidence_bundle": str(root),
        "evidence_steps": [
            {
                "number": 1,
                "title": "run",
                "kind": "command",
                "command": "python3 poc.py",
                "ok": True,
                "artifacts": [{"file": "poc.py", "caption": "PoC"}],
            }
        ],
    }
    md = render_vulnerability_md(report)
    assert "the real file" in md
    assert "a different draft" not in md
    assert "`python3 poc.py`" in md


def test_report_file_names_match_the_folder(tmp_path: Path) -> None:
    from baz.report.writer import reconcile_file_refs  # noqa: PLC0415

    root = tmp_path / "vulnerabilities" / "vuln-0005"
    root.mkdir(parents=True)
    for name in ("poc.py", "04-cross-grant-proof.png", "03-xss-alert-fired.png"):
        (root / name).write_text("x", encoding="utf-8")
    report = {
        "evidence_bundle": str(root),
        "evidence_steps": [{"scripts": [["/workspace/pocs/run_poc_9.py", "poc.py"]]}],
    }
    text = (
        "Run /workspace/pocs/run_poc_9.py (also `run_poc_9.py`), see "
        "[04-cross-grant-proof.webp](04-cross-grant-proof.webp) and xss_alert_fired.png; "
        "raw output in me.json. Built on Next.js. Docs: https://x.example/a.png\n"
        "```python\nopen('/workspace/pocs/run_poc_9.py')\n```"
    )
    fixed, unresolved = reconcile_file_refs(text, report)
    assert "Run poc.py (also `poc.py`)" in fixed
    assert "[04-cross-grant-proof.png](04-cross-grant-proof.png)" in fixed
    assert "03-xss-alert-fired.png" in fixed
    assert "Next.js" in fixed and "https://x.example/a.png" in fixed
    assert "open('/workspace/pocs/run_poc_9.py')" in fixed  # code blocks untouched
    assert unresolved == ["me.json"]


def test_extracted_data_is_shown_in_the_report_and_kept_in_the_folder(tmp_path: Path) -> None:
    bundle = open_bundle(tmp_path / "vulnerabilities", "vuln-0007", "PII leak")
    records = [
        {"id": i, "email": f"user{i}@corp.example", "phone": f"+1555000{i:04d}"}
        for i in range(1, 4)
    ]
    bundle.record_impact(records, total_seen=4812)
    bundle.seal({"id": "vuln-0007"})
    curate_for_submission(bundle.root)
    # Exactly one data file in the folder, holding every record; the preview that
    # feeds the report table stays out of it.
    data = [p.name for p in bundle.root.iterdir() if p.suffix in {".csv", ".json", ".jsonl"}]
    assert data == ["01-sample-records.csv"]
    sample = data[0]
    md = render_vulnerability_md(
        {"id": "vuln-0007", "title": "PII leak", "evidence_bundle": str(bundle.root)}
    )
    assert "## Data Exposed" in md
    assert "user2@corp.example" in md and "+15550000003" in md
    assert "out of 4812 observed" in md
    assert f"[`{sample}`]({sample})" in md


def test_long_titles_are_refused_with_the_format() -> None:
    from baz.tools.reporting.tool import _validate_title  # noqa: PLC0415

    assert _validate_title("IDOR on /api/v2/orders/{id} exposes customer PII") == []
    long = (
        "Helix API keys lack a scope ceiling: a read-only key can mint a broader-scoped key "
        "and rotate or revoke other keys of the same identity"
    )
    [error] = _validate_title(long)
    assert "80 or fewer" in error


def test_live_screenshot_and_history_exchange_are_not_rerun(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from baz.evidence import gather  # noqa: PLC0415

    async def fake_fetch(exchange_id: str) -> tuple[str, str]:
        assert exchange_id == "req-42"
        return (
            "GET /go?next=https://evil.example HTTP/1.1\r\nHost: t.example",
            "HTTP/1.1 302 Found\r\nLocation: https://evil.example",
        )

    monkeypatch.setattr(gather, "fetch_exchange", fake_fetch)
    session = SandboxStub(files={"/workspace/evidence/alert.png": _png()})
    bundle = open_bundle(tmp_path, "vuln-0008", "redirect")
    steps = [
        {"kind": "exchange", "title": "302 to attacker", "id": "req-42", "expect": "evil.example"},
        {
            "kind": "screenshot",
            "title": "victim lands on attacker page",
            "path": "/workspace/evidence/alert.png",
            "url": "https://evil.example/",
        },
    ]
    sent, shot = asyncio.run(capture_steps(bundle, steps, sandbox_session=session))
    assert sent.ok and "Location: https://evil.example" in sent.observed
    assert shot.ok and shot.url == "https://evil.example/"
    assert _is_png((bundle.root / sent.artifacts[0]["file"]).read_bytes())
    assert _is_png((bundle.root / shot.artifacts[0]["file"]).read_bytes())
    assert not any("timeout" in c or "curl" in c for c in session.commands)  # nothing re-run


def test_large_leak_keeps_five_in_report_and_all_in_a_separate_file(tmp_path: Path) -> None:
    rows = [{"id": i, "email": f"u{i}@corp.example", "phone": f"+1555{i:07d}"} for i in range(700)]
    session = SandboxStub(files={"/workspace/out/users.json": json.dumps({"data": rows}).encode()})
    bundle = open_bundle(tmp_path / "vulnerabilities", "vuln-0009", "PII leak")
    [result] = asyncio.run(
        capture_steps(
            bundle,
            [{"kind": "file", "title": "export", "path": "/workspace/out/users.json"}],
            sandbox_session=session,
        )
    )
    assert result.ok
    bundle.seal({"id": "vuln-0009"})
    curate_for_submission(bundle.root)
    assert (bundle.root / "users.json").is_file()  # the exploit's own file, all 700
    assert not list(bundle.root.glob("*-full.*"))  # not duplicated
    md = render_vulnerability_md(
        {"id": "vuln-0009", "title": "PII leak", "evidence_bundle": str(bundle.root)}
    )
    assert "u4@corp.example" in md and "u5@corp.example" not in md
    assert "all 700 records the exploit returned are in [`users.json`]" in md


def test_folder_keeps_impact_data_and_outputs_but_not_raw_http(tmp_path: Path) -> None:
    bundle = open_bundle(tmp_path / "vulnerabilities", "vuln-0010", "x")
    root = bundle.root
    for name, kind in (
        ("01-leak-request.http", "http"),
        ("session.har", "file"),
        ("export.xlsx", "file"),
        ("01-users-preview.json", "impact"),
        ("users.json", "file"),
    ):
        (root / name).write_text("x", encoding="utf-8")
        bundle.register(root / name, kind=kind, label=name, step=1)
    bundle.seal({"id": "vuln-0010"})
    curate_for_submission(root)
    kept = sorted(p.name for p in root.iterdir())
    assert kept == ["export.xlsx", "users.json"]
