"""Recon pipeline: URL classification, the surface inventory, the coverage matrix,
the finish depth gate, the dork arsenal and its executor, and host probing."""

from __future__ import annotations

import importlib
import json
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from baz.core import activity
from baz.recon import dorks, inventory, matrix, urls
from baz.tools.finish import depth
from baz.tools.recon import sweep


if TYPE_CHECKING:
    from pathlib import Path


# The package re-exports the tool under the module's name.
dork_run_module = importlib.import_module("baz.tools.recon.dork_run")


@pytest.fixture(autouse=True)
def _fresh_state() -> None:
    inventory.reset()
    activity.reset()


def _ctx(name: str, args: dict[str, Any], context: dict[str, Any] | None = None) -> ToolContext:
    return ToolContext(
        context=context or {},
        tool_name=name,
        tool_call_id="t1",
        tool_arguments=json.dumps(args),
    )


# --- URL classification --------------------------------------------------------


def test_shape_key_dedupes_by_path_shape_and_parameter_names() -> None:
    a = urls.shape_key("https://a.example.com/item/1043?id=7&x=1")
    b = urls.shape_key("https://a.example.com/item/88?x=2&id=9")
    c = urls.shape_key("https://a.example.com/item/88?id=9&y=2")
    assert a == b
    assert a != c


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://x.example.com/backup/db.sql", {"sensitive_file"}),
        ("https://x.example.com/.git/config", {"sensitive_file"}),
        ("https://x.example.com/static/app.js", {"js"}),
        ("https://x.example.com/api/v1/users", {"api"}),
        ("https://x.example.com/login?next=/home", {"auth", "params", "redirect"}),
        ("https://x.example.com/fetch?url=http://a", {"params", "ssrf", "redirect"}),
        ("https://x.example.com/view?file=a.pdf", {"params", "lfi"}),
        ("https://x.example.com/p.php?id=3", {"params", "sqli", "idor"}),
    ],
)
def test_classify_maps_urls_to_bug_classes(url: str, expected: set[str]) -> None:
    assert expected <= set(urls.classify(url))


def test_process_writes_category_files_and_skips_static(tmp_path: Path) -> None:
    lines = [
        "https://a.example.com/logo.png",
        "https://a.example.com/p.php?id=1",
        "https://a.example.com/p.php?id=2",
        "https://b.example.com/.env",
        "not a url",
    ]
    summary = urls.process(lines, tmp_path / "out")
    assert summary["raw"] == 4
    assert summary["unique"] == 2
    assert summary["categories"]["sensitive_file"] == 1
    assert (tmp_path / "out" / "sqli.txt").read_text().strip() == "https://a.example.com/p.php?id=1"
    assert set(summary["host_list"]) == {"a.example.com", "b.example.com"}


# --- inventory ------------------------------------------------------------------


def test_inventory_round_trips_through_disk(tmp_path: Path) -> None:
    inventory.hydrate(tmp_path)
    inventory.upsert_host("https://App.Example.com:8443/x", sources=["probe"], tier="app")
    inventory.upsert_endpoint("https://app.example.com/api?id=1", categories=["api", "idor"])
    inventory.add_lead("secret:aws", "AKIAXXXX", host="https://app.example.com/a.js")
    inventory.mark_recon("example.com", "probe")

    inventory.reset()
    inventory.hydrate(tmp_path)
    assert inventory.get_host("app.example.com")["tier"] == "app"
    assert inventory.endpoints(category="idor")[0]["host"] == "app.example.com"
    assert inventory.leads(status="open")[0]["value"] == "AKIAXXXX"
    assert inventory.recon_done("example.com") == {"example.com": ["probe"]}


def test_merging_appends_lists_without_duplicates() -> None:
    inventory.upsert_host("a.example.com", sources=["subdomains"])
    inventory.upsert_host("a.example.com", sources=["subdomains", "url_history"])
    assert inventory.get_host("a.example.com")["sources"] == ["subdomains", "url_history"]


# --- coverage matrix ---------------------------------------------------------------


def test_scope_from_targets_classifies_target_kinds() -> None:
    scope = matrix.scope_from_targets(
        ["*.example.com", "https://app.other.com/login", "10.0.0.5", "/workspace/repo"]
    )
    assert [s["kind"] for s in scope] == ["domain", "url", "ip"]
    assert scope[1]["apex"] == "other.com"


def _full_rows(host: str) -> list[dict[str, Any]]:
    return [
        {"surface": f"https://{host}/", "risk_area": words[0], "outcome": "not_vulnerable"}
        for words in matrix.CORE_CLASSES.values()
    ]


def test_matrix_lists_untested_classes_per_app_host() -> None:
    scope = matrix.scope_from_targets(["*.example.com"])
    inventory.upsert_host("app.example.com", tier="app", probed=True, crawled=True)
    inventory.upsert_host("www.example.com", tier="static", probed=True)
    inventory.upsert_host("old.example.com", tier="redirect", probed=True)
    inventory.upsert_host("elsewhere.net", tier="app", probed=True)
    coverage = [{"surface": "https://app.example.com/search", "risk_area": "XSS (reflected)"}]
    ledger = matrix.build(coverage, scope)
    gaps = {g["host"]: g["missing"] for g in ledger["host_class_gaps"]}
    assert "xss" not in gaps["app.example.com"]
    assert "sql_injection" in gaps["app.example.com"]
    assert gaps["www.example.com"] == ["information_disclosure"]
    assert "old.example.com" not in gaps and "elsewhere.net" not in gaps
    assert not matrix.is_complete(ledger)


def test_matrix_is_complete_when_everything_is_done() -> None:
    scope = matrix.scope_from_targets(["*.example.com"])
    for step in matrix.DOMAIN_STEPS:
        inventory.mark_recon("example.com", step)
    inventory.upsert_host("app.example.com", tier="app", probed=True, crawled=True)
    inventory.add_lead("dork:x", "https://app.example.com/.env")
    inventory.set_lead_status("https://app.example.com/.env", "dismissed", "404 live and archived")
    ledger = matrix.build(_full_rows("app.example.com"), scope)
    assert matrix.is_complete(ledger), matrix.gap_lines(ledger)


def test_all_classes_row_covers_a_whole_host() -> None:
    covered = matrix.covered_classes(
        [{"surface": "https://cdn.example.com", "risk_area": "all classes — static asset host"}]
    )
    assert covered["cdn.example.com"] == set(matrix.CORE_CLASSES)


# --- finish depth gate --------------------------------------------------------------

_DEEP_WEB = {"scan_mode": "deep", "scan_targets": ["*.example.com"]}


def test_gate_refuses_before_recon_started() -> None:
    gaps = depth.depth_gaps(_DEEP_WEB, [])
    assert any("Recon has not started" in g for g in gaps)


def test_gate_lists_matrix_work_and_tool_gaps() -> None:
    inventory.upsert_host("app.example.com", tier="app", probed=True)
    text = " ".join(depth.depth_gaps(_DEEP_WEB, []))
    assert "recon steps not run" in text
    assert "never crawled" in text
    assert "cve_queue" in text and "browser" in text and "search_disclosed_reports" in text


def test_gate_passes_when_the_pentest_is_complete() -> None:
    for step in matrix.DOMAIN_STEPS:
        inventory.mark_recon("example.com", step)
    inventory.upsert_host("app.example.com", tier="app", probed=True, crawled=True)
    for tool in ("cve_queue", "browser_navigate", "search_disclosed_reports"):
        activity.record_tool(tool)
    assert depth.depth_gaps(_DEEP_WEB, _full_rows("app.example.com")) == []
    assert depth.gate(_DEEP_WEB, _full_rows("app.example.com")) is None


def test_gate_keeps_refusing_without_a_cap() -> None:
    for _ in range(10):
        assert depth.gate(_DEEP_WEB, []) is not None


def test_gate_cap_and_budget_reserve_let_the_scan_end(monkeypatch: pytest.MonkeyPatch) -> None:
    assert depth.gate(_DEEP_WEB, [], budget_reserve=True) is None
    monkeypatch.setenv("BAZ_FINISH_MAX_REFUSALS", "1")
    assert depth.gate(_DEEP_WEB, []) is not None
    assert depth.gate(_DEEP_WEB, []) is None


@pytest.mark.parametrize(
    "context",
    [
        {"scan_mode": "quick", "scan_targets": ["*.example.com"]},
        {"scan_mode": "deep", "scan_targets": ["/workspace/repo"]},
        {"scan_mode": "deep", "scan_targets": ["*.example.com"], "is_diff_scoped": True},
    ],
)
def test_gate_does_not_apply(context: dict[str, Any]) -> None:
    assert depth.depth_gaps(context, []) == []


def test_gate_can_be_turned_off(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BAZ_FINISH_DEPTH_GATE", "off")
    assert depth.gate(_DEEP_WEB, []) is None


# --- dork arsenal --------------------------------------------------------------------


def test_dork_arsenal_is_well_formed() -> None:
    all_dorks = dorks.all_dorks()
    assert len({d.id for d in all_dorks}) == len(all_dorks)
    assert {d.engine for d in all_dorks} == {"google", "github"}
    for dork in all_dorks:
        assert dork.description and dork.action
        assert "{domain}" in dork.query or "{brand}" in dork.query


@pytest.mark.asyncio
async def test_dork_run_without_engines_reports_what_is_missing(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        dork_run_module, "engines_available", lambda: {"github": None, "google": None}
    )
    args = {"domain": "example.com"}
    result = json.loads(
        await dork_run_module.dork_run.on_invoke_tool(_ctx("dork_run", args), json.dumps(args))
    )
    assert result["queries_run"] == 0
    assert result["engines_skipped"] == {"github": "not configured", "google": "not configured"}
    assert "dorks" in inventory.recon_done("example.com")["example.com"]


# --- probing --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("rows", "tier"),
    [
        ([], "dead"),
        ([{"status_code": 200, "url": "https://a.example.com"}], "app"),
        ([{"status_code": 403, "url": "https://a.example.com"}], "app"),
        (
            [
                {
                    "status_code": 301,
                    "url": "http://a.example.com",
                    "location": "https://b.other.com/",
                }
            ],
            "redirect",
        ),
        ([{"status_code": 404, "url": "https://a.example.com"}], "static"),
    ],
)
def test_tiering(rows: list[dict[str, Any]], tier: str) -> None:
    assert sweep._tier(rows, "a.example.com")[0] == tier


@pytest.mark.asyncio
async def test_probe_hosts_tiers_and_reports_versions(monkeypatch: pytest.MonkeyPatch) -> None:
    inventory.upsert_host("app.example.com")
    inventory.upsert_host("gone.example.com")
    httpx_rows = [
        {
            "input": "app.example.com",
            "url": "https://app.example.com",
            "status_code": 200,
            "title": "Portal",
            "tech": ["Nginx:1.18.0", "PHP:7.4.3", "jQuery"],
            "webserver": "nginx/1.18.0",
        }
    ]

    async def fake_exec(_command: str, *, timeout: float = 30.0) -> str:  # noqa: ARG001
        return "\n".join(json.dumps(r) for r in httpx_rows)

    monkeypatch.setattr(sweep, "sandbox_exec", fake_exec)
    args = {"domain": "example.com"}
    result = json.loads(
        await sweep.probe_hosts.on_invoke_tool(_ctx("probe_hosts", args), json.dumps(args))
    )
    assert result["tiers"] == {"app": 1, "dead": 1}
    assert {"product": "Nginx", "version": "1.18.0"} in result["versioned_components"]
    assert inventory.get_host("app.example.com")["title"] == "Portal"
    assert "probe" in inventory.recon_done("example.com")["example.com"]
