"""The surface inventory recon agents fill, the coverage matrix and the finish depth gate."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest
from agents.tool_context import ToolContext

from baz.recon import inventory, matrix
from baz.tools.finish import depth
from baz.tools.surface import record_surface


if TYPE_CHECKING:
    from pathlib import Path


@pytest.fixture(autouse=True)
def _fresh_state() -> None:
    inventory.reset()


def _ctx(name: str, args: dict[str, Any], context: dict[str, Any] | None = None) -> ToolContext:
    return ToolContext(
        context=context or {},
        tool_name=name,
        tool_call_id="t1",
        tool_arguments=json.dumps(args),
    )


async def _record(args: dict[str, Any]) -> dict[str, Any]:
    raw = await record_surface.on_invoke_tool(_ctx("record_surface", args), json.dumps(args))
    result: dict[str, Any] = json.loads(raw)
    return result


def _host(name: str) -> dict[str, Any]:
    record = inventory.get_host(name)
    assert record is not None, f"{name} is not in the inventory"
    return record


# --- inventory ------------------------------------------------------------------


def test_inventory_round_trips_through_disk(tmp_path: Path) -> None:
    inventory.hydrate(tmp_path)
    inventory.upsert_host("https://App.Example.com:8443/x", sources=["httpx"], tier="app")
    inventory.upsert_endpoint("https://app.example.com/api?id=1", categories=["api", "idor"])
    inventory.add_lead("secret:aws", "AKIAXXXX", host="https://app.example.com/a.js")

    inventory.reset()
    inventory.hydrate(tmp_path)
    assert _host("app.example.com")["tier"] == "app"
    assert inventory.endpoints(category="idor")[0]["host"] == "app.example.com"
    assert inventory.leads(status="open")[0]["value"] == "AKIAXXXX"


def test_merging_appends_lists_without_duplicates() -> None:
    inventory.upsert_host("a.example.com", sources=["subfinder"])
    inventory.upsert_host("a.example.com", sources=["subfinder", "crt.sh"])
    assert _host("a.example.com")["sources"] == ["subfinder", "crt.sh"]


# --- record_surface ------------------------------------------------------------------


@pytest.mark.asyncio
async def test_record_surface_takes_many_hosts_with_a_tier() -> None:
    result = await _record(
        {
            "kind": "host",
            "values": ["a.example.com", "https://b.example.com/x", "", "not a host"],
            "tier": "app",
            "source": "httpx",
        }
    )
    assert result["recorded"] == 2
    assert result["refused"] == 1
    assert _host("b.example.com")["tier"] == "app"
    assert _host("a.example.com")["sources"] == ["httpx"]


@pytest.mark.asyncio
async def test_record_surface_refuses_program_exclusions() -> None:
    inventory.set_scope_rules(["*.example.com"], ["careers.example.com"])
    result = await _record(
        {"kind": "host", "values": ["careers.example.com", "shop.example.com"], "tier": "app"}
    )
    assert result["recorded"] == 1
    assert result["refused"] == 1
    assert _host("careers.example.com")["tier"] == "out_of_scope"


@pytest.mark.asyncio
async def test_record_surface_rejects_an_unknown_tier() -> None:
    result = await _record({"kind": "host", "values": ["a.example.com"], "tier": "live"})
    assert "tier must be one of" in result["error"]


@pytest.mark.asyncio
async def test_record_surface_records_leads_and_endpoints() -> None:
    await _record(
        {
            "kind": "lead",
            "values": ["https://a.example.com/.env"],
            "source": "dork",
            "detail": "s-config-files hit",
        }
    )
    await _record(
        {"kind": "endpoint", "values": ["https://a.example.com/api?id=1"], "categories": ["idor"]}
    )
    lead = inventory.leads(status="open")[0]
    assert (lead["kind"], lead["source"]) == ("dork_lead", "dork")
    assert inventory.endpoints(category="idor")[0]["url"] == "https://a.example.com/api?id=1"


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
    inventory.upsert_host("app.example.com", tier="app")
    inventory.upsert_host("www.example.com", tier="static")
    inventory.upsert_host("old.example.com", tier="redirect")
    inventory.upsert_host("elsewhere.net", tier="app")
    coverage = [{"surface": "https://app.example.com/search", "risk_area": "XSS (reflected)"}]
    ledger = matrix.build(coverage, scope)
    gaps = {g["host"]: g["missing"] for g in ledger["host_class_gaps"]}
    assert "xss" not in gaps["app.example.com"]
    assert "sql_injection" in gaps["app.example.com"]
    assert gaps["www.example.com"] == ["information_disclosure"]
    assert "old.example.com" not in gaps and "elsewhere.net" not in gaps
    assert not matrix.is_complete(ledger)


def test_matrix_asks_for_a_tier_on_recorded_hosts() -> None:
    inventory.upsert_host("new.example.com")
    ledger = matrix.build([], matrix.scope_from_targets(["*.example.com"]))
    assert ledger["untiered_hosts"] == ["new.example.com"]
    assert "no tier" in matrix.gap_lines(ledger)[0]


def test_matrix_is_complete_when_everything_is_done() -> None:
    scope = matrix.scope_from_targets(["*.example.com"])
    inventory.upsert_host("app.example.com", tier="app")
    inventory.add_lead("dork:x", "https://app.example.com/.env")
    inventory.set_lead_status("https://app.example.com/.env", "dismissed", "404 live and archived")
    ledger = matrix.build(_full_rows("app.example.com"), scope)
    assert matrix.is_complete(ledger), matrix.gap_lines(ledger)


def test_all_classes_row_covers_nothing() -> None:
    # One scan closed 11 of 14 targets with a single "all bug classes" row each;
    # a host that is not an app is tiered static/dead instead.
    covered = matrix.covered_classes(
        [{"surface": "https://cdn.example.com", "risk_area": "all classes — static asset host"}]
    )
    assert covered["cdn.example.com"] == set()


def test_program_scope_is_exact_unless_wildcard() -> None:
    inventory.set_scope_rules(["og.com", "*.mona.co"], ["crypto.com"])
    try:
        assert matrix._in_scope("og.com", [])
        assert not matrix._in_scope("chat.og.com", [])
        assert matrix._in_scope("data.mona.co", [])
        assert not matrix._in_scope("crypto.com", [])
    finally:
        inventory.set_scope_rules([], [])


def test_host_of_ignores_pasted_probe_details() -> None:
    assert inventory.host_of('data.mona.co (status=200 title="" server=cloudflare)') == (
        "data.mona.co"
    )


def test_open_follow_ups_keep_the_matrix_incomplete() -> None:
    scope = matrix.scope_from_targets(["*.example.com"])
    inventory.upsert_host("app.example.com", tier="app")
    rows = _full_rows("app.example.com")
    rows.append(
        {"surface": "https://app.example.com/q", "risk_area": "XSS", "outcome": "needs_follow_up"}
    )
    ledger = matrix.build(rows, scope)
    assert ledger["open_follow_ups"]
    assert not matrix.is_complete(ledger)
    rows.append(
        {"surface": "https://app.example.com/q", "risk_area": "XSS", "outcome": "no_issue_found"}
    )
    assert matrix.is_complete(matrix.build(rows, scope))


# --- finish depth gate --------------------------------------------------------------

_DEEP_WEB = {"scan_mode": "deep", "scan_targets": ["*.example.com"]}


def test_gate_refuses_before_anything_is_recorded() -> None:
    gaps = depth.depth_gaps(_DEEP_WEB, [])
    assert any("Recon has not recorded anything" in g for g in gaps)


def test_gate_lists_matrix_work() -> None:
    inventory.upsert_host("app.example.com", tier="app")
    text = " ".join(depth.depth_gaps(_DEEP_WEB, []))
    assert "app.example.com (app)" in text


def test_gate_passes_when_the_pentest_is_complete() -> None:
    inventory.upsert_host("app.example.com", tier="app")
    assert depth.depth_gaps(_DEEP_WEB, _full_rows("app.example.com")) == []
    assert depth.gate(_DEEP_WEB, _full_rows("app.example.com")) is None


def test_gate_keeps_refusing_without_a_cap() -> None:
    for _ in range(10):
        assert depth.gate(_DEEP_WEB, []) is not None


def test_budget_reserve_lets_the_scan_end() -> None:
    assert depth.gate(_DEEP_WEB, [], budget_reserve=True) is None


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


# --- recon skills and keys -----------------------------------------------------------


def test_recon_and_learning_skills_can_be_given_to_agents() -> None:
    from baz.skills import validate_requested_skills  # noqa: PLC0415 - keep import local

    assert (
        validate_requested_skills(
            ["shodan", "forbidden_and_hidden", "shared_memory", "hidden_surface"]
        )
        is None
    )


def test_shodan_key_reaches_the_sandbox_only_when_set(monkeypatch: pytest.MonkeyPatch) -> None:
    from baz.config import loader  # noqa: PLC0415
    from baz.runtime.session_manager import _recon_keys_env  # noqa: PLC0415

    try:
        for var in (
            "SHODAN_API_KEY",
            "BAZ_GITHUB_TOKEN",
            "PDCP_API_KEY",
            "BAZ_GOOGLE_PLAY_EMAIL",
            "BAZ_GOOGLE_PLAY_AAS_TOKEN",
        ):
            monkeypatch.setenv(var, "")
        monkeypatch.setenv("GITHUB_TOKEN", "ambient-ci-token")  # never exported
        loader._cached = None
        assert _recon_keys_env() == {}
        monkeypatch.setenv("SHODAN_API_KEY", "test-shodan-key")
        monkeypatch.setenv("BAZ_GITHUB_TOKEN", "test-gh-token")
        loader._cached = None
        assert _recon_keys_env() == {
            "SHODAN_API_KEY": "test-shodan-key",
            "GITHUB_TOKEN": "test-gh-token",
        }
    finally:
        loader._cached = None


def test_program_assets_beyond_web_targets_are_owed_coverage() -> None:
    scope = matrix.scope_from_targets(["*.example.com"])
    inventory.set_program_assets(
        [
            {"kind": "android", "identifier": "com.example.app"},
            {"kind": "contract", "identifier": "https://etherscan.io/token/0x" + "ab" * 20},
        ]
    )
    ledger = matrix.build([], scope)
    assert {a["kind"] for a in ledger["asset_gaps"]} == {"android", "contract"}
    assert not matrix.is_complete(ledger)
    rows = [
        {"surface": "com.example.app", "risk_area": "android static", "outcome": "no_issue_found"},
        {"surface": "0x" + "AB" * 20, "risk_area": "access control", "outcome": "no_issue_found"},
    ]
    assert matrix.build(rows, scope)["asset_gaps"] == []


def test_duplicate_hosts_are_tested_through_their_twin() -> None:
    scope = matrix.scope_from_targets(["*.example.com"])
    inventory.upsert_host("app.example.com", tier="app")
    inventory.upsert_host("app2.example.com")
    inventory.set_tier("app2.example.com", "duplicate", "same app as app.example.com")
    gaps = {g["host"] for g in matrix.build([], scope)["host_class_gaps"]}
    assert gaps == {"app.example.com"}


def test_stack_classes_follow_recorded_endpoints() -> None:
    scope = matrix.scope_from_targets(["*.example.com"])
    inventory.upsert_host("app.example.com", tier="app")
    inventory.upsert_endpoint("https://app.example.com/oauth/authorize?client_id=1")
    inventory.upsert_endpoint("https://app.example.com/api/graphql")
    ledger = matrix.build(_full_rows("app.example.com"), scope)
    gaps = {g["host"]: g["missing"] for g in ledger["host_class_gaps"]}
    assert set(gaps["app.example.com"]) == {"oauth", "graphql"}
    rows = [
        *_full_rows("app.example.com"),
        {"surface": "https://app.example.com/api/graphql", "risk_area": "GraphQL authz"},
        {"surface": "https://app.example.com/oauth/authorize", "risk_area": "OAuth redirect_uri"},
    ]
    assert matrix.is_complete(matrix.build(rows, scope))


def test_ios_assets_are_not_owed_and_a_vdp_owes_every_in_scope_asset(tmp_path) -> None:
    from baz.core.runner import _program_assets  # noqa: PLC0415 - runner is heavy to import

    scope = {
        "offers_bounty": False,
        "assets": [
            {"kind": "android", "identifier": "com.example.app", "in_scope": True, "bounty": False},
            {"kind": "ios", "identifier": "com.example.ios", "in_scope": True, "bounty": False},
            {"kind": "contract", "identifier": "0x" + "a" * 40, "in_scope": False, "bounty": False},
        ],
    }
    (tmp_path / "scope.json").write_text(json.dumps(scope), encoding="utf-8")
    assets = _program_assets({"dir": str(tmp_path)})
    assert [a["identifier"] for a in assets] == ["com.example.app"]
