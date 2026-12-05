"""Per-role tool sets for child agents.

Every tool schema is resent on every model call. With all 73 tools that is
~37k tokens per call before the agent has said anything, multiplied across
100+ agents in a deep scan. A child built for one job carries only the groups
that job can use:

* **browser** (21 tools, ~4k tokens) — web/client-side work only.
* **proxy history** (``list_requests`` & co., ~3k) — anything that talks HTTP.
* **dependency reports** (~3k) — source, dependency and version work.
* ``save_threat_model`` (~1.5k) — root only; children amend.

A group is dropped only when *every* skill the child was given clearly does not
need it, so a child with no skills, or any web skill, keeps everything. The
root agent always keeps every tool, and every agent keeps the five generic MCP
tools: connections can be added mid-run, so the list must not depend on them.
``BAZ_ROLE_TOOLS=false`` turns this off.
"""

from __future__ import annotations

import os
from typing import TYPE_CHECKING, Any


if TYPE_CHECKING:
    from collections.abc import Iterable, Sequence


# Report-filing tools. Recon, mapping and dork agents never file: they record
# leads for the testers. Their schemas (~25k characters) rode on every call.
REPORT_TOOLS = frozenset(
    {
        "create_vulnerability_report",
        "update_vulnerability_report",
        "create_dependency_report",
        "capture_evidence",
        "reporting_guide",
    }
)
_NO_REPORT_SKILLS = frozenset(
    {
        "reconnaissance/asset_discovery",
        "reconnaissance/hidden_surface",
        "reconnaissance/osint_org",
        "reconnaissance/search_dorks",
        "reconnaissance/shodan",
        "reconnaissance/version_hunting",
        "reconnaissance/parameter_discovery",
        "reconnaissance/vhost_and_visual_recon",
        "reconnaissance/javascript_analysis",
        "tooling/subfinder",
        "tooling/httpx",
        "tooling/naabu",
        "tooling/nmap",
        "tooling/katana",
        "tooling/ffuf",
        "custom/shared_memory",
        "custom/account_setup",
    }
)

PROXY_TOOLS = frozenset(
    {
        "list_requests",
        "view_request",
        "repeat_request",
        "list_sitemap",
        "view_sitemap_entry",
        "scope_rules",
    }
)
DEPENDENCY_TOOLS = frozenset({"create_dependency_report"})
ROOT_ONLY_TOOLS = frozenset({"save_threat_model"})

# Skill categories / skills whose work never drives a browser.
_NO_BROWSER_CATEGORIES = frozenset({"host", "mobile", "web3", "cloud", "scan_modes"})
_NO_BROWSER_SKILLS = frozenset(
    {
        "reconnaissance/asset_discovery",
        "reconnaissance/infrastructure_lifecycle",
        "reconnaissance/origin_and_waf",
        "reconnaissance/osint_org",
        "reconnaissance/search_dorks",
        "reconnaissance/secret_validation",
        "reconnaissance/version_hunting",
        "reconnaissance/parameter_discovery",
        "reconnaissance/shodan",
        "reconnaissance/hidden_surface",
        "custom/dependency_cve_scanning",
        "custom/source_aware_sast",
        "custom/npx_confusion",
        "custom/api_spec_testing",
        "exploitation/memory_corruption",
        "exploitation/reverse_engineering",
        "exploitation/deserialization_gadgets",
        "exploitation/post_exploitation",
        "exploitation/blind_oob_exploitation",
        "exploitation/version_1day",
        "technologies/active_directory",
        "technologies/exposed_services",
        "technologies/microsoft_onprem",
        "technologies/ci_cd_pipelines",
        "protocols/grpc",
        # Bug-class testers always keep the browser: single-page apps, flows
        # behind a login and hosts behind bot management are only reachable
        # through it, whatever the class (an SQLi or SSRF tester included).
        "vulnerabilities/http_request_smuggling",
        "vulnerabilities/http2_desync",
        "tooling/nmap",
        "tooling/naabu",
        "tooling/subfinder",
        "tooling/nuclei",
        "tooling/ffuf",
        "tooling/httpx",
        "tooling/katana",
        "tooling/sqlmap",
        "tooling/opengrep",
        "tooling/hypothesis",
        "tooling/python",
        "tooling/hurl",
        "tooling/sandbox_toolbox",
    }
)
# Work that never touches the target's HTTP traffic.
_NO_PROXY_CATEGORIES = frozenset({"host", "mobile", "web3", "scan_modes"})
_NO_PROXY_SKILLS = frozenset(
    {
        "custom/dependency_cve_scanning",
        "custom/source_aware_sast",
        "custom/npx_confusion",
        "exploitation/memory_corruption",
        "exploitation/reverse_engineering",
        "technologies/active_directory",
        "tooling/opengrep",
        "tooling/hypothesis",
    }
)
# Work that can turn up a known-CVE dependency or component.
_DEPENDENCY_CATEGORIES = frozenset({"custom", "frameworks", "technologies", "web3", "mobile"})
_DEPENDENCY_SKILLS = frozenset(
    {
        "reconnaissance/version_hunting",
        "reconnaissance/javascript_analysis",
        "exploitation/version_1day",
        "exploitation/zero_day_hunting",
        "exploitation/product_exploits",
        "tooling/nuclei",
        "tooling/opengrep",
        "vulnerabilities/jndi_injection",
    }
)


def enabled() -> bool:
    value = os.environ.get("BAZ_ROLE_TOOLS", "true").strip().lower()
    return value not in {"0", "false", "no", "off"}


def _qualified(skills: Iterable[str]) -> list[str]:
    """Category-qualified names; bare names are resolved through the skill index."""
    from baz.skills import _get_all_skill_keys  # noqa: PLC0415 - import cycle

    keys = _get_all_skill_keys()
    out: list[str] = []
    for skill in skills:
        if "/" in skill:
            out.append(skill)
            continue
        match = next((k for k in keys if k.rsplit("/", 1)[-1] == skill), skill)
        out.append(match)
    return out


def _category(skill: str) -> str:
    return skill.split("/", 1)[0] if "/" in skill else ""


def _all_outside(skills: list[str], categories: frozenset[str], names: frozenset[str]) -> bool:
    return bool(skills) and all(_category(s) in categories or s in names for s in skills)


def _any_inside(skills: list[str], categories: frozenset[str], names: frozenset[str]) -> bool:
    return any(_category(s) in categories or s in names for s in skills)


def dropped_groups(
    *, is_root: bool, skills: Sequence[str], is_whitebox: bool
) -> dict[str, frozenset[str]]:
    """Tool-name groups this agent does not get, keyed by a label for the prompt."""
    if not enabled():
        return {}
    drop: dict[str, frozenset[str]] = {}
    if is_root:
        return drop
    names = _qualified(skills)
    drop["root-only"] = ROOT_ONLY_TOOLS
    if _all_outside(names, _NO_BROWSER_CATEGORIES, _NO_BROWSER_SKILLS):
        drop["browser"] = frozenset()  # matched by prefix in ``select``
    if _all_outside(names, _NO_PROXY_CATEGORIES, _NO_PROXY_SKILLS):
        drop["proxy history"] = PROXY_TOOLS
    if (
        names
        and not is_whitebox
        and not _any_inside(names, _DEPENDENCY_CATEGORIES, _DEPENDENCY_SKILLS)
    ):
        drop["dependency reports"] = DEPENDENCY_TOOLS
    if _all_outside(names, frozenset(), _NO_REPORT_SKILLS):
        drop["report filing"] = REPORT_TOOLS
    return drop


def _is_browser(name: str) -> bool:
    return name.startswith("browser_") or name == "devtools"


def select(tools: Sequence[Any], dropped: dict[str, frozenset[str]]) -> list[Any]:
    if not dropped:
        return list(tools)
    names = frozenset().union(*dropped.values())
    drop_browser = "browser" in dropped
    return [
        t
        for t in tools
        if getattr(t, "name", "") not in names
        and not (drop_browser and _is_browser(getattr(t, "name", "")))
    ]


_NOTES = {
    "browser": "no browser tools (spawn a child with a client-side skill such as "
    "`vulnerabilities/xss` if a real browser is needed)",
    "proxy history": "no proxy-history tools (use curl / python in the sandbox)",
    "dependency reports": "no `create_dependency_report` (report known-CVE components in "
    "open_items for the parent)",
    "root-only": "no `save_threat_model` (correct the model with `amend_threat_model`)",
    "report filing": "no report-filing tools: you find, you do not file. Record every "
    "lead with `record_surface(kind=lead)`, put anything urgent in a note, and tell your "
    "parent, which sends a tester",
}


def prompt_note(dropped: dict[str, frozenset[str]]) -> str:
    """One line telling the agent which tool groups it was built without."""
    parts = [_NOTES[k] for k in dropped if k in _NOTES]
    if not parts:
        return ""
    return (
        "\n\n<tool_scope>Your toolset is trimmed to your role: "
        + "; ".join(parts)
        + ". Ignore instructions above about tools you do not have.</tool_scope>\n"
    )
