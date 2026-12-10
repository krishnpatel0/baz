"""Jinja-based system-prompt renderer."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

from jinja2 import Environment, FileSystemLoader, select_autoescape

from baz.skills import get_available_skills, load_skills, skill_search_dirs
from baz.utils.resource_paths import get_baz_resource_path


logger = logging.getLogger(__name__)


_PROMPT_DIRNAME = "prompts"

# Marks where the system prompt is split so the part before it can be cached.
# Removed before the prompt is sent.
CACHE_POINT = "<cache_point>"

_VULNERABILITY_SKILL_NAMES: frozenset[str] = frozenset(
    path.stem
    for path in (Path(__file__).resolve().parent.parent / "skills" / "vulnerabilities").glob("*.md")
)
"""Bare names of the vulnerability skills, for the hunting-guidance gate."""

_DESCRIBED_SKILL_CATEGORIES: frozenset[str] = frozenset({"root", "custom", "extra"})
"""Categories whose index entries keep their description.

The built-in taxonomy is namespaced by meaning — `sql_injection`, `ssrf`,
`cache_poisoning` tell an agent what they contain without a sentence. A
user-registered skill directory has no such convention, so its entries need
the description to be discoverable at all."""


def _resolve_skills(
    *,
    requested: list[str] | None,
    scan_mode: str = "deep",
    is_whitebox: bool = False,
    is_root: bool = False,
    is_diff_scoped: bool = False,
    browser: bool = True,
    files_reports: bool = True,
) -> list[str]:
    """Build the deduped, ordered skills list for the prompt render.

    ``browser=False`` leaves out the browser guide and ``files_reports=False``
    the severity rubric: an agent without those tools never uses them.

    Order:

    1. Whatever the caller asked for, in order.
    2. ``scan_modes/<mode>`` (always), plus ``scan_modes/diff`` when the
       run is scoped to a change set — diff scope overlays the depth
       mode rather than replacing it.
    3. ``tooling/chrome_devtools`` (always). Browser work goes through the
       ``browser_*`` tools; the agent-browser CLI guide (``tooling/agent_browser``)
       is the fallback and loads on demand.
    4. ``tooling/python`` (always — Python runs through ``exec_command``;
       sandbox scripts can import ``caido_api`` for Caido automation).
    5. ``analysis/severity_calibration`` for agents that file reports, and
       the hunting method (``analysis/disclosed_patterns``,
       ``analysis/creative_hunting``) for the root and every agent that hunts.
       ``analysis/counterevidence`` and ``reconnaissance/version_hunting``
       load on demand.
    6. ``coordination/root_agent`` for the root agent only — orchestration
       guidance for delegating to specialist subagents.
    7. Whitebox-specific skills if applicable, including
       ``analysis/fix_verification`` (only whitebox agents can attach an
       applyable ``fix_after``) and ``analysis/source_aware_discovery``.
    """
    ordered: list[str] = list(requested or [])
    ordered.append(f"scan_modes/{scan_mode}")
    if is_diff_scoped:
        ordered.append("scan_modes/diff")
    # Browser tooling is on demand, not always-loaded. Measured: a live recon
    # scan never invoked agent-browser once, while its 20.5 KB body rode on
    # every model call to every agent. The skill is discoverable by name in
    # the index and `load_skill` pulls it in when the agent actually opens a
    # page — which is the only moment it can matter.
    # The agent-browser CLI guide is not always loaded either: agents drive pages
    # with the browser_* tools, and an always-loaded CLI guide made them use the
    # CLI instead, then mix its element refs with browser_fill_form (a live
    # signup failed that way). load_skill("tooling/agent_browser") is the fallback.
    if browser:
        ordered.append("tooling/chrome_devtools")
    ordered.append("tooling/python")
    # Filing discipline is for agents that file. Version hunting and the
    # counterevidence pass are loaded on demand (the reporting guide and the
    # 1-day agent name them), so every other call carries the hunting method
    # instead of closure rules.
    if files_reports and not is_root:
        ordered.append("analysis/severity_calibration")
    # Hunting guidance is for hunters. Both skills change which mutations an
    # agent tries, which is the difference between testing the feature and
    # testing the fix — but they are 18.7 KB combined, and a recon or mapping
    # agent tests nothing. Gate on whether this agent carries a vulnerability
    # skill; root always gets them, since it directs the hunt.
    # Callers pass a bare skill name ("sql_injection") or a categorised one
    # ("vulnerabilities/sql_injection"); both mean the agent is hunting.
    if (
        is_root
        or files_reports
        or any(
            name.startswith("vulnerabilities/") or name.split("/")[-1] in _VULNERABILITY_SKILL_NAMES
            for name in ordered
        )
    ):
        ordered.append("analysis/disclosed_patterns")
        ordered.append("analysis/creative_hunting")
    if is_root:
        ordered.append("coordination/root_agent")
    if is_whitebox:
        ordered.append("coordination/source_aware_whitebox")
        ordered.append("custom/source_aware_sast")
        ordered.append("analysis/source_aware_discovery")
        ordered.append("analysis/fix_verification")

    deduped: list[str] = []
    seen: set[str] = set()
    for skill in ordered:
        if skill and skill not in seen:
            deduped.append(skill)
            seen.add(skill)
    return deduped


def render_system_prompt(
    *,
    skills: list[str] | None = None,
    scan_mode: str = "deep",
    is_whitebox: bool = False,
    is_root: bool = False,
    is_diff_scoped: bool = False,
    interactive: bool = False,
    parallel_tool_calls: bool = False,
    system_prompt_context: dict[str, Any] | None = None,
    include_scope: bool = True,
    supports_images: bool = True,
    report_tool: str = "create_vulnerability_report",
    coverage_tools: bool = True,
    browser: bool = True,
    files_reports: bool = True,
) -> str:
    """Render the system prompt. Returns empty string on template failure.

    ``browser`` / ``files_reports``: whether this agent has the browser and the
    report tools; the skills that only serve those are left out otherwise.

    The per-run scope (targets, MCP connections) goes last so the rest of the
    prompt is an identical prefix across runs and can be served from cache.
    """
    try:
        prompt_dir = get_baz_resource_path("agents", _PROMPT_DIRNAME)
        loader_dirs = [prompt_dir, *skill_search_dirs()]
        env = Environment(
            loader=FileSystemLoader(loader_dirs),
            autoescape=select_autoescape(
                enabled_extensions=(),
                default_for_string=False,
            ),
        )

        shared = {
            name.split("/")[-1]
            for name in _resolve_skills(
                requested=None,
                scan_mode=scan_mode,
                is_whitebox=is_whitebox,
                is_root=is_root,
                is_diff_scoped=is_diff_scoped,
                browser=browser,
                files_reports=files_reports,
            )
        }
        skills_to_load = _resolve_skills(
            requested=skills,
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_root=is_root,
            is_diff_scoped=is_diff_scoped,
            browser=browser,
            files_reports=files_reports,
        )
        skill_content = load_skills(
            skills_to_load, supports_images=supports_images, coverage_tools=coverage_tools
        )
        env.globals["get_skill"] = lambda name: skill_content.get(name, "")

        # Skills every agent of this kind loads come first, so siblings share them
        # as a cached prefix; the ones the caller asked for vary and go after.
        rendered = env.get_template("system_prompt.jinja").render(
            shared_skill_names=[name for name in skill_content if name in shared],
            requested_skill_names=[name for name in skill_content if name not in shared],
            available_skills=get_available_skills(),
            # Built-in skill names are self-describing ("sql_injection",
            # "xxe"); user-supplied ones are not, so those keep their
            # description in the index. Keeps discovery intact while the
            # 78-entry built-in index stays at ~370 tokens instead of ~27k.
            described_skill_categories=_DESCRIBED_SKILL_CATEGORIES,
            interactive=interactive,
            parallel_tool_calls=parallel_tool_calls,
            is_root=is_root,
            system_prompt_context=system_prompt_context or {},
            include_scope=include_scope,
            report_tool=report_tool,
            coverage_tools=coverage_tools,
            supports_images=supports_images,
            **skill_content,
        )
    except Exception:
        logger.exception("render_system_prompt failed; returning empty prompt")
        return ""
    else:
        logger.debug(
            "render_system_prompt: scan_mode=%s root=%s whitebox=%s skills=%d prompt_len=%d",
            scan_mode,
            is_root,
            is_whitebox,
            len(skill_content),
            len(rendered),
        )
        return str(rendered)


def render_scope_prompt(system_prompt_context: dict[str, Any] | None) -> str:
    """Render only the per-run scope block that ends the system prompt."""
    prompt_dir = get_baz_resource_path("agents", _PROMPT_DIRNAME)
    env = Environment(
        loader=FileSystemLoader(prompt_dir),
        autoescape=select_autoescape(enabled_extensions=(), default_for_string=False),
    )
    rendered = env.get_template("scope.jinja").render(
        system_prompt_context=system_prompt_context or {},
    )
    return str(rendered).strip()
