"""Report-filing guidance on demand instead of on every model call.

The report tools carry their whole manual in their schemas: CVSS calibration,
CWE rules, report style, the ``evidence_steps`` and ``code_locations``
formats and a worked example, about 25k characters for
``create_vulnerability_report`` alone. Every agent that can file paid for it on
every call, although it is read only when a finding is being written up.

``slim`` gives each report tool a short description and one-line field
descriptions; ``reporting_guide`` returns the original full text, generated
from the same docstrings, so there is one source of truth. Validation on filing
is unchanged: a report that breaks a rule is still refused with the reason.
"""

from __future__ import annotations

import copy
import dataclasses
import re
from typing import Any

from agents import FunctionTool, RunContextWrapper, function_tool


SLIMMED_TOOLS = (
    "create_vulnerability_report",
    "update_vulnerability_report",
    "create_dependency_report",
)
_FIELD_LIMIT = 180
_POINTER = (
    '\n\nBefore your first filing, call `reporting_guide` (tool="{name}") for the full '
    "field guide: when to file, CVSS calibration, CWE rules, report style, the "
    "`evidence_steps` and `code_locations` formats and a worked example. Every rule in it "
    "is enforced when you file."
)
# Originals by tool name, recorded when a tool is slimmed (tools may be
# per-scan variants of the module-level ones).
_ORIGINALS: dict[str, FunctionTool] = {}


def _first_sentence(text: str) -> str:
    text = " ".join(text.split())
    match = re.search(r"(?<=[.!?])\s", text)
    short = text[: match.start()] if match else text
    return short if len(short) <= _FIELD_LIMIT else short[: _FIELD_LIMIT - 1].rstrip() + "…"


def _first_paragraph(text: str) -> str:
    return text.strip().split("\n\n", 1)[0].strip()


def _slim_schema(node: Any) -> Any:
    if isinstance(node, dict):
        out = {k: _slim_schema(v) for k, v in node.items() if k != "description"}
        if isinstance(node.get("description"), str):
            out["description"] = _first_sentence(node["description"])
        return out
    if isinstance(node, list):
        return [_slim_schema(v) for v in node]
    return node


def slim(tool: FunctionTool) -> FunctionTool:
    """A copy of a report tool with a short description and one-line fields."""
    if tool.name not in SLIMMED_TOOLS:
        return tool
    _ORIGINALS.setdefault(tool.name, tool)
    return dataclasses.replace(
        tool,
        description=_first_paragraph(tool.description) + _POINTER.format(name=tool.name),
        params_json_schema=_slim_schema(copy.deepcopy(tool.params_json_schema)),
    )


def _original(name: str) -> FunctionTool | None:
    if name in _ORIGINALS:
        return _ORIGINALS[name]
    from baz.tools.reporting import tool as reporting  # noqa: PLC0415 - import cycle

    found = getattr(reporting, name, None)
    return found if isinstance(found, FunctionTool) else None


def guide_text(name: str) -> str:
    tool = _original(name)
    if tool is None:
        return f"No guide for {name!r}. Tools with a guide: {', '.join(SLIMMED_TOOLS)}."
    lines = [f"# {tool.name}: full guide", "", tool.description.strip(), "", "## Fields"]
    props = (tool.params_json_schema or {}).get("properties") or {}
    required = set((tool.params_json_schema or {}).get("required") or [])
    for field, spec in props.items():
        desc = " ".join(str(spec.get("description", "")).split()) if isinstance(spec, dict) else ""
        mark = " (required)" if field in required else ""
        lines.append(f"- `{field}`{mark}: {desc}")
    return "\n".join(lines)


@function_tool(timeout=10)
async def reporting_guide(ctx: RunContextWrapper, tool: str = "create_vulnerability_report") -> str:
    """The full guide for a report tool: read it once before you file.

    Args:
        tool: create_vulnerability_report, update_vulnerability_report or
            create_dependency_report.
    """
    del ctx
    return guide_text(tool.strip())
