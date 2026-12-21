"""Build SandboxAgents for root + child Baz runs."""

from __future__ import annotations

import dataclasses
import inspect
import json
import logging
import re
from typing import TYPE_CHECKING, Any

from agents.agent import ToolsToFinalOutputResult
from agents.sandbox import SandboxAgent
from agents.sandbox.capabilities import Filesystem, Shell
from agents.sandbox.errors import InvalidManifestPathError
from agents.sandbox.session.pty_types import PTY_YIELD_TIME_MS_MAX
from agents.tool import CustomTool, FunctionTool, Tool
from pydantic import ValidationError

from baz.agents import toolsets
from baz.agents.prompt import render_system_prompt
from baz.config import load_settings
from baz.config.tool_call_arguments import describe_malformed_arguments
from baz.core.agent_processes import tag_command
from baz.tools.accounts import login_session, read_mail, test_accounts
from baz.tools.agents_graph.tools import (
    agent_finish,
    create_agent,
    send_message_to_agent,
    stop_agent,
    view_agent_graph,
    wait_for_agents,
)
from baz.tools.browser import browser_tools
from baz.tools.coverage.tools import list_coverage, record_coverage, update_coverage
from baz.tools.dork_search.tool import dork_search
from baz.tools.finish.tool import finish_scan
from baz.tools.knowledge import (
    get_disclosed_report,
    search_disclosed_reports,
    search_payload_reference,
)
from baz.tools.load_skill.tool import load_skill
from baz.tools.mcp import (
    call_mcp,
    describe_mcp,
    get_mcp_tool_schema,
    list_mcps,
    search_mcp_tools,
)
from baz.tools.memory import memory
from baz.tools.notes.tools import (
    create_note,
    delete_note,
    get_note,
    list_notes,
    update_note,
)
from baz.tools.nullish import is_nullish
from baz.tools.output_store import bound_and_store, bound_text
from baz.tools.proxy.tools import (
    list_requests,
    list_sitemap,
    repeat_request,
    scope_rules,
    view_request,
    view_sitemap_entry,
)
from baz.tools.recon import cve_queue, tech_detect
from baz.tools.reporting import guide as report_guide
from baz.tools.reporting.tool import (
    capture_evidence,
    create_dependency_report,
    create_vulnerability_report,
    delete_vulnerability_report,
    get_report,
    list_reports,
    update_vulnerability_report,
)
from baz.tools.surface import (
    set_program_scope,
)
from baz.tools.takeover.tool import request_human_takeover
from baz.tools.thinking.tool import think
from baz.tools.wait_for_user.tool import wait_for_user
from baz.tools.web_search.tool import web_get_contents, web_search


if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable, Sequence

    from agents import RunContextWrapper
    from agents.tool import FunctionToolResult


logger = logging.getLogger(__name__)


_CUSTOM_TOOL_INPUT_FIELD_BY_NAME = {
    "apply_patch": "patch",
}
_DEFAULT_CUSTOM_TOOL_INPUT_FIELD = "input"


def _custom_tool_input_field(tool: CustomTool) -> str:
    return _CUSTOM_TOOL_INPUT_FIELD_BY_NAME.get(tool.name, _DEFAULT_CUSTOM_TOOL_INPUT_FIELD)


def _raw_input_schema(tool: CustomTool) -> dict[str, Any]:
    input_field = _custom_tool_input_field(tool)
    return {
        "type": "object",
        "properties": {
            input_field: {
                "type": "string",
                "description": (
                    f"Complete `{tool.name}` payload. Follow the tool description exactly."
                ),
            },
        },
        "required": [input_field],
        "additionalProperties": False,
    }


def _extract_custom_input(tool: CustomTool, raw_input: str | dict[str, Any]) -> str:
    if isinstance(raw_input, str):
        try:
            parsed = json.loads(raw_input)
        except json.JSONDecodeError:
            return ""
    else:
        parsed = raw_input
    value = parsed.get(_custom_tool_input_field(tool))
    return value if isinstance(value, str) else ""


def _tool_output_limits() -> tuple[int, int]:
    context = load_settings().context
    return context.tool_output_max_lines, context.tool_output_max_bytes


async def _bound_result(result: Any) -> Any:
    if not isinstance(result, str):
        return result
    max_lines, max_bytes = _tool_output_limits()
    return await bound_and_store(result, max_lines=max_lines, max_bytes=max_bytes)


def _format_tool_error(exc: Exception) -> str:
    message = str(exc) or exc.__class__.__name__
    max_lines, max_bytes = _tool_output_limits()
    return bound_text(message, max_lines=max_lines, max_bytes=max_bytes)


def _with_bounded_result(tool: FunctionTool) -> FunctionTool:
    """Cap a tool's result size before it enters history (idempotent)."""
    if getattr(tool, "_baz_bounded", False):
        return tool
    invoke_tool = tool.on_invoke_tool

    async def invoke(ctx: Any, raw_input: str) -> Any:
        return await _bound_result(await invoke_tool(ctx, raw_input))

    tool.on_invoke_tool = invoke
    tool._baz_bounded = True  # type: ignore[attr-defined]
    return tool


def _schema_types(spec: dict[str, Any]) -> set[str]:
    types: set[str] = set()
    raw = spec.get("type")
    if isinstance(raw, str):
        types.add(raw)
    elif isinstance(raw, list):
        types.update(t for t in raw if isinstance(t, str))
    for variant in spec.get("anyOf") or ():
        if isinstance(variant, dict):
            types |= _schema_types(variant)
    types.discard("null")
    return types


def _allows_null(spec: dict[str, Any]) -> bool:
    raw = spec.get("type")
    if raw == "null" or (isinstance(raw, list) and "null" in raw):
        return True
    return any(
        isinstance(variant, dict) and _allows_null(variant) for variant in spec.get("anyOf") or ()
    )


def _is_nullable(key: str, spec: dict[str, Any], schema: dict[str, Any]) -> bool:
    """Whether ``key`` may be ``None``.

    Strict schemas list every property as required, so nullability shows up as a
    ``null`` type variant; without a declared one, fall back to the property
    being absent from a declared ``required`` list.
    """
    if _allows_null(spec):
        return True
    required = schema.get("required")
    return isinstance(required, list) and key not in required


def _decode_structured(value: str, types: set[str]) -> Any:
    stripped = value.strip()
    if not stripped:
        # An empty string is the model's "no value" for a list/dict param; give it
        # the empty container so it validates instead of failing the type check.
        return [] if "array" in types else {}
    try:
        decoded = json.loads(stripped)
    except json.JSONDecodeError:
        return value
    wanted = list if "array" in types else dict
    return decoded if isinstance(decoded, wanted) else value


def _coerce_argument(value: Any, spec: dict[str, Any], *, nullable: bool = False) -> Any:
    if value is None:
        return value
    if nullable and is_nullish(value):
        # The model's stand-in for "no value"; as a filter it matches nothing.
        return None
    types = _schema_types(spec)
    if not types:
        return value
    if isinstance(value, list | dict) and "string" in types and not types & {"array", "object"}:
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, str) and types & {"array", "object"} and "string" not in types:
        return _decode_structured(value, types)
    return value


# Only query tools get nullish coercion: there a literal "null" is a filter that
# matches nothing, while a tool that writes may well be given it as real content.
_QUERY_TOOL_PREFIXES = ("list_", "search_", "view_", "get_")


def _coerce_arguments(raw_input: str, schema: dict[str, Any], *, nullish: bool = False) -> str:
    properties = schema.get("properties")
    if not isinstance(properties, dict) or not properties:
        return raw_input
    try:
        payload = json.loads(raw_input) if raw_input else None
    except json.JSONDecodeError:
        return raw_input
    if not isinstance(payload, dict):
        return raw_input

    changed = False
    for key, value in payload.items():
        spec = properties.get(key)
        if not isinstance(spec, dict):
            continue
        coerced = _coerce_argument(
            value, spec, nullable=nullish and _is_nullable(key, spec, schema)
        )
        if coerced is not value:
            payload[key] = coerced
            changed = True

    if not changed:
        return raw_input
    return json.dumps(payload, ensure_ascii=False)


def _with_coerced_arguments(tool: FunctionTool) -> FunctionTool:
    if getattr(tool, "_baz_coerced", False):
        return tool
    invoke_tool = tool.on_invoke_tool
    schema = tool.params_json_schema
    nullish = tool.name.startswith(_QUERY_TOOL_PREFIXES)

    async def invoke(ctx: Any, raw_input: str) -> Any:
        malformed = describe_malformed_arguments(tool.name, raw_input)
        if malformed is not None:
            logger.debug("Tool %s got malformed arguments; asking the model to re-issue", tool.name)
            return malformed
        return await invoke_tool(ctx, _coerce_arguments(raw_input, schema, nullish=nullish))

    tool.on_invoke_tool = invoke
    tool._baz_coerced = True  # type: ignore[attr-defined]
    return tool


def _with_strictness(tool: FunctionTool, strict_schemas: bool) -> FunctionTool:
    """Drop strict JSON-schema mode when the route can't take it (see
    ``supports_strict_tool_schemas``); the tool stays functionally identical.

    Returns a copy so the shared tool singletons keep their declared mode.
    """
    if strict_schemas or not tool.strict_json_schema:
        return tool
    return dataclasses.replace(tool, strict_json_schema=False)


def _function_tool_with_error_result(tool: FunctionTool) -> FunctionTool:
    invoke_tool = tool.on_invoke_tool

    async def invoke(ctx: Any, raw_input: str) -> Any:
        try:
            return await _bound_result(await invoke_tool(ctx, raw_input))
        except Exception as exc:  # noqa: BLE001 - tool errors should be model-visible results.
            logger.debug("Tool %s failed; returning error as result", tool.name, exc_info=True)
            return _format_tool_error(exc)

    tool.on_invoke_tool = invoke
    return tool


def _custom_tool_as_function_tool(tool: CustomTool) -> FunctionTool:
    async def invoke(ctx: Any, raw_input: str) -> Any:
        custom_input = _extract_custom_input(tool, raw_input)
        if not custom_input:
            return f"`{_custom_tool_input_field(tool)}` must be a non-empty string."
        try:
            return await _bound_result(await tool.on_invoke_tool(ctx, custom_input))
        except Exception as exc:  # noqa: BLE001 - matches SDK CustomTool error-as-result behavior.
            logger.debug("Tool %s failed; returning error as result", tool.name, exc_info=True)
            return _format_tool_error(exc)

    needs_approval = tool.runtime_needs_approval()
    function_needs_approval: bool | Callable[[Any, dict[str, Any], str], Awaitable[bool]]
    if callable(needs_approval):

        async def approve(ctx: Any, args: dict[str, Any], call_id: str) -> bool:
            result = needs_approval(ctx, _extract_custom_input(tool, args), call_id)
            if inspect.isawaitable(result):
                result = await result
            return bool(result)

        function_needs_approval = approve
    else:
        function_needs_approval = needs_approval

    return FunctionTool(
        name=tool.name,
        description=(
            f"{tool.description}\n\n"
            f"Pass the complete `{tool.name}` payload in `{_custom_tool_input_field(tool)}`."
        ),
        params_json_schema=_raw_input_schema(tool),
        on_invoke_tool=invoke,
        strict_json_schema=False,
        needs_approval=function_needs_approval,
    )


def _bound_custom_tool(tool: CustomTool) -> CustomTool:
    """Bound a native ``CustomTool`` result in place (Responses path)."""
    invoke_tool = tool.on_invoke_tool

    async def invoke(ctx: Any, raw_input: str) -> Any:
        return await _bound_result(await invoke_tool(ctx, raw_input))

    tool.on_invoke_tool = invoke
    return tool


def _configure_filesystem_tools(
    toolset: Any, *, chat_completions: bool, strict_schemas: bool = True
) -> None:
    for name, tool in vars(toolset).items():
        if chat_completions:
            if isinstance(tool, CustomTool):
                setattr(toolset, name, _custom_tool_as_function_tool(tool))
            elif isinstance(tool, FunctionTool):
                setattr(
                    toolset,
                    name,
                    _function_tool_with_error_result(
                        _with_strictness(_with_coerced_arguments(tool), strict_schemas)
                    ),
                )
        elif isinstance(tool, CustomTool):
            setattr(toolset, name, _bound_custom_tool(tool))
        elif isinstance(tool, FunctionTool):
            # Errors come back as results on every API (Strix 9ae36ac): on the
            # Responses API a raised error otherwise ends the agent's turn.
            setattr(
                toolset,
                name,
                _function_tool_with_error_result(
                    _with_strictness(_with_coerced_arguments(tool), strict_schemas)
                ),
            )


def _make_filesystem_configurator(
    *, chat_completions: bool, strict_schemas: bool, supports_images: bool = True
) -> Any:
    def configure(toolset: Any) -> None:
        _configure_filesystem_tools(
            toolset, chat_completions=chat_completions, strict_schemas=strict_schemas
        )
        if not supports_images:
            toolset.view_image.is_enabled = False

    return configure


_CHARS_ESCAPE_RE = re.compile(r"\\(?:u[0-9a-fA-F]{4}|x[0-9a-fA-F]{2}|[0abtnvfr\\])")
_CHARS_ESCAPE_MAP = {
    "\\\\": "\\",
    "\\n": "\n",
    "\\t": "\t",
    "\\r": "\r",
    "\\0": "\x00",
    "\\a": "\x07",
    "\\b": "\x08",
    "\\v": "\x0b",
    "\\f": "\x0c",
}


def _decode_chars_escape(s: str) -> str:
    if "\\" not in s:
        return s

    def sub(match: re.Match[str]) -> str:
        token = match.group(0)
        if token in _CHARS_ESCAPE_MAP:
            return _CHARS_ESCAPE_MAP[token]
        if token.startswith(("\\u", "\\x")):
            return chr(int(token[2:], 16))
        return token

    return _CHARS_ESCAPE_RE.sub(sub, s)


def _format_validation_error(tool_name: str, exc: ValidationError) -> str:
    parts: list[str] = []
    for err in exc.errors():
        loc = ".".join(str(x) for x in err.get("loc", ()))
        msg = err.get("msg", "invalid")
        parts.append(f"{loc}: {msg}" if loc else msg)
    return f"{tool_name}: invalid arguments — " + "; ".join(parts)


def _apply_shell_output_cap(parsed: dict[str, Any]) -> None:
    """Clamp the SDK shell tools' ``max_output_tokens`` to the configured
    ceiling; a smaller explicit value is respected."""
    ceiling = load_settings().context.tool_output_max_tokens
    requested = parsed.get("max_output_tokens")
    parsed["max_output_tokens"] = (
        ceiling if not isinstance(requested, int) or requested > ceiling else requested
    )


_EXEC_YIELD_CAP_S = PTY_YIELD_TIME_MS_MAX // 1000

_EXEC_COMMAND_DESCRIPTION_NOTE = (
    "Commands run with tty=true unless you pass tty=false. "
    f"The wait for output is capped at {_EXEC_YIELD_CAP_S} s whatever yield_time_ms says. "
    "A non-TTY command still running at the yield cannot be read later (write_stdin fails "
    "on it and its output is lost): run anything longer in the background with its output "
    "redirected to a file (`cmd > /tmp/out.log 2>&1 &`, then read the log), or start it with "
    'tty=true and poll with write_stdin(session_id=<id>, chars="").'
)

_RUNNING_NON_TTY_NOTICE = (
    "Note: this non-TTY process cannot be polled and its later output is lost. Rerun it in "
    "the background (`cmd > /tmp/out.log 2>&1 &`, then read the log) or with tty=true."
)

_PROCESS_RUNNING_RE = re.compile(r"^Process running with session ID \d+$", re.MULTILINE)
_OUTPUT_HEADER_RE = re.compile(r"^Output:\n", re.MULTILINE)


def _annotate_running_non_tty(parsed: dict[str, Any], result: Any) -> Any:
    if parsed.get("tty") or not isinstance(result, str):
        return result
    header = _OUTPUT_HEADER_RE.search(result)
    head_end = len(result) if header is None else header.start()
    if _PROCESS_RUNNING_RE.search(result, 0, head_end) is None:
        return result
    notice = _RUNNING_NON_TTY_NOTICE
    requested = parsed.get("yield_time_ms")
    if isinstance(requested, int | float) and requested > PTY_YIELD_TIME_MS_MAX:
        notice = (
            f"Note: yield_time_ms={int(requested)} was capped at {PTY_YIELD_TIME_MS_MAX} "
            f"({_EXEC_YIELD_CAP_S} s). " + notice.removeprefix("Note: ")
        )
    if header is None:
        return f"{result}\n{notice}"
    return f"{result[: header.end()]}{notice}\n{result[header.end() :]}"


def _log_shell_command(ctx: Any, parsed: dict[str, Any]) -> None:
    """Put every sandbox command in baz.log: the shell is where most testing happens."""
    inner = getattr(ctx, "context", None)
    agent = inner.get("agent_id") if isinstance(inner, dict) else None
    command = " ".join(str(parsed.get("cmd") or parsed.get("command") or "").split())
    if len(command) > 400:
        command = command[:400] + "..."
    logger.info("exec_command agent=%s: %s", agent or "-", command)


# Repeated identical commands per agent. One recon agent re-sent the same
# `sleep 240; ps ...` check 154 times while naabu ran: 54M tokens, a quarter of
# the scan, spent waiting. Repeats get a nudge; pure wait-and-check commands are
# refused after _POLL_REFUSE_AT tries.
_REPEAT_NOTE_AT = 4
_POLL_REFUSE_AT = 10
_POLL_RE = re.compile(r"^\s*sleep\s+\d+")
_repeat_counts: dict[str, dict[str, int]] = {}


def _count_repeat(ctx: Any, command: str) -> int:
    inner = getattr(ctx, "context", None)
    agent = str(inner.get("agent_id") or "-") if isinstance(inner, dict) else "-"
    counts = _repeat_counts.setdefault(agent, {})
    if len(counts) > 500:
        counts.clear()
    counts[command] = counts.get(command, 0) + 1
    return counts[command]


_POLL_ADVICE = (
    "Stop polling: a long job does not finish sooner for being checked. Run it in "
    "the background with a hard cap (`timeout 900 <cmd> > out.txt 2>&1 &`), keep "
    "its scope small (naabu -top-ports 100 or an explicit port list, a few hosts per "
    "run), and do other work meanwhile; read the output file once, later. If it is "
    "still running after ~15 minutes, kill it and narrow the scope."
)


# Linux PATH_MAX. A longer workdir is a runaway model turn spilling into the
# argument, which would otherwise overflow the sandbox's argument-size limit.
_WORKDIR_MAX_CHARS = 4096


def _tagged_input(ctx: Any, parsed: dict[str, Any], raw_input: str) -> str:
    """Tag the command's process tree with the agent id.

    Whatever the agent leaves running is stopped when it ends (Strix
    3e3e15b/52a8e65). Login-shell behaviour is kept by the tagging shell.
    """
    if not isinstance(parsed.get("cmd"), str):
        return raw_input
    context = getattr(ctx, "context", None)
    agent_id = context.get("agent_id") if isinstance(context, dict) else None
    login = parsed.get("login", True) is not False
    tagged = tag_command(parsed["cmd"], parsed.get("shell"), agent_id, login=login)
    if tagged == parsed["cmd"]:
        return raw_input
    return json.dumps({**parsed, "cmd": tagged, "login": False})


def _wrap_exec_command(tool: FunctionTool) -> FunctionTool:
    invoke_tool = tool.on_invoke_tool
    tool.description = f"{tool.description.rstrip()} {_EXEC_COMMAND_DESCRIPTION_NOTE}"

    async def invoke(ctx: Any, raw_input: str) -> Any:
        try:
            parsed = json.loads(raw_input)
        except (json.JSONDecodeError, TypeError):
            parsed = None
        forced_tty = False
        if isinstance(parsed, dict):
            if "shell" not in parsed:
                parsed["shell"] = "bash"
            if "tty" not in parsed:
                # Without a TTY the Docker exec stream can close before the
                # output arrives: a 40 ms `cat` came back as "process running,
                # output lost" on every call of a live scan, and the agents
                # wasted turns re-running it. With a TTY it is read reliably.
                parsed["tty"] = forced_tty = True
            _apply_shell_output_cap(parsed)
            workdir = parsed.get("workdir")
            if isinstance(workdir, str) and len(workdir) > _WORKDIR_MAX_CHARS:
                return (
                    "exec_command: the call was not executed because workdir is "
                    f"{len(workdir)} characters long, so the arguments were malformed. "
                    "Re-issue the call with workdir set to a directory path only."
                )
            raw_input = json.dumps(parsed)
            _log_shell_command(ctx, parsed)
            raw_input = _tagged_input(ctx, parsed, raw_input)
        command = " ".join(str(parsed.get("cmd") or "").split()) if isinstance(parsed, dict) else ""
        repeats = _count_repeat(ctx, command) if command else 0
        if repeats >= _POLL_REFUSE_AT and _POLL_RE.match(command):
            return (
                f"exec_command: not run. This exact wait-and-check command was sent "
                f"{repeats} times. {_POLL_ADVICE}"
            )
        try:
            result = await invoke_tool(ctx, raw_input)
        except ValidationError as exc:
            return _format_validation_error(tool.name, exc)
        except InvalidManifestPathError as exc:
            rel = exc.context.get("rel", "?")
            return (
                "exec_command: workdir must be a path inside /workspace "
                "(or omitted to use the turn's cwd). "
                f"Got: {rel!r}."
            )
        if forced_tty and isinstance(result, str):
            result = _strip_terminal_codes(result)
        if isinstance(parsed, dict):
            result = _annotate_running_non_tty(parsed, result)
        if repeats >= _REPEAT_NOTE_AT and isinstance(result, str):
            result += (
                f"\nNote: you have run this exact command {repeats} times. If you are "
                f"waiting on something, {_POLL_ADVICE[0].lower()}{_POLL_ADVICE[1:]} "
                "If you are re-testing, change something or move on."
            )
        return result

    tool.on_invoke_tool = invoke
    return tool


_ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]|\x1b\][^\x07]*\x07|\x1b[@-Z\\-_]")


def _strip_terminal_codes(text: str) -> str:
    """Drop the colour codes and carriage returns a TTY adds (tools colour TTY output)."""
    return _ANSI_RE.sub("", text).replace("\r\n", "\n").replace("\r", "")


def _wrap_write_stdin(tool: FunctionTool) -> FunctionTool:
    invoke_tool = tool.on_invoke_tool

    async def invoke(ctx: Any, raw_input: str) -> Any:
        try:
            parsed = json.loads(raw_input)
        except json.JSONDecodeError:
            parsed = None
        if isinstance(parsed, dict):
            if isinstance(parsed.get("chars"), str):
                parsed["chars"] = _decode_chars_escape(parsed["chars"])
            _apply_shell_output_cap(parsed)
            raw_input = json.dumps(parsed)
        try:
            return await invoke_tool(ctx, raw_input)
        except ValidationError as exc:
            return _format_validation_error(tool.name, exc)

    tool.on_invoke_tool = invoke
    return tool


def _configure_shell_tools(
    toolset: Any, *, chat_completions: bool, strict_schemas: bool = True
) -> None:
    for name, tool in vars(toolset).items():
        if not isinstance(tool, FunctionTool):
            continue
        wrapped = _with_strictness(_with_coerced_arguments(tool), strict_schemas)
        if tool.name == "exec_command":
            wrapped = _wrap_exec_command(wrapped)
        elif tool.name == "write_stdin":
            wrapped = _wrap_write_stdin(wrapped)
        # Errors come back as results on every API, Responses included (Strix 9ae36ac).
        del chat_completions
        setattr(toolset, name, _function_tool_with_error_result(wrapped))


def _make_shell_configurator(*, chat_completions: bool, strict_schemas: bool) -> Any:
    def configure(toolset: Any) -> None:
        _configure_shell_tools(
            toolset, chat_completions=chat_completions, strict_schemas=strict_schemas
        )

    return configure


# Tools that hand control away by parking the agent rather than ending the scan.
_PARKING_TOOLS: frozenset[str] = frozenset({"wait_for_user", "wait_for_agents"})


# Tools that end their agent's run, and the key each sets in its result to do so.
_LIFECYCLE_TOOLS: dict[str, str] = {
    "agent_finish": "agent_completed",
    "finish_scan": "scan_completed",
    # Registered by baz-pro.
    "finish_pr_review": "review_completed",
    "investigator_finish": "agent_completed",
    "validator_finish": "agent_completed",
    "reporter_finish": "agent_completed",
}


def _lifecycle_tool_completed(tool_name: str, output: Any) -> bool:
    completion_key = _LIFECYCLE_TOOLS.get(tool_name)
    if completion_key is None:
        return False
    if not isinstance(output, str):
        return False
    try:
        parsed = json.loads(output)
    except (TypeError, ValueError):
        return False
    return bool(isinstance(parsed, dict) and parsed.get("success") and parsed.get(completion_key))


def _wait_tool_parked(tool_name: str, output: Any) -> bool:
    if tool_name not in _PARKING_TOOLS or not isinstance(output, str):
        return False
    try:
        parsed = json.loads(output)
    except (TypeError, ValueError):
        return False
    return bool(
        isinstance(parsed, dict)
        and parsed.get("success")
        and parsed.get("wait_outcome") == "waiting"
    )


def _finish_tool_use_behavior(
    ctx: RunContextWrapper[Any],
    tool_results: list[FunctionToolResult],
) -> ToolsToFinalOutputResult:
    """Stop only after a lifecycle tool reports successful completion."""
    interactive = (
        bool(ctx.context.get("interactive", False)) if isinstance(ctx.context, dict) else False
    )
    for tool_result in tool_results:
        if _lifecycle_tool_completed(tool_result.tool.name, tool_result.output):
            return ToolsToFinalOutputResult(
                is_final_output=True,
                final_output=tool_result.output,
            )
        if interactive and _wait_tool_parked(tool_result.tool.name, tool_result.output):
            return ToolsToFinalOutputResult(
                is_final_output=True,
                final_output=tool_result.output,
            )
    return ToolsToFinalOutputResult(is_final_output=False, final_output=None)


_COVERAGE_TOOLS: tuple[Tool, ...] = (record_coverage, update_coverage, list_coverage)
_FINISH_SCAN_COVERAGE_STEP = re.compile(
    r"\n5\. \*\*Coverage reconciliation\.\*\*.*?(?=\n\n)", re.DOTALL
)


def _without_coverage_step(tool: FunctionTool) -> FunctionTool:
    description = _FINISH_SCAN_COVERAGE_STEP.sub("", tool.description)
    return dataclasses.replace(tool, description=description)


# The agent toolbox is for acting on the target and producing the deliverable.
# Bookkeeping tools (todos, threat model, surface inventory, coverage matrix)
# were removed: agents spent a fifth of their steps feeding them and
# began optimising for closing cells instead of finding bugs. Leads, facts and
# plans live in notes; coverage for the report is derived from proxy traffic.
_BASE_TOOLS: tuple[Tool, ...] = (
    think,
    load_skill,
    create_note,
    list_notes,
    get_note,
    update_note,
    delete_note,
    record_coverage,
    update_coverage,
    list_coverage,
    web_search,
    web_get_contents,
    dork_search,
    create_vulnerability_report,
    create_dependency_report,
    update_vulnerability_report,
    capture_evidence,
    delete_vulnerability_report,
    list_reports,
    get_report,
    list_requests,
    view_request,
    repeat_request,
    list_sitemap,
    view_sitemap_entry,
    cve_queue,
    search_disclosed_reports,
    get_disclosed_report,
    search_payload_reference,
    tech_detect,
    set_program_scope,
    test_accounts,
    login_session,
    read_mail,
    memory,
    scope_rules,
    list_mcps,
    search_mcp_tools,
    get_mcp_tool_schema,
    describe_mcp,
    call_mcp,
    *browser_tools(),
    view_agent_graph,
    send_message_to_agent,
    wait_for_agents,
    create_agent,
    stop_agent,
)


# Extra tools registered for scan agents. Mirrors
# ``baz.runtime.backends.register_backend``: register before the first
# ``build_baz_agent`` call and every agent (root + children) gets them.
_EXTRA_TOOLS: list[Tool] = []


def _ensure_unique_tool_names(tools: Sequence[Tool]) -> None:
    seen: set[str] = set()
    duplicates: set[str] = set()
    for tool in tools:
        if tool.name in seen:
            duplicates.add(tool.name)
        seen.add(tool.name)
    if duplicates:
        msg = f"Agent tools must have unique names: {sorted(duplicates)}"
        raise ValueError(msg)


def register_agent_tools(*tools: Tool) -> None:
    """Register tools for every scan agent built afterwards.

    Tools are added to both root and child agents, after the base set and
    before the lifecycle tool (``finish_scan`` / ``agent_finish``). Duplicate
    tool objects are ignored so repeated imports don't double-register.
    """
    new_tools: list[Tool] = []
    for tool in tools:
        if tool not in _EXTRA_TOOLS and tool not in new_tools:
            new_tools.append(tool)

    _ensure_unique_tool_names([*_BASE_TOOLS, *_EXTRA_TOOLS, *new_tools, finish_scan, agent_finish])

    for tool in new_tools:
        _EXTRA_TOOLS.append(tool)
        logger.info("Registered extra agent tool: %s", getattr(tool, "name", tool))


def registered_agent_tools() -> tuple[Tool, ...]:
    """Return the currently registered scan-agent tools."""
    return tuple(_EXTRA_TOOLS)


def _tool_size(tool: Tool) -> int:
    """Characters a tool adds to every model call: its description and schema."""
    schema = getattr(tool, "params_json_schema", None) or {}
    try:
        schema_text = json.dumps(schema, separators=(",", ":"))
    except (TypeError, ValueError):
        schema_text = str(schema)
    return len(getattr(tool, "description", "") or "") + len(schema_text)


def _log_prompt_size(name: str, instructions: str, tools: Sequence[Tool]) -> None:
    """Log what every call of this agent resends, read back by ``baz.report.run_stats``."""
    sizes = sorted(((getattr(t, "name", "?"), _tool_size(t)) for t in tools), key=lambda x: -x[1])
    largest = ",".join(f"{n}={s}" for n, s in sizes[:6])
    logger.info(
        "Prompt size for '%s': system=%d tools=%d count=%d largest=%s",
        name,
        len(instructions),
        sum(s for _, s in sizes),
        len(sizes),
        largest,
    )


def build_baz_agent(
    *,
    name: str = "agent",
    skills: list[str] | None = None,
    is_root: bool,
    scan_mode: str = "deep",
    is_whitebox: bool = False,
    is_diff_scoped: bool = False,
    interactive: bool = False,
    parallel_tool_calls: bool = False,
    chat_completions_tools: bool = False,
    strict_tool_schemas: bool = True,
    system_prompt_context: dict[str, Any] | None = None,
    extra_tools: Sequence[Tool] | None = None,
    instructions_override: str | None = None,
    supports_images: bool = True,
    finish_tool: Tool = finish_scan,
    report_tool: Tool = create_vulnerability_report,
    coverage_tools: bool = False,
    select_tools: Callable[..., Sequence[Tool]] | None = None,
) -> SandboxAgent[Any]:
    """Build a SandboxAgent for either root or child use.

    Args:
        chat_completions_tools: Wrap SDK custom tools as function tools
            when the selected backend cannot accept Responses custom tools.
        strict_tool_schemas: Send function tools as strict-schema tools. Off
            for routes that reject a toolset this size as strict.
        extra_tools: Additional tools for this scan agent only, on top of any
            registered via ``register_agent_tools``.
        instructions_override: Use this verbatim as the system prompt instead
            of rendering the built-in scan prompt.
        finish_tool: The tool that ends the run, given to the root agent.
        report_tool: The tool every agent files findings with, in place of
            ``create_vulnerability_report``.
        coverage_tools: Give the agent the coverage ledger tools and the
            prompt rules for them.
        select_tools: Called with ``is_root``, the agent's ``skills`` and its
            default ``tools``; returns the tools to build it with instead.
    """
    # Baz: trim tool groups this agent's role cannot use (see baz.agents.toolsets).
    # Decided first, so the prompt only carries skills for the tools it gets.
    dropped = toolsets.dropped_groups(
        is_root=is_root,
        skills=list(skills or []),
        is_whitebox=is_whitebox,
    )
    if not getattr(load_settings().runtime, "proxy", True):
        # No-proxy mode (BAZ_PROXY=off): no Caido, so no proxy history for anyone.
        dropped = {**dropped, "proxy history": toolsets.PROXY_TOOLS}
    if instructions_override is not None:
        instructions = instructions_override
    else:
        instructions = render_system_prompt(
            browser="browser" not in dropped,
            files_reports="report filing" not in dropped,
            skills=skills,
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_root=is_root,
            is_diff_scoped=is_diff_scoped,
            interactive=interactive,
            parallel_tool_calls=parallel_tool_calls,
            system_prompt_context=system_prompt_context,
            supports_images=supports_images,
            report_tool=report_tool.name,
            coverage_tools=coverage_tools,
        )

    agent_tools = [*_EXTRA_TOOLS, *(extra_tools or [])]
    if interactive:
        # Yielding to the user is only meaningful when one is attached.
        agent_tools.append(wait_for_user)
        # Any agent with a browser can hit a CAPTCHA or bot wall; the operator
        # passes it in a live view of that agent's tab.
        agent_tools.append(request_human_takeover)
    base_tools = [report_tool if t is create_vulnerability_report else t for t in _BASE_TOOLS]
    if not coverage_tools:
        base_tools = [t for t in base_tools if t not in _COVERAGE_TOOLS]
        if finish_tool is finish_scan:
            finish_tool = _without_coverage_step(finish_scan)
    if is_root:
        tools: list[Tool] = [*base_tools, *agent_tools, finish_tool]
    else:
        tools = [*base_tools, *agent_tools, agent_finish]
    # Report tools carry a short schema; their manual comes from reporting_guide.
    # The guide sits right after the report tools it serves; registered extras and
    # the lifecycle tool keep their places at the end.
    report_at = [
        i for i, t in enumerate(tools) if getattr(t, "name", "") in report_guide.SLIMMED_TOOLS
    ]
    if report_at:
        slimmed = [report_guide.slim(t) if isinstance(t, FunctionTool) else t for t in tools]
        last = report_at[-1] + 1
        tools = [*slimmed[:last], report_guide.reporting_guide, *slimmed[last:]]
    tools = toolsets.select(tools, dropped)
    if instructions_override is None:
        instructions += toolsets.prompt_note(dropped)
    if select_tools is not None:
        tools = list(select_tools(is_root=is_root, skills=list(skills or []), tools=tools))
    _ensure_unique_tool_names(tools)
    tools = [
        _with_bounded_result(_with_strictness(_with_coerced_arguments(tool), strict_tool_schemas))
        if isinstance(tool, FunctionTool)
        else tool
        for tool in tools
    ]

    logger.info(
        "Built %s agent '%s' (skills=%d, tools=%d, scan_mode=%s, whitebox=%s)",
        "root" if is_root else "child",
        name,
        len(skills or []),
        len(tools),
        scan_mode,
        is_whitebox,
    )
    _log_prompt_size(name, instructions, tools)

    return SandboxAgent(
        name=name,
        instructions=instructions,
        tools=tools,
        tool_use_behavior=_finish_tool_use_behavior,
        model=None,
        capabilities=[
            Filesystem(
                configure_tools=_make_filesystem_configurator(
                    chat_completions=chat_completions_tools,
                    strict_schemas=strict_tool_schemas,
                    supports_images=supports_images,
                ),
            ),
            Shell(
                configure_tools=_make_shell_configurator(
                    chat_completions=chat_completions_tools,
                    strict_schemas=strict_tool_schemas,
                ),
            ),
        ],
    )


def make_child_factory(
    *,
    scan_mode: str = "deep",
    is_whitebox: bool = False,
    is_diff_scoped: bool = False,
    interactive: bool = False,
    parallel_tool_calls: bool = False,
    chat_completions_tools: bool = False,
    strict_tool_schemas: bool = True,
    system_prompt_context: dict[str, Any] | None = None,
    supports_images: bool = True,
    report_tool: Tool = create_vulnerability_report,
    coverage_tools: bool = False,
    select_tools: Callable[..., Sequence[Tool]] | None = None,
) -> Any:
    """Return the runner-owned builder used by ``spawn_child_agent``.

    Run-level arguments (``scan_mode``, ``is_whitebox``, etc.) are
    captured in a closure so each child inherits scan-level configuration
    without the graph tool knowing about runner internals.
    """

    def _factory(*, name: str, skills: list[str]) -> SandboxAgent[Any]:
        return build_baz_agent(
            name=name,
            skills=skills,
            is_root=False,
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_diff_scoped=is_diff_scoped,
            interactive=interactive,
            parallel_tool_calls=parallel_tool_calls,
            chat_completions_tools=chat_completions_tools,
            strict_tool_schemas=strict_tool_schemas,
            system_prompt_context=system_prompt_context,
            supports_images=supports_images,
            report_tool=report_tool,
            coverage_tools=coverage_tools,
            select_tools=select_tools,
        )

    return _factory
