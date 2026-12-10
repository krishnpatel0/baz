"""Top-level Baz scan runner."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import logging
import uuid
from collections.abc import Awaitable, Callable, Mapping, Sequence
from pathlib import Path
from typing import TYPE_CHECKING, Any

from agents import RunConfig
from agents.sandbox import SandboxRunConfig
from openai import RateLimitError

from baz.agents.factory import build_baz_agent, make_child_factory
from baz.agents.prompt import render_scope_prompt, render_system_prompt
from baz.browser.runtime import BrowserRuntime
from baz.browser.runtime import register_runtime as register_browser_runtime
from baz.browser.runtime import unregister_runtime as unregister_browser_runtime
from baz.config import codex, load_settings
from baz.config.models import (
    BazProvider,
    configure_sdk_api_route,
    configure_sdk_model_defaults,
    model_supports_images,
    supports_strict_tool_schemas,
    uses_chat_completions_tool_schema,
)
from baz.config.settings import DEFAULT_MAX_TURNS
from baz.core.agents import AgentCoordinator, BudgetPolicy
from baz.core.execution import (
    respawn_subagents,
    run_agent_loop,
)
from baz.core.execution import (
    spawn_child_agent as start_child_agent,
)
from baz.core.hooks import (
    SUBAGENT_TURN_LIMITS_KEY,
    BudgetExceededError,
    ReportUsageHooks,
    recomputed_budget_flags,
)
from baz.core.inputs import (
    build_root_task,
    build_scan_targets,
    build_scope_context,
    make_model_settings,
)
from baz.core.paths import run_dir_for, runtime_state_dir
from baz.core.sessions import open_agent_session
from baz.evidence.run_verify import run_verification_pass, write_submission_export
from baz.report.state import get_global_report_state
from baz.runtime import session_manager
from baz.telemetry import set_scan_phase
from baz.telemetry.logging import set_scan_id, setup_scan_logging
from baz.tools.finish.tool import finish_scan
from baz.tools.output_store import (
    WORKSPACE_SPILL_DIR,
    configure_spill_writer,
)
from baz.tools.reporting.tool import create_vulnerability_report


if TYPE_CHECKING:
    from agents.memory import SQLiteSession
    from agents.result import RunResultBase
    from agents.tool import Tool

    from baz.runtime.status import StatusSink
    from baz.tools.mcp import (
        McpConnectionRequest,
        McpRegistry,
    )


logger = logging.getLogger(__name__)

_MCP_PROMPT_WARMUP_TIMEOUT_SECONDS = 30.0

StreamEventSink = Callable[[str, Any], None]

# Receives the run's MCP connection roster as a list of non-secret status dicts
# ({"name", "provider", "tool_count", "dead", "state"}), once when the connections
# are registered and again on lifecycle transitions. An interface
# can persist it, render it, or forward it on as connection status. Kept as a
# snapshot of the whole roster (not a per-
# connection delta) so every call carries a consistent, current picture.
McpStatusSink = Callable[[list[dict[str, Any]]], None]


def _mcp_roster_payload(registry: McpRegistry) -> list[dict[str, Any]]:
    """The run's MCP roster as non-secret lifecycle status dicts."""
    return [
        {
            "name": status.name,
            "provider": status.provider,
            "tool_count": status.tool_count,
            "dead": status.dead,
            "state": status.state,
        }
        for status in registry.statuses()
    ]


def _mcp_prompt_roster(registry: McpRegistry) -> list[dict[str, Any]]:
    """The MCP roster rendered in agent prompts, with only verified counts."""
    return [
        {
            "name": summary.name,
            "purpose": summary.purpose,
            "tool_count": summary.tool_count if summary.state == "catalog_ready" else None,
            "state": summary.state,
        }
        for summary in registry.summaries()
    ]


def _record_mcp_connections(connection_names: list[str]) -> None:
    """Record which MCP servers this run configured, for the interfaces.

    A server's tools are offered to the model under a name built from the
    connection name and the tool's own name, which cannot be split back apart, so
    the TUI and the run viewer need the names to match a tool call against before
    they can show which server it went out to. Kept on the run record because the
    viewer reads a finished run from disk.
    """
    report_state = get_global_report_state()
    if report_state is None:
        return
    report_state.record_mcp_connections(connection_names)


FINALIZE_TIMEOUT_SECONDS = 600.0
# Upper bound for each shutdown step ahead of container removal (stopping
# agents, the finalize watcher, closing the browser and MCP connections).
_SHUTDOWN_STEP_TIMEOUT_S = 30.0
"""Upper bound on end-of-scan verification, backfill and submission export."""


async def _finalize_findings(
    *,
    scan_id: str,
    image: str,
    status_sink: StatusSink | None,
    sandbox_session: Any,
    verify: bool,
) -> None:
    """Re-prove, backfill and export findings once a scan has finished.

    Bounded by :data:`FINALIZE_TIMEOUT_SECONDS` so a hung verifier container or
    model call cannot hold the scan open indefinitely.
    """

    async def finalize() -> None:
        # Re-prove every replay-safe finding before the report is finalized.
        if verify:
            with contextlib.suppress(Exception):
                await run_verification_pass(
                    scan_id=scan_id,
                    image=image,
                    report_state=get_global_report_state(),
                    status_sink=status_sink,
                )
        # Findings filed by an older build carry no bundle; backfill from what
        # the sandbox still holds, then re-render.
        with contextlib.suppress(Exception):
            state = get_global_report_state()
            if state is not None:
                from baz.evidence.backfill import backfill_run_evidence
                from baz.report.writer import write_vulnerabilities

                reports = state.get_existing_vulnerabilities()
                enriched = await backfill_run_evidence(
                    run_dir=state.get_run_dir(),
                    reports=reports,
                    sandbox_session=sandbox_session,
                )
                if enriched:
                    logger.info("Backfilled evidence for %d finding(s)", enriched)
                    write_vulnerabilities(state.get_run_dir(), reports, set())
        # Platform-shaped submission export, written after verification so it
        # carries the verified findings.
        with contextlib.suppress(Exception):
            state = get_global_report_state()
            if state is not None:
                write_submission_export(state.get_existing_vulnerabilities(), state.get_run_dir())

    try:
        await asyncio.wait_for(finalize(), FINALIZE_TIMEOUT_SECONDS)
    except TimeoutError:
        logger.warning("Scan %s: end-of-scan finalization timed out", scan_id)


async def _finalize_when_root_completes(
    *,
    coordinator: AgentCoordinator,
    root_id: str,
    scan_id: str,
    image: str,
    status_sink: StatusSink | None,
    sandbox_session: Any,
    verify: bool,
    poll_seconds: float = 2.0,
) -> None:
    """Finalize each time the interactive root moves into ``completed``.

    The user can message a finished root and it can finish again with more
    findings, so every new completion re-runs the (idempotent) finalization.
    """
    was_completed = False
    while True:
        await asyncio.sleep(poll_seconds)
        completed = coordinator.statuses.get(root_id) == "completed"
        if completed and not was_completed:
            logger.info("Scan %s: root finished; finalizing findings", scan_id)
            await _finalize_findings(
                scan_id=scan_id,
                image=image,
                status_sink=status_sink,
                sandbox_session=sandbox_session,
                verify=verify,
            )
        was_completed = completed


async def _teardown(
    *,
    scan_id: str,
    sessions_to_close: list[SQLiteSession],
    browser_runtime: BrowserRuntime | None,
    mcp_registry: McpRegistry | None,
    coordinator: AgentCoordinator,
    cleanup_on_exit: bool,
) -> None:
    for s in sessions_to_close:
        with contextlib.suppress(Exception):
            s.close()
    if browser_runtime is not None:
        with contextlib.suppress(Exception):
            await asyncio.wait_for(browser_runtime.close(), _SHUTDOWN_STEP_TIMEOUT_S)
        unregister_browser_runtime(scan_id)
    from baz.browser import takeover

    takeover.cancel_scan(scan_id)
    if mcp_registry is not None:
        with contextlib.suppress(Exception):
            await asyncio.wait_for(mcp_registry.close(), _SHUTDOWN_STEP_TIMEOUT_S)
    with contextlib.suppress(Exception):
        await asyncio.wait_for(coordinator._maybe_snapshot(), _SHUTDOWN_STEP_TIMEOUT_S)
    with contextlib.suppress(Exception):
        from baz.interface.viewer.live_view import unregister

        unregister(scan_id)
    with contextlib.suppress(Exception):
        from baz.tools.recon.sandbox import unregister as unregister_sandbox

        unregister_sandbox()
    if cleanup_on_exit:
        logger.info("Tearing down sandbox session for scan %s", scan_id)
        await session_manager.cleanup(scan_id)
        # A verification container cancelled while starting is never cached,
        # so remove it by label.
        with contextlib.suppress(Exception):
            await session_manager.cleanup(f"{scan_id}-verify")
            await asyncio.to_thread(session_manager.reap_stale_containers, f"{scan_id}-verify")


async def _run_to_completion(coro: Any) -> None:
    """Run ``coro`` to the end even if this task is cancelled meanwhile.

    Teardown is the step that removes the sandbox container. When it ran
    unshielded, a second cancellation (the user pressing Ctrl-C again while
    the terminal looked stuck) stopped it between ``kill`` and ``remove``:
    the scan's container stayed behind as ``Exited (137)`` on every quit.
    The cancellation is re-raised once teardown has finished.
    """
    task = asyncio.ensure_future(coro)
    cancelled = False
    while not task.done():
        try:
            await asyncio.shield(task)
        except asyncio.CancelledError:
            cancelled = True
    with contextlib.suppress(BaseException):
        task.result()
    if cancelled:
        raise asyncio.CancelledError


_WEB_ASSET_KINDS = frozenset({"web", "wildcard", "ip"})
# Asset kinds Baz does not test, so no coverage is owed for them: iOS apps need
# an Apple ID and a jailbroken device to read (their backends are web targets).
_UNTESTED_ASSET_KINDS = frozenset({"ios"})


def _program_assets(program: dict[str, Any]) -> list[dict[str, str]]:
    """In-scope non-web assets Baz tests, from the program's saved scope table.

    Bounty-eligible ones, or every in-scope one when the program pays nothing (a VDP).
    """
    directory = program.get("dir")
    if not directory:
        return []
    try:
        data = json.loads((Path(directory) / "scope.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        logger.warning("program scope.json unreadable in %s; asset coverage skipped", directory)
        return []
    vdp = not data.get("offers_bounty")
    return [
        {"kind": str(a.get("kind") or "other"), "identifier": str(a.get("identifier") or "")}
        for a in data.get("assets") or []
        if isinstance(a, dict)
        and a.get("in_scope")
        and (a.get("bounty") or vdp)
        and a.get("kind") not in _WEB_ASSET_KINDS
        and a.get("kind") not in _UNTESTED_ASSET_KINDS
        and str(a.get("identifier") or "").strip()
    ]


def _note_exit_reason(reason: str) -> None:
    """Record why the scan stopped so the end-of-scan beacon reports it."""
    report_state = get_global_report_state()
    if report_state is not None and report_state.scan_ended_exit_reason is None:
        report_state.scan_ended_exit_reason = reason


def _persist_mcp_status(roster: list[dict[str, Any]]) -> None:
    """Write the run's non-secret MCP connection status roster to run.json.

    The viewer rebuilds its display by re-reading the run's files from disk, so
    it cannot see the in-memory ``mcp_status_sink`` the TUI consumes. Persisting
    the same non-secret roster (name / provider / tool_count / dead) gives the
    viewer a source it can poll. Runs regardless of whether an interface sink is
    attached, so the standalone / non-TUI CLI path records health too.
    """
    report_state = get_global_report_state()
    if report_state is None:
        return
    report_state.record_mcp_connection_status(roster)


def _merge_root_prompt_context(
    scope_context: dict[str, Any],
    extra_system_prompt_context: dict[str, Any] | None,
) -> dict[str, Any]:
    if not extra_system_prompt_context:
        return scope_context
    reserved_keys = scope_context.keys() & extra_system_prompt_context.keys()
    if reserved_keys:
        raise ValueError(
            "extra_system_prompt_context cannot override built-in scope keys: "
            f"{sorted(reserved_keys)}",
        )
    return {**scope_context, **extra_system_prompt_context}


def _compose_root_instructions_override(
    root_instructions_override: str | None,
    *,
    skills: list[str],
    scan_mode: str,
    is_whitebox: bool,
    is_diff_scoped: bool,
    interactive: bool,
    parallel_tool_calls: bool,
    system_prompt_context: dict[str, Any],
    supports_images: bool,
    report_tool: str,
    coverage_tools: bool,
    replace_scan_prompt: bool = False,
) -> str | None:
    if root_instructions_override is None:
        return None
    if replace_scan_prompt:
        return f"{root_instructions_override}\n\n{render_scope_prompt(system_prompt_context)}"

    base_instructions = render_system_prompt(
        skills=skills,
        scan_mode=scan_mode,
        is_whitebox=is_whitebox,
        is_root=True,
        is_diff_scoped=is_diff_scoped,
        interactive=interactive,
        parallel_tool_calls=parallel_tool_calls,
        system_prompt_context=system_prompt_context,
        include_scope=False,
        supports_images=supports_images,
        report_tool=report_tool,
        coverage_tools=coverage_tools,
    )
    return (
        f"{base_instructions}\n\n"
        "<root_scan_instructions_override>\n"
        "The following root scan instructions describe the task configuration.\n\n"
        f"{root_instructions_override}\n"
        "</root_scan_instructions_override>\n\n"
        f"{render_scope_prompt(system_prompt_context)}"
    )


async def run_baz_scan(
    *,
    scan_config: dict[str, Any],
    scan_id: str | None = None,
    image: str,
    local_sources: list[dict[str, Any]] | None = None,
    extra_files: list[dict[str, Any]] | Awaitable[list[dict[str, Any]] | None] | None = None,
    coordinator: AgentCoordinator | None = None,
    interactive: bool = False,
    max_turns: int = DEFAULT_MAX_TURNS,
    max_budget_usd: float | None = None,
    budget_policy: BudgetPolicy = "stop",
    model: str | None = None,
    cleanup_on_exit: bool = True,
    verify_findings_on_exit: bool = True,
    event_sink: StreamEventSink | None = None,
    root_instructions_override: str | None = None,
    replace_root_scan_prompt: bool = False,
    extra_system_prompt_context: dict[str, Any] | None = None,
    status_sink: StatusSink | None = None,
    mcp_connection_requests: list[McpConnectionRequest] | None = None,
    mcp_status_sink: McpStatusSink | None = None,
    root_finish_tool: Tool = finish_scan,
    report_tool: Tool = create_vulnerability_report,
    coverage_tools: bool = False,
    subagent_turn_limits: Mapping[str, int] | None = None,
    select_tools: Callable[..., Sequence[Tool]] | None = None,
) -> RunResultBase | None:
    """Run or resume one Baz scan against a sandbox.

    ``root_instructions_override`` adds root scan instructions to the rendered
    root prompt without replacing the system-verified scope block.
    ``replace_root_scan_prompt=True`` makes it the root's whole prompt, followed
    by the scope, instead of adding it to the rendered scan prompt.
    ``extra_files`` entries (``{"workspace_path", "content"}``) are placed into
    the sandbox workspace at session bring-up; see
    :func:`baz.runtime.session_manager.create_or_reuse`.
    ``extra_system_prompt_context`` is merged into the root agent's scan
    context before prompt rendering. Child agents keep the standard scan prompt
    and context.
    ``budget_policy`` decides what happens when the LLM spend reaches
    ``max_budget_usd``: ``"stop"`` warns the agents as the limit approaches and
    ends the scan at it; ``"pause"`` tells the agents nothing and parks every
    agent before its next LLM call until the caller resumes the scan through
    ``coordinator.resume_budget()`` (optionally with a higher limit) or cancels
    it. ``coordinator.pause_budget()`` parks a running scan the same way.
    ``mcp_connection_requests`` supplies the run's MCP connections from any
    source: when given, the engine connects those requests; when ``None`` (the
    command-line default) it reads ``~/.baz/mcp-servers.json`` itself. Either
    way the engine does the connecting, so the caller passes inert configs plus
    metadata and never live sessions.
    ``root_finish_tool`` is the tool the root agent ends the run with.
    ``report_tool`` is the tool every agent files findings with, in place of
    ``create_vulnerability_report``.
    ``coverage_tools=False`` drops the coverage ledger tools and their prompt
    rules from every agent.
    ``subagent_turn_limits`` maps a skill name to a soft turn limit for sub-agents
    spawned with that skill (the largest applies). Agents are warned 10 turns
    before it and reminded past it, but never stopped.
    ``select_tools`` picks each agent's tools; see ``build_baz_agent``.
    """

    def report(phase: str) -> None:
        if status_sink is not None:
            status_sink(phase)

    if scan_id is None:
        scan_id = f"scan-{uuid.uuid4().hex[:8]}"

    run_dir = run_dir_for(scan_id)
    run_dir.mkdir(parents=True, exist_ok=True)
    state_dir = runtime_state_dir(run_dir)
    state_dir.mkdir(parents=True, exist_ok=True)
    teardown_logging = setup_scan_logging(run_dir)
    set_scan_id(scan_id)

    agents_path = state_dir / "agents.json"
    agents_db = state_dir / "agents.db"
    is_resume = agents_path.exists()

    logger.info(
        "%s Baz scan %s (image=%s, max_turns=%d, interactive=%s, run_dir=%s)",
        "Resuming" if is_resume else "Starting",
        scan_id,
        image,
        max_turns,
        interactive,
        run_dir,
    )

    settings = load_settings()
    configure_sdk_model_defaults(settings)
    resolved_model = (model or settings.llm.model or "").strip()
    if not resolved_model:
        raise RuntimeError(
            "No LLM model configured. Set BAZ_LLM env or pass model= to run_baz_scan().",
        )
    if resolved_model != (settings.llm.model or "").strip() and not codex.subscription_model(
        resolved_model
    ):
        configure_sdk_api_route(resolved_model, settings)
    logger.info("LLM model resolved: %s", resolved_model)
    chat_completions_tools = uses_chat_completions_tool_schema(resolved_model, settings)
    strict_tool_schemas = supports_strict_tool_schemas(resolved_model)
    if not strict_tool_schemas:
        logger.info("Sending non-strict tool schemas: %s caps strict tools", resolved_model)
    supports_images = model_supports_images(resolved_model)
    if not supports_images:
        logger.info("Leaving out image tools: %s does not accept images", resolved_model)

    if budget_policy not in ("stop", "pause"):
        raise ValueError(f"unknown budget_policy: {budget_policy!r}")
    if coordinator is None:
        coordinator = AgentCoordinator()
    coordinator.set_snapshot_path(agents_path)
    coordinator.set_budget_policy(budget_policy)
    coordinator.root_finish_tool = root_finish_tool.name

    from baz.tools.coverage.tools import hydrate_coverage_from_disk
    from baz.tools.notes.tools import hydrate_notes_from_disk
    from baz.tools.threat_model.tools import hydrate_threat_models_from_disk
    from baz.tools.todo.tools import hydrate_todos_from_disk

    hydrate_todos_from_disk(state_dir)
    hydrate_notes_from_disk(state_dir)
    hydrate_coverage_from_disk(state_dir)
    hydrate_threat_models_from_disk(state_dir)
    from baz.recon import inventory as surface_inventory

    surface_inventory.hydrate(state_dir)
    program = scan_config.get("program") or {}
    includes = list(program.get("includes") or [])
    excludes = list(program.get("excludes") or [])
    if program.get("platform") == "selfhosted" and not includes:
        # --selfhosted: the agents extract the scope during the scan and save it
        # (set_program_scope); a resumed run starts from what they saved.
        includes, excludes = surface_inventory.read_saved_scope(program.get("dir") or "")
    surface_inventory.set_scope_rules(includes, excludes)
    surface_inventory.set_program_assets(_program_assets(program))

    root_id: str | None = None
    if is_resume:
        try:
            snap = json.loads(agents_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise RuntimeError(
                f"Cannot resume scan {scan_id}: agents.json is unreadable: {exc}",
            ) from exc
        if not agents_db.exists():
            raise RuntimeError(
                f"Cannot resume scan {scan_id}: missing SDK session database at {agents_db}",
            )
        await coordinator.restore(snap)
        report_state = get_global_report_state()
        if report_state is not None:
            budget_stopped, reserve_stopped = recomputed_budget_flags(
                report_state.get_total_llm_cost(),
                max_budget_usd,
                interactive=interactive,
                budget_policy=budget_policy,
            )
            # Under the pause policy the hooks re-park at the first call if the
            # spend is still at the limit, so a restored pause flag would only
            # hold agents back after the limit was raised.
            await coordinator.reset_budget_stops(
                budget_stopped=budget_stopped,
                reserve_stopped=reserve_stopped,
                budget_paused=(
                    interactive and budget_policy != "pause" and coordinator.budget_paused
                ),
            )
        for aid, parent in coordinator.parent_of.items():
            if parent is None:
                root_id = aid
                break
        if root_id is None:
            raise RuntimeError(
                f"Cannot resume scan {scan_id}: agents.json has no root agent (parent=None)",
            )
        logger.info(
            "Resume: restored coordinator with %d agent(s); root=%s",
            len(coordinator.statuses),
            root_id,
        )
    else:
        root_id = uuid.uuid4().hex[:8]

    logger.info("Bringing up sandbox session for scan %s", scan_id)
    set_scan_phase("sandbox_init")
    bundle = await session_manager.create_or_reuse(
        scan_id,
        image=image,
        local_sources=local_sources or [],
        extra_files=extra_files,
        status_sink=status_sink,
    )
    report("Waiting for the first model response")
    logger.info("Sandbox ready for scan %s", scan_id)
    set_scan_phase("agent_setup")

    sandbox_session = bundle["session"]

    # Recon data lives in the shared volume: link this run's folder (and the
    # target's earlier recon) into /workspace before any agent starts.
    from baz.memory.store import target_key as _target_key
    from baz.runtime import data_volume

    data_key = _target_key(
        {
            "program": scan_config.get("program") or {},
            "scan_targets": build_scan_targets(scan_config),
        }
    )
    data_state = await data_volume.link_run(sandbox_session, scan_id, data_key)

    # Expose the sandbox browser to the viewer. The TUI launches the viewer but
    # has no session handle, so the registration seam lives here, where the
    # session exists. Absent a browser the grabber simply returns no frames.
    with contextlib.suppress(Exception):
        from baz.interface.viewer.live_view import FrameGrabber, register

        register(scan_id, FrameGrabber(scan_id))

    # Host-side tools that enrich from the sandbox (vulnx CVE lookup, for one)
    # reach it through this registry; there is no session in their scope.
    with contextlib.suppress(Exception):
        from baz.tools.recon.sandbox import register as register_sandbox

        register_sandbox(sandbox_session)

    async def _spill_to_workspace(output_id: str, text: str) -> str | None:
        """Write an oversized tool result into the sandbox; return its path or None."""
        path = f"{WORKSPACE_SPILL_DIR}/{output_id}.txt"
        try:
            await sandbox_session.write(Path(path), io.BytesIO(text.encode("utf-8")))
        except Exception:
            logger.exception("failed to spill tool output to sandbox workspace")
            return None
        return path

    configure_spill_writer(_spill_to_workspace)

    sessions_to_close: list[SQLiteSession] = []
    interrupted = False
    finalize_watch: asyncio.Task[None] | None = None
    mcp_registry: McpRegistry | None = None
    browser_runtime: BrowserRuntime | None = None

    try:
        targets = scan_config.get("targets") or []
        scan_mode = str(scan_config.get("scan_mode") or "deep")
        is_whitebox = any(t.get("type") == "local_code" for t in targets)
        diff_scope = scan_config.get("diff_scope")
        is_diff_scoped = bool(isinstance(diff_scope, dict) and diff_scope.get("active"))
        skills = list(scan_config.get("skills") or [])
        root_task = build_root_task(scan_config)
        from baz.tools.accounts.tools import identities_note

        if note := identities_note(scan_config.get("program") or {}):
            root_task = f"{root_task}\n\n{note}"
        with contextlib.suppress(Exception):
            from baz.memory.store import note_for_task

            if memory_note := note_for_task(data_key):
                root_task = f"{root_task}\n\n{memory_note}"
        if recon_note := data_volume.task_note(data_state):
            root_task = f"{root_task}\n\n{recon_note}"
        model_settings = make_model_settings(
            settings.llm.reasoning_effort,
            model_name=resolved_model,
            force_required_tool_choice=settings.llm.force_required_tool_choice,
            parallel_tool_calls=settings.llm.parallel_tool_calls,
            request_timeout=settings.llm.timeout,
            prompt_cache=settings.llm.prompt_cache,
            extra_headers=settings.llm.extra_headers,
            extra_body=settings.llm.extra_body,
        )
        run_config = RunConfig(
            model=resolved_model,
            model_provider=BazProvider(),
            model_settings=model_settings,
            sandbox=SandboxRunConfig(client=bundle["client"], session=bundle["session"]),
            trace_include_sensitive_data=False,
            # A hallucinated tool name is a recoverable model mistake, not a scan-ending
            # error: hand it back as a tool result so the agent can correct itself.
            tool_not_found_behavior="return_error_to_model",
        )
        hooks = ReportUsageHooks(
            model=resolved_model,
            max_budget_usd=max_budget_usd,
            max_turns=max_turns,
            interactive=interactive,
            budget_policy=budget_policy,
            record_tool_timings=settings.telemetry.run_record_timings,
        )
        coordinator.set_budget_limit_setter(hooks.set_max_budget_usd)
        if interactive and budget_policy != "pause":
            coordinator.set_budget_extender(hooks.extend_budget)

        scope_context = build_scope_context(scan_config)

        # Attach the run's MCP connections and hold their live sessions in a
        # per-run registry. The connections are source-agnostic: a caller
        # (the SaaS/pro product) can supply them as mcp_connection_requests, and
        # when it does not the command-line path reads them from
        # ~/.baz/mcp-servers.json here. Either way one shared engine routine
        # does the connecting and populating. Nothing is registered as an agent
        # tool: every agent reaches these connections on demand through the
        # list_mcps / describe_mcp / call_mcp tools, guided by brief static prompt
        # guidance when any connection exists. Fail-open: a missing config, or a
        # server that will not connect, must never break a run.
        from baz.tools.mcp import (
            McpConnectionRequest,
            McpRegistry,
            load_user_mcp_configs,
        )

        mcp_registry = McpRegistry()
        # The shared browser starts in the background: a slow or broken
        # browser must never hold up the scan. Its tools wait on first use.
        browser_runtime = BrowserRuntime(bundle["session"], mcp_registry)
        browser_runtime.start()
        register_browser_runtime(scan_id, browser_runtime)
        try:
            if mcp_connection_requests is None:
                # Command-line default: read the user's file and wrap each config
                # in a bare request (no provider or transform), so this path is
                # exactly the old behavior.
                mcp_requests = [
                    McpConnectionRequest(config=config) for config in load_user_mcp_configs()
                ]
            else:
                mcp_requests = mcp_connection_requests
            if mcp_requests:
                for request in mcp_requests:
                    mcp_registry.register(request)
                _record_mcp_connections(mcp_registry.names())
                report(
                    f"MCP: configured {len(mcp_registry)} connection(s); "
                    "connecting and listing tools"
                )
                scope_context["mcp_available"] = True
                scope_context["mcp_connections"] = _mcp_prompt_roster(mcp_registry)

                def _emit_mcp_status() -> None:
                    scope_context["mcp_connections"] = _mcp_prompt_roster(mcp_registry)
                    roster = _mcp_roster_payload(mcp_registry)
                    _persist_mcp_status(roster)
                    if mcp_status_sink is not None:
                        try:
                            mcp_status_sink(roster)
                        except Exception:
                            logger.exception("MCP status sink failed")

                mcp_registry.set_status_sink(_emit_mcp_status)
                _emit_mcp_status()
                warmup_task = mcp_registry.start_warmup(max_concurrency=6)
                await asyncio.wait(
                    {warmup_task},
                    timeout=_MCP_PROMPT_WARMUP_TIMEOUT_SECONDS,
                )
        except Exception:
            logger.exception("Failed to configure user MCP servers; continuing without them")

        root_context = _merge_root_prompt_context(scope_context, extra_system_prompt_context)
        root_instructions = _compose_root_instructions_override(
            root_instructions_override,
            skills=skills,
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_diff_scoped=is_diff_scoped,
            interactive=interactive,
            parallel_tool_calls=settings.llm.parallel_tool_calls,
            system_prompt_context=root_context,
            supports_images=supports_images,
            report_tool=report_tool.name,
            coverage_tools=coverage_tools,
            replace_scan_prompt=replace_root_scan_prompt,
        )

        root_agent = build_baz_agent(
            name="Root Agent",
            skills=skills,
            is_root=True,
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_diff_scoped=is_diff_scoped,
            interactive=interactive,
            parallel_tool_calls=settings.llm.parallel_tool_calls,
            chat_completions_tools=chat_completions_tools,
            strict_tool_schemas=strict_tool_schemas,
            system_prompt_context=root_context,
            instructions_override=root_instructions,
            supports_images=supports_images,
            finish_tool=root_finish_tool,
            report_tool=report_tool,
            coverage_tools=coverage_tools,
            select_tools=select_tools,
        )

        if not is_resume:
            await coordinator.register(
                root_id,
                "Root Agent",
                parent_id=None,
                task=root_task,
                skills=skills,
            )

        child_agent_builder = make_child_factory(
            scan_mode=scan_mode,
            is_whitebox=is_whitebox,
            is_diff_scoped=is_diff_scoped,
            interactive=interactive,
            parallel_tool_calls=settings.llm.parallel_tool_calls,
            chat_completions_tools=chat_completions_tools,
            strict_tool_schemas=strict_tool_schemas,
            system_prompt_context=scope_context,
            supports_images=supports_images,
            report_tool=report_tool,
            coverage_tools=coverage_tools,
            select_tools=select_tools,
        )

        async def spawn_child_agent(**kwargs: Any) -> dict[str, Any]:
            return await start_child_agent(
                coordinator=coordinator,
                factory=child_agent_builder,
                agents_db_path=agents_db,
                sessions_to_close=sessions_to_close,
                run_config=run_config,
                max_turns=max_turns,
                interactive=interactive,
                event_sink=event_sink,
                hooks=hooks,
                **kwargs,
            )

        context: dict[str, Any] = {
            "scan_id": scan_id,
            "coordinator": coordinator,
            "sandbox_session": bundle["session"],
            "caido_client": bundle["caido_client"],
            "mcp_registry": mcp_registry,
            "browser_runtime": browser_runtime,
            "agent_id": root_id,
            "parent_id": None,
            "interactive": interactive,
            "spawn_child_agent": spawn_child_agent,
            "scan_targets": build_scan_targets(scan_config),
            # --program: platform, handle, email alias and the directory that
            # keeps the program's test accounts (read by the account tools).
            "program": scan_config.get("program") or None,
            "scan_mode": scan_mode,
            "max_turns": max_turns,
            "is_whitebox": is_whitebox,
            "is_diff_scoped": is_diff_scoped,
            "max_context_images": settings.runtime.max_context_images,
            "supports_images": supports_images,
            "coverage_tools": coverage_tools,
            SUBAGENT_TURN_LIMITS_KEY: dict(subagent_turn_limits or {}),
        }

        root_session = open_agent_session(root_id, agents_db)
        sessions_to_close.append(root_session)
        await coordinator.attach_runtime(root_id, session=root_session)

        if is_resume:
            await respawn_subagents(
                coordinator=coordinator,
                factory=child_agent_builder,
                agents_db_path=agents_db,
                sessions_to_close=sessions_to_close,
                run_config=run_config,
                max_turns=max_turns,
                interactive=interactive,
                parent_ctx=context,
                root_id=root_id,
                event_sink=event_sink,
                hooks=hooks,
            )

        initial_input: Any = [] if is_resume else root_task

        # Resume + new ``--instruction``: SDK replay drives root from
        # agents.db with ``initial_input=[]``, so a brand-new instruction
        # passed on the resume CLI would otherwise be silently ignored.
        # Inject it as a fresh user message in root's SDK session; the
        # next run cycle will replay it with the rest of the session.
        resume_instruction = str(scan_config.get("resume_instruction") or "").strip()
        if is_resume and resume_instruction:
            await coordinator.send(
                root_id,
                {
                    "from": "user",
                    "type": "instruction",
                    "priority": "high",
                    "content": resume_instruction,
                },
            )
            logger.info(
                "Resume: injected new instruction into root SDK session (len=%d)",
                len(resume_instruction),
            )

        async with coordinator._lock:
            root_status = coordinator.statuses.get(root_id)

        set_scan_phase("agent_loop")
        if interactive:
            # In the TUI the root parks after finish_scan and the process only
            # ends when the user quits. Finalize (verify, export) as soon as the
            # root finishes, while the TUI is still on screen, never on quit.
            finalize_watch = asyncio.create_task(
                _finalize_when_root_completes(
                    coordinator=coordinator,
                    root_id=root_id,
                    scan_id=scan_id,
                    image=image,
                    status_sink=status_sink,
                    sandbox_session=sandbox_session,
                    verify=verify_findings_on_exit,
                )
            )
        result = await run_agent_loop(
            agent=root_agent,
            initial_input=initial_input,
            run_config=run_config,
            context=context,
            max_turns=max_turns,
            coordinator=coordinator,
            agent_id=root_id,
            interactive=interactive,
            session=root_session,
            start_parked=bool(interactive and is_resume and root_status != "running"),
            event_sink=event_sink,
            hooks=hooks,
        )
        if not interactive and result is not None:
            final = getattr(result, "final_output", None)
            # Lifecycle tools mark the root completed.
            async with coordinator._lock:
                root_completed = coordinator.statuses.get(root_id) == "completed"
            if not root_completed:
                logger.error(
                    "Scan %s ended without calling finish_scan. The agent "
                    "emitted a text-only turn instead of a lifecycle tool call, "
                    "so no executive report was written. Final output (first "
                    "300 chars): %r",
                    scan_id,
                    str(final)[:300],
                )
        return result  # noqa: TRY300
    except BudgetExceededError as exc:
        logger.info("Scan %s stopped: %s", scan_id, exc)
        _note_exit_reason("budget_exceeded")
        if root_id is not None:
            with contextlib.suppress(Exception):
                await coordinator.set_status(root_id, "stopped")
        return None
    except RateLimitError as exc:
        logger.warning(
            "Scan %s stopped: persistent rate limit from the LLM provider (%s). "
            "Resume with `baz --resume %s` once the limit clears.",
            scan_id,
            exc,
            scan_id,
        )
        _note_exit_reason("rate_limited")
        if root_id is not None:
            with contextlib.suppress(Exception):
                await coordinator.set_status(root_id, "stopped")
        return None
    except (asyncio.CancelledError, KeyboardInterrupt):
        interrupted = True
        logger.info("Scan %s interrupted by the user", scan_id)
        if root_id is not None:
            with contextlib.suppress(Exception):
                await coordinator.set_status(root_id, "running")
        raise
    except BaseException:
        logger.exception("Baz scan %s failed", scan_id)
        if root_id is not None:
            with contextlib.suppress(Exception):
                await coordinator.set_status(root_id, "failed")
        raise
    finally:
        configure_spill_writer(None)
        # Settle descendants before closing sessions: on a clean finish a child
        # can still be mid-turn, and closing its session underneath it crashes it.
        # Every wait before teardown is bounded: teardown removes the container,
        # so nothing ahead of it may hang (long scans left both stuck).
        if root_id is not None:
            with contextlib.suppress(Exception):
                await coordinator.cancel_descendants(root_id, timeout=_SHUTDOWN_STEP_TIMEOUT_S)
        if finalize_watch is not None:
            finalize_watch.cancel()
            with contextlib.suppress(BaseException):
                await asyncio.wait_for(finalize_watch, _SHUTDOWN_STEP_TIMEOUT_S)
        if interrupted or interactive:
            # An interactive scan only ends when the user quits (a parked root
            # swallows the cancellation and returns normally), and its
            # finalization already ran when the root finished.
            # The user is waiting on a terminal that has already left the TUI.
            # Verification starts a second container and asks the model about
            # every finding; on quit that is minutes of apparent hang (and, if
            # interrupted again, an orphaned container). It runs when a scan
            # finishes, and a resumed scan finishes the same way.
            logger.info("Scan %s interrupted: skipping end-of-scan verification", scan_id)
        else:
            await _finalize_findings(
                scan_id=scan_id,
                image=image,
                status_sink=status_sink,
                sandbox_session=sandbox_session,
                verify=verify_findings_on_exit,
            )
        # Before the container goes: keep finished recon for the next scan of
        # this target.
        with contextlib.suppress(BaseException):
            await asyncio.wait_for(data_volume.finish_run(sandbox_session, scan_id, data_key), 120)
        await _run_to_completion(
            _teardown(
                scan_id=scan_id,
                sessions_to_close=sessions_to_close,
                browser_runtime=browser_runtime,
                mcp_registry=mcp_registry,
                coordinator=coordinator,
                cleanup_on_exit=cleanup_on_exit,
            )
        )
        # Self-measurement: where the steps and tokens went (run_stats.md).
        with contextlib.suppress(Exception):
            from baz.report.run_stats import write as write_run_stats

            stats = await asyncio.to_thread(write_run_stats, run_dir)
            logger.info(
                "Run stats: %d steps, target share %.0f%%, %d input tokens",
                stats["totals"]["steps"],
                stats["totals"]["target_share"] * 100,
                stats["totals"]["input_tokens"],
            )
        logger.info("Baz scan %s done", scan_id)
        teardown_logging()
