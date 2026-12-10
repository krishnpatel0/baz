"""``request_human_takeover`` — hand the browser tab to the operator and wait."""

from __future__ import annotations

import asyncio
import contextlib
import json
from typing import Any

from agents import RunContextWrapper, function_tool

from baz.browser import takeover
from baz.core.agents import coordinator_from_context


MAX_WAIT_MINUTES = 120


def _ctx(ctx: RunContextWrapper) -> dict[str, Any]:
    return ctx.context if isinstance(ctx.context, dict) else {}


def _result(**payload: Any) -> str:
    return json.dumps(payload, ensure_ascii=False, default=str)


@function_tool
async def request_human_takeover(
    ctx: RunContextWrapper,
    reason: str,
    task: str = "",
    wait_minutes: int = 30,
) -> str:
    """Hand your browser tab to the human operator and wait until they hand it back.

    Use it the moment the browser shows something only a person should pass:
    a CAPTCHA (reCAPTCHA, hCaptcha, Turnstile), a Cloudflare / Akamai / bot
    challenge or "verify you are human" page, an SMS or phone verification, a
    one-time code you cannot read from `read_mail`, or a login that needs the
    operator's own credentials. Never try to solve, bypass or automate those
    yourself.

    The operator sees a button in the Baz UI that opens a live, clickable view
    of exactly this tab (same cookies and session). They solve the challenge,
    optionally finish the step you name in `task`, and press "hand back". You
    then resume in the same tab: take a `browser_snapshot` first, because the
    page has likely changed.

    Only you wait; other agents keep working. Before calling, navigate to the
    blocking page so it is what the operator sees.

    Args:
        reason: what is blocking you, short and specific, e.g.
            "Cloudflare Turnstile on https://app.example.com/signup".
        task: what you want the operator to do in the tab, e.g. "solve the
            captcha and press Create account" (empty: just pass the challenge).
        wait_minutes: how long to wait before giving up (default 30, max 120).
    """
    inner = _ctx(ctx)
    me = str(inner.get("agent_id") or "")
    runtime = inner.get("browser_runtime")
    if not inner.get("interactive"):
        return _result(
            success=False,
            error=(
                "No operator is attached to this autonomous run, so nobody can take over. "
                "Record the blocker as a note (tag `blocked`) with the URL and what is needed, "
                "and work on something else."
            ),
        )
    if runtime is None:
        return _result(success=False, error="This run has no browser.")
    stack = await runtime.ready()
    if stack is None or not getattr(stack, "cdp_url", ""):
        return _result(
            success=False,
            error=(
                "Takeover is unavailable: the sandbox browser has no CDP relay (the container "
                "predates it). Record the blocker as a note tagged `blocked` and move on."
            ),
        )
    page_url = ""
    with contextlib.suppress(Exception):
        page_url = await runtime.current_url(me)

    coordinator = coordinator_from_context(inner)
    name = me
    if coordinator is not None:
        name = coordinator.names.get(me, me)

    request = takeover.create(
        scan_id=str(inner.get("scan_id") or ""),
        agent_id=me,
        agent_name=name,
        reason=reason[:300],
        task=task[:500],
        page_url=page_url,
        cdp_url=stack.cdp_url,
    )
    minutes = max(1, min(int(wait_minutes or 30), MAX_WAIT_MINUTES))
    assert request.event is not None
    try:
        await asyncio.wait_for(request.event.wait(), minutes * 60)
    except TimeoutError:
        takeover.expire(request)
        return _result(
            success=False,
            outcome="timed_out",
            error=(
                f"The operator did not take over within {minutes} minutes. Record the blocker "
                "as a note tagged `blocked` (URL and what is needed) and continue with other work."
            ),
        )
    except asyncio.CancelledError:
        takeover.expire(request)
        raise
    if request.status != "done":
        return _result(success=False, outcome=request.status, error="The takeover was cancelled.")
    return _result(
        success=True,
        outcome="handed_back",
        operator_note=request.note,
        url_now=request.final_url or page_url,
        next_step=(
            "The operator worked in your tab. Take a browser_snapshot before anything else, "
            "then continue from the page as it is now."
        ),
    )
