"""Process-wide adaptive limit on concurrent model calls.

A scan runs many agents, and each retries its own rate-limited request with its
own backoff. On a provider with a requests- or tokens-per-minute cap that turns
into a stampede: thirty agents each retrying five times, every retry another
429 (one run logged over a thousand). The retries never coordinate, so the
pressure never drops.

This limiter sits in front of every model call (see ``_TurnGuardModel``):

- at most ``limit`` calls are in flight at once (AIMD: halved on a 429, raised
  by about one per ``limit`` successes, between ``minimum`` and ``maximum``);
- a 429 also opens a short shared cool-down, so every agent pauses together
  instead of each hammering on its own schedule.

Defaults stay out of the way of an unthrottled provider: the limit starts at
``BAZ_LLM_MAX_CONCURRENCY`` (16) and only drops when the provider pushes back.
``BAZ_LLM_MAX_CONCURRENCY=0`` disables it.
"""

from __future__ import annotations

import asyncio
import logging
import os
import time
from contextlib import asynccontextmanager
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from collections.abc import AsyncIterator


logger = logging.getLogger(__name__)

_COOLDOWN_START = 5.0
_COOLDOWN_MAX = 60.0


def is_rate_limited(exc: BaseException) -> bool:
    """True for a provider's 429 / rate-limit error, however the SDK wrapped it."""
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        status = getattr(current, "status_code", None) or getattr(current, "status", None)
        if status == 429:
            return True
        name = type(current).__name__.lower()
        if "ratelimit" in name or "rate_limit" in name:
            return True
        current = current.__cause__ or current.__context__
    return False


class AdaptiveLimiter:
    def __init__(self, initial: int, *, minimum: int = 2, maximum: int = 64) -> None:
        self.minimum = minimum
        self.maximum = max(maximum, initial)
        self.limit = float(max(minimum, initial))
        self.in_flight = 0
        self._cooldown_until = 0.0
        self._cooldown = _COOLDOWN_START
        self._condition: asyncio.Condition | None = None
        self._loop: asyncio.AbstractEventLoop | None = None

    def _cond(self) -> asyncio.Condition:
        loop = asyncio.get_running_loop()
        if self._condition is None or self._loop is not loop:
            self._condition = asyncio.Condition()
            self._loop = loop
        return self._condition

    @asynccontextmanager
    async def slot(self) -> AsyncIterator[None]:
        cond = self._cond()
        async with cond:
            while True:
                wait = self._cooldown_until - time.monotonic()
                if wait > 0:
                    cond.release()
                    try:
                        await asyncio.sleep(wait)
                    finally:
                        await cond.acquire()
                    continue
                if self.in_flight < int(self.limit):
                    break
                await cond.wait()
            self.in_flight += 1
        outcome = "ok"
        try:
            yield
        except BaseException as exc:
            outcome = "throttled" if is_rate_limited(exc) else "failed"
            raise
        finally:
            async with cond:
                self.in_flight -= 1
                if outcome == "throttled":
                    self._on_throttle()
                elif outcome == "ok":
                    self._on_success()
                cond.notify_all()

    def _on_throttle(self) -> None:
        previous = self.limit
        self.limit = max(float(self.minimum), self.limit / 2)
        self._cooldown_until = max(self._cooldown_until, time.monotonic() + self._cooldown)
        logger.warning(
            "model rate limited: concurrent model calls %d -> %d, all agents pause %.0fs",
            int(previous),
            int(self.limit),
            self._cooldown,
        )
        self._cooldown = min(_COOLDOWN_MAX, self._cooldown * 2)

    def _on_success(self) -> None:
        self.limit = min(float(self.maximum), self.limit + 1 / max(self.limit, 1.0))
        self._cooldown = max(_COOLDOWN_START, self._cooldown * 0.9)


_limiter: AdaptiveLimiter | None = None


def limiter() -> AdaptiveLimiter | None:
    """The shared limiter, or None when ``BAZ_LLM_MAX_CONCURRENCY=0``."""
    global _limiter  # noqa: PLW0603
    if _limiter is None:
        try:
            initial = int(os.environ.get("BAZ_LLM_MAX_CONCURRENCY", "16"))
        except ValueError:
            initial = 16
        if initial <= 0:
            return None
        _limiter = AdaptiveLimiter(initial)
    return _limiter


@asynccontextmanager
async def model_call_slot() -> AsyncIterator[None]:
    shared = limiter()
    if shared is None:
        yield
        return
    async with shared.slot():
        yield
