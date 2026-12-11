"""The shared model-call limiter backs off together on 429s and recovers on success."""

from __future__ import annotations

import asyncio

import pytest

from baz.llm import throttle


class RateLimitError(Exception):
    status_code = 429


def test_rate_limits_are_recognised_through_wrapping() -> None:
    assert throttle.is_rate_limited(RateLimitError())
    wrapped = RuntimeError("model call failed")
    wrapped.__cause__ = RateLimitError()
    assert throttle.is_rate_limited(wrapped)
    assert not throttle.is_rate_limited(ValueError("bad json"))


@pytest.mark.asyncio
async def test_limit_caps_concurrency() -> None:
    limiter = throttle.AdaptiveLimiter(2, minimum=1)
    peak = 0
    running = 0

    async def call() -> None:
        nonlocal peak, running
        async with limiter.slot():
            running += 1
            peak = max(peak, running)
            await asyncio.sleep(0.01)
            running -= 1

    await asyncio.gather(*(call() for _ in range(8)))
    assert peak <= 3  # 2, plus the additive increase from early successes


@pytest.mark.asyncio
async def test_a_429_halves_the_limit_and_pauses_everyone(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(throttle, "_COOLDOWN_START", 0.05)
    limiter = throttle.AdaptiveLimiter(16, minimum=2)
    limiter._cooldown = 0.05
    with pytest.raises(RateLimitError):
        async with limiter.slot():
            raise RateLimitError
    assert int(limiter.limit) == 8
    started = asyncio.get_running_loop().time()
    async with limiter.slot():
        pass
    assert asyncio.get_running_loop().time() - started >= 0.04, "callers wait out the cool-down"

    for _ in range(40):
        async with limiter.slot():
            pass
    assert limiter.limit > 8, "successes raise the limit again"


@pytest.mark.asyncio
async def test_other_failures_leave_the_limit_alone() -> None:
    limiter = throttle.AdaptiveLimiter(8)
    with pytest.raises(ValueError, match="x"):
        async with limiter.slot():
            raise ValueError("x")
    assert limiter.limit == 8
    assert limiter.in_flight == 0
