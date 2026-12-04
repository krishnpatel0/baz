"""When Caido cannot run, sandbox traffic must keep flowing through a pass-through proxy.

Every tool in the sandbox is pointed at Caido's port. A missing, dead or
projectless Caido used to leave the sandbox with no usable network (or, in the
entrypoint, kill the container). The fallback puts a plain proxy on that port.
"""

from __future__ import annotations

import sys
import types
from typing import Any

import pytest

from baz.runtime import session_manager
from baz.runtime.caido_bootstrap import FALLBACK_MARKER, bootstrap_caido, start_proxy_fallback


class _Result:
    stderr = b""

    def __init__(self, exit_code: int = 0, stdout: str = "") -> None:
        self.exit_code = exit_code
        self.stdout = stdout

    def ok(self) -> bool:
        return self.exit_code == 0


class _Session:
    def __init__(self, *, marker: bool = False, script_ok: bool = True) -> None:
        self.marker = marker
        self.script_ok = script_ok
        self.calls: list[tuple[Any, ...]] = []

    async def exec(self, *args: Any, **_kwargs: Any) -> _Result:
        self.calls.append(args)
        if args[0] == "test":
            return _Result(0 if self.marker else 1)
        if args[:2] == ("bash", "-c"):
            return _Result(0 if self.script_ok else 1)
        return _Result(7)  # curl: connection refused


async def test_fallback_script_binds_loopback_and_prefers_mitmdump() -> None:
    session: Any = _Session()  # a stand-in for the sandbox session
    assert await start_proxy_fallback(session, port=48080) is True
    script = session.calls[-1][2]
    assert "mitmdump -q --listen-host 127.0.0.1 -p 48080 --ignore-hosts '.*'" in script
    assert "ncat -l 127.0.0.1 48080 -k --proxy-type http --allow 127.0.0.1" in script
    assert "pkill -x caido-cli" in script
    assert f"[ -e {FALLBACK_MARKER} ] && exit 0" in script
    # The marker is written before Caido is stopped, so the watchdog stands down.
    assert script.index(f"touch {FALLBACK_MARKER}") < script.index("pkill -x caido-cli")


async def test_fallback_reports_a_proxy_that_did_not_start() -> None:
    session: Any = _Session(script_ok=False)
    assert await start_proxy_fallback(session, port=48080) is False


async def test_bootstrap_fails_fast_when_the_entrypoint_already_fell_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    sdk = types.ModuleType("caido_sdk_client")
    sdk.Client = object  # type: ignore[attr-defined]
    sdk.TokenAuthOptions = object  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "caido_sdk_client", sdk)

    session: Any = _Session(marker=True)
    with pytest.raises(RuntimeError, match="pass-through"):
        await bootstrap_caido(
            session, host_url="http://h:1", container_url="http://127.0.0.1:48080"
        )
    # One marker check, no minute of guest-login retries.
    assert [c[0] for c in session.calls] == ["test"]


async def test_failed_bootstrap_switches_the_sandbox_to_the_pass_through(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def failing_bootstrap(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError("no project")

    monkeypatch.setattr(session_manager, "bootstrap_caido", failing_bootstrap)
    session = _Session()
    with pytest.raises(RuntimeError, match="no project"):
        await session_manager._bootstrap_or_fall_back(
            session, host_url="http://h:1", container_url="http://127.0.0.1:48080"
        )
    assert session.calls and session.calls[-1][:2] == ("bash", "-c")


async def test_a_raising_fallback_does_not_mask_the_bootstrap_error(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def failing_bootstrap(*_a: Any, **_k: Any) -> Any:
        raise RuntimeError("no project")

    async def broken_fallback(*_a: Any, **_k: Any) -> bool:
        raise OSError("exec transport closed")

    monkeypatch.setattr(session_manager, "bootstrap_caido", failing_bootstrap)
    monkeypatch.setattr(session_manager, "start_proxy_fallback", broken_fallback)
    with pytest.raises(RuntimeError, match="no project"):
        await session_manager._bootstrap_or_fall_back(
            _Session(), host_url="http://h:1", container_url="http://127.0.0.1:48080"
        )
