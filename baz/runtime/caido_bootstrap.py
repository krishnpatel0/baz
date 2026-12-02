"""Caido client bootstrap.

The Caido CLI runs as an in-container sidecar listening on
``127.0.0.1:48080`` *inside* the sandbox. We grab a guest token by
``session.exec()``-ing curl from inside the container, then construct
a host-side :class:`caido_sdk_client.Client` against the runtime's
exposed-port URL for all subsequent SDK calls.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
from typing import TYPE_CHECKING


if TYPE_CHECKING:
    from agents.sandbox.session import BaseSandboxSession
    from caido_sdk_client import Client
    from caido_sdk_client.types import Project


logger = logging.getLogger(__name__)


_LOGIN_AS_GUEST_BODY = (
    '{"query":"mutation LoginAsGuest { loginAsGuest { token { accessToken } } }"}'
)


async def _login_as_guest(
    session: BaseSandboxSession,
    *,
    container_url: str,
    attempts: int = 10,
) -> str:
    """``session.exec`` curl to fetch a guest token; retry until ready.

    Caido's GraphQL listener may not be up the instant the container
    starts. The retry loop also doubles as the Caido readiness probe —
    no separate TCP healthcheck needed.
    """
    last_err: str | None = None
    for i in range(1, attempts + 1):
        result = await session.exec(
            "curl",
            "-fsS",
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "-d",
            _LOGIN_AS_GUEST_BODY,
            f"{container_url}/graphql",
            timeout=15,
        )
        if result.ok():
            try:
                payload = json.loads(result.stdout)
                token = (
                    payload.get("data", {})
                    .get("loginAsGuest", {})
                    .get("token", {})
                    .get("accessToken")
                )
                if token:
                    return str(token)
                last_err = f"loginAsGuest returned no token: {payload}"
            except json.JSONDecodeError as exc:
                last_err = f"unparseable response: {exc}: {result.stdout!r}"
        else:
            stderr = result.stderr.decode("utf-8", errors="replace")[:200]
            last_err = f"curl exit {result.exit_code}: {stderr}"
        logger.debug("loginAsGuest attempt %d/%d failed: %s", i, attempts, last_err)
        await asyncio.sleep(min(2.0 * i, 8.0))

    raise RuntimeError(f"loginAsGuest failed after {attempts} attempts: {last_err}")


async def _select_or_create_project(client: Client) -> Project:
    """Return the project to select: the existing one, else a fresh one.

    Guest mode permits exactly one project, so the entrypoint's project is
    reused rather than attempting a create that Caido would reject.
    """
    from caido_sdk_client.types import CreateProjectOptions

    projects = await client.project.list()
    if projects:
        return projects[0]
    return await client.project.create(
        CreateProjectOptions(name="sandbox", temporary=True),
    )


async def bootstrap_caido(
    session: BaseSandboxSession,
    *,
    host_url: str,
    container_url: str,
) -> Client:
    """Connect to the in-container Caido sidecar and select a project.

    A project is selected rather than created unconditionally: Caido's proxy
    answers every request with ``500`` until a project is selected, so a
    projectless bootstrap means every proxied request in the meantime — the
    agent's recon tools included — receives Caido's error page instead of the
    target's response. The entrypoint selects one already, and Caido's guest
    mode allows exactly one project, so a second ``create`` would fail with
    ``PermissionDenied``.
    """
    # The Caido SDK (and its generated GraphQL schema) is slow to import and is
    # only needed once a sandbox is actually being bootstrapped, so it is
    # imported here rather than at module scope.
    from caido_sdk_client import Client, TokenAuthOptions

    # The entrypoint already replaced an unusable Caido with the pass-through
    # proxy: fail now instead of retrying guest login for a minute.
    marker = await session.exec("test", "-e", FALLBACK_MARKER, timeout=10)
    if marker.ok():
        raise RuntimeError("Caido is unavailable in this sandbox; the pass-through proxy is in use")

    logger.info("Bootstrapping Caido client (host=%s, container=%s)", host_url, container_url)

    access_token = await _login_as_guest(session, container_url=container_url)

    client = Client(host_url, auth=TokenAuthOptions(token=access_token))
    try:
        # connect() is inside the guard as well: a cancellation there (scan
        # teardown while the bootstrap is still in flight) would otherwise
        # leave the half-connected transport behind.
        await client.connect()
        project = await _select_or_create_project(client)
        await client.project.select(project.id)
    except BaseException:
        # The client never reaches the session bundle if connect or project
        # setup fails, so close it here to avoid leaking the transport.
        with contextlib.suppress(Exception):
            await client.aclose()
        raise
    logger.info("Caido project selected: %s", project.id)
    return client


# Path inside the sandbox container, written by the entrypoint or the fallback.
FALLBACK_MARKER = "/tmp/baz-pass-through"  # noqa: S108

# Mirrors start_pass_through() in containers/docker-entrypoint.sh. Kept as a
# script so the swap happens inside the container in one exec.
_FALLBACK_SCRIPT = """
port_open() {{ (exec 3<>/dev/tcp/127.0.0.1/{port}) 2>/dev/null; }}
[ -e {marker} ] && exit 0
# Marker first: the entrypoint's watchdog must not restart Caido onto this port.
touch {marker}
sudo pkill -x caido-cli 2>/dev/null || true
for _ in $(seq 40); do port_open || break; sleep 0.25; done
if command -v mitmdump >/dev/null 2>&1; then
  set -- mitmdump -q --listen-host 127.0.0.1 -p {port} --ignore-hosts '.*'
else
  set -- ncat -l 127.0.0.1 {port} -k --proxy-type http --allow 127.0.0.1
fi
setsid nohup "$@" >/tmp/pass_through.log 2>&1 </dev/null &
for _ in $(seq 80); do port_open && exit 0; sleep 0.25; done
exit 1
"""


async def start_proxy_fallback(session: BaseSandboxSession, *, port: int) -> bool:
    """Replace an unusable Caido with a pass-through proxy on its port.

    Every tool in the sandbox is pointed at Caido's port. A Caido that never got
    a project answers each request with a 500 error page; a dead one refuses the
    connection. Either way the sandbox has no network. The pass-through keeps
    traffic flowing (without capture or TLS interception) and binds loopback
    only. A no-op when the entrypoint already did the same.
    """
    script = _FALLBACK_SCRIPT.format(port=int(port), marker=FALLBACK_MARKER)
    result = await session.exec("bash", "-c", script, timeout=60)
    return bool(result.ok())
