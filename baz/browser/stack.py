"""Browser stack — one Chromium, two MCP servers, started in the background.

Agents need *hands* on real websites (click the button, fill the form, follow
the flow) and *eyes on the inside* (console, network bodies, JavaScript in the
page origin). One tool is good at each:

- **Playwright MCP** drives the page from its accessibility snapshot: every
  element gets a stable ``ref`` the agent clicks, types into or selects. It is
  exposed to agents directly as the ``browser_*`` tools.
- **Chrome DevTools MCP** inspects: header injection, init scripts, console
  stack traces, CSS, screencast video. Exposed as the single ``devtools`` tool.

Both attach over CDP to the **same** Chromium, so the page an agent logs into
with Playwright is the page DevTools inspects, the page the live viewport shows,
and the page the evidence capture photographs. Before this, DevTools launched
its own private browser and the viewport a third one.

The stack starts in the background: a slow or broken browser never holds up the
scan. Browser tools wait for it on first use, bounded by a timeout.

Traffic goes through Caido when Caido is up, and directly when it is not — a
proxy-autoconfig script with a ``DIRECT`` fallback. A browser that fails every
navigation with ``ERR_PROXY_CONNECTION_FAILED`` (what happened while the proxy
was still being installed at container start) is worse than one whose traffic
is briefly unrecorded.
"""

from __future__ import annotations

import asyncio
import base64
import logging
import re
from dataclasses import dataclass
from typing import Any

from baz.tools.mcp.config import McpConnectionConfig


logger = logging.getLogger(__name__)

CONNECTION_NAME = "browser"
"""Playwright MCP — the interaction connection."""
DEVTOOLS_CONNECTION_NAME = "devtools"
"""Chrome DevTools MCP — the inspection connection."""

CDP_PORT = 9222
"""Chromium's remote-debugging port; loopback inside the container only."""
CONTAINER_PORT = 48081
"""DevTools MCP gateway (Caido owns 48080)."""
PLAYWRIGHT_PORT = 48082
"""Playwright MCP's own HTTP server."""
CDP_RELAY_PORT = 48083
"""socat relay to Chromium's CDP port, so the host can stream a tab to the
operator and forward their clicks and keys (human takeover). Published on the
host's loopback only, like the other ports."""
EXPOSED_PORTS = (CONTAINER_PORT, PLAYWRIGHT_PORT, CDP_RELAY_PORT)

CHROME_BINARY = "/usr/bin/chromium"
NPM_BIN = "/home/pentester/.npm-global/bin"
PROFILE_DIR = "/tmp/baz-chrome"  # noqa: S108 - inside the sandbox container
WORKSPACE_ROOT = "/workspace"
"""The directory the browser's file tools write into, and the evidence reads."""

VIEWPORT = (1366, 900)

# Chromium cannot apply its own sandbox inside this container (no user
# namespaces) and fails opaquely without being told. AutomationControlled is
# the flag sites check to refuse headless automation.
CHROME_ARGS = (
    "--no-sandbox",
    "--disable-dev-shm-usage",
    "--disable-gpu",
    "--no-first-run",
    "--no-default-browser-check",
    "--disable-blink-features=AutomationControlled",
    "--ignore-certificate-errors",
    "--no-usage-statistics",
    "--lang=en-US",
)

_PAC = (
    "function FindProxyForURL(url, host) {"
    ' if (isPlainHostName(host) || host == "localhost" || host == "127.0.0.1")'
    ' return "DIRECT";'
    ' return "PROXY 127.0.0.1:48080; DIRECT"; }'
)
PAC_URL = (
    "data:application/x-ns-proxy-autoconfig;base64," + base64.b64encode(_PAC.encode()).decode()
)

DISABLED_DEVTOOLS_CATEGORIES = (
    "Performance",
    "Memory",
    "Extensions",
    "Pwa",
    "ExperimentalWebmcp",
    "ExperimentalThirdParty",
)

READY_TIMEOUT_SECONDS = 120.0


@dataclass(frozen=True, slots=True)
class BrowserStack:
    """Host-reachable endpoints of the two MCP servers."""

    playwright_url: str
    devtools_url: str
    cdp_url: str = ""
    """Host-side ``http://127.0.0.1:<port>`` of the CDP relay, or "" when the
    container predates the relay (takeover is then unavailable)."""

    @property
    def url(self) -> str:  # kept for callers that logged the single URL
        return self.playwright_url


def chrome_command() -> str:
    args = " ".join(CHROME_ARGS)
    return (
        f'UA="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) '
        f'Chrome/$({CHROME_BINARY} --version | grep -oE "[0-9]+" | head -1).0.0.0 '
        f'Safari/537.36"; '
        f"{CHROME_BINARY} --headless=new --remote-debugging-port={CDP_PORT} "
        f"--remote-debugging-address=127.0.0.1 --user-data-dir={PROFILE_DIR} "
        f"--window-size={VIEWPORT[0]},{VIEWPORT[1]} {args} "
        # PAC_URL is base64 (no quotes or spaces), so it sits unquoted inside
        # the single-quoted ``bash -lc '...'`` that launches this command.
        f'--proxy-pac-url={PAC_URL} --user-agent="$UA" about:blank'
    )


def devtools_command() -> str:
    server_args = [
        f"--browserUrl=http://127.0.0.1:{CDP_PORT}",
        f"--filesystemRoot={WORKSPACE_ROOT}",
        "--no-usage-statistics",
        "--no-performance-crux",
        *(f"--category{c}=false" for c in DISABLED_DEVTOOLS_CATEGORIES),
    ]
    server = " ".join([f"{NPM_BIN}/chrome-devtools-mcp", *server_args])
    # The gateway owns the TCP listener; --stateful keeps one child (and its
    # page state) per MCP session; 0.0.0.0 because a loopback listener is not
    # reachable through Docker's published-port proxy.
    return (
        f'{NPM_BIN}/supergateway --stdio "{server}" --outputTransport streamableHttp '
        f"--streamableHttpPath /mcp --port {CONTAINER_PORT} --host 0.0.0.0 "
        "--logLevel info --stateful"
    )


def playwright_command() -> str:
    # --allowed-hosts "*": requests arrive through Docker's port proxy with the
    # host-side port in the Host header, which the default check rejects (403).
    # The port is published on the host's loopback only.
    return (
        f"{NPM_BIN}/playwright-mcp --cdp-endpoint http://127.0.0.1:{CDP_PORT} "
        f'--port {PLAYWRIGHT_PORT} --host 0.0.0.0 --allowed-hosts "*" '
        f"--codegen none --caps vision --output-dir {WORKSPACE_ROOT}/.playwright"
    )


def start_script() -> str:
    """One idempotent shell script: Chromium if absent, then both servers.

    Processes are released by port (``fuser -k``), never by name: ``pkill -f``
    matches the shell running this very script and kills it first.
    """
    return (
        "set +e; mkdir -p /workspace/.playwright; cd /workspace; "
        f"if ! curl -fsS -m 2 http://127.0.0.1:{CDP_PORT}/json/version >/dev/null 2>&1; then "
        f"setsid nohup bash -lc '{chrome_command()}' > /workspace/.browser-chrome.log 2>&1 "
        "< /dev/null & disown; fi; "
        f"for i in $(seq 1 80); do curl -fsS -m 2 http://127.0.0.1:{CDP_PORT}/json/version "
        ">/dev/null 2>&1 && break; sleep 0.25; done; "
        f"fuser -k {CONTAINER_PORT}/tcp {PLAYWRIGHT_PORT}/tcp {CDP_RELAY_PORT}/tcp "
        ">/dev/null 2>&1; sleep 0.3; "
        f"setsid nohup socat TCP-LISTEN:{CDP_RELAY_PORT},fork,reuseaddr,bind=0.0.0.0 "
        f"TCP:127.0.0.1:{CDP_PORT} > /workspace/.browser-cdp-relay.log 2>&1 < /dev/null & "
        "disown; "
        f"setsid nohup bash -lc '{devtools_command()}' > /workspace/.browser-devtools.log 2>&1 "
        "< /dev/null & disown; "
        f"setsid nohup bash -lc '{playwright_command()}' > /workspace/.browser-playwright.log "
        "2>&1 < /dev/null & disown; echo started"
    )


def _probe(port: int) -> str:
    payload = (
        '{"jsonrpc":"2.0","id":1,"method":"initialize","params":'
        '{"protocolVersion":"2025-06-18","capabilities":{},'
        '"clientInfo":{"name":"baz-probe","version":"1"}}}'
    )
    return (
        f"curl -fsS -m 3 -X POST http://127.0.0.1:{port}/mcp "
        '-H "Content-Type: application/json" '
        '-H "Accept: application/json, text/event-stream" '
        f"-d '{payload}' 2>/dev/null"
    )


async def start_in_sandbox(session: Any) -> None:
    await session.exec("sh", "-c", start_script())


async def wait_ready(session: Any, *, attempts: int = 120, interval: float = 0.5) -> bool:
    """Poll until both servers answer a real MCP ``initialize``."""
    pending = {CONTAINER_PORT, PLAYWRIGHT_PORT}
    for _ in range(attempts):
        for port in sorted(pending):
            if "serverInfo" in _as_text(await session.exec("sh", "-c", _probe(port))):
                pending.discard(port)
        if not pending:
            return True
        await asyncio.sleep(interval)
    logger.warning("browser servers not ready on port(s) %s", sorted(pending))
    return False


def _as_text(result: Any) -> str:
    raw = getattr(result, "stdout", result)
    if isinstance(raw, bytes):
        return raw.decode("utf-8", "replace")
    return raw if isinstance(raw, str) else ""


async def connect(session: Any) -> BrowserStack | None:
    """Bring the stack up and return host-facing endpoints, or None (fail open)."""
    try:
        await start_in_sandbox(session)
        if not await wait_ready(session):
            return None
        urls = []
        for port in (PLAYWRIGHT_PORT, CONTAINER_PORT):
            endpoint = await session.resolve_exposed_port(port)
            scheme = "https" if getattr(endpoint, "tls", False) else "http"
            urls.append(f"{scheme}://{endpoint.host}:{endpoint.port}/mcp")
    except Exception:
        logger.exception("browser stack could not start")
        return None
    cdp_url = ""
    try:
        relay = await session.resolve_exposed_port(CDP_RELAY_PORT)
        cdp_url = f"http://{relay.host}:{relay.port}"
    except Exception:  # noqa: BLE001 - a container from before the relay: no takeover
        logger.info("CDP relay port not published; human takeover unavailable")
    stack = BrowserStack(playwright_url=urls[0], devtools_url=urls[1], cdp_url=cdp_url)
    logger.info("browser online: playwright=%s devtools=%s", *urls)
    return stack


def connection_configs(stack: BrowserStack) -> list[McpConnectionConfig]:
    return [
        McpConnectionConfig(
            name=CONNECTION_NAME,
            transport="http",
            url=stack.playwright_url,
            notes="Playwright control of the shared sandbox browser (use the browser_* tools).",
        ),
        McpConnectionConfig(
            name=DEVTOOLS_CONNECTION_NAME,
            transport="http",
            url=stack.devtools_url,
            notes="Chrome DevTools inspection of the shared sandbox browser (use `devtools`).",
        ),
    ]


def connection_config(stack: BrowserStack) -> McpConnectionConfig:
    """The interaction connection (kept for older callers)."""
    return connection_configs(stack)[0]


_SELECTED = re.compile(r"^\s*(\d+):.*\[selected\]", re.MULTILINE)


def selected_page_id(list_pages_text: str) -> int | None:
    match = _SELECTED.search(list_pages_text or "")
    if match:
        return int(match.group(1))
    first = re.search(r"^\s*(\d+):", list_pages_text or "", re.MULTILINE)
    return int(first.group(1)) if first else None
