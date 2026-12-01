"""Browser stack: one sandbox Chromium driven by Playwright MCP, inspected by DevTools MCP."""

from __future__ import annotations

from baz.browser.stack import (
    CONNECTION_NAME,
    CONTAINER_PORT,
    DEVTOOLS_CONNECTION_NAME,
    EXPOSED_PORTS,
    PLAYWRIGHT_PORT,
    BrowserStack,
    connect,
    connection_config,
    connection_configs,
)


__all__ = [
    "CONNECTION_NAME",
    "CONTAINER_PORT",
    "DEVTOOLS_CONNECTION_NAME",
    "EXPOSED_PORTS",
    "PLAYWRIGHT_PORT",
    "BrowserStack",
    "connect",
    "connection_config",
    "connection_configs",
]
