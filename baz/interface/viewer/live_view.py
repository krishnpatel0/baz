"""Live browser viewport for the run viewer.

The agent drives a headless Chromium inside the sandbox. That makes the agent's
work invisible: you see tool calls scroll past, not the page it is looking at,
and you cannot tell a slow page from a stuck agent.

This exposes the current viewport as a JPEG the viewer polls. Deliberately the
*polling* design rather than a WebSocket relay: the viewer is a plain
`BaseHTTPRequestHandler` with no socket plumbing, and at 1-2 frames per second a
frame-on-request is indistinguishable from a stream while adding no new transport,
no new failure mode, and no new thing to secure.

`agent-browser` 0.4x can stream frames over a WebSocket, and that is the richer
answer — interactive input, 30fps, no polling. It is also the answer that needs
its own listener, its own auth, and its own supervisor. This module is the 20%
that delivers most of the value; the relay can replace it later behind the same
endpoint.
"""

from __future__ import annotations

import asyncio
import base64
import io
import logging
import time
from dataclasses import dataclass
from typing import Any


logger = logging.getLogger(__name__)


MIN_INTERVAL_S = 1.0
"""Floor between captures. One throttle point, shared by however many viewers
poll — otherwise five open tabs are five screenshots a second against the
agent's browser."""


@dataclass(slots=True)
class Frame:
    data: bytes
    captured_at: float

    @property
    def age_ms(self) -> int:
        return int((time.time() - self.captured_at) * 1000)


class FrameGrabber:
    """Captures the shared sandbox browser on demand, throttled.

    One grabber per scan. It photographs the same Chromium the agents drive
    (through :class:`baz.browser.runtime.BrowserRuntime`), so the viewer shows
    the page an agent is actually on. The previous grabber shelled out to the
    ``chrome-devtools`` CLI, which started its own private browser — the frames
    were of a blank page no agent ever used.
    """

    def __init__(self, scan_id: str) -> None:
        self._scan_id = scan_id
        self._lock = asyncio.Lock()
        self._last_at = 0.0
        self._last_frame: Frame | None = None

    async def grab(self) -> Frame | None:
        """Return the current viewport, or the last frame if throttled. Never raises."""
        async with self._lock:
            now = time.time()
            if self._last_frame is not None and now - self._last_at < MIN_INTERVAL_S:
                return self._last_frame
            try:
                data = await self._capture()
            except Exception:  # noqa: BLE001 - the viewer is decoration
                logger.debug("live viewport capture failed", exc_info=True)
                return self._last_frame
            if data is None:
                return self._last_frame
            self._last_at = now
            self._last_frame = Frame(data=data, captured_at=now)
            return self._last_frame

    async def _capture(self) -> bytes | None:
        from baz.browser.runtime import runtime_for  # noqa: PLC0415 - optional dependency

        runtime = runtime_for(self._scan_id)
        if runtime is None or not runtime.available:
            return None
        # Never queue behind an agent's browser action: skip the frame instead.
        png = await runtime.screenshot(lock_timeout=0.5)
        return _to_jpeg(png) if png else None


def _to_jpeg(png: bytes) -> bytes | None:
    try:
        from PIL import Image  # noqa: PLC0415

        with Image.open(io.BytesIO(png)) as image:
            buffer = io.BytesIO()
            image.convert("RGB").save(buffer, "JPEG", quality=70)
            return buffer.getvalue()
    except OSError:
        return None


_GRABBERS: dict[str, FrameGrabber] = {}
"""Live grabbers by scan id.

The runner owns the sandbox session; the viewer is launched from the TUI, which
never sees one. This is the seam: the runner registers here when its sandbox is
up, the viewer asks here when it needs a frame. Keyed by scan so two concurrent
scans do not show each other's browsers.
"""


def register(scan_id: str, grabber: FrameGrabber) -> None:
    _GRABBERS[scan_id] = grabber


def lookup(scan_id: str | None = None) -> FrameGrabber | None:
    """The grabber for ``scan_id``, or the only one if a scan id is not given."""
    if scan_id:
        return _GRABBERS.get(scan_id)
    if len(_GRABBERS) == 1:
        return next(iter(_GRABBERS.values()))
    return None


def unregister(scan_id: str) -> None:
    _GRABBERS.pop(scan_id, None)


def encode_frame(frame: Frame) -> dict[str, Any]:
    """JSON-safe frame envelope for the viewer.

    Base64 rather than a binary response so the existing JSON API can carry it —
    one endpoint shape, no content negotiation.
    """
    return {
        "image": base64.b64encode(frame.data).decode("ascii"),
        "mime": "image/jpeg",
        "age_ms": frame.age_ms,
    }
