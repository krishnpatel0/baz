"""Human takeover of the sandbox browser.

Agents hit walls only a person should pass: a CAPTCHA, a Cloudflare or bot
challenge, an SMS or email code, a "verify you are human" page. Baz must never
solve those itself. Instead the agent calls ``request_human_takeover``, which

1. records a :class:`TakeoverRequest` and parks that agent (others keep going),
2. tells the operator in the TUI, which shows two buttons: *Open browser* and
   *Hand back*,
3. on *Open browser*, serves a local control page that streams the agent's tab
   live (CDP screencast) and forwards the operator's mouse, wheel, keys and
   paste into the same tab (CDP ``Input.*``), so the operator works in exactly
   the page the agent is stuck on, with its cookies and session,
4. on *Hand back* (in the TUI or on the page), wakes the agent with the
   operator's note and the URL the tab ended on.

The sandbox's Chromium listens for CDP on its loopback only; a ``socat`` relay
inside the container (``CDP_RELAY_PORT``) is published on the host's loopback,
and the control server binds ``127.0.0.1`` with a random token, so nothing is
reachable from the network.
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import json
import logging
import secrets
import threading
import time
import urllib.request
from dataclasses import dataclass, field
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qs, urlsplit


if TYPE_CHECKING:
    from collections.abc import Callable


logger = logging.getLogger(__name__)

PAGE_FILE = Path(__file__).with_name("takeover_page.html")
"""The operator's control page: live frames, input forwarding, hand back."""

OPEN_STATES = ("waiting", "open")


@dataclass
class TakeoverRequest:
    id: str
    scan_id: str
    agent_id: str
    agent_name: str
    reason: str
    task: str
    page_url: str
    cdp_url: str
    created_at: float = field(default_factory=time.time)
    status: str = "waiting"  # waiting -> open -> done | timed_out | cancelled
    note: str = ""
    final_url: str = ""
    loop: asyncio.AbstractEventLoop | None = None
    event: asyncio.Event | None = None

    def public(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "agent_id": self.agent_id,
            "agent": self.agent_name,
            "reason": self.reason,
            "task": self.task,
            "url": self.page_url,
            "status": self.status,
            "waiting_seconds": int(time.time() - self.created_at),
        }


_lock = threading.Lock()
_requests: dict[str, TakeoverRequest] = {}
_listeners: list[Callable[[], None]] = []


def add_listener(callback: Callable[[], None]) -> None:
    """Called (from any thread) whenever a request is created or changes."""
    with _lock:
        _listeners.append(callback)


def remove_listener(callback: Callable[[], None]) -> None:
    with _lock, contextlib.suppress(ValueError):
        _listeners.remove(callback)


def _notify() -> None:
    with _lock:
        listeners = list(_listeners)
    for callback in listeners:
        try:
            callback()
        except Exception:  # noqa: BLE001 - a broken listener must not break the agent
            logger.debug("takeover listener failed", exc_info=True)


def create(
    *,
    scan_id: str,
    agent_id: str,
    agent_name: str,
    reason: str,
    task: str,
    page_url: str,
    cdp_url: str,
) -> TakeoverRequest:
    """Register a request. Call from the agent's event loop: it owns the wait."""
    request = TakeoverRequest(
        id=secrets.token_hex(4),
        scan_id=scan_id,
        agent_id=agent_id,
        agent_name=agent_name,
        reason=reason.strip(),
        task=task.strip(),
        page_url=page_url,
        cdp_url=cdp_url,
        loop=asyncio.get_running_loop(),
        event=asyncio.Event(),
    )
    with _lock:
        _requests[request.id] = request
    _notify()
    return request


def get(request_id: str) -> TakeoverRequest | None:
    with _lock:
        return _requests.get(request_id)


def pending(scan_id: str | None = None) -> list[TakeoverRequest]:
    """Open requests, oldest first."""
    with _lock:
        items = [
            r
            for r in _requests.values()
            if r.status in OPEN_STATES and (scan_id is None or r.scan_id == scan_id)
        ]
    return sorted(items, key=lambda r: r.created_at)


def current(scan_id: str | None = None) -> TakeoverRequest | None:
    items = pending(scan_id)
    return items[0] if items else None


def _finish(request: TakeoverRequest, status: str, note: str = "") -> bool:
    with _lock:
        if request.status not in OPEN_STATES:
            return False
        request.status = status
        request.note = note.strip()[:2000]
    if _live.request_id == request.id:
        request.final_url = _live.current_url() or request.page_url
        _live.stop()
    if request.loop is not None and request.event is not None:
        with contextlib.suppress(RuntimeError):  # the agent's loop is gone
            request.loop.call_soon_threadsafe(request.event.set)
    _notify()
    return True


def hand_back(request_id: str, note: str = "") -> bool:
    """The operator is done: wake the agent. Safe from any thread."""
    request = get(request_id)
    return request is not None and _finish(request, "done", note)


def expire(request: TakeoverRequest) -> None:
    _finish(request, "timed_out")


def cancel_scan(scan_id: str) -> None:
    """Release every open request of a scan that is ending."""
    for request in pending(scan_id):
        _finish(request, "cancelled")


def open_control(request_id: str) -> str:
    """Start (or reuse) the control server, attach to the request's tab, return its URL."""
    request = get(request_id)
    if request is None or request.status not in OPEN_STATES:
        raise ValueError("No such open takeover request")
    server = _ensure_server()
    _live.attach(request)
    with _lock:
        request.status = "open"
    _notify()
    return f"http://127.0.0.1:{server.server_port}/?t={_TOKEN}&id={request.id}"


# --- live CDP session ---------------------------------------------------------------


class _LiveSession:
    """One CDP connection to the tab being taken over, on its own loop thread."""

    def __init__(self) -> None:
        self.request_id: str | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._ws: Any = None
        self._reader: asyncio.Task[None] | None = None
        self._next_id = 0
        self._waiters: dict[int, asyncio.Future[Any]] = {}
        self._cdp_url = ""
        self._target_id = ""
        self.frame: bytes = b""
        self.frame_seq = 0
        self.meta: dict[str, Any] = {}
        self.url = ""

    # thread plumbing
    def _ensure_loop(self) -> asyncio.AbstractEventLoop:
        if self._loop is None:
            self._loop = asyncio.new_event_loop()
            self._thread = threading.Thread(
                target=self._loop.run_forever, name="baz-takeover-cdp", daemon=True
            )
            self._thread.start()
        return self._loop

    def run(self, coro: Any, timeout: float = 15.0) -> Any:
        future = asyncio.run_coroutine_threadsafe(coro, self._ensure_loop())
        return future.result(timeout)

    # public API (any thread)
    def attach(self, request: TakeoverRequest) -> None:
        self.request_id = request.id
        self._cdp_url = request.cdp_url
        self.run(self._attach(_pick_target(request.cdp_url, request.page_url)))

    def switch(self, target_id: str) -> None:
        self.run(self._attach(target_id))

    def stop(self) -> None:
        self.request_id = None
        if self._loop is not None:
            with contextlib.suppress(Exception):
                self.run(self._close(), timeout=5)

    def current_url(self) -> str:
        with contextlib.suppress(Exception):
            for target in _targets(self._cdp_url):
                if target.get("id") == self._target_id:
                    return str(target.get("url") or "")
        return self.url

    def send(self, method: str, params: dict[str, Any] | None = None) -> Any:
        return self.run(self._send(method, params or {}))

    # coroutines (CDP thread)
    async def _attach(self, target_id: str) -> None:
        from websockets.asyncio.client import connect  # noqa: PLC0415 - optional at import

        await self._close()
        host = urlsplit(self._cdp_url).netloc
        self._ws = await connect(
            f"ws://{host}/devtools/page/{target_id}", max_size=None, open_timeout=10
        )
        self._target_id = target_id
        self._reader = asyncio.create_task(self._read())
        await self._send("Page.enable", {})
        await self._send("Page.bringToFront", {})
        with contextlib.suppress(Exception):
            await self._send("Emulation.setFocusEmulationEnabled", {"enabled": True})
        shot = await self._send("Page.captureScreenshot", {"format": "jpeg", "quality": 75})
        if isinstance(shot, dict) and shot.get("data"):
            self._store(base64.b64decode(shot["data"]), self.meta)
        await self._send(
            "Page.startScreencast",
            {"format": "jpeg", "quality": 75, "maxWidth": 1600, "maxHeight": 1200},
        )

    async def _close(self) -> None:
        ws, self._ws = self._ws, None
        if self._reader is not None:
            self._reader.cancel()
            self._reader = None
        if ws is not None:
            with contextlib.suppress(Exception):
                await ws.send(json.dumps({"id": 0, "method": "Page.stopScreencast"}))
            with contextlib.suppress(Exception):
                await ws.close()
        for waiter in self._waiters.values():
            if not waiter.done():
                waiter.cancel()
        self._waiters.clear()

    async def _send(self, method: str, params: dict[str, Any]) -> Any:
        if self._ws is None:
            raise RuntimeError("Not attached to a tab")
        self._next_id += 1
        message_id = self._next_id
        waiter: asyncio.Future[Any] = asyncio.get_running_loop().create_future()
        self._waiters[message_id] = waiter
        await self._ws.send(json.dumps({"id": message_id, "method": method, "params": params}))
        try:
            return await asyncio.wait_for(waiter, 10)
        finally:
            self._waiters.pop(message_id, None)

    async def _read(self) -> None:
        ws = self._ws
        try:
            async for raw in ws:
                message = json.loads(raw)
                if "id" in message:
                    waiter = self._waiters.get(message["id"])
                    if waiter is not None and not waiter.done():
                        waiter.set_result(message.get("result", message.get("error")))
                    continue
                method = message.get("method")
                params = message.get("params") or {}
                if method == "Page.screencastFrame":
                    self._store(base64.b64decode(params["data"]), params.get("metadata") or {})
                    await ws.send(
                        json.dumps(
                            {
                                "id": 0,
                                "method": "Page.screencastFrameAck",
                                "params": {"sessionId": params.get("sessionId")},
                            }
                        )
                    )
                elif method == "Page.frameNavigated":
                    frame = params.get("frame") or {}
                    if not frame.get("parentId"):
                        self.url = str(frame.get("url") or "")
        except Exception:  # noqa: BLE001 - the socket closed; the page shows a stale frame
            logger.debug("takeover CDP reader stopped", exc_info=True)

    def _store(self, data: bytes, meta: dict[str, Any]) -> None:
        self.frame = data
        if meta:
            self.meta = meta
        self.frame_seq += 1


_live = _LiveSession()


def _targets(cdp_url: str) -> list[dict[str, Any]]:
    parts = urlsplit(cdp_url)
    if parts.scheme != "http" or parts.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise ValueError("The CDP relay must be an http:// loopback address")
    with urllib.request.urlopen(f"{cdp_url}/json/list", timeout=5) as response:  # noqa: S310  # nosec B310 - checked above
        data = json.loads(response.read().decode("utf-8"))
    return [t for t in data if t.get("type") == "page"]


def _pick_target(cdp_url: str, page_url: str) -> str:
    """The tab the agent is on: exact URL, then same origin, then the first real page."""
    pages = _targets(cdp_url)
    if not pages:
        raise RuntimeError("The sandbox browser has no open tab")
    origin = "{0.scheme}://{0.netloc}".format(urlsplit(page_url)) if page_url else ""
    for test in (
        lambda u: page_url and u == page_url,
        lambda u: origin and u.startswith(origin),
        lambda u: not u.startswith(("about:", "chrome:", "devtools:")),
    ):
        for target in pages:
            if test(str(target.get("url") or "")):
                return str(target["id"])
    return str(pages[0]["id"])


# --- control server -------------------------------------------------------------------

_TOKEN = secrets.token_urlsafe(24)
_server: ThreadingHTTPServer | None = None
_server_lock = threading.Lock()

_KEYS: dict[str, tuple[str, int]] = {
    "Enter": ("Enter", 13),
    "Backspace": ("Backspace", 8),
    "Tab": ("Tab", 9),
    "Escape": ("Escape", 27),
    "Delete": ("Delete", 46),
    "ArrowLeft": ("ArrowLeft", 37),
    "ArrowUp": ("ArrowUp", 38),
    "ArrowRight": ("ArrowRight", 39),
    "ArrowDown": ("ArrowDown", 40),
    "Home": ("Home", 36),
    "End": ("End", 35),
    "PageUp": ("PageUp", 33),
    "PageDown": ("PageDown", 34),
    " ": ("Space", 32),
}


def _key_events(event: dict[str, Any]) -> list[dict[str, Any]]:
    key = str(event.get("key") or "")
    modifiers = int(event.get("modifiers") or 0)
    if key in _KEYS:
        code, vk = _KEYS[key]
        base = {"key": key, "code": code, "windowsVirtualKeyCode": vk, "modifiers": modifiers}
        down = dict(base, type="rawKeyDown" if key != " " else "keyDown")
        if key in ("Enter", " "):
            down = dict(base, type="keyDown", text="\r" if key == "Enter" else " ")
        return [down, dict(base, type="keyUp")]
    if len(key) == 1:
        upper = key.upper()
        vk = ord(upper) if upper.isalnum() else 0
        base = {"key": key, "windowsVirtualKeyCode": vk, "modifiers": modifiers}
        if modifiers & 2 or modifiers & 4:  # Ctrl / Meta shortcuts: no text
            return [dict(base, type="rawKeyDown"), dict(base, type="keyUp")]
        return [dict(base, type="keyDown", text=key, unmodifiedText=key), dict(base, type="keyUp")]
    return []


def _handle_input(event: dict[str, Any]) -> None:
    kind = event.get("type")
    meta = _live.meta or {}
    width = float(meta.get("deviceWidth") or 0) or float(event.get("w") or 1)
    height = float(meta.get("deviceHeight") or 0) or float(event.get("h") or 1)
    x = float(event.get("fx", 0)) * width
    y = float(event.get("fy", 0)) * height
    modifiers = int(event.get("modifiers") or 0)
    if kind in ("down", "up", "move"):
        button = {0: "left", 1: "middle", 2: "right"}.get(int(event.get("button", 0)), "left")
        cdp_type = {"down": "mousePressed", "up": "mouseReleased", "move": "mouseMoved"}[kind]
        params: dict[str, Any] = {"type": cdp_type, "x": x, "y": y, "modifiers": modifiers}
        if kind == "move":
            params["button"] = "left" if event.get("pressed") else "none"
            params["buttons"] = 1 if event.get("pressed") else 0
        else:
            params.update(button=button, buttons=1, clickCount=int(event.get("clicks") or 1))
        _live.send("Input.dispatchMouseEvent", params)
    elif kind == "wheel":
        _live.send(
            "Input.dispatchMouseEvent",
            {
                "type": "mouseWheel",
                "x": x,
                "y": y,
                "deltaX": float(event.get("dx") or 0),
                "deltaY": float(event.get("dy") or 0),
                "modifiers": modifiers,
            },
        )
    elif kind == "key":
        for params in _key_events(event):
            _live.send("Input.dispatchKeyEvent", params)
    elif kind == "text":
        _live.send("Input.insertText", {"text": str(event.get("text") or "")[:5000]})


def _ensure_server() -> ThreadingHTTPServer:
    global _server  # noqa: PLW0603
    with _server_lock:
        if _server is None:
            _server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
            threading.Thread(
                target=_server.serve_forever, name="baz-takeover-http", daemon=True
            ).start()
            logger.info("takeover control server on 127.0.0.1:%d", _server.server_port)
        return _server


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        logger.debug("takeover http: %s", format % args)

    def _authorized(self, query: dict[str, list[str]]) -> bool:
        host = (self.headers.get("Host") or "").split(":")[0]
        if host not in ("127.0.0.1", "localhost"):
            return False  # DNS rebinding
        token = self.headers.get("X-Takeover-Token") or (query.get("t") or [""])[0]
        return secrets.compare_digest(token, _TOKEN)

    def _send(
        self, status: HTTPStatus, body: bytes, ctype: str, extra: dict[str, str] | None = None
    ) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, status: HTTPStatus, payload: Any) -> None:
        self._send(status, json.dumps(payload).encode(), "application/json")

    def do_GET(self) -> None:
        parts = urlsplit(self.path)
        query = parse_qs(parts.query)
        if not self._authorized(query):
            self._send(HTTPStatus.FORBIDDEN, b"forbidden", "text/plain")
            return
        request = get((query.get("id") or [""])[0])
        if parts.path == "/":
            if request is None:
                self._send(HTTPStatus.NOT_FOUND, b"No such takeover request", "text/plain")
                return
            template = PAGE_FILE.read_text(encoding="utf-8")
            page = template.replace("__INFO__", json.dumps(request.public())).replace(
                "__TOKEN__", _TOKEN
            )
            self._send(HTTPStatus.OK, page.encode(), "text/html; charset=utf-8")
        elif parts.path == "/frame":
            since = int((query.get("since") or ["0"])[0] or 0)
            state = request.status if request else "gone"
            if _live.frame_seq <= since or not _live.frame:
                self._send(HTTPStatus.NO_CONTENT, b"", "text/plain", {"X-State": state})
                return
            meta = _live.meta or {}
            self._send(
                HTTPStatus.OK,
                _live.frame,
                "image/jpeg",
                {
                    "X-Seq": str(_live.frame_seq),
                    "X-State": state,
                    "X-Device-Width": str(meta.get("deviceWidth") or ""),
                    "X-Device-Height": str(meta.get("deviceHeight") or ""),
                },
            )
        elif parts.path == "/tabs":
            try:
                tabs = [
                    {"id": t["id"], "title": t.get("title", ""), "url": t.get("url", "")}
                    for t in _targets(request.cdp_url if request else "")
                ]
            except Exception:  # noqa: BLE001
                tabs = []
            self._json(
                HTTPStatus.OK,
                {"tabs": tabs, "url": _live.current_url(), "current": _live._target_id},
            )
        else:
            self._send(HTTPStatus.NOT_FOUND, b"not found", "text/plain")

    def do_POST(self) -> None:
        parts = urlsplit(self.path)
        query = parse_qs(parts.query)
        if not self._authorized(query):
            self._send(HTTPStatus.FORBIDDEN, b"forbidden", "text/plain")
            return
        length = min(int(self.headers.get("Content-Length") or 0), 64 * 1024)
        try:
            body = json.loads(self.rfile.read(length) or b"{}")
        except ValueError:
            body = {}
        request = get(str(body.get("id") or ""))
        if request is None or request.status not in OPEN_STATES:
            self._json(HTTPStatus.CONFLICT, {"error": "This takeover is closed"})
            return
        action = _ACTIONS.get(parts.path)
        if action is None:
            self._send(HTTPStatus.NOT_FOUND, b"not found", "text/plain")
            return
        try:
            action(request, body)
        except Exception as exc:  # noqa: BLE001 - report to the page, keep serving
            logger.debug("takeover action failed", exc_info=True)
            self._json(HTTPStatus.BAD_GATEWAY, {"error": str(exc)[:300]})
            return
        self._json(HTTPStatus.OK, {"ok": True})


def _act_input(_request: TakeoverRequest, body: dict[str, Any]) -> None:
    for event in body.get("events") or []:
        _handle_input(event)


def _act_navigate(_request: TakeoverRequest, body: dict[str, Any]) -> None:
    url = str(body.get("url") or "").strip()
    if url:
        _live.send("Page.navigate", {"url": url if "://" in url else f"https://{url}"})


def _act_history(_request: TakeoverRequest, body: dict[str, Any]) -> None:
    step = "history.back()" if body.get("dir") == "back" else "history.forward()"
    _live.send("Runtime.evaluate", {"expression": step})


def _act_reload(_request: TakeoverRequest, _body: dict[str, Any]) -> None:
    _live.send("Page.reload", {})


def _act_switch(_request: TakeoverRequest, body: dict[str, Any]) -> None:
    _live.switch(str(body.get("target") or ""))


def _act_done(request: TakeoverRequest, body: dict[str, Any]) -> None:
    hand_back(request.id, str(body.get("note") or ""))


_ACTIONS: dict[str, Callable[[TakeoverRequest, dict[str, Any]], None]] = {
    "/input": _act_input,
    "/navigate": _act_navigate,
    "/history": _act_history,
    "/reload": _act_reload,
    "/switch": _act_switch,
    "/done": _act_done,
}
