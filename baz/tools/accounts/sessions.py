"""``login_session`` — log in once, reuse the session everywhere and across scans.

Logging in again and again is slow, burns tokens and, worse, trips the target's
"suspicious activity" defences: lockouts, cooldowns, forced CAPTCHAs, new-device
emails. So a login is captured once and replayed:

- ``save`` copies the cookies of the agent's browser context (only those of the
  site's registrable domain), the page origin's localStorage / sessionStorage and
  any auth headers the agent saw (``Authorization: Bearer ...``) into a vault
  next to the target's accounts file. The vault lives on the host, so it
  survives the scan, the container and a resume.
- ``use`` writes that state into the agent's current browser context (cookies
  over CDP, storage on the origin) and returns a ``Cookie`` header plus the saved
  headers, so curl / Python / ``repeat_request`` reuse the same session without a
  login of their own.
- ``mark`` records an expired session or a locked account (with the cooldown in
  ``notes``), so no other agent keeps hammering the login form.

Cookies are read and written over the CDP relay, at the browser level, in the
browser context of the agent's own tab: the tab is found by a marker the agent's
page sets, so two identities on the same URL in different contexts never mix.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import secrets
import time
import urllib.request
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Self
from urllib.parse import urlsplit

from agents import RunContextWrapper, function_tool

from baz.recon.inventory import host_of
from baz.tools.accounts.tools import _file_lock, _inner, _load, accounts_path
from baz.utils.secret_files import write_secret_text


if TYPE_CHECKING:
    from pathlib import Path

_COOKIE_FIELDS = ("name", "value", "domain", "path", "secure", "httpOnly", "sameSite")
_SAME_SITE = {"Strict", "Lax", "None"}
_MAX_STORAGE_CHARS = 200_000
_STATUSES = {"active", "expired", "locked", "revoked"}
# Second-level labels under which a registrable domain has three labels (example.co.uk).
_SHORT_SLDS = {"co", "com", "net", "org", "gov", "edu", "ac", "ne", "or", "go", "gob"}


def sessions_path(inner: dict[str, Any]) -> Path:
    """The vault beside the accounts file: ``sessions.json`` or ``<host>.sessions.json``."""
    accounts = accounts_path(inner)
    if accounts.name == "accounts.json":
        return accounts.with_name("sessions.json")
    return accounts.with_name(f"{accounts.stem}.sessions.json")


def site_root(host: str) -> str:
    """The registrable domain, roughly: app.eu.example.com -> example.com."""
    labels = [p for p in host.lower().strip(".").split(".") if p]
    if len(labels) <= 2 or all(p.isdigit() for p in labels):
        return ".".join(labels)
    keep = 3 if len(labels[-1]) == 2 and labels[-2] in _SHORT_SLDS else 2
    return ".".join(labels[-keep:])


def _cookie_belongs(domain: str, root: str) -> bool:
    domain = domain.lower().lstrip(".")
    return domain == root or domain.endswith("." + root)


def _clean_cookie(cookie: dict[str, Any]) -> dict[str, Any]:
    kept = {k: cookie[k] for k in _COOKIE_FIELDS if k in cookie}
    if kept.get("sameSite") not in _SAME_SITE:
        kept.pop("sameSite", None)
    expires = cookie.get("expires")
    if isinstance(expires, int | float) and expires > 0:
        kept["expires"] = expires
    return kept


def cookie_header(cookies: list[dict[str, Any]], host: str) -> str:
    """The ``Cookie`` header a request to ``host`` would carry (path and Secure aside)."""
    host = host.lower()
    pairs = []
    for c in cookies:
        domain = str(c.get("domain") or "").lower()
        bare = domain.lstrip(".")
        host_only = not domain.startswith(".")
        if host == bare or (not host_only and host.endswith("." + bare)):
            pairs.append(f"{c.get('name')}={c.get('value')}")
    return "; ".join(pairs)


def _age(saved_at: str) -> str:
    with contextlib.suppress(ValueError):
        seconds = (datetime.now(UTC) - datetime.fromisoformat(saved_at)).total_seconds()
        if seconds < 3600:
            return f"{int(seconds // 60)} min"
        if seconds < 172_800:
            return f"{seconds / 3600:.1f} h"
        return f"{seconds / 86_400:.1f} days"
    return "unknown"


def _parse_headers(text: str) -> dict[str, str]:
    headers: dict[str, str] = {}
    for line in text.replace("\r", "").split("\n"):
        name, sep, value = line.partition(":")
        if sep and name.strip() and value.strip():
            headers[name.strip()] = value.strip()
    return headers


def _result(**payload: Any) -> str:
    return json.dumps(payload, ensure_ascii=False, default=str)


# --- CDP (browser level, through the host's loopback relay) ---------------------------


class _Browser:
    """A browser-level CDP connection with flat sessions for per-tab calls."""

    def __init__(self, cdp_url: str) -> None:
        parts = urlsplit(cdp_url)
        if parts.scheme != "http" or parts.hostname not in ("127.0.0.1", "localhost", "::1"):
            raise ValueError("The CDP relay must be an http:// loopback address")
        self._netloc = parts.netloc
        self._ws: Any = None
        self._next = 0

    async def __aenter__(self) -> Self:
        from websockets.asyncio.client import connect  # noqa: PLC0415 - optional at import

        url = f"http://{self._netloc}/json/version"
        with urllib.request.urlopen(url, timeout=5) as response:  # noqa: S310  # nosec B310 - loopback, checked above
            version = json.loads(response.read().decode("utf-8"))
        path = urlsplit(str(version.get("webSocketDebuggerUrl") or "")).path
        if not path:
            raise RuntimeError("The sandbox browser exposes no browser-level CDP endpoint")
        self._ws = await connect(f"ws://{self._netloc}{path}", max_size=None, open_timeout=10)
        return self

    async def __aexit__(self, *_exc: object) -> None:
        if self._ws is not None:
            with contextlib.suppress(Exception):
                await self._ws.close()

    async def send(
        self, method: str, params: dict[str, Any] | None = None, session_id: str = ""
    ) -> dict[str, Any]:
        self._next += 1
        message: dict[str, Any] = {"id": self._next, "method": method, "params": params or {}}
        if session_id:
            message["sessionId"] = session_id
        await self._ws.send(json.dumps(message))
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            raw = await asyncio.wait_for(self._ws.recv(), max(0.1, deadline - time.monotonic()))
            reply = json.loads(raw)
            if reply.get("id") != self._next:
                continue  # an event or a late reply
            if "error" in reply:
                raise RuntimeError(f"{method}: {reply['error'].get('message')}")
            return dict(reply.get("result") or {})
        raise TimeoutError(method)

    async def context_of_marked_page(self, marker: str) -> str:
        """The browserContextId of the page whose ``window.__bazSession`` is ``marker``."""
        targets = (await self.send("Target.getTargets")).get("targetInfos") or []
        for target in targets:
            if target.get("type") != "page":
                continue
            attached = await self.send(
                "Target.attachToTarget", {"targetId": target["targetId"], "flatten": True}
            )
            session = str(attached.get("sessionId") or "")
            try:
                found = await self.send(
                    "Runtime.evaluate",
                    {"expression": "window.__bazSession || ''", "returnByValue": True},
                    session,
                )
            except (RuntimeError, TimeoutError):
                continue
            finally:
                with contextlib.suppress(Exception):
                    await self.send("Target.detachFromTarget", {"sessionId": session})
            if (found.get("result") or {}).get("value") == marker:
                return str(target.get("browserContextId") or "")
        raise RuntimeError("Could not find your tab in the sandbox browser")


def _decode(text: str) -> Any:
    value: Any = text
    for _ in range(2):
        if not isinstance(value, str):
            break
        try:
            value = json.loads(value)
        except ValueError:
            break
    return value


async def _my_context(runtime: Any, me: str, cdp_url: str) -> tuple[_Browser, str]:
    marker = secrets.token_hex(8)
    await runtime.evaluate(me, f"() => {{ window.__bazSession = '{marker}'; return true; }}")
    browser = _Browser(cdp_url)
    await browser.__aenter__()
    try:
        return browser, await browser.context_of_marked_page(marker)
    except BaseException:
        await browser.__aexit__()
        raise


async def _storage_of_page(runtime: Any, me: str) -> dict[str, Any]:
    raw = await runtime.evaluate(
        me,
        "() => JSON.stringify({origin: location.origin, url: location.href, "
        "local: Object.fromEntries(Object.entries(localStorage)), "
        "session: Object.fromEntries(Object.entries(sessionStorage))})",
    )
    data = _decode(raw)
    if not isinstance(data, dict):
        return {}
    if len(json.dumps(data)) > _MAX_STORAGE_CHARS:
        data["local"], data["session"] = {}, {}
        data["truncated"] = True
    return data


async def _restore_storage(runtime: Any, me: str, entry: dict[str, Any]) -> None:
    storage = entry.get("storage") or {}
    origin = str(storage.get("origin") or "")
    if not origin or not (storage.get("local") or storage.get("session")):
        return
    current = await runtime.current_url(me)
    if not current.startswith(origin):
        await runtime.navigate(me, origin + "/")
    payload = json.dumps(
        {"local": storage.get("local") or {}, "session": storage.get("session") or {}}
    )
    await runtime.evaluate(
        me,
        f"() => {{ const s = {payload}; "
        "for (const [k, v] of Object.entries(s.local)) localStorage.setItem(k, v); "
        "for (const [k, v] of Object.entries(s.session)) sessionStorage.setItem(k, v); "
        "return true; }",
    )


# --- vault ----------------------------------------------------------------------------


def _find(entries: list[dict[str, Any]], site: str, email: str) -> int:
    for i, entry in enumerate(entries):
        if entry.get("site") == site and str(entry.get("email")).lower() == email.lower():
            return i
    return -1


def _summary(entry: dict[str, Any]) -> dict[str, Any]:
    return {
        "site": entry.get("site"),
        "email": entry.get("email"),
        "role": entry.get("role", ""),
        "status": entry.get("status", "active"),
        "context": entry.get("context", ""),
        "saved_at": entry.get("saved_at"),
        "age": _age(str(entry.get("saved_at") or "")),
        "cookies": len(entry.get("cookies") or []),
        "headers": sorted((entry.get("headers") or {}).keys()),
        "notes": entry.get("notes", ""),
    }


@function_tool(timeout=90)
async def login_session(
    ctx: RunContextWrapper,
    action: str = "list",
    site: str = "",
    email_address: str = "",
    headers: str = "",
    role: str = "",
    status: str = "",
    notes: str = "",
    context: str = "",
) -> str:
    """Saved logins: log in ONCE per account, then reuse the session (also across scans).

    Repeated logins get test accounts locked, rate-limited or flagged as suspicious.
    Before ANY login, ``list`` and ``use``; log in only when there is no saved session
    or ``use`` leaves you logged out. Right after every successful login, ``save``.

    - ``list``: saved sessions of this target (``site`` narrows it): status, age,
      the isolated browser context they belong in, which headers are stored.
    - ``save``: capture the session of your current tab (its browser context's
      cookies for the site's domain, the page's localStorage / sessionStorage) plus
      ``headers`` you saw the app send (one per line, e.g.
      ``Authorization: Bearer eyJ...``). Be on the logged-in app page first.
    - ``use``: put the saved session into your current tab's context and reload the
      app; returns a ``Cookie`` header and the saved headers for curl / Python /
      ``repeat_request``. Then check you are logged in (``browser_snapshot``).
      Open the tab in the account's own context first:
      ``browser_tabs(action="new", isolatedContext="<context>")``. Without a browser,
      ``use`` still returns the headers.
    - ``mark``: set ``status`` to expired (session dead, someone must log in again),
      locked (account locked or in a cooldown: say until when in ``notes``) or
      revoked (you logged out / changed the password on purpose), or active.

    Args:
        action: list, save, use or mark.
        site: Host the session is for (app.example.com).
        email_address: The account (as saved with test_accounts).
        headers: save: auth headers to replay, one "Name: value" per line.
        role: attacker, victim, admin... (what the account is for).
        status: mark: active, expired, locked or revoked.
        notes: Anything the next agent needs (cooldown end, MFA, tenant id).
        context: save: the isolated browser context name this account lives in
            (default: the role, else the email's local part).
    """
    inner = _inner(ctx)
    path = sessions_path(inner)
    site_key = host_of(site) or site.strip().lower()
    email = email_address.strip()
    if action == "list":
        entries = [e for e in _load(path) if not site_key or e.get("site") == site_key]
        return _result(sessions=[_summary(e) for e in entries], file=str(path))
    if action not in ("save", "use", "mark"):
        return _result(error="action must be list, save, use or mark")
    if not (site_key and email):
        return _result(error=f"{action} needs site and email_address")
    me = str(inner.get("agent_id") or "")
    if action == "mark":
        return _mark(path, site_key, email, status, notes, me)
    runtime = inner.get("browser_runtime")
    stack = await runtime.ready() if runtime is not None else None
    cdp_url = str(getattr(stack, "cdp_url", "") or "")
    if action == "use":
        return await _use(path, site_key, email, runtime, me, cdp_url)
    entry = {
        "site": site_key,
        "email": email,
        "role": role.strip(),
        "context": context.strip() or role.strip() or email.split("@")[0],
        "status": "active",
        "headers": _parse_headers(headers),
        "notes": notes.strip(),
        "saved_by": me,
    }
    return await _save(path, entry, runtime, me, cdp_url)


def _write(path: Path, entries: list[dict[str, Any]]) -> None:
    write_secret_text(path, json.dumps(entries, indent=2, ensure_ascii=False))


def _mark(path: Path, site: str, email: str, status: str, notes: str, me: str) -> str:
    if status not in _STATUSES:
        return _result(error=f"status must be one of {sorted(_STATUSES)}")
    with _file_lock:
        entries = _load(path)
        i = _find(entries, site, email)
        if i < 0:
            entries.append({"site": site, "email": email, "cookies": []})
            i = len(entries) - 1
        entries[i].update(
            status=status,
            notes=notes.strip() or entries[i].get("notes", ""),
            marked_at=datetime.now(UTC).isoformat(timespec="seconds"),
            marked_by=me,
        )
        _write(path, entries)
    return _result(marked=email, site=site, status=status)


async def _save(path: Path, entry: dict[str, Any], runtime: Any, me: str, cdp_url: str) -> str:
    if not cdp_url:
        return _result(error="save needs the sandbox browser (with its CDP relay).")
    site = str(entry["site"])
    browser, context_id = await _my_context(runtime, me, cdp_url)
    try:
        try:
            got = await browser.send("Storage.getCookies", {"browserContextId": context_id})
        except RuntimeError:
            got = await browser.send("Storage.getCookies")
    finally:
        await browser.__aexit__()
    root = site_root(site)
    cookies = [
        _clean_cookie(c)
        for c in got.get("cookies") or []
        if _cookie_belongs(str(c.get("domain") or ""), root)
    ]
    storage = await _storage_of_page(runtime, me)
    if not (cookies or storage.get("local") or storage.get("session") or entry["headers"]):
        return _result(
            error=f"No cookies or storage for {root} in your tab's context. Save from the "
            "logged-in app page, in the tab you logged in with."
        )
    entry.update(
        cookies=cookies,
        storage=storage,
        landing_url=storage.get("url") or f"https://{site}/",
        saved_at=datetime.now(UTC).isoformat(timespec="seconds"),
    )
    with _file_lock:
        entries = _load(path)
        i = _find(entries, site, str(entry["email"]))
        if i >= 0:
            old = entries[i]
            for key in ("role", "headers", "notes"):
                entry[key] = entry[key] or old.get(key) or entry[key]
            entries[i] = entry
        else:
            entries.append(entry)
        _write(path, entries)
    return _result(saved=_summary(entry))


async def _use(path: Path, site: str, email: str, runtime: Any, me: str, cdp_url: str) -> str:
    entries = _load(path)
    i = _find(entries, site, email)
    if i < 0:
        return _result(
            error=f"No saved session for {email} on {site}. Log in once, then save.",
            saved=[_summary(e) for e in entries if e.get("site") == site],
        )
    entry = entries[i]
    if entry.get("status") in ("locked", "revoked"):
        return _result(
            error=f"This session is marked {entry.get('status')}: {entry.get('notes', '')}. "
            "Do not log in with this account now; use another saved account.",
            session=_summary(entry),
        )
    out: dict[str, Any] = {
        "session": _summary(entry),
        "cookie_header": cookie_header(entry.get("cookies") or [], site),
        "headers": entry.get("headers") or {},
        "browser": "No browser here: use cookie_header and headers in your requests.",
    }
    if cdp_url:
        browser, context_id = await _my_context(runtime, me, cdp_url)
        try:
            params: dict[str, Any] = {"cookies": entry.get("cookies") or []}
            if context_id:
                params["browserContextId"] = context_id
            await browser.send("Storage.setCookies", params)
        finally:
            await browser.__aexit__()
        await _restore_storage(runtime, me, entry)
        await runtime.navigate(me, str(entry.get("landing_url") or f"https://{site}/"))
        out["browser"] = (
            "Session loaded into your tab's context and the app reloaded. Take a "
            "browser_snapshot: logged in -> carry on; login page -> the session expired: "
            "mark it expired, log in once, save again."
        )
    return _result(**out)
