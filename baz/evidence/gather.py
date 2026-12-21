"""Move evidence out of the sandbox: files, proxy exchanges, screenshots.

Low-level helpers for :mod:`baz.evidence.pipeline` and
:mod:`baz.evidence.capture`. Nothing here runs while an agent explores — the
pipeline calls these once, when a confirmed finding is filed:

- :func:`read_any_from_sandbox` reads a file from anywhere in the sandbox (the
  SDK's ``read`` only reaches ``/workspace``; ``/tmp`` falls back to ``exec``);
- :func:`copy_evidence_files` copies agent-named files into the finding folder;
- :func:`capture_http_exchange` / :func:`capture_recent_exchanges` store proxy
  exchanges as ``.http`` files;
- :func:`collect_screenshots` is used only to backfill findings filed by older
  builds.
"""

from __future__ import annotations

import base64
import binascii
import logging
import re
import shlex
from typing import Any
from urllib.parse import urlsplit

from baz.browser.stack import WORKSPACE_ROOT
from baz.evidence.store import read_png_from_sandbox
from baz.tools.proxy import caido_api


logger = logging.getLogger(__name__)

_SCREENSHOT_DIRNAME = ".agent-browser-screenshots"
_CLAIMED_DIRNAME = ".claimed"
_IMAGE_SUFFIXES = (".png", ".jpg", ".jpeg", ".webp")
_SCRIPT_SUFFIXES = (".py", ".sh", ".js", ".rb", ".go", ".php", ".pl")

MAX_SCREENSHOTS_PER_FINDING = 6
SCREENSHOT_MAX_AGE_MINUTES = 45
MAX_AUTO_EXCHANGES = 3
MAX_EVIDENCE_FILE_BYTES = 50 * 1024 * 1024
"""Upper bound on one copied file. Enough for a real export or a capture; a
larger file is a dump, which proves no more than a bounded sample does."""


async def collect_screenshots(
    bundle: Any,
    sandbox_session: Any,
    *,
    limit: int = MAX_SCREENSHOTS_PER_FINDING,
) -> int:
    """Pull the newest unclaimed browser screenshots into the bundle.

    Each collected file is then moved into a ``.claimed`` subfolder in the
    sandbox, so the next finding does not attach it again. Only screenshots from
    the last :data:`SCREENSHOT_MAX_AGE_MINUTES` are considered: older ones
    belong to exploration, not to the finding being filed.
    """
    paths = await _recent_screenshots(sandbox_session, limit=limit)
    collected = 0
    taken: list[str] = []
    for path in paths:
        data = await read_png_from_sandbox(sandbox_session, path)
        if not data:
            data = await read_any_from_sandbox(sandbox_session, path)
        if not data:
            continue
        try:
            bundle.capture_screenshot(data, label=screenshot_label(path), url="")
        except (OSError, ValueError):
            logger.exception("could not store screenshot %s", path)
            continue
        collected += 1
        taken.append(path)
    if taken:
        await _mark_claimed(sandbox_session, taken, getattr(bundle, "finding_id", "finding"))
    return collected


async def _recent_screenshots(session: Any, *, limit: int) -> list[str]:
    """Newest-last list of unclaimed screenshot paths, at most ``limit``."""
    directory = f"{WORKSPACE_ROOT}/{_SCREENSHOT_DIRNAME}"
    exec_fn = getattr(session, "exec", None)
    if callable(exec_fn):
        command = (
            f"find {shlex.quote(directory)} -maxdepth 1 -type f "
            r"\( -iname '*.png' -o -iname '*.jpg' -o -iname '*.jpeg' -o -iname '*.webp' \) "
            f"-mmin -{SCREENSHOT_MAX_AGE_MINUTES} -printf '%T@ %p\\n' 2>/dev/null "
            f"| sort -n | tail -n {int(limit)}"
        )
        try:
            result = await exec_fn("sh", "-c", command)
            text = _text(getattr(result, "stdout", b""))
            found = [line.split(" ", 1)[1] for line in text.splitlines() if " " in line]
            if found or getattr(result, "exit_code", 0) == 0:
                return found
        except Exception:
            logger.debug("screenshot find failed; falling back to ls", exc_info=True)
    try:
        entries = await session.ls(directory)
    except Exception:
        logger.debug("no sandbox screenshot directory at %s", directory, exc_info=True)
        return []
    paths: list[str] = []
    for entry in entries or []:
        name = getattr(entry, "path", None) or getattr(entry, "name", "")
        if isinstance(name, str) and name.lower().endswith(_IMAGE_SUFFIXES):
            paths.append(name if name.startswith("/") else f"{directory}/{name}")
    return sorted(paths)[-limit:]


async def _mark_claimed(session: Any, paths: list[str], finding_id: str) -> None:
    exec_fn = getattr(session, "exec", None)
    if not callable(exec_fn):
        return
    target = f"{WORKSPACE_ROOT}/{_SCREENSHOT_DIRNAME}/{_CLAIMED_DIRNAME}/{finding_id}"
    command = (
        f"mkdir -p {shlex.quote(target)} && mv -f -- "
        + " ".join(shlex.quote(p) for p in paths)
        + f" {shlex.quote(target)}/"
    )
    try:
        await exec_fn("sh", "-c", command)
    except Exception:
        logger.debug("could not mark screenshots claimed", exc_info=True)


def screenshot_label(container_path: str) -> str:
    """Human label for a screenshot, from its filename."""
    stem = re.split(r"[\\/]", container_path)[-1].rsplit(".", 1)[0]
    # The bundle numbers artifacts itself; an agent's own "01-" prefix would
    # otherwise come out as "01-01-before.png".
    stem = re.sub(r"^\d+[-_ .]+", "", stem)
    return stem.replace("_", " ").replace("-", " ").strip() or "screenshot"


async def fetch_exchange(exchange_id: str) -> tuple[str, str]:
    """The raw request and response of one proxied exchange, from history."""
    texts: list[str] = []
    for part in ("request", "response"):
        result = await caido_api.view_request(exchange_id, part=part)
        raw = getattr(getattr(result, part, None), "raw", None)
        texts.append(
            bytes(raw).decode("utf-8", errors="replace")
            if isinstance(raw, (bytes, bytearray))
            else ""
        )
    return texts[0], texts[1]


async def capture_http_exchange(bundle: Any, exchange_id: str) -> None:
    """Store one proxied request and its response as ``.http`` files."""
    request_result = await caido_api.view_request(exchange_id, part="request")
    raw_request = getattr(getattr(request_result, "request", None), "raw", None)
    if isinstance(raw_request, (bytes, bytearray)) and raw_request:
        bundle.record_text(
            raw_request.decode("utf-8", errors="replace"),
            filename=f"request-{_slug(exchange_id)}.http",
            kind="http",
            label=f"request {exchange_id[:8]}",
        )

    response_result = await caido_api.view_request(exchange_id, part="response")
    raw_response = getattr(getattr(response_result, "response", None), "raw", None)
    if isinstance(raw_response, (bytes, bytearray)) and raw_response:
        bundle.record_text(
            raw_response.decode("utf-8", errors="replace"),
            filename=f"response-{_slug(exchange_id)}.http",
            kind="http",
            label=f"response {exchange_id[:8]}",
        )


async def capture_recent_exchanges(
    bundle: Any,
    *,
    target: str | None,
    endpoint: str | None,
    limit: int = MAX_AUTO_EXCHANGES,
) -> int:
    """Attach the newest exchanges Caido saw for the finding's own endpoint.

    Used only when the agent cited none: the request that proved the bug is
    almost always among the last few sent to the endpoint it is about.
    """
    httpql = exchange_filter(target, endpoint)
    if httpql is None:
        return 0
    connection = await caido_api.list_requests(httpql_filter=httpql, first=limit)
    count = 0
    for edge in list(getattr(connection, "edges", None) or [])[:limit]:
        request = getattr(getattr(edge, "node", None), "request", None)
        request_id = getattr(request, "id", None)
        if not request_id:
            continue
        try:
            await capture_http_exchange(bundle, str(request_id))
        except Exception:
            logger.debug("could not capture exchange %s", request_id, exc_info=True)
            continue
        count += 1
    return count


def exchange_filter(target: str | None, endpoint: str | None) -> str | None:
    """HTTPQL for the finding's host and path, or None without a host."""
    host = ""
    path = ""
    for candidate in (endpoint, target):
        if not candidate:
            continue
        text = candidate.strip()
        if "://" in text:
            parts = urlsplit(text)
            host = host or (parts.hostname or "")
            path = path or (parts.path if parts.path not in ("", "/") else "")
        elif text.startswith("/"):
            path = path or text.split("?", 1)[0]
        elif text and not host:
            host = text.split("/", 1)[0].split(":", 1)[0]
    if not host or not re.fullmatch(r"[A-Za-z0-9.\-]+", host):
        return None
    clauses = [f'req.host.eq:"{host}"']
    path = path.split("?", 1)[0]
    if path and re.fullmatch(r"[A-Za-z0-9._~/\-%]+", path):
        clauses.append(f'req.path.cont:"{path}"')
    return " AND ".join(clauses)


async def copy_evidence_files(
    bundle: Any,
    *,
    sandbox_session: Any,
    paths: list[str] | None,
) -> list[str]:
    """Copy agent-named sandbox files into the finding folder, any type at all.

    The bug decides the evidence: a CSV export for a data-exposure finding, a
    PCAP for a protocol issue, a spreadsheet for a business-logic abuse. So the
    extension is preserved and nothing is parsed. Paths anywhere in the sandbox
    work — ``/workspace``, ``/tmp``, the home directory.
    """
    warnings: list[str] = []
    for raw in paths or []:
        if not isinstance(raw, str) or not raw.strip():
            continue
        container_path = raw.strip()
        name = safe_name(container_path)
        if not name:
            warnings.append(f"Ignored evidence path with no filename: {container_path}")
            continue
        if name.lower().endswith(_SCRIPT_SUFFIXES):
            warnings.append(
                f"{container_path} was not attached: a PoC script goes in the folder only "
                "when an evidence step runs it, so the screenshot and the file always match. "
                f'Add a step {{"kind": "command", "command": "python3 {container_path} ..."}} '
                "via capture_evidence; the harness attaches it as poc.py."
            )
            continue
        data = await read_any_from_sandbox(sandbox_session, container_path)
        if data is None:
            warnings.append(f"Could not read evidence file inside the sandbox: {container_path}")
            continue
        if name.lower().endswith(_IMAGE_SUFFIXES):
            try:
                bundle.capture_screenshot(data, label=screenshot_label(container_path))
                continue
            except (OSError, ValueError):
                logger.debug("image %s stored raw", container_path, exc_info=True)
        target = bundle.root / _unique_name(bundle.root, name)
        try:
            target.write_bytes(data)
        except OSError:
            logger.exception("could not write evidence file %s", target)
            warnings.append(f"Could not store evidence file: {container_path}")
            continue
        bundle.register(target, kind="file", label=name, step=bundle.next_step("file"))
    return warnings


def safe_name(container_path: str) -> str:
    """A filename safe to write into the bundle, taken from the sandbox path."""
    name = re.split(r"[\\/]", container_path.strip())[-1].strip()
    name = re.sub(r'[\x00-\x1f<>:"|?*]', "_", name)
    return name[:120]


def _unique_name(root: Any, name: str) -> str:
    if not (root / name).exists():
        return name
    stem, dot, ext = name.rpartition(".")
    base = stem if dot else name
    suffix = f".{ext}" if dot else ""
    for index in range(2, 1000):
        candidate = f"{base}-{index}{suffix}"
        if not (root / candidate).exists():
            return candidate
    return name


async def read_any_from_sandbox(session: Any, container_path: str) -> bytes | None:
    """Read arbitrary bytes out of the sandbox; ``None`` when unreadable.

    The SDK's ``read`` only reaches the workspace (it rejects ``/tmp/x`` as a
    non-relative manifest path), while agents routinely save proof to ``/tmp``
    or their home directory. So a failed read falls back to streaming the file
    through ``base64`` over ``exec``, bounded by :data:`MAX_EVIDENCE_FILE_BYTES`.
    """
    if session is None:
        return None
    try:
        handle = await session.read(container_path)
        data = handle.read()
        if isinstance(data, str):
            return data.encode("utf-8", errors="surrogateescape")
        if data:
            return bytes(data)
    except Exception:
        logger.debug("direct read failed for %s; trying exec", container_path, exc_info=True)
    return await _read_via_exec(session, container_path)


async def _read_via_exec(session: Any, container_path: str) -> bytes | None:
    exec_fn = getattr(session, "exec", None)
    if not callable(exec_fn):
        return None
    quoted = shlex.quote(container_path)
    command = (
        f"test -f {quoted} && "
        f"[ $(stat -c %s {quoted}) -le {MAX_EVIDENCE_FILE_BYTES} ] && "
        f"base64 -w0 -- {quoted}"
    )
    try:
        result = await exec_fn("sh", "-c", command)
    except Exception:
        logger.debug("exec read failed for %s", container_path, exc_info=True)
        return None
    if getattr(result, "exit_code", 1) != 0:
        return None
    encoded = _text(getattr(result, "stdout", b"")).strip()
    if not encoded:
        return None
    try:
        return base64.b64decode(encoded, validate=False)
    except (binascii.Error, ValueError):
        return None


def _text(raw: Any) -> str:
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw).decode("utf-8", errors="replace")
    return str(raw or "")


def _slug(value: str) -> str:
    """Filesystem-safe fragment for an artifact filename."""
    cleaned = re.sub(r"[^A-Za-z0-9]+", "-", value).strip("-").lower()
    return cleaned[:48] or "artifact"
