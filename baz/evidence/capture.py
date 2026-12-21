"""Capture a confirmed finding's proof, once, by re-running what proved it.

Evidence is not collected while an agent explores — most of that is dead ends.
It is collected when the agent files a confirmed finding: the agent states the
steps that prove it (the same steps a hunter writes under "Steps to
Reproduce"), and the harness **re-runs each one** and records what it produced.
So every artifact is fresh, real, and known to work: a step whose ``expect``
text does not appear is marked failed and is not cited as proof.

Step kinds, each producing the picture a triager expects for it:

``command``  a shell command in the sandbox (``curl -i ...``, ``python3 poc.py``)
             -> terminal screenshot + full output; a PoC script it runs is
             attached as a file.
``http``     a raw HTTP request, sent through the scan proxy
             -> request/response screenshot + ``.http`` files; a binary or large
             response body (an ``.xlsx`` export, a PDF, a dump) is saved as the
             file itself.
``browser``  a URL and/or a script, in the agent's own logged-in browser tab
             -> browser screenshot with the address bar, plus the console
             output of the script.
``file``     a file the exploit produced, anywhere in the sandbox -> copied.

Mark a baseline/negative control with ``"control": true`` (the 403 before the
bypass, the blocked origin) — triagers trust a finding that shows both sides.
"""

from __future__ import annotations

import csv
import json
import logging
import re
import shlex
from dataclasses import asdict, dataclass, field
from typing import Any
from urllib.parse import urlsplit

from baz.evidence import gather, render
from baz.evidence.gather import read_any_from_sandbox, safe_name


logger = logging.getLogger(__name__)

MAX_STEPS = 10
STEP_TIMEOUT_SECONDS = 90
EXCERPT_LINES = 24
TEXT_LIMIT = 400_000
KINDS = ("command", "http", "browser", "file", "exchange", "screenshot")
LIVE_KINDS = ("exchange", "screenshot")
"""Kinds taken from what already happened, never re-run: a request/response from
the proxy history, and a screenshot the agent took at the moment of the bug."""

_SCRIPT_PATH = re.compile(
    r"(?<![\w/])((?:/workspace|/tmp|/home/pentester)/[\w./-]+\.(?:py|sh|js|rb|go|php))"
)
_CT_EXT = {
    "spreadsheetml": "xlsx",
    "ms-excel": "xls",
    "wordprocessingml": "docx",
    "pdf": "pdf",
    "zip": "zip",
    "json": "json",
    "csv": "csv",
    "xml": "xml",
    "png": "png",
    "jpeg": "jpg",
    "html": "html",
    "javascript": "js",
    "plain": "txt",
    "sql": "sql",
    "octet-stream": "bin",
}


@dataclass(slots=True)
class StepResult:
    number: int
    title: str
    kind: str
    control: bool = False
    shows: str = ""
    ok: bool = False
    expect: str | None = None
    command: str = ""
    request: str = ""
    url: str = ""
    script: str = ""
    path: str = ""
    observed: str = ""
    error: str = ""
    artifacts: list[dict[str, str]] = field(default_factory=list)
    scripts: list[list[str]] = field(default_factory=list)
    """``[sandbox path, attached name]`` for each script the step ran, so the
    report can name the attached file wherever the agent cited the sandbox path."""

    def to_record(self) -> dict[str, Any]:
        return asdict(self)


def normalize_steps(raw: Any) -> tuple[list[dict[str, Any]], list[str]]:
    """Validate agent-supplied steps; return (steps, errors)."""
    if raw is None:
        return [], []
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except json.JSONDecodeError:
            return [], ["evidence_steps must be a list of step objects"]
    if not isinstance(raw, list):
        return [], ["evidence_steps must be a list of step objects"]
    steps: list[dict[str, Any]] = []
    errors: list[str] = []
    for index, step in enumerate(raw[:MAX_STEPS], start=1):
        if not isinstance(step, dict):
            errors.append(f"step {index}: must be an object")
            continue
        kind = str(step.get("kind") or "").strip().lower()
        if kind not in KINDS:
            errors.append(f"step {index}: kind must be one of {', '.join(KINDS)}")
            continue
        needed = {
            "command": "command",
            "http": "request",
            "file": "path",
            "exchange": "id",
            "screenshot": "path",
        }.get(kind)
        if needed and not str(step.get(needed) or "").strip():
            errors.append(f"step {index} ({kind}): '{needed}' is required")
            continue
        if kind == "browser" and not (step.get("url") or step.get("script")):
            errors.append(f"step {index} (browser): give 'url', 'script', or both")
            continue
        steps.append(step)
    if len(raw) > MAX_STEPS:
        errors.append(f"only the first {MAX_STEPS} evidence steps are captured")
    return steps, errors


async def capture_steps(
    bundle: Any,
    steps: list[dict[str, Any]],
    *,
    sandbox_session: Any,
    browser_runtime: Any = None,
    agent_id: str = "agent",
    start_number: int = 1,
) -> list[StepResult]:
    """Run each step once and store what it proves in ``bundle``."""
    results: list[StepResult] = []
    for offset, step in enumerate(steps):
        number = start_number + offset
        result = StepResult(
            number=number,
            title=" ".join(str(step.get("title") or f"Step {number}").split())[:160],
            kind=str(step.get("kind")).lower(),
            control=bool(step.get("control")),
            shows=" ".join(str(step.get("shows") or "").split())[:300],
            expect=(str(step["expect"]) if step.get("expect") not in (None, "") else None),
        )
        try:
            if result.kind == "command":
                await _run_command(bundle, step, result, sandbox_session)
            elif result.kind == "http":
                await _run_http(bundle, step, result, sandbox_session)
            elif result.kind == "browser":
                await _run_browser(bundle, step, result, browser_runtime, agent_id)
            elif result.kind == "exchange":
                await _from_exchange(bundle, step, result)
            elif result.kind == "screenshot":
                await _from_screenshot(bundle, step, result, sandbox_session)
            else:
                await _copy_file(bundle, step, result, sandbox_session)
        except Exception as exc:
            logger.exception("evidence step %d failed", number)
            result.ok = False
            result.error = f"{type(exc).__name__}: {exc}"[:400]
        bundle.record(
            f"step {number} ({result.kind}) {'passed' if result.ok else 'FAILED'}: {result.title}"
        )
        results.append(result)
    return results


# -- command ------------------------------------------------------------------------


async def _run_command(bundle: Any, step: dict[str, Any], result: StepResult, session: Any) -> None:
    """Run a command step exactly as the triager will run it.

    A script the command runs is staged under its submission name (``poc.py``,
    then ``poc_2.py``...) in a clean folder named after the finding, the command
    is rewritten to call it by that name, and it runs from that folder. So the
    screenshot shows ``python3 poc.py ...`` and the ``poc.py`` in the finding
    folder is byte-for-byte the file that produced the output — never a
    differently named or edited copy.
    """
    original = str(step["command"]).strip()
    staged = await _stage_scripts(bundle, original, session)
    command = original
    workdir = "/workspace"
    prompt = "pentester@baz-sandbox:/workspace$ "
    if staged:
        folder = _finding_folder(bundle)
        workdir = f"{STAGE_ROOT}/{folder}"
        prompt = f"pentester@baz-sandbox:~/{folder}$ "
        for sandbox_path, name, _ in staged:
            command = re.sub(rf"(?<![\w/]){re.escape(sandbox_path)}(?![\w./-])", name, command)
    result.command = command
    result.scripts = [[sandbox_path, name] for sandbox_path, name, _ in staged]
    wrapped = (
        f"cd {shlex.quote(workdir)} && "
        f"timeout {STEP_TIMEOUT_SECONDS} bash -lc {shlex.quote(command)} 2>&1"
    )
    output = await session.exec("bash", "-c", wrapped)
    text = _text(getattr(output, "stdout", b""))[:TEXT_LIMIT]
    exit_code = getattr(output, "exit_code", None)
    result.ok = _passed(text, result.expect, exit_code)
    result.observed = excerpt(text, result.expect)
    if staged and not result.ok:
        result.error = (
            f"the PoC failed when run as `{command}` from its own clean folder. Make it "
            "self-contained: absolute paths for any input files, credentials passed as "
            "arguments or environment variables, no reliance on the current directory"
        )
    stem = _stem(result)
    image = render.render_terminal(
        command,
        text,
        title=f"Step {result.number} · {result.title}",
        expect=result.expect,
        exit_code=exit_code,
        prompt=prompt,
    )
    _attach(bundle, f"{stem}.png", image, "screenshot", result, result.shows or "terminal output")
    if text.count("\n") > render.MAX_LINES:
        _attach(
            bundle,
            f"{stem}-output.txt",
            text.encode("utf-8"),
            "console",
            result,
            "full terminal output",
        )
    for _, name, data in staged:
        caption = f"PoC script — the exact file run in step {result.number} (`{command}`)"
        _attach_script(bundle, name, data, result, caption)


STAGE_ROOT = "/workspace/.findings"
"""Sandbox folder where each finding's PoC scripts are staged and run from."""

_POC_FILE = re.compile(r"^poc(?:_(\d+))?\.[a-z]+$")


def _finding_folder(bundle: Any) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", bundle.root.name) or "finding"


def poc_name_for(root: Any, data: bytes, ext: str) -> str:
    """The submission name for a script: reuse an identical one, else the next free.

    ``poc.<ext>`` first, then ``poc_2.<ext>``, ``poc_3.<ext>``... A script whose
    bytes match one already in the folder keeps that name, so running the same
    PoC in several steps attaches one file, not ``poc-2.py`` copies.
    """
    existing = sorted(
        (path for path in root.iterdir() if path.is_file() and _POC_FILE.match(path.name)),
        key=lambda path: int(_POC_FILE.match(path.name).group(1) or 1),  # type: ignore[union-attr]
    )
    for path in existing:
        if path.suffix.lstrip(".") == ext and path.read_bytes() == data:
            return str(path.name)
    used = {int(_POC_FILE.match(path.name).group(1) or 1) for path in existing}  # type: ignore[union-attr]
    index = 1
    while index in used:
        index += 1
    return f"poc.{ext}" if index == 1 else f"poc_{index}.{ext}"


async def _stage_scripts(bundle: Any, command: str, session: Any) -> list[tuple[str, str, bytes]]:
    """Copy each script the command runs into the finding's stage folder.

    Returns ``(sandbox_path, submission_name, bytes)`` per script found.
    """
    staged: list[tuple[str, str, bytes]] = []
    taken: set[str] = set()
    for script_path in dict.fromkeys(_SCRIPT_PATH.findall(command)):
        data = await read_any_from_sandbox(session, script_path)
        if not data:
            continue
        ext = script_path.rsplit(".", 1)[-1].lower()
        name = poc_name_for(bundle.root, data, ext)
        if name in taken:  # two different scripts in one command, both new
            stem, _, suffix = name.partition(".")
            number = int(stem.split("_")[1]) if "_" in stem else 1
            while name in taken:
                number += 1
                name = f"poc_{number}.{suffix}"
        taken.add(name)
        staged.append((script_path, name, data))
        (bundle.root / name).write_bytes(data)  # reserve the name for later scripts
    if staged:
        folder = f"{STAGE_ROOT}/{_finding_folder(bundle)}"
        await session.exec("bash", "-c", f"mkdir -p {shlex.quote(folder)}")
        for _, name, data in staged:
            await _write(session, f"{folder}/{name}", data)
    return staged


def _attach_script(bundle: Any, name: str, data: bytes, result: StepResult, caption: str) -> None:
    target = bundle.root / name
    target.write_bytes(data)
    if not any(capture.path == name for capture in bundle.captures):
        bundle.register(target, kind="payload", label=caption, step=result.number)
    result.artifacts.append({"file": name, "caption": caption})


# -- http ------------------------------------------------------------------------------


def parse_raw_request(raw: str, default_scheme: str = "https") -> dict[str, Any]:
    text = raw.replace("\r\n", "\n").strip("\n")
    head, _, body = text.partition("\n\n")
    lines = head.split("\n")
    parts = lines[0].split()
    if len(parts) < 2:
        raise ValueError("request line must be 'METHOD URL-or-path [HTTP/x]'")
    method, target = parts[0].upper(), parts[1]
    headers: list[tuple[str, str]] = []
    for line in lines[1:]:
        if ":" in line:
            key, _, value = line.partition(":")
            headers.append((key.strip(), value.strip()))
    host = next((v for k, v in headers if k.lower() == "host"), "")
    if target.startswith(("http://", "https://")):
        url = target
    else:
        if not host:
            raise ValueError("a request with a relative path needs a Host header")
        url = f"{default_scheme}://{host}{target}"
    return {"method": method, "url": url, "headers": headers, "body": body}


async def _run_http(bundle: Any, step: dict[str, Any], result: StepResult, session: Any) -> None:
    raw = str(step["request"])
    request = parse_raw_request(raw, str(step.get("scheme") or "https"))
    result.request = raw.strip()
    result.url = request["url"]
    tag = f"/tmp/baz-ev-{result.number}"  # noqa: S108 - inside the sandbox
    await session.exec("bash", "-c", f"mkdir -p {tag}")
    args = [
        "curl",
        "-sS",
        "-k",
        "--path-as-is",
        "--max-time",
        str(STEP_TIMEOUT_SECONDS),
        "-X",
        request["method"],
        "-D",
        f"{tag}/headers",
        "-o",
        f"{tag}/body",
        "-w",
        "%{http_code}",
    ]
    for key, value in request["headers"]:
        if key.lower() == "content-length":  # curl computes it from the body
            continue
        args += ["-H", f"{key}: {value}"]
    if request["body"]:
        await _write(session, f"{tag}/req-body", request["body"].encode("utf-8"))
        args += ["--data-binary", f"@{tag}/req-body"]
    args.append(request["url"])
    command = " ".join(shlex.quote(a) for a in args)
    await session.exec("bash", "-c", f"{command} > {tag}/code 2> {tag}/err; true")
    headers = _text(await read_any_from_sandbox(session, f"{tag}/headers") or b"")
    body = await read_any_from_sandbox(session, f"{tag}/body") or b""
    error = _text(await read_any_from_sandbox(session, f"{tag}/err") or b"").strip()
    await session.exec("bash", "-c", f"rm -rf {tag}")
    if not headers:
        result.error = error or "no response"
        result.ok = False
        return
    # Keep only the final response block when curl followed redirects.
    headers = headers.replace("\r\n", "\n").strip().split("\n\n")[-1]
    content_type = next(
        (
            line.split(":", 1)[1].strip()
            for line in headers.split("\n")
            if line.lower().startswith("content-type:")
        ),
        "",
    )
    binary = _is_binary(body)
    if binary:
        shown_body = f"[{len(body):,} bytes of {content_type or 'binary data'} — saved as a file]"
    else:
        shown_body = body.decode("utf-8", errors="replace")
    response_text = f"{headers}\n\n{shown_body}"
    if result.expect is not None:
        result.ok = _passed(response_text, result.expect, None)
    else:
        status = re.match(r"HTTP/[\d.]+\s+(\d+)", headers)
        result.ok = status is not None and status.group(1)[0] in "23"
    result.observed = excerpt(response_text, result.expect)
    stem = _stem(result)
    image = render.render_http_pair(
        raw.strip(),
        response_text,
        title=f"Step {result.number} · {result.title}",
        expect=result.expect,
    )
    _attach(
        bundle, f"{stem}.png", image, "screenshot", result, result.shows or "request and response"
    )
    _attach(
        bundle,
        f"{stem}-request.http",
        raw.strip().encode("utf-8") + b"\n",
        "http",
        result,
        "raw request",
    )
    _attach(
        bundle,
        f"{stem}-response.http",
        response_text.encode("utf-8")[:TEXT_LIMIT],
        "http",
        result,
        "raw response",
    )
    if body and (binary or len(body) > 64 * 1024):
        name = _download_name(headers, content_type, stem)
        caption = f"response body as downloaded ({len(body):,} bytes)"
        _attach(bundle, name, body, "file", result, caption, numbered=False)


def _download_name(headers: str, content_type: str, stem: str) -> str:
    match = re.search(r'filename\*?=(?:UTF-8\'\')?"?([^";\n]+)"?', headers, re.IGNORECASE)
    if match:
        return safe_name(match.group(1).strip()) or f"{stem}-body.bin"
    ext = next((ext for key, ext in _CT_EXT.items() if key in content_type.lower()), "bin")
    return f"{stem}-body.{ext}"


# -- browser ---------------------------------------------------------------------------


async def _run_browser(
    bundle: Any, step: dict[str, Any], result: StepResult, runtime: Any, agent_id: str
) -> None:
    if runtime is None:
        result.error = "no browser in this run"
        return
    url = str(step.get("url") or "").strip()
    script = str(step.get("script") or "").strip()
    result.url, result.script = url, script
    if url:
        await runtime.navigate(agent_id, url)
    wait = str(step.get("wait_for") or "").strip()
    if wait:
        await runtime.wait_for_text(agent_id, wait)
    console = ""
    if script:
        console = await runtime.evaluate(agent_id, script)
    page_text = await runtime.evaluate(
        agent_id, "() => document.title + '\\n' + (document.body ? document.body.innerText : '')"
    )
    screenshot = await runtime.screenshot(agent_id, full_page=bool(step.get("full_page")))
    result.url = await runtime.current_url(agent_id) or url
    haystack = f"{console}\n{page_text}"
    result.ok = _passed(haystack, result.expect, 0) and (screenshot is not None or bool(console))
    result.observed = excerpt(console or page_text, result.expect)
    stem = _stem(result)
    image = render.render_browser(
        screenshot,
        url=result.url or "about:blank",
        title=f"Step {result.number} · {result.title}",
        console_code=script or None,
        console_result=console or None,
        expect=result.expect,
    )
    _attach(bundle, f"{stem}.png", image, "screenshot", result, result.shows or "browser")


# -- live: proxy history and screenshots taken while reproducing ------------------------


async def _from_exchange(bundle: Any, step: dict[str, Any], result: StepResult) -> None:
    """Render a request/response the agent already sent, from the proxy history."""
    exchange_id = str(step["id"]).strip()
    request_text, response_text = await gather.fetch_exchange(exchange_id)
    if not request_text or not response_text:
        result.error = f"proxy exchange {exchange_id} has no recorded request/response"
        return
    request_text = request_text.replace("\r\n", "\n").strip()
    response_text = response_text.replace("\r\n", "\n").strip()
    result.request = request_text
    result.url = request_text.split("\n", 1)[0]
    if result.expect is not None:
        result.ok = _passed(response_text, result.expect, None)
    else:
        status = re.match(r"HTTP/[\d.]+\s+(\d+)", response_text)
        result.ok = status is not None and status.group(1)[0] in "23"
    result.observed = excerpt(response_text, result.expect)
    image = render.render_http_pair(
        request_text[:TEXT_LIMIT],
        response_text[:TEXT_LIMIT],
        title=f"Step {result.number} · {result.title}",
        expect=result.expect,
    )
    stem = _stem(result)
    _attach(
        bundle, f"{stem}.png", image, "screenshot", result, result.shows or "request and response"
    )


async def _from_screenshot(
    bundle: Any, step: dict[str, Any], result: StepResult, session: Any
) -> None:
    """Attach a screenshot the agent took live, at the moment the bug showed."""
    path = str(step["path"]).strip()
    result.path = path
    data = await read_any_from_sandbox(session, path)
    if not data:
        result.error = f"could not read {path} in the sandbox"
        return
    try:
        image = render.render_captured(
            data,
            title=f"Step {result.number} · {result.title}",
            url=str(step.get("url") or ""),
        )
    except (OSError, ValueError):
        result.error = f"{path} is not a readable image"
        return
    result.url = str(step.get("url") or "")
    result.ok = True
    result.observed = result.shows or "screenshot taken live while reproducing"
    _attach(
        bundle,
        f"{_stem(result)}.png",
        image,
        "screenshot",
        result,
        result.shows or "captured live while reproducing",
    )


# -- file --------------------------------------------------------------------------------


async def _copy_file(bundle: Any, step: dict[str, Any], result: StepResult, session: Any) -> None:
    path = str(step["path"]).strip()
    result.path = path
    data = await read_any_from_sandbox(session, path)
    if data is None:
        result.error = f"could not read {path} in the sandbox"
        return
    name = safe_name(path)
    summary = summarize_file(name, data)
    result.observed = summary
    result.ok = data is not None and (
        result.expect is None
        or result.expect.lower() in data[:TEXT_LIMIT].decode("utf-8", errors="replace").lower()
    )
    before = {capture.path for capture in bundle.captures}
    _attach(
        bundle,
        name,
        data,
        "file",
        result,
        result.shows or summary or "exploit output file",
        numbered=False,
    )
    attached = next((c.path for c in bundle.captures if c.path not in before), name)
    records = parse_records(name, data)
    if records and len(records) > 1:
        # Exposed data: the exploit's own file is the full data handed over;
        # the report gets a short preview of it to print.
        stem = re.sub(r"[^a-z0-9]+", "-", name.rsplit(".", 1)[0].lower()).strip("-") or "data"
        sample = bundle.record_impact(
            records,
            label=f"{stem}-preview",
            total_seen=int(step.get("total_seen") or 0) or None,
            full_file=attached,
        )
        if sample:
            result.artifacts.append({"file": sample, "caption": "preview of the exposed records"})


def parse_records(name: str, data: bytes) -> list[dict[str, Any]] | None:
    """Rows of a data file the exploit produced (JSON, JSON Lines or CSV), if any.

    For JSON, a top-level array of objects, or the first array of objects found
    one level down (``{"data": [...]}``, ``{"users": [...]}``).
    """
    lowered = name.lower()
    text = data[:MAX_RECORDS_BYTES].decode("utf-8", errors="replace")
    try:
        if lowered.endswith(".csv"):
            return [dict(row) for row in csv.DictReader(text.splitlines())] or None
        if lowered.endswith((".jsonl", ".ndjson")):
            rows = [json.loads(line) for line in text.splitlines() if line.strip()]
            return [row for row in rows if isinstance(row, dict)] or None
        if lowered.endswith(".json"):
            parsed = json.loads(text)
            if isinstance(parsed, dict):
                parsed = next(
                    (v for v in parsed.values() if isinstance(v, list) and v),
                    None,
                )
            if isinstance(parsed, list):
                return [row for row in parsed if isinstance(row, dict)] or None
    except (ValueError, csv.Error):
        return None
    return None


MAX_RECORDS_BYTES = 30 * 1024 * 1024


def summarize_file(name: str, data: bytes) -> str:
    """One line a triager reads before opening the file: what and how much."""
    lowered = name.lower()
    size = f"{len(data):,} bytes"
    try:
        if lowered.endswith(".csv"):
            rows = max(0, data.decode("utf-8", errors="replace").count("\n") - 1)
            return f"{name}: CSV, {rows:,} data rows, {size}"
        if lowered.endswith(".json"):
            parsed = json.loads(data.decode("utf-8", errors="replace"))
            if isinstance(parsed, list):
                return f"{name}: JSON array of {len(parsed):,} records, {size}"
            return f"{name}: JSON object, {size}"
        if lowered.endswith(".xlsx"):
            return f"{name}: Excel workbook, {_xlsx_rows(data)}{size}"
    except (ValueError, UnicodeDecodeError):
        pass
    return f"{name}: {size}"


def _xlsx_rows(data: bytes) -> str:
    try:
        import io  # noqa: PLC0415

        from openpyxl import load_workbook  # noqa: PLC0415

        book = load_workbook(io.BytesIO(data), read_only=True)
        total = sum(max(0, (sheet.max_row or 1) - 1) for sheet in book.worksheets)
    except Exception:  # noqa: BLE001 - a summary is a courtesy
        return ""
    return f"{total:,} data rows, "


# -- shared ------------------------------------------------------------------------------


def excerpt(text: str, expect: str | None, lines: int = EXCERPT_LINES) -> str:
    """The lines a report quotes as "Observed": around the proof, bounded."""
    all_lines = (text or "").replace("\r\n", "\n").rstrip().split("\n")
    if len(all_lines) <= lines:
        return "\n".join(all_lines)
    focus = 0
    if expect:
        needle = expect.lower()
        focus = next((i for i, line in enumerate(all_lines) if needle in line.lower()), 0)
    start = max(0, min(focus - lines // 3, len(all_lines) - lines))
    chosen = all_lines[start : start + lines]
    if start:
        chosen.insert(0, "...")
    if start + lines < len(all_lines):
        chosen.append("...")
    return "\n".join(chosen)


def _passed(text: str, expect: str | None, exit_code: int | None) -> bool:
    if expect:
        return expect.lower() in (text or "").lower()
    return exit_code == 0


def _is_binary(data: bytes) -> bool:
    if not data:
        return False
    sample = data[:4096]
    if b"\x00" in sample:
        return True
    try:
        sample.decode("utf-8")
    except UnicodeDecodeError:
        return True
    return False


def _stem(result: StepResult) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", result.title.lower()).strip("-")[:48] or result.kind
    return f"{result.number:02d}-{slug}"


def _attach(
    bundle: Any,
    filename: str,
    data: bytes,
    kind: str,
    result: StepResult,
    caption: str,
    *,
    numbered: bool = True,
) -> None:
    name = filename if numbered else _free_name(bundle.root, filename)
    target = bundle.root / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(data)
    bundle.register(target, kind=kind, label=caption, step=result.number)
    result.artifacts.append({"file": name, "caption": caption})


def _free_name(root: Any, name: str) -> str:
    if not (root / name).exists():
        return name
    stem, dot, ext = name.rpartition(".")
    for index in range(2, 100):
        candidate = f"{stem or name}-{index}{'.' + ext if dot else ''}"
        if not (root / candidate).exists():
            return candidate
    return name


async def _write(session: Any, path: str, data: bytes) -> None:
    import base64  # noqa: PLC0415

    encoded = base64.b64encode(data).decode()
    await session.exec("bash", "-c", f"echo {encoded} | base64 -d > {shlex.quote(path)}")


def _text(raw: Any) -> str:
    if isinstance(raw, (bytes, bytearray)):
        return bytes(raw).decode("utf-8", errors="replace")
    return str(raw or "")


def host_of(url: str) -> str:
    return urlsplit(url).hostname or ""
