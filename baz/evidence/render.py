"""Render proof as the screenshots a triager expects to see.

A hunter's submission carries three kinds of picture, and a triager trusts them
because they show the *exact* command, request or page that proved the bug:

- a **terminal**: ``$ curl -i ...`` or ``$ python3 poc.py`` and what it printed;
- a **request/response pair**, side by side, the way a proxy shows it;
- a **browser** page, with its address bar visible, and the DevTools console
  output of the script that proved execution.

The harness has no screen to photograph, so it draws them — from the real bytes
the step produced, never from text the model wrote. The line that proves the
claim (the step's ``expect``) is highlighted, and every image carries a caption
bar naming the step, so a picture lifted out of the report still says what it
is.
"""

from __future__ import annotations

import io
import logging
import textwrap
from datetime import UTC, datetime
from functools import cache
from typing import TYPE_CHECKING

from PIL import Image, ImageDraw, ImageFont


if TYPE_CHECKING:
    from pathlib import Path


logger = logging.getLogger(__name__)

FONT_SIZE = 15
MAX_COLUMNS = 150
MAX_LINES = 70
PADDING = 16

_MONO_CANDIDATES = (
    "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf",
    "/usr/share/fonts/dejavu/DejaVuSansMono.ttf",
    "/Library/Fonts/Menlo.ttc",
    "/System/Library/Fonts/Menlo.ttc",
    "C:/Windows/Fonts/consola.ttf",
    "C:/Windows/Fonts/CascadiaMono.ttf",
    "DejaVuSansMono.ttf",
)

# Terminal palette.
_TERM_BG = (12, 12, 12)
_TERM_TITLE = (36, 36, 40)
_TERM_TEXT = (204, 204, 204)
_TERM_PROMPT = (22, 198, 12)
_TERM_CMD = (240, 240, 240)
_HIGHLIGHT = (255, 214, 10)
# Proxy palette.
_PANE_BG = (255, 255, 255)
_PANE_HEAD = (240, 242, 245)
_PANE_TEXT = (30, 30, 30)
_PANE_KEY = (163, 21, 21)
_PANE_DIM = (110, 110, 110)
# Caption bar.
_CAPTION_BG = (17, 20, 24)
_CAPTION_TEXT = (235, 238, 242)
_CAPTION_DIM = (150, 158, 168)


@cache
def _font(size: int = FONT_SIZE) -> ImageFont.FreeTypeFont | ImageFont.ImageFont:
    for candidate in _MONO_CANDIDATES:
        try:
            return ImageFont.truetype(candidate, size)
        except OSError:
            continue
    return ImageFont.load_default(size=size)


def _metrics(font: ImageFont.FreeTypeFont | ImageFont.ImageFont) -> tuple[float, int]:
    width = font.getlength("M") or size_fallback(font)
    ascent, descent = font.getmetrics() if hasattr(font, "getmetrics") else (FONT_SIZE, 4)
    return width, ascent + descent + 4


def size_fallback(font: object) -> float:
    del font
    return FONT_SIZE * 0.6


def wrap_lines(text: str, columns: int = MAX_COLUMNS) -> list[str]:
    """Hard-wrap every line at ``columns`` — terminals do, and so must we."""
    out: list[str] = []
    for raw in (text or "").replace("\r\n", "\n").replace("\t", "    ").split("\n"):
        line = "".join(ch if ch.isprintable() else "·" for ch in raw)
        if not line:
            out.append("")
            continue
        out.extend(
            textwrap.wrap(line, columns, drop_whitespace=False, break_on_hyphens=False) or [""]
        )
    return out


def window(lines: list[str], expect: str | None, limit: int = MAX_LINES) -> list[str]:
    """Keep ``limit`` lines, centred on the proving line when there is one.

    A 4,000-line response cannot be a screenshot. The triager needs the part
    that proves the claim, plus the context around it, plus an honest marker of
    how much was left out — never a silent cut.
    """
    if len(lines) <= limit:
        return lines
    focus = 0
    if expect:
        needle = expect.lower()
        focus = next((i for i, line in enumerate(lines) if needle in line.lower()), 0)
    start = max(0, min(focus - limit // 3, len(lines) - limit))
    kept = lines[start : start + limit - 2]
    head = [f"… {start} line(s) above omitted …"] if start else []
    tail_count = len(lines) - (start + len(kept))
    tail = [f"… {tail_count} line(s) below omitted …"] if tail_count > 0 else []
    return head + kept + tail


def _caption(image: Image.Image, title: str, subtitle: str = "") -> Image.Image:
    font = _font(14)
    small = _font(12)
    bar = 46 if subtitle else 30
    canvas = Image.new("RGB", (image.width, image.height + bar), _CAPTION_BG)
    canvas.paste(image, (0, 0))
    draw = ImageDraw.Draw(canvas)
    draw.text((PADDING, image.height + 7), title[:160], fill=_CAPTION_TEXT, font=font)
    if subtitle:
        draw.text((PADDING, image.height + 26), subtitle[:200], fill=_CAPTION_DIM, font=small)
    return canvas


def _stamp() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S UTC")


def _png(image: Image.Image) -> bytes:
    buffer = io.BytesIO()
    image.save(buffer, "PNG", optimize=True)
    return buffer.getvalue()


def _hit(line: str, expect: str | None) -> bool:
    return expect is not None and expect != "" and expect.lower() in line.lower()


# -- terminal ------------------------------------------------------------------


def render_terminal(
    command: str,
    output: str,
    *,
    title: str,
    expect: str | None = None,
    prompt: str = "pentester@baz-sandbox:/workspace$ ",
    exit_code: int | None = None,
) -> bytes:
    """A terminal window showing ``command`` and exactly what it printed."""
    font = _font()
    char_w, line_h = _metrics(font)
    command_lines = wrap_lines(prompt + command.strip(), MAX_COLUMNS)
    body = window(wrap_lines(output.rstrip("\n")), expect)
    trailer = [prompt]
    total = len(command_lines) + len(body) + len(trailer)
    longest = max([len(line) for line in command_lines + body] + [60])
    width = int(min(longest, MAX_COLUMNS) * char_w) + PADDING * 2
    title_h = 30
    height = title_h + PADDING + total * line_h + PADDING
    image = Image.new("RGB", (width, height), _TERM_BG)
    draw = ImageDraw.Draw(image)
    draw.rectangle((0, 0, width, title_h), fill=_TERM_TITLE)
    for i, color in enumerate(((255, 95, 86), (255, 189, 46), (39, 201, 63))):
        draw.ellipse((12 + i * 20, 9, 24 + i * 20, 21), fill=color)
    draw.text((84, 7), "pentester@baz-sandbox: /workspace", fill=_TERM_TEXT, font=_font(13))
    y = title_h + PADDING
    for index, line in enumerate(command_lines):
        if index == 0 and line.startswith(prompt):
            draw.text((PADDING, y), prompt, fill=_TERM_PROMPT, font=font)
            draw.text(
                (PADDING + font.getlength(prompt), y),
                line[len(prompt) :],
                fill=_TERM_CMD,
                font=font,
            )
        else:
            draw.text((PADDING, y), line, fill=_TERM_CMD, font=font)
        y += line_h
    for line in body:
        if _hit(line, expect):
            draw.rectangle(
                (PADDING - 4, y - 1, width - PADDING + 4, y + line_h - 3), fill=(70, 60, 0)
            )
            draw.text((PADDING, y), line, fill=_HIGHLIGHT, font=font)
        elif line.startswith("… ") and line.endswith(" …"):
            draw.text((PADDING, y), line, fill=(120, 120, 120), font=font)
        else:
            draw.text((PADDING, y), line, fill=_TERM_TEXT, font=font)
        y += line_h
    draw.text((PADDING, y), prompt, fill=_TERM_PROMPT, font=font)
    status = "" if exit_code is None else f"exit {exit_code} · "
    return _png(_caption(image, title, f"{status}captured {_stamp()}"))


# -- request / response ----------------------------------------------------------


def render_http_pair(
    request: str,
    response: str,
    *,
    title: str,
    expect: str | None = None,
) -> bytes:
    """Request and response side by side, headers and body, proxy-style."""
    font = _font(14)
    char_w, line_h = _metrics(font)
    columns = 95
    req_lines = window(wrap_lines(request.rstrip(), columns), None, MAX_LINES)
    resp_lines = window(wrap_lines(response.rstrip(), columns), expect, MAX_LINES)
    pane_w = int(columns * char_w) + PADDING * 2
    rows = max(len(req_lines), len(resp_lines))
    head_h = 34
    height = head_h + PADDING + rows * line_h + PADDING
    image = Image.new("RGB", (pane_w * 2 + 2, height), _PANE_BG)
    draw = ImageDraw.Draw(image)
    for index, (name, lines) in enumerate((("Request", req_lines), ("Response", resp_lines))):
        x0 = index * (pane_w + 2)
        draw.rectangle((x0, 0, x0 + pane_w, head_h), fill=_PANE_HEAD)
        draw.text((x0 + PADDING, 8), name, fill=(20, 20, 20), font=_font(16))
        y = head_h + PADDING
        in_body = False
        for number, line in enumerate(lines, start=1):
            gutter = f"{number:>3} "
            draw.text((x0 + 4, y), gutter, fill=_PANE_DIM, font=font)
            tx = x0 + 4 + font.getlength(gutter)
            if index == 1 and _hit(line, expect):
                draw.rectangle(
                    (tx - 2, y - 1, x0 + pane_w - 4, y + line_h - 3), fill=(255, 241, 168)
                )
            if not line.strip():
                in_body = True
            if not in_body and ":" in line and number > 1:
                key, _, value = line.partition(":")
                draw.text((tx, y), key + ":", fill=_PANE_KEY, font=font)
                draw.text((tx + font.getlength(key + ":"), y), value, fill=_PANE_TEXT, font=font)
            else:
                draw.text((tx, y), line, fill=_PANE_TEXT, font=font)
            y += line_h
    draw.line((pane_w + 1, 0, pane_w + 1, height), fill=(200, 200, 200), width=2)
    return _png(_caption(image, title, f"captured {_stamp()} through the scan proxy"))


# -- browser -----------------------------------------------------------------------


def render_browser(
    screenshot: bytes | None,
    *,
    url: str,
    title: str,
    console_code: str | None = None,
    console_result: str | None = None,
    expect: str | None = None,
) -> bytes:
    """The page with its address bar, plus the console that proved execution."""
    font = _font(14)
    char_w, line_h = _metrics(font)
    page: Image.Image | None = None
    if screenshot:
        try:
            with Image.open(io.BytesIO(screenshot)) as raw:
                page = raw.convert("RGB")
        except OSError:
            page = None
    width = max(page.width if page else 0, 1000)
    bar_h = 44
    parts: list[Image.Image] = []

    bar = Image.new("RGB", (width, bar_h), (53, 54, 58))
    draw = ImageDraw.Draw(bar)
    for i, glyph in enumerate(("<", ">", "C")):
        draw.text((16 + i * 24, 12), glyph, fill=(200, 200, 200), font=_font(16))
    draw.rounded_rectangle((100, 8, width - 16, bar_h - 8), radius=14, fill=(32, 33, 36))
    draw.text((118, 13), url[: int((width - 150) / char_w)], fill=(232, 234, 237), font=font)
    parts.append(bar)
    if page is not None:
        if page.width != width:
            canvas = Image.new("RGB", (width, page.height), (255, 255, 255))
            canvas.paste(page, (0, 0))
            page = canvas
        parts.append(page)

    if console_code or console_result:
        columns = int((width - PADDING * 2) / char_w)
        code_lines = wrap_lines((console_code or "").strip(), columns - 2)
        result_lines = window(wrap_lines(console_result or "", columns - 2), expect, 30)
        rows = len(code_lines) + len(result_lines) + 1
        panel = Image.new("RGB", (width, 30 + PADDING + rows * line_h + PADDING), (36, 36, 36))
        draw = ImageDraw.Draw(panel)
        draw.rectangle((0, 0, width, 30), fill=(41, 42, 45))
        draw.text((PADDING, 7), "Console", fill=(138, 180, 248), font=_font(14))
        y = 30 + PADDING
        for index, line in enumerate(code_lines):
            draw.text(
                (PADDING, y), ("> " if index == 0 else "  ") + line, fill=(156, 220, 254), font=font
            )
            y += line_h
        y += line_h // 2
        for line in result_lines:
            color = _HIGHLIGHT if _hit(line, expect) else (230, 230, 230)
            draw.text(
                (PADDING, y),
                "← " + line if line is result_lines[0] else "  " + line,
                fill=color,
                font=font,
            )
            y += line_h
        parts.append(panel)

    height = sum(part.height for part in parts)
    image = Image.new("RGB", (width, height), (255, 255, 255))
    y = 0
    for part in parts:
        image.paste(part, (0, y))
        y += part.height
    return _png(_caption(image, title, f"{url} · captured {_stamp()}"))


def save(data: bytes, path: Path) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    return path
