"""Keep tool images visible on the Chat Completions route.

Chat Completions tool messages carry text only. The SDK drops the image parts
of a tool result (a ``browser_take_screenshot``, an evidence capture) and, when
nothing else is left, replaces the result with a placeholder, so an agent on an
OpenAI-compatible chat-completions provider drives the browser blind.

User messages may carry images, so before each request the image parts of tool
results move into one user message placed right after that run of tool results
(between the last tool message and the next assistant message, where Chat
Completions allows it). The tool result keeps its text and says where its image
went. Only the request changes: the stored conversation is untouched.
"""

from __future__ import annotations

from typing import Any


_IMAGE_TYPES = {"input_image", "image_url", "image"}


def _is_output(item: Any) -> bool:
    return isinstance(item, dict) and item.get("type") == "function_call_output"


def _split(output: Any) -> tuple[Any, list[dict[str, Any]]]:
    """(output with images replaced by a note, the image parts)."""
    if not isinstance(output, list):
        return output, []
    kept: list[Any] = []
    images: list[dict[str, Any]] = []
    for part in output:
        if isinstance(part, dict) and part.get("type") in _IMAGE_TYPES:
            images.append(part)
        else:
            kept.append(part)
    if not images:
        return output, []
    note = f"[{len(images)} image(s) from this tool result are attached in the next message]"
    kept.append({"type": "input_text", "text": note})
    return kept, images


def _as_input_image(part: dict[str, Any]) -> dict[str, Any]:
    if part.get("type") == "input_image":
        return part
    url = part.get("image_url")
    if isinstance(url, dict):
        url = url.get("url")
    return {"type": "input_image", "image_url": url or part.get("url") or "", "detail": "auto"}


def lift_tool_images(items: list[Any]) -> list[Any]:
    """Move tool-result images into a user message after each run of tool results."""
    if not any(_is_output(i) and isinstance(i.get("output"), list) for i in items):
        return items
    result: list[Any] = []
    pending: list[dict[str, Any]] = []

    def flush() -> None:
        if pending:
            result.append(
                {
                    "role": "user",
                    "content": [
                        {"type": "input_text", "text": "Images returned by the tool calls above:"},
                        *(_as_input_image(p) for p in pending),
                    ],
                }
            )
            pending.clear()

    for item in items:
        if _is_output(item):
            output, images = _split(item.get("output"))
            if images:
                pending.extend(images)
                result.append({**item, "output": output})
            else:
                result.append(item)
            continue
        flush()
        result.append(item)
    flush()
    return result
