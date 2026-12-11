"""Tool images reach chat-completions models through a user message."""

from __future__ import annotations

from baz.config.tool_images import lift_tool_images


IMAGE = {"type": "input_image", "image_url": "data:image/png;base64,AAAA", "detail": "auto"}


def test_images_move_after_the_run_of_tool_results() -> None:
    items = [
        {"role": "user", "content": "open the page"},
        {"type": "function_call", "call_id": "a", "name": "browser_take_screenshot"},
        {"type": "function_call", "call_id": "b", "name": "exec_command"},
        {"type": "function_call_output", "call_id": "a", "output": [IMAGE]},
        {"type": "function_call_output", "call_id": "b", "output": "ok"},
        {"role": "assistant", "content": "next"},
    ]
    lifted = lift_tool_images(items)

    assert [i.get("type") or i.get("role") for i in lifted] == [
        "user",
        "function_call",
        "function_call",
        "function_call_output",
        "function_call_output",
        "user",
        "assistant",
    ], "the user message sits after the last tool result, before the next assistant turn"
    screenshot = lifted[3]["output"]
    assert all(p["type"] == "input_text" for p in screenshot)
    assert "attached in the next message" in screenshot[0]["text"]
    assert lifted[5]["content"][1] == IMAGE
    assert items[3]["output"] == [IMAGE], "the stored conversation is not modified"


def test_text_only_conversations_are_untouched() -> None:
    items = [{"type": "function_call_output", "call_id": "a", "output": "plain"}]
    assert lift_tool_images(items) is items
