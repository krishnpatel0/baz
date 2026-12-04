"""Model window discovery: config > learned > provider > LiteLLM > default."""

from __future__ import annotations

import json
from typing import TYPE_CHECKING, Any

import pytest

from baz.llm import context_budget, model_limits


if TYPE_CHECKING:
    from collections.abc import Iterator
    from pathlib import Path


_REAL_FETCH = model_limits._fetch_provider


@pytest.fixture(autouse=True)
def _isolated(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    store = tmp_path / "models.json"
    monkeypatch.setenv("BAZ_MODELS_FILE", str(store))
    monkeypatch.delenv("BAZ_MODEL_LIMITS", raising=False)
    monkeypatch.setattr(model_limits, "_fetch_provider", lambda _model: None)
    model_limits.resolve.cache_clear()
    context_budget.forget()
    yield store
    model_limits.resolve.cache_clear()
    context_budget.forget()


def test_env_override_wins(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BAZ_MODEL_LIMITS", json.dumps({"openai/x": {"context": 1_000_000}}))
    assert context_budget.context_window("openai/x") == 1_000_000


def test_unknown_model_uses_strix_default() -> None:
    assert context_budget.context_window("openai/not-a-real-model-xyz") == 200_000


def test_working_window_caps_large_models(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BAZ_MODEL_LIMITS", json.dumps({"openai/big": {"context": 1_048_576}}))
    assert context_budget.working_window("openai/big") == 320_000


def test_learns_limit_from_overflow_message(_isolated: Path) -> None:
    message = (
        "This model's maximum context length is 262144 tokens. However, you requested "
        "300000 tokens (295904 in the messages, 4096 in the completion)."
    )
    assert model_limits.learn_from_overflow("openai/m", message) == 262_144
    context_budget.forget()
    assert context_budget.context_window("openai/m") == 262_144
    saved = json.loads(_isolated.read_text())
    assert saved["openai/m"]["source"] == "learned"


def test_overflow_without_a_number_learns_nothing() -> None:
    assert model_limits.learn_from_overflow("openai/m", "prompt is too long") is None


def test_learning_never_overrides_config(_isolated: Path) -> None:
    _isolated.write_text(json.dumps({"openai/m": {"context": 500_000, "source": "config"}}))
    assert model_limits.learn_from_overflow("openai/m", "maximum context length is 131072") is None
    assert context_budget.context_window("openai/m") == 500_000


def test_provider_listing_fields() -> None:
    entry: dict[str, Any] = {
        "id": "a/b",
        "context_length": 1_000_000,
        "top_provider": {"max_completion_tokens": 40_000},
    }
    assert model_limits._from_listing(entry) == (1_000_000, 40_000)
    assert model_limits._from_listing({"id": "x", "max_model_len": 131_072}) == (131_072, 0)


def test_discovery_off_never_calls_the_provider(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("BAZ_MODEL_DISCOVERY", "off")

    def boom(*_args: Any, **_kwargs: Any) -> None:
        raise AssertionError("network used")

    monkeypatch.setattr(model_limits, "_provider_base", boom)
    assert _REAL_FETCH("openrouter/x/y") is None
