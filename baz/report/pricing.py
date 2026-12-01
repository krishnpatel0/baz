"""LiteLLM model-name resolution for local cost estimates."""

from __future__ import annotations

from collections import Counter
from functools import lru_cache
from typing import Any, cast


_FIRST_PARTY = (
    "openai/",
    "anthropic/",
    "xai/",
    "deepseek/",
    "gemini/",
    "mistral/",
    "cohere/",
    "groq/",
)
"""Providers that publish their own list price; preferred among equal matches."""


@lru_cache(maxsize=512)
def resolve_litellm_model(model: str) -> str | None:
    """Return a provider-qualified model name that LiteLLM can price."""
    try:
        import litellm

        normalized = model.strip()
        for prefix in ("litellm/", "any-llm/", "openai/"):
            if normalized.startswith(prefix):
                normalized = normalized.removeprefix(prefix)
                break
        model_cost = cast(
            "dict[str, dict[str, Any]]",
            getattr(litellm, "model_cost"),  # noqa: B009
        )
        return _resolve(normalized, model_cost) if normalized else None
    except Exception:  # noqa: BLE001
        return None


def _resolve(normalized: str, model_cost: dict[str, dict[str, Any]]) -> str | None:
    bare_entry = model_cost.get(normalized)
    if isinstance(bare_entry, dict):
        if "/" in normalized:
            return normalized
        provider = bare_entry.get("litellm_provider")
        if isinstance(provider, str) and provider:
            return f"{provider}/{normalized}"

    names = [normalized]
    if "/" in normalized:
        names.append(normalized.rsplit("/", 1)[-1])
    for name in names:
        matches = sorted(key for key in model_cost if key.endswith(f"/{name}"))
        if len(matches) == 1:
            return matches[0]
        chosen = _consensus(matches, model_cost)
        if chosen is not None:
            return chosen
    return None


def _consensus(matches: list[str], model_cost: dict[str, dict[str, Any]]) -> str | None:
    """The route carrying the price most listings agree on.

    LiteLLM refreshes its table at runtime, and resellers list popular models
    at their own markup (``kyma/grok-4.5`` beside five routes at list price).
    Requiring every listing to agree made such models unpriceable; the
    majority price is the list price, and a first-party route is preferred.
    """
    priced = {key: _price(model_cost.get(key)) for key in matches}
    counts = Counter(price for price in priced.values() if price is not None)
    if not counts:
        return None
    ranked = counts.most_common(2)
    if len(ranked) > 1 and ranked[0][1] == ranked[1][1]:
        return None  # a genuine tie: no list price to trust
    winner = ranked[0][0]
    candidates = [key for key, price in priced.items() if price == winner]
    first_party = [key for key in candidates if key.startswith(_FIRST_PARTY)]
    return (first_party or sorted(candidates, key=len))[0]


def _price(entry: Any) -> tuple[float, float] | None:
    """``(input, output)`` cost per token, or None when the entry carries no price."""
    if not isinstance(entry, dict):
        return None
    cost_in = entry.get("input_cost_per_token")
    cost_out = entry.get("output_cost_per_token")
    if not cost_in and not cost_out:
        return None
    return (float(cost_in or 0), float(cost_out or 0))
