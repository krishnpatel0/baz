"""Find a model's real context window and output limit.

Strix sizes compaction from LiteLLM's model map and falls back to one global
number for anything unmapped. Most models Baz runs on (NVIDIA NIM, OpenRouter
routes, new releases) are unmapped, so a 1M-token model was compacted as if it
had 131k. This module resolves the limits in order of trust:

1. **Configured** — ``BAZ_MODEL_LIMITS`` (JSON) or an entry with
   ``"source": "config"`` in ``~/.baz/models.json``.
2. **Learned** — the limit a provider stated in a "context too long" error,
   saved to ``~/.baz/models.json`` so the next run starts with it.
3. **Provider API** — the provider's ``/models`` listing, when it reports a
   window (OpenRouter and other OpenAI-compatible gateways do; NVIDIA NIM does
   not). Fetched once per model, cached on disk for a week.
   ``BAZ_MODEL_DISCOVERY=off`` skips it.
4. **LiteLLM** — the existing model map (``context_budget``).
5. **Default** — ``BAZ_CONTEXT_FALLBACK_TOKENS`` (200k, as upstream Strix).

Every lookup is best-effort and fast: a network failure or odd response falls
through to the next source, never raises.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
from dataclasses import dataclass
from functools import lru_cache
from pathlib import Path
from typing import Any

from baz.config import load_settings


logger = logging.getLogger(__name__)

PROVIDER_CACHE_SECONDS = 7 * 24 * 3600
_HTTP_TIMEOUT = 6.0

_KNOWN_BASES = {
    "openrouter/": "https://openrouter.ai/api/v1",
}
_WINDOW_KEYS = (
    "context_length",
    "context_window",
    "max_model_len",
    "max_input_tokens",
    "max_context_length",
    "input_token_limit",
)
_OUTPUT_KEYS = ("max_completion_tokens", "max_output_tokens", "output_token_limit")

# "maximum context length is 131072 tokens", "max_tokens ... limit of 200000",
# "This model's maximum context length is 1048576 tokens", "context window of 262144"
_OVERFLOW_LIMIT = re.compile(
    r"(?i)(?:maximum context length|context (?:length|window|limit)"
    r"|max(?:imum)? (?:input )?tokens?)"
    r"[^0-9]{0,40}?(\d{4,8})"
)


@dataclass(frozen=True, slots=True)
class Limits:
    context: int
    output: int
    source: str


def store_path() -> Path:
    configured = os.environ.get("BAZ_MODELS_FILE")
    return Path(configured).expanduser() if configured else Path.home() / ".baz" / "models.json"


def _read_store() -> dict[str, dict[str, Any]]:
    try:
        data = json.loads(store_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    return data if isinstance(data, dict) else {}


def _write_entry(model: str, entry: dict[str, Any]) -> None:
    path = store_path()
    data = _read_store()
    found = data.get(model)
    current: dict[str, Any] = found if isinstance(found, dict) else {}
    if current and current.get("source") == "config":
        return  # never overwrite what the user configured
    data[model] = {**current, **entry, "updated": int(time.time())}
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        tmp.replace(path)
    except OSError:
        logger.debug("could not save model limits to %s", path, exc_info=True)


def _configured(model: str) -> dict[str, Any] | None:
    raw = os.environ.get("BAZ_MODEL_LIMITS")
    if raw:
        try:
            table = json.loads(raw)
        except ValueError:
            logger.warning("BAZ_MODEL_LIMITS is not valid JSON; ignoring it")
            table = {}
        entry = table.get(model) if isinstance(table, dict) else None
        if isinstance(entry, dict):
            return entry
    entry = _read_store().get(model)
    if isinstance(entry, dict) and entry.get("source") == "config":
        return entry
    return None


def _learned(model: str) -> dict[str, Any] | None:
    entry = _read_store().get(model)
    if isinstance(entry, dict) and entry.get("source") == "learned":
        return entry
    return None


def _provider_cached(model: str) -> dict[str, Any] | None:
    entry = _read_store().get(model)
    if (
        isinstance(entry, dict)
        and entry.get("source") == "provider"
        and time.time() - float(entry.get("updated") or 0) < PROVIDER_CACHE_SECONDS
    ):
        return entry
    return None


def _provider_base(model: str) -> tuple[str | None, str]:
    """(models-API base URL, the id the provider uses for this model)."""
    for prefix, base in _KNOWN_BASES.items():
        if model.startswith(prefix):
            return base, model[len(prefix) :]
    llm = load_settings().llm
    if llm.api_base:
        provider_id = model.split("/", 1)[1] if model.startswith(("openai/", "litellm/")) else model
        return llm.api_base.rstrip("/"), provider_id
    return None, model


def _int(value: Any) -> int:
    try:
        return int(value or 0)
    except (TypeError, ValueError):
        return 0


def _from_listing(entry: dict[str, Any]) -> tuple[int, int]:
    window = next((_int(entry.get(k)) for k in _WINDOW_KEYS if _int(entry.get(k))), 0)
    raw_top = entry.get("top_provider")
    top: dict[str, Any] = raw_top if isinstance(raw_top, dict) else {}
    window = window or _int(top.get("context_length"))
    output = next((_int(entry.get(k)) for k in _OUTPUT_KEYS if _int(entry.get(k))), 0)
    output = output or _int(top.get("max_completion_tokens"))
    return window, output


def _recently_unreported(model: str) -> bool:
    entry = _read_store().get(model)
    return (
        isinstance(entry, dict)
        and entry.get("source") == "unreported"
        and time.time() - float(entry.get("updated") or 0) < PROVIDER_CACHE_SECONDS
    )


def discovery_enabled() -> bool:
    """``BAZ_MODEL_DISCOVERY=off`` keeps lookups offline (air-gapped runs, tests)."""
    value = os.environ.get("BAZ_MODEL_DISCOVERY", "on").strip().lower()
    return value not in {"0", "off", "false", "no"}


def _fetch_provider(model: str) -> dict[str, Any] | None:
    if not discovery_enabled():
        return None
    base, provider_id = _provider_base(model)
    if not base or _recently_unreported(model):
        return None
    try:
        import httpx  # noqa: PLC0415 - only on first lookup per model

        headers = {"Accept": "application/json"}
        key = load_settings().llm.api_key
        if key and not model.startswith("openrouter/"):
            headers["Authorization"] = f"Bearer {key}"
        response = httpx.get(f"{base}/models", headers=headers, timeout=_HTTP_TIMEOUT)
        if response.status_code != 200:
            return None
        listing = response.json().get("data") or []
    except Exception:  # noqa: BLE001 - discovery is best-effort
        logger.debug("model listing unavailable for %s", model, exc_info=True)
        return None
    for entry in listing:
        if isinstance(entry, dict) and entry.get("id") == provider_id:
            window, output = _from_listing(entry)
            if window:
                found = {"context": window, "output": output, "source": "provider"}
                _write_entry(model, found)
                return found
            break
    # The provider lists no window for this model (NVIDIA NIM): don't ask again for a week.
    if model not in _read_store():
        _write_entry(model, {"source": "unreported"})
    return None


@lru_cache(maxsize=64)
def resolve(model: str) -> Limits | None:
    """Limits from the sources above Baz's LiteLLM lookup, or None to fall through."""
    for source, getter in (
        ("config", _configured),
        ("learned", _learned),
        ("provider", _provider_cached),
        ("provider", _fetch_provider),
    ):
        entry = getter(model)
        if entry and _int(entry.get("context")):
            return Limits(_int(entry["context"]), _int(entry.get("output")), source)
    return None


def learn_from_overflow(model: str, message: str) -> int | None:
    """Record the window a provider stated in a context-overflow error.

    Returns the learned window, or None when the message names no limit. The
    smallest plausible number in the message is taken: errors often state both
    the limit and the requested size, and the limit is the smaller one.
    """
    numbers = [int(n) for n in _OVERFLOW_LIMIT.findall(message or "")]
    numbers = [n for n in numbers if 16_000 <= n <= 20_000_000]
    if not numbers:
        return None
    window = min(numbers)
    previous = resolve(model)
    if previous and previous.source == "config":
        return None
    _write_entry(model, {"context": window, "source": "learned"})
    resolve.cache_clear()
    logger.info("learned context window for %s from the provider: %d tokens", model, window)
    return window
