"""Shared test fixtures."""

from __future__ import annotations

from typing import TYPE_CHECKING

import pytest


if TYPE_CHECKING:
    from collections.abc import Iterator


@pytest.fixture(autouse=True)
def _isolate_mcp_config(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    """Keep the whole suite from reading the developer's real MCP config.

    ``run_baz_scan`` connects the MCP servers listed in
    ``~/.baz/mcp-servers.json`` and threads an inventory of them into the
    prompt context. Without isolation, any test that drives the runner on a
    machine that has a real config would do real network I/O and see MCP
    connections it never asked for. Point the loader at a path that does not
    exist so it resolves to "no connections", and clear the per-run selection
    env vars. Tests that exercise the loader itself set their own
    ``BAZ_MCP_CONFIG`` after this runs and so override it.
    """
    missing = tmp_path_factory.mktemp("mcp-isolation") / "no-servers.json"
    monkeypatch.setenv("BAZ_MCP_CONFIG", str(missing))
    monkeypatch.delenv("BAZ_MCP_ONLY", raising=False)
    monkeypatch.delenv("BAZ_MCP_EXCLUDE", raising=False)


@pytest.fixture(autouse=True)
def _isolate_model_limits(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    """Keep model-window discovery off the network and out of ``~/.baz``.

    ``baz.llm.model_limits`` asks the configured provider's ``/models`` API and
    remembers answers in ``~/.baz/models.json``. Tests must do neither.
    """
    from baz.llm import context_budget, model_limits  # noqa: PLC0415 - keep import lazy

    store = tmp_path_factory.mktemp("model-limits") / "models.json"
    monkeypatch.setenv("BAZ_MODELS_FILE", str(store))
    monkeypatch.setenv("BAZ_MODEL_DISCOVERY", "off")
    monkeypatch.delenv("BAZ_MODEL_LIMITS", raising=False)
    model_limits.resolve.cache_clear()
    context_budget.forget()


@pytest.fixture(autouse=True)
def _isolate_learning_loop(
    monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory
) -> None:
    """Keep the cold reviewers off the network and shared memory out of ``~/.baz``.

    Every filed finding is reviewed by two model calls; a test filing findings
    would otherwise call the developer's configured model. Tests of the
    reviewers turn them back on themselves.
    """
    monkeypatch.setenv("BAZ_REVIEW", "off")
    monkeypatch.setenv("BAZ_MEMORY_DIR", str(tmp_path_factory.mktemp("memory")))


@pytest.fixture(autouse=True)
def _plain_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make Rich output identical on every developer's machine.

    Many CLI tests force ``isatty()`` to ``True`` to exercise the human-readable
    code path and then assert on the plain text. Rich picks its color system
    from ``TERM``, ``COLORTERM``, and ``FORCE_COLOR``, so on a real terminal
    those assertions would meet ANSI escape codes instead of the words they
    look for. A dumb terminal renders the same text without any styling.
    """
    monkeypatch.setenv("TERM", "dumb")
    for name in ("COLORTERM", "FORCE_COLOR", "NO_COLOR", "TTY_COMPATIBLE"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture(autouse=True)
def _isolate_wallet_config(monkeypatch: pytest.MonkeyPatch) -> None:
    """Keep a developer's real mppx wallet out of the top-up tests.

    ``baz cloud billing topup`` chooses the Stripe Link flow or the
    preconfigured mppx wallet from these variables, so leaving them set would
    silently switch which branch a test runs.
    """
    for name in ("MPPX_ACCOUNT", "MPPX_STRIPE_SECRET_KEY", "MPPX_STRIPE_PAYMENT_METHOD"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture
def configured_platform(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Configure a managed-platform URL the way a user would.

    Baz has no default (the inherited one pointed at a domain Baz does not
    own), so tests of the cloud client opt in through this fixture.
    """
    from baz.config.settings import ViewerSettings  # noqa: PLC0415 - keep conftest import-light

    monkeypatch.setattr(ViewerSettings.model_fields["app_url"], "default", "https://app.baz.ai")
    ViewerSettings.model_rebuild(force=True)
    yield
    ViewerSettings.model_rebuild(force=True)
