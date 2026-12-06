"""Integration keys exported into the sandbox shell."""

from __future__ import annotations

from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

from baz.runtime import session_manager


if TYPE_CHECKING:
    import pytest


def _settings(**integrations: Any) -> SimpleNamespace:
    values: dict[str, Any] = {
        "shodan_api_key": None,
        "github_token": None,
        "pdcp_api_key": None,
        "google_play_email": None,
        "google_play_aas_token": None,
    }
    values.update(integrations)
    return SimpleNamespace(integrations=SimpleNamespace(**values))


def test_only_configured_keys_reach_the_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(session_manager, "load_settings", _settings)
    assert session_manager._recon_keys_env() == {}


def test_the_google_play_account_reaches_the_sandbox(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        session_manager,
        "load_settings",
        lambda: _settings(
            shodan_api_key="shodan",
            google_play_email="research@gmail.com",
            google_play_aas_token="aas_et/x",  # noqa: S106 - fake test value
        ),
    )
    env = session_manager._recon_keys_env()
    assert env["SHODAN_API_KEY"] == "shodan"
    assert env["GOOGLE_PLAY_EMAIL"] == "research@gmail.com"
    assert env["GOOGLE_PLAY_AAS_TOKEN"] == "aas_et/x"  # noqa: S105 - fake test value
