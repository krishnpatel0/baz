"""Baz application settings — pydantic-settings powered."""

from __future__ import annotations

from typing import Any, Literal

from pydantic import AliasChoices, Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


ReasoningEffort = Literal["none", "minimal", "low", "medium", "high", "xhigh", "max"]
ApiType = Literal["responses", "chat_completions"]

DEFAULT_MAX_TURNS = 500


def _lowercase(value: object) -> object:
    """Enum-like env values are matched case-insensitively (``None`` is ``none``)."""
    return value.strip().lower() if isinstance(value, str) else value


_BASE_CONFIG = SettingsConfigDict(
    case_sensitive=False,
    populate_by_name=True,
    extra="ignore",
)


class LlmSettings(BaseSettings):
    model_config = _BASE_CONFIG

    model: str | None = Field(default=None, alias="BAZ_LLM")
    api_type: ApiType | None = Field(
        default=None,
        validation_alias=AliasChoices("BAZ_API_TYPE", "BAZ_FORCE_API"),
        description="Force 'responses' or 'chat_completions' API path",
    )
    api_key: str | None = Field(
        default=None,
        validation_alias=AliasChoices("LLM_API_KEY", "OPENAI_API_KEY"),
        repr=False,
    )
    api_base: str | None = Field(
        default=None,
        validation_alias=AliasChoices(
            "LLM_API_BASE",
            "OPENAI_API_BASE",
            "OPENAI_BASE_URL",
            "LITELLM_BASE_URL",
            "OLLAMA_API_BASE",
        ),
    )
    extra_headers: dict[str, str] | None = Field(
        default=None,
        alias="LLM_EXTRA_HEADERS",
        repr=False,
    )
    extra_body: dict[str, Any] | None = Field(
        default=None,
        alias="LLM_EXTRA_BODY",
        repr=False,
    )
    reasoning_effort: ReasoningEffort = Field(default="high", alias="BAZ_REASONING_EFFORT")
    input_cost_per_mtok: float | None = Field(
        default=None, ge=0, allow_inf_nan=False, alias="BAZ_LLM_INPUT_COST_PER_MTOK"
    )
    output_cost_per_mtok: float | None = Field(
        default=None, ge=0, allow_inf_nan=False, alias="BAZ_LLM_OUTPUT_COST_PER_MTOK"
    )
    cached_input_cost_per_mtok: float | None = Field(
        default=None, ge=0, allow_inf_nan=False, alias="BAZ_LLM_CACHED_INPUT_COST_PER_MTOK"
    )
    force_required_tool_choice: bool = Field(
        default=False,
        alias="BAZ_FORCE_REQUIRED_TOOL_CHOICE",
    )
    parallel_tool_calls: bool = Field(
        default=False,
        alias="BAZ_PARALLEL_TOOL_CALLS",
    )
    prompt_cache: bool = Field(
        default=True,
        alias="BAZ_PROMPT_CACHE",
    )
    # Providers cache prompts in fixed-size token blocks, so a fully cached prompt
    # can read back up to a block short. 128 covers the largest common size
    # (OpenAI; DeepSeek and GLM use 64, vLLM defaults to 16).
    cache_block_tokens: int = Field(default=128, ge=1, alias="BAZ_CACHE_BLOCK_TOKENS")
    openrouter_sticky_sessions: bool = Field(
        default=False,
        alias="BAZ_OPENROUTER_STICKY_SESSIONS",
    )
    disable_streaming: bool = Field(
        default=False,
        alias="LLM_DISABLE_STREAMING",
    )
    timeout: int = Field(default=300, alias="LLM_TIMEOUT")
    preflight_timeout: int = Field(default=30, ge=1, alias="LLM_PREFLIGHT_TIMEOUT")
    stream_idle_timeout: int = Field(default=300, ge=0, alias="LLM_STREAM_IDLE_TIMEOUT")
    stream_first_event_timeout: int = Field(
        default=120, ge=0, alias="LLM_STREAM_FIRST_EVENT_TIMEOUT"
    )
    stream_total_timeout: int = Field(default=600, ge=0, alias="LLM_STREAM_TOTAL_TIMEOUT")
    max_tool_calls_per_turn: int = Field(
        default=32,
        ge=0,
        alias="LLM_MAX_TOOL_CALLS_PER_TURN",
    )

    @field_validator("api_type", "reasoning_effort", mode="before")
    @classmethod
    def _normalize_case(cls, value: object) -> object:
        return _lowercase(value)


class DedupeSettings(BaseSettings):
    model_config = _BASE_CONFIG

    model: str | None = Field(default=None, alias="BAZ_DEDUPE_MODEL")
    reasoning_effort: ReasoningEffort | None = Field(
        default=None,
        alias="BAZ_DEDUPE_REASONING_EFFORT",
    )
    api_key: str | None = Field(default=None, alias="DEDUPE_LLM_API_KEY", repr=False)
    api_base: str | None = Field(default=None, alias="DEDUPE_LLM_API_BASE")
    extra_headers: dict[str, str] | None = Field(
        default=None,
        alias="DEDUPE_LLM_EXTRA_HEADERS",
        repr=False,
    )
    extra_body: dict[str, Any] | None = Field(
        default=None,
        alias="DEDUPE_LLM_EXTRA_BODY",
        repr=False,
    )

    @field_validator("reasoning_effort", mode="before")
    @classmethod
    def _normalize_case(cls, value: object) -> object:
        return _lowercase(value)


class ContextSettings(BaseSettings):
    """Context-window management: per-tool-output caps and history compaction."""

    model_config = _BASE_CONFIG

    auto_compact: bool = Field(default=True, alias="BAZ_CONTEXT_AUTO_COMPACT")
    compact_buffer_tokens: int = Field(default=20_000, gt=0, alias="BAZ_CONTEXT_BUFFER_TOKENS")
    keep_tokens: int = Field(default=8_000, gt=0, alias="BAZ_CONTEXT_KEEP_TOKENS")
    fallback_context_tokens: int = Field(default=200_000, gt=0, alias="BAZ_CONTEXT_FALLBACK_TOKENS")
    # Baz: cap on the window compaction plans against (1M models compact here, not at ~1M).
    max_working_tokens: int = Field(default=320_000, ge=0, alias="BAZ_CONTEXT_MAX_WORKING_TOKENS")
    summary_retries: int = Field(default=4, ge=0, le=10, alias="BAZ_CONTEXT_SUMMARY_RETRIES")
    # Baz: how much of the parent's history a child inherits (checkpoint + recent tail).
    child_context_tokens: int = Field(default=12_000, ge=0, alias="BAZ_CHILD_CONTEXT_TOKENS")
    # Baz: nudge agents to write a shared note every N model turns (0 = off).
    note_interval_turns: int = Field(default=40, ge=0, alias="BAZ_NOTE_INTERVAL_TURNS")
    summary_max_tokens: int = Field(default=4_096, gt=0, alias="BAZ_CONTEXT_SUMMARY_TOKENS")
    tool_output_max_tokens: int = Field(default=8_000, gt=0, alias="BAZ_TOOL_OUTPUT_MAX_TOKENS")
    tool_output_max_lines: int = Field(default=2_000, gt=0, alias="BAZ_TOOL_OUTPUT_MAX_LINES")
    # Floor above the truncation-notice size so a preview always fits.
    tool_output_max_bytes: int = Field(
        default=50 * 1024, ge=1024, alias="BAZ_TOOL_OUTPUT_MAX_BYTES"
    )


class RuntimeSettings(BaseSettings):
    model_config = _BASE_CONFIG

    image: str = Field(
        # The image is built locally (containers/Dockerfile); there is no
        # published registry image. The renamed upstream default
        # "ghcr.io/Baz/..." was not even a valid reference (uppercase).
        default="baz-sandbox:dev",
        alias="BAZ_IMAGE",
    )
    backend: str = Field(default="docker", alias="BAZ_RUNTIME_BACKEND")
    # False brings the sandbox up without the Caido proxy (upstream Strix's
    # no-proxy mode): traffic goes straight out, nothing is captured, and the
    # proxy tools are not given to agents. For targets the proxy cannot reach.
    proxy: bool = Field(default=True, alias="BAZ_PROXY")
    # Max screenshot/image tool outputs kept live per agent context (0 = none).
    max_context_images: int = Field(default=3, ge=0, alias="BAZ_MAX_CONTEXT_IMAGES")


class TelemetrySettings(BaseSettings):
    model_config = _BASE_CONFIG

    # Off unless asked for. The PostHog key and Scarf endpoint were inherited
    # from upstream Strix by the rename, so "on" meant sending every scan's
    # start, finding severities/CWEs, errors and model to a third party's
    # analytics. Set BAZ_TELEMETRY=1 to opt in.
    enabled: bool = Field(default=False, alias="BAZ_TELEMETRY")
    run_record_timings: bool = Field(default=False, alias="BAZ_RUN_RECORD_TIMINGS")


WebSearchProvider = Literal["auto", "perplexity", "exa"]
ExaSearchType = Literal["auto", "fast", "instant", "deep-lite", "deep", "deep-reasoning"]


class IntegrationSettings(BaseSettings):
    model_config = _BASE_CONFIG

    perplexity_api_key: str | None = Field(
        default=None,
        alias="PERPLEXITY_API_KEY",
        repr=False,
    )
    exa_api_key: str | None = Field(
        default=None,
        alias="EXA_API_KEY",
        repr=False,
    )
    web_search_provider: WebSearchProvider = Field(
        default="auto",
        alias="BAZ_WEB_SEARCH_PROVIDER",
    )
    exa_search_type: ExaSearchType = Field(
        default="auto",
        alias="BAZ_EXA_SEARCH_TYPE",
    )
    exa_num_results: int = Field(
        default=5,
        ge=1,
        le=100,
        alias="BAZ_EXA_NUM_RESULTS",
    )
    postman_api_key: str | None = Field(
        default=None,
        alias="POSTMAN_API_KEY",
        repr=False,
    )
    # Operator-capable search for dorks (site:, inurl:, ext:, intitle:...). Exa
    # and Perplexity ignore those operators; any one of these runs them.
    serper_api_key: str | None = Field(default=None, alias="SERPER_API_KEY", repr=False)
    serpapi_api_key: str | None = Field(default=None, alias="SERPAPI_API_KEY", repr=False)
    brave_search_api_key: str | None = Field(
        default=None, alias="BRAVE_SEARCH_API_KEY", repr=False
    )
    google_cse_api_key: str | None = Field(default=None, alias="GOOGLE_CSE_API_KEY", repr=False)
    google_cse_id: str | None = Field(default=None, alias="GOOGLE_CSE_ID")
    # Bug bounty platforms (--program). The username also builds the platform's
    # research email alias (username@wearehackerone.com and the like).
    hackerone_username: str | None = Field(default=None, alias="H1_API_USERNAME")
    hackerone_api_token: str | None = Field(default=None, alias="H1_API_TOKEN", repr=False)
    bugcrowd_username: str | None = Field(default=None, alias="BUGCROWD_USERNAME")
    bugcrowd_session: str | None = Field(default=None, alias="BUGCROWD_SESSION", repr=False)
    intigriti_username: str | None = Field(default=None, alias="INTIGRITI_USERNAME")
    intigriti_api_token: str | None = Field(default=None, alias="INTIGRITI_API_TOKEN", repr=False)
    yeswehack_username: str | None = Field(default=None, alias="YESWEHACK_USERNAME")
    yeswehack_token: str | None = Field(default=None, alias="YESWEHACK_TOKEN", repr=False)
    # Mailbox that receives the alias mail (signup OTPs and confirmation links).
    mail_user: str | None = Field(default=None, alias="BAZ_MAIL_USER")
    mail_app_password: str | None = Field(default=None, alias="BAZ_MAIL_APP_PASSWORD", repr=False)
    mail_imap_host: str = Field(default="imap.gmail.com", alias="BAZ_MAIL_IMAP_HOST")
    # A second mailbox used directly for signups (its own +N tags), for targets
    # without a platform alias and for a second identity next to the alias.
    research_email: str | None = Field(default=None, alias="BAZ_RESEARCH_EMAIL")
    research_email_app_password: str | None = Field(
        default=None, alias="BAZ_RESEARCH_EMAIL_APP_PASSWORD", repr=False
    )
    # Google Play account for downloading in-scope Android apps with apkeep: the
    # account's email and its Play (AAS) token. Exported into the sandbox as
    # GOOGLE_PLAY_EMAIL / GOOGLE_PLAY_AAS_TOKEN (skill asset_acquisition).
    google_play_email: str | None = Field(default=None, alias="BAZ_GOOGLE_PLAY_EMAIL")
    google_play_aas_token: str | None = Field(
        default=None, alias="BAZ_GOOGLE_PLAY_AAS_TOKEN", repr=False
    )
    # Shodan API key, exported into the sandbox as SHODAN_API_KEY for recon
    # (host, port, banner and certificate search; see skill asset_discovery).
    shodan_api_key: str | None = Field(default=None, alias="SHODAN_API_KEY", repr=False)
    # Optional, exported into the sandbox: a GitHub token lifts the API limit from
    # 60 to 5,000 requests an hour (leak hunting, trufflehog over org repos);
    # a ProjectDiscovery key lifts vulnx's CVE-lookup rate limit. The GitHub token
    # has its own name so an ambient GITHUB_TOKEN (CI runners set one with write
    # access) never reaches the sandbox by accident; there it is GITHUB_TOKEN.
    github_token: str | None = Field(default=None, alias="BAZ_GITHUB_TOKEN", repr=False)
    pdcp_api_key: str | None = Field(default=None, alias="PDCP_API_KEY", repr=False)


class ViewerSettings(BaseSettings):
    model_config = _BASE_CONFIG

    # Base URL of the Baz relay the local viewer proxies to for email
    # verification and encrypted report delivery. The browser never talks to
    # the relay directly; the local server is the only caller.
    # No default: the upstream relay belongs to someone else. Set BAZ_APP_URL
    # to a relay you operate to enable email verification and report delivery.
    app_url: str = Field(default="", alias="BAZ_APP_URL")


class Settings(BaseSettings):
    model_config = _BASE_CONFIG

    llm: LlmSettings = Field(default_factory=LlmSettings)
    dedupe: DedupeSettings = Field(default_factory=DedupeSettings)
    runtime: RuntimeSettings = Field(default_factory=RuntimeSettings)
    context: ContextSettings = Field(default_factory=ContextSettings)
    telemetry: TelemetrySettings = Field(default_factory=TelemetrySettings)
    integrations: IntegrationSettings = Field(default_factory=IntegrationSettings)
    viewer: ViewerSettings = Field(default_factory=ViewerSettings)
