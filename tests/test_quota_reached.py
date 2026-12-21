"""Out-of-quota detection and the "quota reached" message (classifier ported from Strix)."""

from __future__ import annotations

from typing import Any

import httpx
import pytest
from litellm.litellm_core_utils.exception_mapping_utils import exception_type
from openai import APIStatusError, PermissionDeniedError, RateLimitError

from baz.llm.provider_errors import classify_provider_failure, quota_message, reset_delay


def _status_error(cls: type[APIStatusError], status: int, body: dict[str, Any]) -> APIStatusError:
    request = httpx.Request("POST", "https://llm.example/v1/responses")
    response = httpx.Response(status, request=request, json={"error": body})
    return cls(body.get("message", ""), response=response, body={"error": body})


@pytest.mark.parametrize(
    "exc",
    [
        _status_error(
            RateLimitError,
            429,
            {
                "message": "You exceeded your current quota, please check your plan.",
                "code": "insufficient_quota",
            },
        ),
        _status_error(APIStatusError, 402, {"message": "Payment Required"}),
        _status_error(
            APIStatusError,
            400,
            {"message": "Your credit balance is too low to access the API."},
        ),
        _status_error(APIStatusError, 400, {"message": "x", "code": "billing_hard_limit_reached"}),
        RuntimeError("stream ended: insufficient credits"),
        _status_error(RateLimitError, 429, {"message": "Insufficient balance, please recharge"}),
        _status_error(
            APIStatusError,
            403,
            {"message": "x", "metadata": {"error_type": "insufficient_credits"}},
        ),
        RuntimeError('mid-stream error: {"error": {"type": "billing_error", "message": "x"}}'),
        _status_error(
            RateLimitError, 429, {"message": "x", "code": "project_spend_limit_exceeded"}
        ),
        _status_error(
            RateLimitError, 429, {"message": "x", "type": "enforced_spend_limit_reached"}
        ),
        _status_error(
            RateLimitError, 429, {"message": "x", "type": "exceeded_current_quota_error"}
        ),
        _status_error(RateLimitError, 429, {"message": "plan limit", "code": "1308"}),
        # A streaming route that embeds the body as the repr of its bytes.
        RuntimeError(
            'RateLimitError: b\'{\\n  "error": {\\n    "code": 429,\\n    "message": "Resource has '
            'been exhausted.",\\n    "status": "RESOURCE_EXHAUSTED", "details": [{"violations":'
            '[{"quotaId": "GenerateRequestsPerDayPerProjectPerModel-FreeTier"}]}]\\n  }\\n}\\n\''
        ),
        _status_error(RateLimitError, 429, {"message": "Your project exceeded its spending cap."}),
        _status_error(
            PermissionDeniedError,
            403,
            {"message": "Billing is off.", "details": [{"reason": "BILLING_DISABLED"}]},
        ),
        # Gemini's per-day quota: same message as its per-minute throttle, told apart by quotaId.
        _status_error(
            RateLimitError,
            429,
            {
                "message": "You exceeded your current quota.",
                "status": "RESOURCE_EXHAUSTED",
                "details": [
                    {"violations": [{"quotaId": "GenerateRequestsPerDayPerProjectPerModel"}]}
                ],
            },
        ),
    ],
)
def test_out_of_budget_errors_are_classified(exc: BaseException) -> None:
    assert classify_provider_failure(exc) == "provider_quota"


@pytest.mark.parametrize(
    "exc",
    [
        _status_error(RateLimitError, 429, {"message": "Rate limit reached for requests"}),
        # Gemini's per-minute throttle talks about quota but is a rate limit.
        _status_error(
            RateLimitError,
            429,
            {
                "message": "You exceeded your current quota, please check your plan and billing"
                " details. Please retry in 31s.",
                "status": "RESOURCE_EXHAUSTED",
            },
        ),
        _status_error(
            RateLimitError,
            429,
            {
                "message": "You exceeded your current quota.",
                "status": "RESOURCE_EXHAUSTED",
                "details": [
                    {"violations": [{"quotaId": "GenerateRequestsPerMinutePerProjectPerModel"}]}
                ],
            },
        ),
        # Z.ai's fair-use restriction and wrong-product key.
        _status_error(RateLimitError, 429, {"message": "restricted", "code": "1313"}),
        _status_error(RateLimitError, 429, {"message": "wrong key type", "code": "1315"}),
        # Z.ai's throttle code.
        _status_error(RateLimitError, 429, {"message": "slow down", "code": "1302"}),
        # Cerebras's per-minute token throttle.
        _status_error(
            RateLimitError, 429, {"message": "Tokens per minute", "code": "token_quota_exceeded"}
        ),
        _status_error(RateLimitError, 429, {"message": "Rate limit exhausted, slow down"}),
        # Account wording outside a 429 is not evidence: a 400 quoting the prompt can say anything.
        _status_error(
            APIStatusError, 400, {"message": "Invalid input: 'usage limit' is not valid"}
        ),
        _status_error(APIStatusError, 500, {"message": "quota exceeded while proxying"}),
        _status_error(APIStatusError, 401, {"message": "Incorrect API key provided"}),
        _status_error(APIStatusError, 500, {"message": "The server had an error"}),
        TimeoutError("timed out"),
        ValueError("context length exceeded"),
    ],
)
def test_other_errors_are_not_classified(exc: BaseException) -> None:
    assert classify_provider_failure(exc) is None


def test_wrapped_error_is_classified() -> None:
    try:
        try:
            raise _status_error(APIStatusError, 402, {"message": "Payment Required"})
        except APIStatusError as inner:
            raise RuntimeError("model call failed") from inner
    except RuntimeError as outer:
        assert classify_provider_failure(outer) == "provider_quota"


def _litellm_mapped(code: str, message: str) -> BaseException:
    """The error LiteLLM raises after mapping an OpenAI 429, as the scan sees it."""
    original = _status_error(RateLimitError, 429, {"message": message, "code": code, "type": code})
    try:
        try:
            raise original
        except RateLimitError as caught:
            exception_type(  # type: ignore[no-untyped-call]
                model="gpt-4o", original_exception=caught, custom_llm_provider="openai"
            )
    except Exception as mapped:  # noqa: BLE001
        return mapped
    raise AssertionError("LiteLLM did not map the error")


def test_litellm_mapped_openai_errors_keep_their_meaning() -> None:
    out_of_credits = _litellm_mapped(
        "insufficient_quota",
        "You exceeded your current quota, please check your plan and billing details.",
    )
    throttled = _litellm_mapped("rate_limit_exceeded", "Rate limit reached for gpt-4o on TPM.")
    assert classify_provider_failure(out_of_credits) == "provider_quota"
    assert classify_provider_failure(throttled) is None


def test_chatgpt_usage_limit_is_quota_with_its_reset_time() -> None:
    exc = _status_error(
        RateLimitError,
        429,
        {
            "type": "usage_limit_reached",
            "message": "The usage limit has been reached",
            "resets_in_seconds": 3600,
        },
    )
    assert classify_provider_failure(exc) == "provider_quota"
    assert reset_delay(exc) == 3600
    message = quota_message(exc)
    assert message.startswith("LLM provider quota reached. It resets around ")
    assert "-r" in message


def test_a_plain_throttle_is_not_quota() -> None:
    exc = _status_error(RateLimitError, 429, {"message": "Rate limit reached for requests"})
    assert classify_provider_failure(exc) is None
    assert reset_delay(exc) is None


def test_quota_errors_are_not_retried() -> None:
    from agents.retry import RetryPolicyContext  # noqa: PLC0415

    from baz.config.models import _unless_out_of_quota  # noqa: PLC0415

    exc = _status_error(RateLimitError, 429, {"message": "x", "code": "insufficient_quota"})
    decide = _unless_out_of_quota(lambda _context: True)
    context = RetryPolicyContext.__new__(RetryPolicyContext)
    object.__setattr__(context, "error", exc)
    assert decide(context) is False
