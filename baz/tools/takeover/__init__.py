"""Hand the browser to the human operator (CAPTCHAs, bot challenges, SMS codes)."""

from baz.tools.takeover.tool import request_human_takeover


__all__ = ["request_human_takeover"]
