"""Test accounts and the research mailbox, so agents can sign up and log in on their own.

``test_accounts`` keeps every account an agent created, with its password, per
program (``~/.baz/programs/<platform>-<handle>/accounts.json``) or per target
(``~/.baz/accounts/<host>.json``), so later scans reuse them instead of signing
up again. ``read_mail`` reads the researcher's mailbox over IMAP
(``BAZ_MAIL_USER`` / ``BAZ_MAIL_APP_PASSWORD``, e.g. a Gmail app password),
where the platform's research alias forwards signup confirmations and one-time
codes. It returns only the codes, links and a short text of matching mail, and
never marks anything as read.
"""

from __future__ import annotations

import asyncio
import contextlib
import email
import imaplib
import json
import re
import secrets
import string
import threading
import time
from datetime import UTC, datetime, timedelta
from email import policy
from email.utils import parsedate_to_datetime
from html import unescape
from pathlib import Path
from typing import Any

from agents import RunContextWrapper, function_tool

from baz.config import load_settings
from baz.recon.inventory import host_of
from baz.utils.secret_files import write_secret_text


ACCOUNTS_ROOT = Path.home() / ".baz" / "accounts"
# Accounts that belong to the researcher, not to one target (the Google Play
# sign-in apkeep uses): kept once and seen by every scan.
SHARED_SITES = frozenset({"play.google.com"})
SHARED_PATH = ACCOUNTS_ROOT / "shared.json"
_file_lock = threading.Lock()
# Addresses handed out by new_identity in this process and not saved yet, so two
# agents (or attacker and victim) never get the same one.
_handed_out: set[str] = set()
_MAX_MESSAGES = 5
_SCAN_LIMIT = 40
_POLL_SECONDS = 10


def _inner(ctx: RunContextWrapper) -> dict[str, Any]:
    return ctx.context if isinstance(ctx.context, dict) else {}


def accounts_path(inner: dict[str, Any]) -> Path:
    program = inner.get("program") or {}
    if program.get("dir"):
        return Path(str(program["dir"])) / "accounts.json"
    targets = inner.get("scan_targets") or []
    host = host_of(str(targets[0])) if targets else ""
    key = re.sub(r"[^a-z0-9_.-]+", "-", host.lower()).strip("-") or "default"
    return ACCOUNTS_ROOT / f"{key}.json"


def _load(path: Path) -> list[dict[str, Any]]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return []
    return [a for a in data if isinstance(a, dict)] if isinstance(data, list) else []


def _platform_alias(inner: dict[str, Any]) -> str:
    """The program's platform alias (``user@wearehackerone.com``), else the HackerOne one."""
    alias = str((inner.get("program") or {}).get("email_alias") or "")
    username = load_settings().integrations.hackerone_username
    return alias or (f"{username}@wearehackerone.com" if username else "")


def _addresses(inner: dict[str, Any]) -> tuple[str, str]:
    """``(first, second)`` signup addresses, in the researcher's order of preference.

    On a HackerOne program the HackerOne alias comes first (the platform ties
    activity to it), the research mailbox second. On another program with its own
    platform alias (Bugcrowd's ``@bugcrowdninja.com`` and the like), the research
    mailbox comes first and that alias second, because programs often require it.
    Outside a program, the research mailbox comes first and the operator's second
    mailbox (``BAZ_MAIL_USER``) second, so the attacker and victim accounts land in
    two separate real inboxes. The operator's mailbox is always a fallback.
    """
    settings = load_settings().integrations
    research = settings.research_email or ""
    mail_user = settings.mail_user or ""
    alias = _platform_alias(inner)
    program = inner.get("program") or {}
    if program.get("platform") == "hackerone":
        preferred = [alias, research, mail_user]
    elif program.get("email_alias"):
        preferred = [research, alias, mail_user]
    else:
        preferred = [research, mail_user, alias]
    ordered = [a for a in preferred if a]
    if not ordered:
        return "", ""
    first = ordered[0]
    second = next((a for a in ordered[1:] if a.lower() != first.lower()), "")
    return first, second


def _tagged(address: str, tag: int) -> str:
    user, _, domain = address.partition("@")
    return f"{user}+{tag}@{domain}"


def _next_free(base: str, used: set[str]) -> str:
    tag = 1
    while _tagged(base, tag).lower() in used:
        tag += 1
    return _tagged(base, tag)


def mailboxes() -> list[tuple[str, str]]:
    """``(address, app password)`` of every mailbox read_mail can open."""
    s = load_settings().integrations
    return [
        (str(user), str(secret))
        for user, secret in (
            (s.mail_user, s.mail_app_password),
            (s.research_email, s.research_email_app_password),
        )
        if user and secret
    ]


def identities_note(program: dict[str, Any]) -> str:
    """The research identities for the root task: who to sign up as, where mail lands.

    Addresses only; mailbox passwords never reach a prompt.
    """
    s = load_settings().integrations
    alias = str(program.get("email_alias") or "")
    if not alias and s.hackerone_username:
        alias = f"{s.hackerone_username}@wearehackerone.com"
    entries: list[str] = []
    if s.research_email:
        entries.append(f"research mailbox {s.research_email} (+1, +2, ... tags)")
    if s.mail_user and (s.mail_user or "").lower() != (s.research_email or "").lower():
        entries.append(f"second mailbox {s.mail_user} (+1, +2, ... tags)")
    if alias:
        user, _, domain = alias.partition("@")
        forwards = f", forwarding to {s.mail_user}" if s.mail_user else ""
        alias_entry = f"platform alias {alias} ({user}+1@{domain}, +2, ...){forwards}"
        if program.get("platform") == "hackerone":
            entries.insert(0, alias_entry)
        elif program.get("email_alias"):
            entries.insert(
                min(1, len(entries)),
                alias_entry + "; first instead when the program requires it",
            )
        else:
            entries.append(alias_entry)
    if not entries:
        return ""
    lines = [
        f"- {order}: {entry}"
        for order, entry in zip(("first", "second", "third"), entries, strict=False)
    ]
    readable = {box[0] for box in mailboxes()}
    mail = (
        "read_mail reads " + ", ".join(sorted(readable)) + "."
        if readable
        else "No mailbox password is configured yet, so read_mail cannot open them: ask the "
        "user for confirmation codes with wait_for_user, or keep accounts as unverified."
    )
    return (
        "RESEARCH IDENTITIES for everything that needs an account: every signup, "
        "registration, login, API key, token or developer-portal request, on the target "
        "or on a service you need for the test (use these, never anything else):\n"
        + "\n".join(lines)
        + "\nGet an unused address and a fresh password from test_accounts(new_identity), "
        "and save every account with test_accounts(save). " + mail
    )


def mailboxes_for(to: str, boxes: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Mail sent straight to a mailbox (``user+N@gmail.com``) is read there; alias
    mail (``@wearehackerone.com`` and the like) is forwarded, so every box is read."""
    local, _, domain = to.strip().lower().partition("@")
    for box in boxes:
        box_local, _, box_domain = box[0].lower().partition("@")
        if domain == box_domain and local.split("+", 1)[0] == box_local:
            return [box]
    return boxes


def new_password() -> str:
    alphabet = string.ascii_letters + string.digits
    core = "".join(secrets.choice(alphabet) for _ in range(14))
    return f"{core}{secrets.choice('!@#$%^*-_')}{secrets.randbelow(10)}"


@function_tool(timeout=30)
async def test_accounts(
    ctx: RunContextWrapper,
    action: str = "list",
    site: str = "",
    email_address: str = "",
    password: str = "",
    username: str = "",
    role: str = "",
    status: str = "",
    notes: str = "",
) -> str:
    """The test accounts of this target, kept across scans (passwords included).

    Reuse saved accounts before creating new ones, and never put a password in a
    report or a note.

    - ``list``: every saved account (only ``site``'s when given).
    - ``new_identity``: a fresh signup email (the program's research alias, or the
      research mailbox, with a ``+N`` tag), an ``alternate_email`` on the other
      mailbox for a second identity or a site that rejects the alias, and a strong
      password. Nothing is saved yet: sign up, confirm through ``read_mail``, then
      ``save``.
    - ``save``: record an account (same site + email updates it).

    Args:
        action: list, new_identity or save.
        site: Host or app the account belongs to (www.example.com, com.example.app).
        email_address: The account's email.
        password: Its password.
        username: Its username or handle, when the site has one.
        role: attacker, victim, admin, seller, ... (what the account is for).
        status: active, unverified, blocked, deleted.
        notes: Anything the next agent needs (2FA, team id, how it was confirmed).
    """
    inner = _inner(ctx)
    site_key = host_of(site) or site.strip().lower()
    path = SHARED_PATH if site_key in SHARED_SITES else accounts_path(inner)
    if action == "list":
        accounts = _load(path)
        if not site_key:
            accounts += _load(SHARED_PATH)
        else:
            accounts = [a for a in accounts if a.get("site") == site_key]
        return json.dumps({"accounts": accounts, "file": str(path)}, ensure_ascii=False)
    if action == "new_identity":
        base, second = _addresses(inner)
        if not base:
            return json.dumps(
                {
                    "error": "No research mailbox or platform alias is configured "
                    "(BAZ_RESEARCH_EMAIL, H1_API_USERNAME or BAZ_MAIL_USER)."
                }
            )
        with _file_lock:
            used = {str(a.get("email") or "").lower() for a in _load(path)} | _handed_out
            identity = {
                "email": _next_free(base, used),
                "plain_alias": base,
                "password": new_password(),
                "note": "Sign up with email. Use alternate_email for the second identity "
                "or when the site rejects the first address. If a site rejects '+' in "
                "the email, use plain_alias (once per site).",
            }
            if second:
                identity["alternate_email"] = _next_free(second, used)
            _handed_out.update(
                identity[k].lower() for k in ("email", "alternate_email") if k in identity
            )
        return json.dumps(identity)
    if action != "save":
        return json.dumps({"error": "action must be list, new_identity or save"})
    if not (site_key and email_address.strip() and password):
        return json.dumps({"error": "save needs site, email_address and password"})
    record = {
        "site": site_key,
        "email": email_address.strip(),
        "password": password,
        "username": username.strip(),
        "role": role.strip(),
        "status": status.strip() or "active",
        "notes": notes.strip(),
        "updated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "by_agent": str(inner.get("agent_id") or ""),
    }
    with _file_lock:
        accounts = _load(path)
        for i, existing in enumerate(accounts):
            same_site = existing.get("site") == site_key
            if same_site and str(existing.get("email")).lower() == record["email"].lower():
                accounts[i] = {**existing, **{k: v for k, v in record.items() if v}}
                break
        else:
            accounts.append(record)
        write_secret_text(path, json.dumps(accounts, indent=2, ensure_ascii=False))
    return json.dumps({"saved": record["email"], "site": site_key, "total": len(accounts)})


# --- mailbox ------------------------------------------------------------------------

# A code sits in the subject, on a line that names it ("Your code is 482913"), or on
# the line after ("Your code:" / "482913"). Footers (addresses, years) never count.
_CODE_WORDS = re.compile(r"(?i)\b(?:code|otp|pin|passcode|verification|verify|one[- ]time)\b")
# 4-10 characters; a sentence-ending period is fine, 1.234 or 12/2026 is not.
_TOKEN = re.compile(r"(?<![\w.,/$€£-])([A-Za-z0-9]{4,10})(?![\w/-]|[.,]\d)")
_YEAR = re.compile(r"(?:19|20)\d\d")
_URL = re.compile(r"https?://[^\s<>\"')\]]+")
_ANCHOR = re.compile(r"(?is)<a\b[^>]*?href=[\"']([^\"']+)[\"'][^>]*>(.*?)</a>")
_LINK_WORDS = re.compile(
    r"(?i)verif|confirm|activat|token|magic|login|log-in|signin|sign-in|reset|validat|auth|invite"
)


def _text_of(message: email.message.Message) -> tuple[str, str]:
    """``(plain text, html)`` bodies of a message."""
    plain, html_body = "", ""
    for part in message.walk() if message.is_multipart() else [message]:
        if part.get_content_maintype() == "multipart":
            continue
        if part.get_content_disposition() == "attachment":
            continue
        raw = part.get_payload(decode=True)
        if not isinstance(raw, bytes):
            continue
        try:
            payload = raw.decode(part.get_content_charset() or "utf-8", "replace")
        except LookupError:  # an unknown charset name
            payload = raw.decode("utf-8", "replace")
        if part.get_content_type() == "text/plain" and not plain:
            plain = payload
        elif part.get_content_type() == "text/html" and not html_body:
            html_body = payload
    return plain, html_body


def _strip_tags(html_body: str) -> str:
    """Visible text of an HTML mail, one line per block element."""
    text = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", html_body)
    text = re.sub(r"(?i)<br\s*/?>|</(?:p|div|tr|td|li|h\d|table)>", "\n", text)
    text = re.sub(r"(?s)<[^>]+>", " ", text)
    lines = (re.sub(r"[ \t\r\f\v]+", " ", line).strip() for line in unescape(text).split("\n"))
    return "\n".join(line for line in lines if line)


def _is_code(token: str) -> bool:
    if token.isdigit():
        return not _YEAR.fullmatch(token)
    # Letters and digits together, all capitals: AB12CD (never a word like 0xhunter).
    return any(c.isdigit() for c in token) and token.isupper()


def find_codes(subject: str, text: str) -> list[str]:
    lines = [line for line in text[:6000].splitlines() if line.strip()]
    candidates = [subject]
    for i, line in enumerate(lines):
        if _CODE_WORDS.search(line):
            candidates.append(line)
            # "Your code:" with the code alone on the next line.
            if i + 1 < len(lines) and re.fullmatch(r"[A-Za-z0-9]{4,10}", lines[i + 1].strip()):
                candidates.append(lines[i + 1])
    codes: list[str] = []
    for chunk in candidates:
        for token in _TOKEN.findall(chunk):
            if _is_code(token) and token not in codes:
                codes.append(token)
    return codes


def find_links(plain: str, html_body: str) -> list[str]:
    """Links, the ones that confirm, verify or log in first (by URL or button text)."""
    ranked: list[tuple[int, str]] = []
    seen: set[str] = set()
    anchors = [(url, _strip_tags(label)) for url, label in _ANCHOR.findall(html_body)]
    for url, label in [*anchors, *((u, "") for u in _URL.findall(plain))]:
        clean = unescape(url).strip()
        if not clean.startswith("http") or clean in seen:
            continue
        seen.add(clean)
        ranked.append((0 if _LINK_WORDS.search(f"{clean} {label}") else 1, clean))
    return [url for _, url in sorted(ranked, key=lambda item: item[0])]


def extract(message: email.message.Message) -> dict[str, Any]:
    """The parts of a mail an agent needs: who, when, codes, links and a short text."""
    plain, html_body = _text_of(message)
    text = plain or _strip_tags(html_body)
    subject = str(message.get("Subject") or "")
    codes = find_codes(subject, text)
    links = find_links(plain, html_body)
    return {
        "date": str(message.get("Date") or ""),
        "from": str(message.get("From") or ""),
        "to": str(message.get("To") or ""),
        "subject": subject,
        "codes": codes[:5],
        "links": links[:8],
        "text": text[:600],
    }


def _matches(message: email.message.Message, raw_headers: str, criteria: dict[str, Any]) -> bool:
    try:
        sent = parsedate_to_datetime(str(message.get("Date") or ""))
    except (TypeError, ValueError):
        sent = None
    if sent is not None:
        if sent.tzinfo is None:
            sent = sent.replace(tzinfo=UTC)
        if sent < criteria["cutoff"]:
            return False
    if criteria["to"] and criteria["to"] not in raw_headers:
        return False
    if criteria["subject"] and criteria["subject"] not in str(message.get("Subject") or "").lower():
        return False
    return not (
        criteria["sender"] and criteria["sender"] not in str(message.get("From") or "").lower()
    )


def _fetch_mail(criteria: dict[str, Any], address: str, secret: str) -> list[dict[str, Any]]:
    settings = load_settings().integrations
    client = imaplib.IMAP4_SSL(settings.mail_imap_host, 993, timeout=30)
    try:
        client.login(address, secret)
        found: list[dict[str, Any]] = []
        since = (criteria["cutoff"] - timedelta(days=1)).strftime("%d-%b-%Y")
        for folder in ("INBOX", "[Gmail]/Spam"):
            status, _ = client.select(f'"{folder}"', readonly=True)
            if status != "OK":
                continue
            status, data = client.uid("SEARCH", f"(SINCE {since})")
            if status != "OK" or not data or not data[0]:
                continue
            uids = [u.decode() for u in data[0].split()][-_SCAN_LIMIT:]
            for uid in reversed(uids):
                status, parts = client.uid("FETCH", uid, "(BODY.PEEK[])")
                if status != "OK":
                    continue
                raw = next(
                    (p[1] for p in parts if isinstance(p, tuple) and isinstance(p[1], bytes)),
                    None,
                )
                if raw is None:
                    continue
                message = email.message_from_bytes(raw, policy=policy.default)
                header_end = raw.find(b"\r\n\r\n")
                headers = raw[: header_end if header_end > 0 else 8000].decode("utf-8", "replace")
                if _matches(message, headers.lower(), criteria):
                    found.append({**extract(message), "folder": folder})
                    if len(found) >= _MAX_MESSAGES:
                        return found
            if found:
                return found
        return found
    finally:
        with contextlib.suppress(imaplib.IMAP4.error, OSError):
            client.logout()


@function_tool(timeout=360)
async def read_mail(
    ctx: RunContextWrapper,
    to: str = "",
    subject_contains: str = "",
    from_contains: str = "",
    since_minutes: int = 30,
    wait_seconds: int = 120,
) -> str:
    """Read signup confirmations and one-time codes from the research mailboxes.

    Returns the newest matching mails (at most 5) with the codes and links
    already extracted. Waits up to ``wait_seconds`` for one to arrive, so call it
    right after triggering the mail. Open a confirmation link in the browser
    session that signed up, or with curl.

    Args:
        to: The address the mail was sent to (the alias you signed up with). Empty = any.
        subject_contains: Only mails whose subject contains this.
        from_contains: Only mails whose sender contains this (e.g. the target's domain).
        since_minutes: Only mails sent in the last N minutes.
        wait_seconds: How long to wait for a matching mail (max 240).
    """
    boxes = mailboxes_for(to, mailboxes())
    if not boxes:
        return json.dumps(
            {
                "error": "No mailbox can be read: set BAZ_MAIL_APP_PASSWORD (and "
                "BAZ_RESEARCH_EMAIL_APP_PASSWORD) to Gmail app passwords, IMAP enabled. "
                "Until then, ask the user for the code with wait_for_user, or note the "
                "account as unverified."
            }
        )
    criteria = {
        "cutoff": datetime.now(UTC) - timedelta(minutes=max(1, int(since_minutes))),
        "to": to.strip().lower(),
        "subject": subject_contains.strip().lower(),
        "sender": from_contains.strip().lower(),
    }
    # Capped so the last poll (up to 30 s per mailbox) still ends inside the
    # tool's 360 s timeout.
    deadline = time.monotonic() + max(0, min(int(wait_seconds), 240))
    while True:
        found: list[dict[str, Any]] = []
        errors: list[str] = []
        for address, secret in boxes:
            try:
                messages = await asyncio.to_thread(_fetch_mail, criteria, address, secret)
            except (imaplib.IMAP4.error, OSError) as exc:
                errors.append(f"{address}: {str(exc)[:160]}")
                continue
            found.extend({**m, "mailbox": address} for m in messages)
        if errors and len(errors) == len(boxes):
            return json.dumps({"error": "mailbox error: " + "; ".join(errors)})
        if found or time.monotonic() >= deadline:
            result: dict[str, Any] = {"messages": found[:_MAX_MESSAGES], "matched": len(found)}
            if errors:
                result["mailbox_errors"] = errors
            return json.dumps(result, ensure_ascii=False)
        await asyncio.sleep(_POLL_SECONDS)
