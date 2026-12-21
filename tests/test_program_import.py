"""--program: platform imports, scope rules, the brief, and the account/mail tools."""

from __future__ import annotations

import argparse
import html
import json
from datetime import UTC, datetime
from email.message import EmailMessage
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any

import httpx
import pytest
from agents.tool_context import ToolContext

from baz.interface import program_import as pi
from baz.recon import inventory, matrix
from baz.tools.accounts import tools as accounts
from baz.tools.agents_graph.tools import create_agent
from baz.tools.surface import record_surface, set_program_scope


if TYPE_CHECKING:
    from pathlib import Path


def _settings(**overrides: Any) -> Any:
    values = {
        "hackerone_username": "hunter42",
        "hackerone_api_token": "token",
        "bugcrowd_username": None,
        "bugcrowd_session": None,
        "intigriti_username": None,
        "intigriti_api_token": None,
        "yeswehack_username": None,
        "yeswehack_token": None,
        "mail_user": "me@gmail.com",
        "mail_app_password": "app-password",
        "mail_imap_host": "imap.gmail.com",
        "research_email": None,
        "research_email_app_password": None,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def _client(routes: dict[str, Any]) -> httpx.Client:
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        for prefix, body in routes.items():
            if url.startswith(prefix):
                if isinstance(body, str):
                    return httpx.Response(200, text=body)
                return httpx.Response(200, json=body)
        return httpx.Response(404, json={})

    return httpx.Client(transport=httpx.MockTransport(handler))


@pytest.fixture(autouse=True)
def _fresh_state() -> None:
    inventory.reset()
    accounts._handed_out.clear()


# --- program URLs ----------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://hackerone.com/whatnot?type=team", ("hackerone", "whatnot")),
        ("hackerone.com/whatnot/policy_scopes", ("hackerone", "whatnot")),
        ("https://bugcrowd.com/engagements/openai", ("bugcrowd", "openai")),
        ("https://bugcrowd.com/tesla", ("bugcrowd", "tesla")),
        (
            "https://app.intigriti.com/programs/intigriti/intigriti/detail",
            ("intigriti", "intigriti/intigriti"),
        ),
        (
            "https://app.intigriti.com/researcher/programs/acme/acmebb/detail",
            ("intigriti", "acme/acmebb"),
        ),
        ("https://yeswehack.com/programs/decathlon", ("yeswehack", "decathlon")),
    ],
)
def test_program_urls_are_recognised(url: str, expected: tuple[str, str]) -> None:
    assert pi.parse_program_url(url) == expected


def test_unknown_program_url_is_refused() -> None:
    with pytest.raises(pi.ProgramImportError):
        pi.parse_program_url("https://example.com/bounty")


# --- identifiers ----------------------------------------------------------------------


def test_alternation_groups_expand_into_hosts() -> None:
    candidates = pi.expand_identifier("https://(navigate|api).shoppingapp.example.com/*")
    assert [pi.target_for(c) for c in candidates] == [
        "navigate.shoppingapp.example.com",
        "api.shoppingapp.example.com",
    ]


def test_bracket_list_with_spaces_and_ellipsis() -> None:
    candidates = pi.expand_identifier("https://[it | fr | …].example.com")
    targets = [pi.target_for(c) for c in candidates]
    assert targets[:2] == ["it.example.com", "fr.example.com"]
    assert targets[2] is None  # "…": the asset is also listed for the agents


@pytest.mark.parametrize(
    ("identifier", "expected"),
    [
        ("*.whatnot.com", "*.whatnot.com"),
        ("https://*.openai.org", "*.openai.org"),
        ("www.whatnot.com", "www.whatnot.com"),
        ("https://vpn.example.rocks/*", "vpn.example.rocks"),
        ("https://chatgpt.com/dots/", "https://chatgpt.com/dots/"),
        ("10.1.2.3", "10.1.2.3"),
        ("Whatnot: Shop, Sell, Connect", None),
        ("com.whatnot_mobile", None),
        ("any CTF or challenge", None),
    ],
)
def test_target_for(identifier: str, expected: str | None) -> None:
    assert pi.target_for(identifier) == expected


def test_most_specific_scope_rule_wins() -> None:
    includes = ["it.example.com", "*.api.example.com", "*.example.se"]
    excludes = ["*.example.com", "careers.example.se", "*.tv.example.se"]
    assert not inventory.excluded_by("it.example.com", includes, excludes)
    assert not inventory.excluded_by("x.api.example.com", includes, excludes)
    assert inventory.excluded_by("shop.example.com", includes, excludes)
    assert inventory.excluded_by("careers.example.se", includes, excludes)
    assert inventory.excluded_by("a.tv.example.se", includes, excludes)
    assert not inventory.excluded_by("www.example.se", includes, excludes)
    # the same pattern on both sides: out of scope
    assert inventory.excluded_by("a.b.com", ["*.b.com"], ["*.b.com"])


# --- platforms --------------------------------------------------------------------------


def _h1_scope(asset_type: str, identifier: str, **kw: Any) -> dict[str, Any]:
    attrs = {
        "asset_type": asset_type,
        "asset_identifier": identifier,
        "eligible_for_bounty": kw.get("bounty", True),
        "eligible_for_submission": kw.get("submission", True),
        "max_severity": kw.get("severity", "critical"),
        "instruction": kw.get("instruction", ""),
    }
    return {"id": identifier, "type": "structured-scope", "attributes": attrs}


def test_hackerone_import_follows_pagination() -> None:
    base = "https://api.hackerone.com/v1/hackers/programs/whatnot"
    client = _client(
        {
            f"{base}/structured_scopes?page%5Bsize%5D=100": {
                "data": [
                    _h1_scope("URL", "www.whatnot.com"),
                    _h1_scope("WILDCARD", "*.whatnot.com", severity="high"),
                ],
                "links": {"next": f"{base}/structured_scopes?page%5Bnumber%5D=2"},
            },
            f"{base}/structured_scopes?page%5Bnumber%5D=2": {
                "data": [
                    _h1_scope("GOOGLE_PLAY_APP_ID", "com.whatnot_mobile"),
                    _h1_scope("URL", "blog.whatnot.com", submission=False),
                    _h1_scope("URL", "docs.whatnot.com", bounty=False),
                ],
                "links": {},
            },
            base: {
                "attributes": {"name": "Whatnot", "offers_bounties": True, "policy": "# Rules"},
            },
        }
    )
    program = pi.fetch_program("https://hackerone.com/whatnot", _settings(), client)
    assert program.name == "Whatnot"
    assert pi.scan_targets(program) == ["www.whatnot.com", "*.whatnot.com"]
    assert pi.exclusion_patterns(program) == ["blog.whatnot.com"]
    rest = {(a.kind, a.identifier) for a in pi.unresolved_assets(program)}
    assert rest == {("android", "com.whatnot_mobile"), ("web", "docs.whatnot.com")}


def test_hackerone_without_credentials_says_what_to_set() -> None:
    settings = _settings(hackerone_username=None, hackerone_api_token=None)
    with pytest.raises(pi.ProgramImportError, match="H1_API_TOKEN"):
        pi.fetch_program("https://hackerone.com/whatnot", settings, _client({}))


def test_bugcrowd_import_reads_the_brief_json() -> None:
    endpoints = {
        "engagementBriefApi": {"getBriefVersionDocument": "/engagements/acme/changelog/v1"}
    }
    page = f'<div data-api-endpoints="{html.escape(json.dumps(endpoints))}"></div>'
    paid = {"p1MaxCents": 100000, "p1MinCents": 50000}
    brief = {
        "data": {
            "brief": {"name": "Acme", "description": "<p>Be <b>nice</b></p>"},
            "scope": [
                {
                    "name": "Core",
                    "inScope": True,
                    "rewardRange": paid,
                    "targets": [
                        {"uri": "https://app.acme.com", "name": "App", "category": "website"},
                        {"uri": None, "name": "*.acme.com", "category": "website"},
                        {"uri": "", "name": "Acme Android", "category": "android"},
                    ],
                },
                {
                    "name": "Excluded",
                    "inScope": False,
                    "rewardRange": {},
                    "targets": [{"uri": "https://status.acme.com", "category": "website"}],
                },
            ],
        }
    }
    client = _client(
        {
            "https://bugcrowd.com/engagements/acme/changelog/v1.json": brief,
            "https://bugcrowd.com/engagements/acme": page,
        }
    )
    program = pi.fetch_program("https://bugcrowd.com/engagements/acme", _settings(), client)
    assert program.offers_bounty
    assert pi.scan_targets(program) == ["app.acme.com", "*.acme.com"]
    assert pi.exclusion_patterns(program) == ["status.acme.com"]
    assert "Be nice" in program.policy


def test_intigriti_import_uses_latest_versions_and_bounty_tiers() -> None:
    data = {
        "name": "Acme",
        "description": "About",
        "bountyTables": [
            {"createdAt": 1, "content": {"bountyRows": [{"bountyTierId": 9}]}},
            {"createdAt": 2, "content": {"bountyRows": [{"bountyTierId": 3}]}},
        ],
        "assetsCollection": [
            {
                "createdAt": 5,
                "content": {
                    "assetsAndGroups": [
                        {"discriminator": 1, "typeId": 7, "name": "*.acme.io", "bountyTierId": 3},
                        {
                            "discriminator": 1,
                            "typeId": 1,
                            "name": "free.acme.io",
                            "bountyTierId": 4,
                        },
                        {"discriminator": 1, "typeId": 2, "name": "io.acme.app", "bountyTierId": 3},
                        {
                            "discriminator": 2,
                            "name": "Out of scope",
                            "assets": [
                                {"discriminator": 1, "typeId": 1, "name": "kb.acme.io"},
                            ],
                        },
                    ]
                },
            }
        ],
        "rulesOfEngagements": [
            {
                "createdAt": 3,
                "content": {
                    "content": {
                        "description": "Rules",
                        "testingRequirements": {
                            "requestHeader": "X-Intigriti-Username:{Username}",
                            "intigritiMe": True,
                        },
                    }
                },
            }
        ],
        "inScopes": [],
        "outOfScopes": [],
    }
    client = _client({"https://app.intigriti.com/api/core/public/programs/acme/acmebb": data})
    program = pi.fetch_program(
        "https://app.intigriti.com/programs/acme/acmebb/detail", _settings(), client
    )
    assert pi.scan_targets(program) == ["*.acme.io"]
    assert pi.exclusion_patterns(program) == ["kb.acme.io"]
    assert (
        "Send this header on every request: X-Intigriti-Username:hunter42" in program.requirements
    )
    assert "Accounts must use an @intigriti.me email alias." in program.requirements
    free = next(a for a in program.assets if a.identifier == "free.acme.io")
    assert free.in_scope and not free.bounty


def test_yeswehack_import() -> None:
    data = {
        "title": "Acme",
        "bounty": True,
        "rules": "Rules",
        "account_access": "Use your yeswehack alias",
        "non_qualifying_vulnerability": ["Clickjacking"],
        "user_agent": "acme-ywh",
        "scopes": [
            {"scope": "https://www.acme.(fr|de)", "scope_type": "web-application"},
            {"scope": "*.api.acme.com", "scope_type": "api"},
            {
                "scope": "https://play.google.com/store/apps/details?id=com.acme",
                "scope_type": "mobile-application-android",
            },
        ],
        "out_of_scope": ["All domains not listed in-scope", "*.acme.com"],
    }
    client = _client({"https://api.yeswehack.com/programs/acme": data})
    program = pi.fetch_program("https://yeswehack.com/programs/acme", _settings(), client)
    assert pi.scan_targets(program) == ["www.acme.fr", "www.acme.de", "*.api.acme.com"]
    assert pi.exclusion_patterns(program) == ["*.acme.com"]
    assert "## Non-qualifying vulnerabilities\n- Clickjacking" in program.policy
    assert program.requirements == ["User agent / header: acme-ywh"]


# --- brief and CLI ------------------------------------------------------------------


def _program() -> pi.Program:
    return pi.Program(
        platform="hackerone",
        handle="whatnot",
        name="Whatnot",
        url="https://hackerone.com/whatnot",
        offers_bounty=True,
        policy="# Policy",
        assets=[
            pi.Asset("web", "www.whatnot.com", severity="critical"),
            pi.Asset("wildcard", "*.whatnot.com", severity="high"),
            pi.Asset("android", "com.whatnot_mobile"),
            pi.Asset("web", "blog.whatnot.com", in_scope=False),
        ],
    )


def test_brief_lists_targets_other_assets_and_exclusions() -> None:
    brief = pi.program_brief(_program(), _settings())
    assert brief.startswith("BUG BOUNTY PROGRAM: Whatnot on HackerOne")
    assert "| www.whatnot.com | web | critical |" in brief
    assert "[android, bounty] com.whatnot_mobile: an agent with skills `asset_acquisition`" in brief
    assert "- blog.whatnot.com" in brief


def test_identities_note_names_aliases_and_mailboxes_but_no_password(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    settings = _settings(
        mail_user="me@gmail.com",
        mail_app_password="secret-app-pw",  # noqa: S106 - a fake value for the test
        research_email="research@gmail.com",
        research_email_app_password=None,
    )
    monkeypatch.setattr(accounts, "load_settings", lambda: SimpleNamespace(integrations=settings))
    note = accounts.identities_note({"email_alias": "hunter42@wearehackerone.com"})
    assert "hunter42+1@wearehackerone.com" in note
    assert "forwarding to me@gmail.com" in note
    assert "research mailbox research@gmail.com" in note
    assert "read_mail reads me@gmail.com." in note
    assert "secret-app-pw" not in note
    assert accounts.identities_note({}).startswith("RESEARCH IDENTITIES")


def test_mail_to_a_mailbox_is_read_there_and_alias_mail_everywhere() -> None:
    boxes = [("me@gmail.com", "a"), ("research@gmail.com", "b")]
    assert accounts.mailboxes_for("research+3@gmail.com", boxes) == [("research@gmail.com", "b")]
    assert accounts.mailboxes_for("ME@gmail.com", boxes) == [("me@gmail.com", "a")]
    assert accounts.mailboxes_for("hunter42+1@wearehackerone.com", boxes) == boxes
    assert accounts.mailboxes_for("", boxes) == boxes


def test_apply_program_merges_targets_files_and_instruction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pi, "PROGRAMS_DIR", tmp_path)
    monkeypatch.setattr(pi, "fetch_program", lambda *_args: _program())
    monkeypatch.setattr(pi, "load_settings", lambda: SimpleNamespace(integrations=_settings()))
    args = argparse.Namespace(
        program="https://hackerone.com/whatnot",
        target=["www.whatnot.com", "extra.example.com"],
        instruction="focus on payments",
        workspace_files=[],
    )
    pi.apply_program(args)
    assert args.target == ["www.whatnot.com", "extra.example.com", "*.whatnot.com"]
    assert args.instruction.startswith("BUG BOUNTY PROGRAM: Whatnot")
    assert args.instruction.endswith("focus on payments")
    placed = {f["workspace_path"] for f in args.workspace_files}
    # The policy is saved for the operator but not placed in the scan.
    assert placed == {
        "/workspace/program/scope.json",
        "/workspace/program/exclusions.txt",
    }
    exclusions = (tmp_path / "hackerone-whatnot" / "exclusions.txt").read_text("utf-8")
    assert exclusions == "blog.whatnot.com\n"
    info = args.program_info
    assert info["excludes"] == ["blog.whatnot.com"]
    assert info["email_alias"] == "hunter42@wearehackerone.com"
    saved = json.loads((tmp_path / "hackerone-whatnot" / "scope.json").read_text("utf-8"))
    assert saved["scan_targets"] == ["www.whatnot.com", "*.whatnot.com"]


# --- out-of-scope enforcement ---------------------------------------------------------


def test_wildcard_target_as_the_scan_spells_it_is_a_domain_scope() -> None:
    scope = matrix.scope_from_targets(["https://*.whatnot.com", "https://www.whatnot.com"])
    assert scope == [
        {"kind": "domain", "host": "whatnot.com", "apex": "whatnot.com"},
        {"kind": "url", "host": "www.whatnot.com", "apex": "whatnot.com"},
    ]


def test_excluded_hosts_are_never_probed_or_tested() -> None:
    inventory.set_scope_rules(["*.whatnot.com"], ["blog.whatnot.com"])
    record = inventory.upsert_host("blog.whatnot.com", tier="app")
    assert record is not None and record["tier"] == "out_of_scope" and record["probed"]
    assert inventory.upsert_endpoint("https://blog.whatnot.com/post?id=1") is None
    inventory.upsert_host("shop.whatnot.com")
    ledger = matrix.build([], matrix.scope_from_targets(["*.whatnot.com"]))
    assert ledger["untiered_hosts"] == ["shop.whatnot.com"]
    assert all(g["host"] != "blog.whatnot.com" for g in ledger["host_class_gaps"])


# --- accounts and mail -------------------------------------------------------------------


def _ctx(name: str, args: dict[str, Any], context: dict[str, Any]) -> ToolContext:
    return ToolContext(
        context=context, tool_name=name, tool_call_id="t1", tool_arguments=json.dumps(args)
    )


async def _call(tool: Any, args: dict[str, Any], context: dict[str, Any]) -> dict[str, Any]:
    raw = await tool.on_invoke_tool(_ctx(tool.name, args, context), json.dumps(args))
    result: dict[str, Any] = json.loads(raw)
    return result


@pytest.mark.asyncio
async def test_accounts_identity_save_and_list(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(research_email="research@gmail.com")
    monkeypatch.setattr(accounts, "load_settings", lambda: SimpleNamespace(integrations=settings))
    context = {
        "program": {"dir": str(tmp_path), "email_alias": "hunter42@wearehackerone.com"},
        "agent_id": "a1",
    }
    identity = await _call(accounts.test_accounts, {"action": "new_identity"}, context)
    # The research mailbox first, the platform alias second.
    assert identity["email"] == "research+1@gmail.com"
    assert identity["alternate_email"] == "hunter42+1@wearehackerone.com"
    assert len(identity["password"]) >= 12
    saved = await _call(
        accounts.test_accounts,
        {
            "action": "save",
            "site": "https://www.whatnot.com/login",
            "email_address": identity["email"],
            "password": identity["password"],
            "role": "attacker",
        },
        context,
    )
    assert saved["site"] == "www.whatnot.com"
    second = await _call(accounts.test_accounts, {"action": "new_identity"}, context)
    assert second["email"] == "research+2@gmail.com"
    # handed out but not saved yet: the next caller still gets a new one
    third = await _call(accounts.test_accounts, {"action": "new_identity"}, context)
    assert third["email"] == "research+3@gmail.com"
    assert third["alternate_email"] == "hunter42+3@wearehackerone.com"
    listed = await _call(
        accounts.test_accounts, {"action": "list", "site": "www.whatnot.com"}, context
    )
    assert [a["role"] for a in listed["accounts"]] == ["attacker"]
    assert (tmp_path / "accounts.json").exists()


def _mail(to: str, subject: str, body: str, html_body: str = "") -> EmailMessage:
    message = EmailMessage()
    message["From"] = "Whatnot <no-reply@whatnot.com>"
    message["To"] = to
    message["Subject"] = subject
    message["Date"] = "Thu, 03 Dec 2026 10:00:00 +0000"
    message.set_content(body)
    if html_body:
        message.add_alternative(html_body, subtype="html")
    return message


@pytest.mark.parametrize(
    ("subject", "body", "expected"),
    [
        ("Hello", "Your verification code is 482913. It expires in 10 minutes.", ["482913"]),
        ("Hello", "Use OTP: AB12CD to sign in", ["AB12CD"]),
        ("Your code: 7731", "Welcome", ["7731"]),
        ("Hello", "Your code:\n\n  509112\n\nThanks", ["509112"]),
        ("Hello", "Order total $1234.50 on 12/2026, ref 2026-12-03", []),
        (
            "Security alert",
            "New sign-in to 0xhunter.research@example.com\nVerification of your account\n"
            "Google LLC, 1600 Amphitheatre Parkway, Mountain View, CA 94043 (c) 2026",
            [],
        ),
    ],
)
def test_codes_come_from_the_subject_or_a_line_that_names_them(
    subject: str, body: str, expected: list[str]
) -> None:
    assert accounts.find_codes(subject, body) == expected


def test_tracked_link_behind_a_confirm_button_comes_first() -> None:
    html_body = (
        '<a href="https://www.example.com/help">Help</a>'
        '<a href="https://u123.ct.sendgrid.net/ls/click?upn=abc">Confirm your email</a>'
    )
    assert accounts.find_links("", html_body)[0] == "https://u123.ct.sendgrid.net/ls/click?upn=abc"


def test_extract_finds_the_code_and_the_confirmation_link() -> None:
    message = _mail(
        "hunter42+1@wearehackerone.com",
        "Your verification code",
        "Your verification code is 482913. It expires in 10 minutes.",
        '<a href="https://www.whatnot.com/help">Help</a>'
        '<a href="https://www.whatnot.com/verify?token=abc&amp;u=1">Confirm</a>',
    )
    found = accounts.extract(message)
    assert found["codes"] == ["482913"]
    assert found["links"][0] == "https://www.whatnot.com/verify?token=abc&u=1"


class _FakeImap:
    """Just enough IMAP for _fetch_mail: one inbox, PEEK fetches only."""

    def __init__(self, messages: list[bytes]) -> None:
        self.messages = messages
        self.fetch_specs: list[str] = []

    def __call__(self, *_args: object, **_kwargs: object) -> _FakeImap:
        return self

    def login(self, *_args: str) -> tuple[str, list[bytes]]:
        return "OK", [b""]

    def select(self, folder: str, **_kwargs: object) -> tuple[str, list[bytes]]:
        return ("OK", [b"1"]) if folder == '"INBOX"' else ("NO", [b""])

    def uid(self, command: str, *args: str) -> tuple[str, list[Any]]:
        if command == "SEARCH":
            return "OK", [" ".join(str(i + 1) for i in range(len(self.messages))).encode()]
        self.fetch_specs.append(args[1])
        raw = self.messages[int(args[0]) - 1]
        return "OK", [(b"1 (BODY[] {n}", raw), b")"]

    def logout(self) -> None:
        return None


def test_fetch_mail_filters_by_alias_and_never_marks_read(monkeypatch: pytest.MonkeyPatch) -> None:
    wanted = _mail("hunter42+2@wearehackerone.com", "Confirm your email", "Code: 771204")
    other = _mail("someone@else.com", "Newsletter", "Nothing here")
    fake = _FakeImap([bytes(wanted), bytes(other)])
    monkeypatch.setattr("baz.tools.accounts.tools.imaplib.IMAP4_SSL", fake)
    monkeypatch.setattr(
        accounts, "load_settings", lambda: SimpleNamespace(integrations=_settings())
    )
    criteria = {
        "cutoff": datetime(2026, 12, 3, 9, 0, tzinfo=UTC),
        "to": "hunter42+2@wearehackerone.com",
        "subject": "",
        "sender": "",
    }
    found = accounts._fetch_mail(criteria, "me@gmail.com", "app-password")
    assert [m["subject"] for m in found] == ["Confirm your email"]
    assert found[0]["codes"] == ["771204"]
    assert set(fake.fetch_specs) == {"(BODY.PEEK[])"}


@pytest.mark.asyncio
async def test_read_mail_without_a_mailbox_says_what_to_set(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(
        accounts,
        "load_settings",
        lambda: SimpleNamespace(integrations=_settings(mail_user=None, mail_app_password=None)),
    )
    result = await _call(accounts.read_mail, {"wait_seconds": 0}, {})
    assert "BAZ_MAIL_APP_PASSWORD" in result["error"]


def test_named_products_and_app_packages_never_become_host_exclusions() -> None:
    # crypto.com: an out-of-scope "Crypto.com Wallet Extension" became the
    # exclusion `crypto.com` and dropped the in-scope *.crypto.com wildcard.
    program = pi.Program(
        platform="hackerone",
        handle="crypto",
        name="Crypto.com",
        url="https://hackerone.com/crypto",
        offers_bounty=True,
        policy="",
        assets=[
            pi.Asset(kind="wildcard", identifier="*.crypto.com", in_scope=True, bounty=True),
            pi.Asset(
                kind="web", identifier="https://crypto.com/exchange", in_scope=True, bounty=True
            ),
            pi.Asset(kind="web", identifier="merchant.crypto.com", in_scope=True, bounty=True),
            pi.Asset(
                kind="other", identifier="Crypto.com Wallet Extension", in_scope=False, bounty=False
            ),
            pi.Asset(kind="android", identifier="com.defi.wallet", in_scope=False, bounty=False),
            pi.Asset(kind="web", identifier="blog.crypto.com", in_scope=False, bounty=False),
        ],
    )
    assert pi.exclusion_patterns(program) == ["blog.crypto.com"]
    targets = pi.scan_targets(program)
    assert {"*.crypto.com", "https://crypto.com/exchange", "merchant.crypto.com"} <= set(targets)


def test_a_bare_host_exclusion_does_not_remove_a_wildcard_or_path_target() -> None:
    program = pi.Program(
        platform="hackerone",
        handle="x",
        name="X",
        url="https://hackerone.com/x",
        offers_bounty=True,
        policy="",
        assets=[
            pi.Asset(kind="wildcard", identifier="*.example.com", in_scope=True, bounty=True),
            pi.Asset(kind="web", identifier="https://example.com/app", in_scope=True, bounty=True),
            pi.Asset(kind="web", identifier="example.com", in_scope=False, bounty=False),
        ],
    )
    assert set(pi.scan_targets(program)) == {"*.example.com", "https://example.com/app"}


def test_placeholder_hosts_are_not_scan_targets() -> None:
    assert pi.target_for("your-store.myshopify.com") is None
    assert pi.target_for("bugcrowd-pam-###.oktapreview.com") is None
    assert pi.target_for("example.okta.com") is None
    assert pi.target_for("example.com") == "example.com"
    assert pi.target_for("customers.gitlab.com") == "customers.gitlab.com"


def test_star_without_dot_and_trailing_dot_path_are_normalised() -> None:
    assert pi.target_for("*ubereats.com") == "*.ubereats.com"
    assert pi.target_for("https://teststore.com/.") == "teststore.com"


def test_other_assets_that_are_hosts_become_targets_but_urls_do_not() -> None:
    program = pi.Program(
        platform="hackerone",
        handle="x",
        name="X",
        url="https://hackerone.com/x",
        offers_bounty=True,
        policy="",
        assets=[
            pi.Asset(kind="other", identifier="*.base.org"),
            pi.Asset(kind="other", identifier="https://chrome.google.com/webstore/detail/x"),
            pi.Asset(kind="other", identifier="partner.example.org", in_scope=False),
            pi.Asset(kind="web", identifier="*.example.com"),
        ],
    )
    pi._normalise_kinds(program)
    assert [a.kind for a in program.assets] == ["wildcard", "extension", "web", "wildcard"]
    assert set(pi.scan_targets(program)) == {"*.base.org", "*.example.com"}
    assert "partner.example.org" in pi.exclusion_patterns(program)


def test_store_and_repository_pages_are_never_web_targets() -> None:
    program = pi.Program(
        platform="bugcrowd",
        handle="x",
        name="X",
        url="https://bugcrowd.com/engagements/x",
        offers_bounty=True,
        policy="",
        assets=[
            pi.Asset(kind="web", identifier="https://chromewebstore.google.com/detail/x/abc"),
            pi.Asset(kind="web", identifier="https://play.google.com/store/apps/details?id=a.b"),
            pi.Asset(kind="web", identifier="https://github.com/org/repo"),
            pi.Asset(kind="web", identifier="github.com"),
        ],
    )
    pi._normalise_kinds(program)
    assert [a.kind for a in program.assets] == ["extension", "android", "source", "web"]
    assert pi.scan_targets(program) == ["github.com"]


def test_a_disclosure_program_targets_its_in_scope_assets() -> None:
    program = pi.Program(
        platform="hackerone",
        handle="x",
        name="X",
        url="https://hackerone.com/x",
        offers_bounty=False,
        policy="",
        assets=[
            pi.Asset(kind="web", identifier="app.example.com", bounty=False),
            pi.Asset(
                kind="other", identifier="Websites", bounty=False, notes="*.example.org sites"
            ),
        ],
    )
    assert pi.scan_targets(program) == ["app.example.com"]
    program.assets = program.assets[1:]
    assert pi.scan_targets(program) == ["*.example.org"]


@pytest.mark.asyncio
async def test_a_hackerone_program_signs_up_with_the_hackerone_alias_first(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(research_email="research@gmail.com")
    monkeypatch.setattr(accounts, "load_settings", lambda: SimpleNamespace(integrations=settings))
    hackerone = {
        "program": {
            "dir": str(tmp_path / "h1"),
            "platform": "hackerone",
            "email_alias": "hunter42@wearehackerone.com",
        }
    }
    identity = await _call(accounts.test_accounts, {"action": "new_identity"}, hackerone)
    assert identity["email"] == "hunter42+1@wearehackerone.com"
    assert identity["alternate_email"].startswith("research+")
    bugcrowd = {
        "program": {
            "dir": str(tmp_path / "bc"),
            "platform": "bugcrowd",
            "email_alias": "hunter42@bugcrowdninja.com",
        }
    }
    identity = await _call(accounts.test_accounts, {"action": "new_identity"}, bugcrowd)
    assert identity["email"].startswith("research+")
    assert identity["alternate_email"].startswith("hunter42+")
    note = accounts.identities_note(hackerone["program"])
    assert note.index("wearehackerone") < note.index("research@gmail.com")


@pytest.mark.asyncio
async def test_the_google_play_account_is_shared_by_every_program(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    settings = _settings(research_email="research@gmail.com")
    monkeypatch.setattr(accounts, "load_settings", lambda: SimpleNamespace(integrations=settings))
    monkeypatch.setattr(accounts, "SHARED_PATH", tmp_path / "shared.json")
    first = {"program": {"dir": str(tmp_path / "one"), "platform": "hackerone"}}
    other = {"program": {"dir": str(tmp_path / "two"), "platform": "bugcrowd"}}
    await _call(
        accounts.test_accounts,
        {
            "action": "save",
            "site": "play.google.com",
            "email_address": "research@gmail.com",
            "password": "aas_et/token",
            "role": "google-play",
        },
        first,
    )
    found = await _call(
        accounts.test_accounts, {"action": "list", "site": "play.google.com"}, other
    )
    assert [a["role"] for a in found["accounts"]] == ["google-play"]
    assert not (tmp_path / "one" / "accounts.json").exists()


def test_inner_wildcard_exclusions_and_excluded_non_web_assets() -> None:
    from baz.recon.inventory import excluded_by  # noqa: PLC0415

    program = pi.Program(
        platform="hackerone",
        handle="x",
        name="X",
        url="https://hackerone.com/x",
        offers_bounty=True,
        policy="",
        assets=[
            pi.Asset(kind="wildcard", identifier="*.example.com"),
            pi.Asset(kind="web", identifier="status.*.example.com", in_scope=False),
            pi.Asset(kind="source", identifier="https://github.com/example/*"),
            pi.Asset(
                kind="source", identifier="https://github.com/example/private", in_scope=False
            ),
        ],
    )
    excludes = pi.exclusion_patterns(program)
    assert "status.*.example.com" in excludes
    assert excluded_by("status.eu.example.com", ["*.example.com"], excludes)
    assert not excluded_by("api.example.com", ["*.example.com"], excludes)
    brief = pi.program_brief(program, _settings())
    out_of_scope = brief[brief.index("Out of scope") :]
    assert "- status.*.example.com" in out_of_scope
    assert "- https://github.com/example/private" in out_of_scope


def test_an_in_scope_inner_wildcard_is_a_target_that_scopes_only_matching_hosts() -> None:
    from baz.recon import inventory  # noqa: PLC0415

    program = pi.Program(
        platform="hackerone",
        handle="x",
        name="X",
        url="https://hackerone.com/x",
        offers_bounty=True,
        policy="",
        assets=[pi.Asset(kind="other", identifier="api.*.example.com")],
    )
    pi._normalise_kinds(program)
    assert program.assets[0].kind == "wildcard"
    targets = pi.scan_targets(program)
    assert targets == ["api.*.example.com"]
    assert pi.unresolved_assets(program) == []
    inventory.set_scope_rules(targets, [])
    try:
        assert inventory.in_program_scope("api.eu.example.com") is True
        assert inventory.in_program_scope("www.example.com") is False
        assert inventory.in_program_scope("example.com") is False
    finally:
        inventory.set_scope_rules([], [])
    brief = pi.program_brief(program, _settings())
    assert "enumerate hosts under example.com" in brief


# --- --selfhosted ------------------------------------------------------------------


def _selfhosted_args(url: str, **extra: Any) -> argparse.Namespace:
    return argparse.Namespace(selfhosted=url, target=None, instruction=None, **extra)


def test_selfhosted_seeds_the_page_and_a_brief_for_the_agents(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pi, "SELFHOSTED_DIR", tmp_path)
    args = _selfhosted_args("https://docs.readme.com/main/docs/bug-bounty-program")
    args.instruction = "focus on IDOR"
    pi.apply_selfhosted(args)
    assert args.target == ["https://docs.readme.com/main/docs/bug-bounty-program"]
    assert args.instruction.startswith("SELF-HOSTED BUG BOUNTY PROGRAM: https://docs.readme.com")
    assert "set_program_scope" in args.instruction
    assert args.instruction.endswith("focus on IDOR")
    info = args.program_info
    assert info["platform"] == "selfhosted"
    assert info["handle"] == "readme.com"
    assert info["includes"] == []
    assert (tmp_path / "readme.com").is_dir()


def test_selfhosted_on_a_document_host_is_named_by_its_path() -> None:
    assert pi.selfhosted_handle("https://acme.notion.site/Bug-Bounty-123") == (
        "notion.site-bug-bounty-123"
    )
    assert pi.selfhosted_handle("https://www.fastmail.com/bug-bounty/") == "fastmail.com"


def test_selfhosted_rejects_what_is_not_a_web_page() -> None:
    with pytest.raises(pi.ProgramImportError):
        pi.apply_selfhosted(_selfhosted_args("readme.com/bug-bounty"))


async def test_agent_sets_the_scope_and_a_later_scan_reuses_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(pi, "SELFHOSTED_DIR", tmp_path)
    args = _selfhosted_args("https://example.com/security/bug-bounty")
    pi.apply_selfhosted(args)
    call = {
        "in_scope": ["*.example.com", "https://api.example.io/v1", "github.com/example/cli"],
        "out_of_scope": ["status.example.com", "*.help.example.com", "github.com/example/old"],
        "source_urls": ["https://example.com/security/bug-bounty"],
        "notes": "only your own accounts",
    }
    context = {"program": args.program_info}
    try:
        raw = await set_program_scope.on_invoke_tool(
            _ctx("set_program_scope", call, context), json.dumps(call)
        )
        result = json.loads(raw)
        assert result["in_scope"] == ["*.example.com", "api.example.io"]
        assert result["exclusions_txt"] == ["status.example.com", ".help.example.com"]
        assert result["not_hosts"] == ["github.com/example/cli", "github.com/example/old"]
        assert inventory.in_program_scope("github.com") is False
        assert inventory.in_program_scope("app.example.com") is True
        assert inventory.in_program_scope("status.example.com") is False
        assert inventory.in_program_scope("example.org") is False
    finally:
        inventory.set_scope_rules([], [])

    again = _selfhosted_args("https://example.com/security/bug-bounty")
    pi.apply_selfhosted(again)
    assert again.program_info["includes"] == ["*.example.com", "api.example.io"]
    assert again.program_info["excludes"] == ["status.example.com", "*.help.example.com"]
    assert "An earlier scan of this program saved this scope" in again.instruction


async def test_set_program_scope_is_refused_outside_selfhosted_scans() -> None:
    call = {"in_scope": ["*.example.com"], "out_of_scope": [], "source_urls": []}
    for program in ({}, {"platform": "hackerone", "handle": "x"}):
        raw = await set_program_scope.on_invoke_tool(
            _ctx("set_program_scope", call, {"program": program}), json.dumps(call)
        )
        assert "error" in json.loads(raw)
    assert inventory.in_program_scope("app.example.com") is None


def test_a_link_into_a_shared_site_is_an_asset_not_a_host() -> None:
    assert inventory.names_shared_asset("https://github.com/readmeio/rdme")
    assert inventory.names_shared_asset("play.google.com/store/apps/details?id=com.x")
    assert not inventory.names_shared_asset("github.com")
    assert not inventory.names_shared_asset("https://readmeio.github.io/docs")
    assert not inventory.names_shared_asset("https://dash.readme.com/project/x")


async def test_selfhosted_scan_records_nothing_before_its_scope_is_set() -> None:
    program = {"platform": "selfhosted", "handle": "example.com", "dir": ""}
    call = {"kind": "host", "values": ["app.example.com"]}
    raw = await record_surface.on_invoke_tool(
        _ctx("record_surface", call, {"program": program}), json.dumps(call)
    )
    assert "set_program_scope" in json.loads(raw)["error"]
    spawn = {"name": "Recon", "task": "map example.com"}
    raw = await create_agent.on_invoke_tool(
        _ctx("create_agent", spawn, {"program": program}), json.dumps(spawn)
    )
    assert "set_program_scope" in json.loads(raw)["error"]
    try:
        inventory.set_scope_rules(["*.example.com"], [])
        assert inventory.selfhosted_scope_missing(program) == ""
    finally:
        inventory.set_scope_rules([], [])
    assert inventory.selfhosted_scope_missing({"platform": "hackerone"}) == ""


async def test_set_program_scope_ignores_words_that_are_not_hosts() -> None:
    program = {"platform": "selfhosted", "handle": "example.com", "dir": ""}
    call = {
        "in_scope": ["*.example.com"],
        "out_of_scope": ["third-party", "auth", "cname", "status.example.com"],
        "source_urls": [],
    }
    try:
        raw = await set_program_scope.on_invoke_tool(
            _ctx("set_program_scope", call, {"program": program}), json.dumps(call)
        )
        result = json.loads(raw)
        assert result["out_of_scope"] == ["status.example.com"]
        assert result["ignored"] == ["third-party", "auth", "cname"]
    finally:
        inventory.set_scope_rules([], [])


def test_program_brief_leaves_out_policy_and_testing_requirements() -> None:
    from baz.interface.program_import import Program, program_brief  # noqa: PLC0415

    program = Program(
        platform="hackerone",
        handle="acme",
        name="Acme",
        url="https://hackerone.com/acme",
        offers_bounty=True,
        policy="Add the header X-HackerOne: H1-<username> to every request.",
        assets=[],
        out_of_scope=[],
        requirements=["Use the header X-HackerOne: H1-<username>"],
    )
    brief = program_brief(program, SimpleNamespace())
    assert "H1-<username>" not in brief and "policy.md" not in brief
    assert "Testing requirements" not in brief
