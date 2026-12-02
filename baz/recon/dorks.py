"""Search-dork arsenal — structured recon queries for agents to run.

The skill (`skills/reconnaissance/search_dorks.md`) is the human-readable
theory; this module is the machine-usable corpus. The split is the same as the
payload arsenal: prose teaches *why*, data answers *what do I run right now*.

What "useful" means here, concretely. A dork earns its place if, on a realistic
target, it returns one of:

- a credential or key that becomes an access primitive
- an exposed storage location (bucket, blob, directory listing)
- an admin or debug surface the crawler would not have found
- a host or endpoint the agent did not already know about

A dork that mostly returns marketing pages or news is excluded no matter how
often it appears in dork lists — an agent burning turns triaging noise is the
failure mode this arsenal exists to prevent.

Every query carries the phase it belongs to, so a caller can ask "what do I run
during recon phase 1" and get an ordered, deduplicated set rather than the union
of everything ever written.
"""

from __future__ import annotations

import logging
import re
from dataclasses import dataclass
from enum import StrEnum
from typing import Any


logger = logging.getLogger(__name__)


class Phase(StrEnum):
    """Recon phase ordering: cheapest and highest-value first."""

    SECRETS = "secrets"
    STORAGE = "storage"
    PANELS = "panels"
    SURFACE = "surface"
    TECH = "tech"
    ERRORS = "errors"


class Value(StrEnum):
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass(frozen=True, slots=True)
class Dork:
    """One query, what it is for, and what a hit is worth."""

    id: str
    query: str
    phase: Phase
    value: Value
    description: str
    """What a hit means, in one line."""

    action: str = ""
    """What to do when it hits — the next move, not a restatement."""

    engine: str = "google"
    hits_secret: bool = False
    """Whether a hit typically yields credentials or keys."""

    tags: tuple[str, ...] = ()

    def render(self, **tokens: str) -> str:
        """Substitute ``{domain}``-style tokens; unknown tokens pass through."""
        out = self.query
        for key, value in tokens.items():
            out = out.replace("{" + key + "}", value)
        return out

    def to_wire(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "query": self.query,
            "phase": str(self.phase),
            "value": str(self.value),
            "description": self.description,
            "action": self.action,
            "engine": self.engine,
            "hits_secret": self.hits_secret,
            "tags": list(self.tags),
        }


# --- the arsenal ------------------------------------------------------------
# Kept as one tuple so ordering is meaningful: within a phase, higher value
# first. Engines: ``google`` (Google operators; run through Google CSE, Brave
# or, approximately, Exa) and ``github`` (GitHub code search; needs GITHUB_TOKEN).
# Archived files are url_harvest's job, not a dork's. Tokens: ``{domain}``, ``{brand}``.


def _g(
    id_: str,
    query: str,
    phase: Phase,
    value: Value,
    means: str,
    action: str,
    *tags: str,
    secret: bool = False,
) -> Dork:
    return Dork(id_, query, phase, value, means, action, "google", secret, tags)


def _gh(id_: str, query: str, value: Value, means: str, action: str, *tags: str) -> Dork:
    return Dork(id_, query, Phase.SECRETS, value, means, action, "github", True, tags)


_H, _M, _L = Value.HIGH, Value.MEDIUM, Value.LOW

_DORKS: tuple[Dork, ...] = (
    # === secrets: credentials and keys, highest value per query =============
    _g(
        "s-config-files",
        "site:{domain} (ext:env OR ext:ini OR ext:cfg OR ext:conf OR ext:cnf OR "
        "ext:properties OR ext:toml)",
        Phase.SECRETS,
        _H,
        "Indexed configuration files",
        "Fetch each; grep for DB URLs, keys, SMTP and cloud credentials",
        "config",
        secret=True,
    ),
    _g(
        "s-db-dumps",
        "site:{domain} (ext:sql OR ext:dbf OR ext:mdb OR ext:sqlite OR ext:db OR ext:dump)",
        Phase.SECRETS,
        _H,
        "Database dumps and files",
        "Confirm it is served now; sample a few rows, never bulk-download",
        "database",
        secret=True,
    ),
    _g(
        "s-backups",
        "site:{domain} (ext:bak OR ext:old OR ext:backup OR ext:orig OR ext:save OR ext:swp "
        "OR ext:tmp OR ext:zip OR ext:tar OR ext:gz OR ext:7z)",
        Phase.SECRETS,
        _H,
        "Backups and archives of source or data",
        "Check size and type first; a source archive is a white-box target",
        "backup",
        secret=True,
    ),
    _g(
        "s-private-keys",
        "site:{domain} (ext:pem OR ext:key OR ext:ppk OR ext:p12 OR ext:pfx OR "
        'intext:"BEGIN RSA PRIVATE KEY" OR intext:"BEGIN OPENSSH PRIVATE KEY")',
        Phase.SECRETS,
        _H,
        "Private keys and keystores",
        "Identify what the key opens; treat as access",
        "keys",
        secret=True,
    ),
    _g(
        "s-cloud-keys",
        'site:{domain} (intext:"aws_secret_access_key" OR intext:"AKIA" OR '
        'intext:"AccountKey=" OR intext:"x-goog-api-key" OR intext:"private_key_id")',
        Phase.SECRETS,
        _H,
        "Cloud credentials in page text",
        "Validate read-only (sts get-caller-identity) and stop",
        "cloud",
        secret=True,
    ),
    _g(
        "s-conn-strings",
        'site:{domain} (intext:"DB_PASSWORD" OR intext:"DATABASE_URL" OR '
        'intext:"mongodb+srv://" OR intext:"jdbc:" OR intext:"Password=")',
        Phase.SECRETS,
        _H,
        "Database connection strings",
        "Check reachability of the host only; never log in to production data",
        "database",
        secret=True,
    ),
    _g(
        "s-vcs",
        'site:{domain} (inurl:"/.git/" OR inurl:"/.svn/" OR inurl:"/.hg/" OR '
        'intitle:"index of" ".git")',
        Phase.SECRETS,
        _H,
        "Exposed version-control metadata",
        "Fetch .git/HEAD and config; rebuild the tree with git-dumper",
        "vcs",
        secret=True,
    ),
    _g(
        "s-app-configs",
        "site:{domain} (inurl:wp-config OR inurl:configuration.php OR inurl:settings.py OR "
        "inurl:appsettings.json OR inurl:web.config OR inurl:application.properties OR "
        "inurl:application.yml OR inurl:.npmrc OR inurl:docker-compose)",
        Phase.SECRETS,
        _H,
        "Framework config files by name",
        "Fetch; secrets and internal hosts",
        "config",
        secret=True,
    ),
    _g(
        "s-logs",
        "site:{domain} ext:log (intext:password OR intext:token OR intext:secret OR "
        "intext:session OR intext:Authorization)",
        Phase.SECRETS,
        _H,
        "Logs carrying credentials or sessions",
        "Grep tokens, internal hosts, stack traces",
        "logs",
        secret=True,
    ),
    _g(
        "s-spreadsheets",
        "site:{domain} (ext:xls OR ext:xlsx OR ext:csv) (intext:email OR intext:password OR "
        "intext:phone OR intext:ssn OR intext:salary)",
        Phase.SECRETS,
        _H,
        "Spreadsheets with personal data",
        "Record field types and row count only (impact sample of at most 20 rows)",
        "pii",
        secret=True,
    ),
    _g(
        "s-listing-sensitive",
        'site:{domain} intitle:"index of" ("backup" OR "db" OR "dump" OR "private" OR '
        '".env" OR "id_rsa" OR "config")',
        Phase.SECRETS,
        _H,
        "Open directory listings of sensitive folders",
        "Walk the listing; note every sensitive file",
        "listing",
        secret=True,
    ),
    _g(
        "s-json-secrets",
        'site:{domain} ext:json (intext:"client_secret" OR intext:"private_key" OR '
        'intext:"api_key" OR intext:"access_token")',
        Phase.SECRETS,
        _H,
        "JSON files with secrets (service accounts, app configs)",
        "Fetch; identify the service the secret belongs to",
        "config",
        secret=True,
    ),
    _g(
        "s-paste-sites",
        "site:pastebin.com OR site:paste.ee OR site:ghostbin.com OR site:justpaste.it OR "
        'site:hastebin.com OR site:dpaste.org "{domain}"',
        Phase.SECRETS,
        _H,
        "Pastes mentioning the domain",
        "Look for credentials, internal hosts, dumps; check dates",
        "paste",
        secret=True,
    ),
    _g(
        "s-postman",
        'site:postman.com OR site:documenter.getpostman.com "{domain}"',
        Phase.SECRETS,
        _H,
        "Public Postman workspaces and collections",
        "Open environments and collections for live tokens and internal routes",
        "postman",
        "api",
        secret=True,
    ),
    _g(
        "s-collab-docs",
        "site:trello.com OR site:atlassian.net OR site:notion.site OR site:docs.google.com "
        'OR site:drive.google.com OR site:sharepoint.com "{domain}"',
        Phase.SECRETS,
        _H,
        "Public boards, wikis, documents and drives",
        "Look for credentials, internal URLs, architecture documents",
        "docs",
        secret=True,
    ),
    _g(
        "s-code-hosts",
        'site:github.com OR site:gitlab.com OR site:bitbucket.org "{domain}" '
        "(password OR secret OR token OR apikey)",
        Phase.SECRETS,
        _H,
        "Code hosts mentioning the domain with secrets",
        "Open the file and its history (the secret may be in an old commit)",
        "code",
        secret=True,
    ),
    _g(
        "s-confidential-docs",
        "site:{domain} (ext:pdf OR ext:doc OR ext:docx OR ext:ppt OR ext:pptx) "
        '("confidential" OR "internal use only" OR "not for distribution" OR "password")',
        Phase.SECRETS,
        _M,
        "Internal documents",
        "Read for internal hosts, credentials, process; note author metadata",
        "docs",
    ),
    # --- GitHub code search ----------------------------------------------------
    _gh(
        "gh-password",
        '"{domain}" password',
        _H,
        "Code mentioning the domain and a password",
        "Check that it is the target's own and still valid",
        "code",
    ),
    _gh(
        "gh-secret",
        '"{domain}" (secret OR token OR api_key OR apikey OR client_secret)',
        _H,
        "Tokens and API keys next to the domain",
        "Validate read-only, then stop",
        "code",
    ),
    _gh(
        "gh-aws",
        '"{domain}" AKIA',
        _H,
        "AWS access keys near the domain",
        "sts get-caller-identity only",
        "cloud",
    ),
    _gh(
        "gh-private-key",
        '"{domain}" "PRIVATE KEY"',
        _H,
        "Private keys in code mentioning the domain",
        "Identify the host the key opens",
        "keys",
    ),
    _gh(
        "gh-env-files",
        '"{domain}" filename:.env',
        _H,
        ".env files referencing the domain",
        "Extract credentials and internal hosts",
        "config",
    ),
    _gh(
        "gh-config-files",
        '"{domain}" (filename:config.json OR filename:settings.py OR filename:application.yml '
        "OR filename:appsettings.json OR filename:wp-config.php)",
        _H,
        "Framework configs referencing the domain",
        "Extract secrets and internal hosts",
        "config",
    ),
    _gh(
        "gh-machine-creds",
        '"{domain}" (filename:.npmrc OR filename:.dockercfg OR filename:.pypirc OR '
        "filename:.netrc)",
        _H,
        "Registry and machine credentials",
        "Check which registry or host; validate read-only",
        "config",
    ),
    _gh(
        "gh-conn-strings",
        '"{domain}" (jdbc OR smtp OR "mongodb://" OR "postgres://" OR "redis://")',
        _H,
        "Connection strings referencing the domain",
        "Reachability only",
        "database",
    ),
    _gh(
        "gh-bearer",
        '"{domain}" "Authorization: Bearer"',
        _M,
        "Hard-coded bearer tokens in scripts and tests",
        "Validate scope read-only",
        "api",
    ),
    _gh(
        "gh-internal-hosts",
        '"{domain}" (internal OR staging OR intranet OR vpn OR jenkins OR grafana)',
        _M,
        "Internal and pre-production hostnames",
        "record_surface each new host, then probe_hosts",
        "hosts",
    ),
    # === storage ================================================================
    _g(
        "st-s3",
        'site:s3.amazonaws.com "{brand}"',
        Phase.STORAGE,
        _H,
        "S3 objects named for the brand",
        "bucket_hunt(brand); confirm ownership before reporting",
        "s3",
        "cloud",
    ),
    _g(
        "st-gcs",
        'site:storage.googleapis.com "{brand}"',
        Phase.STORAGE,
        _H,
        "Google Cloud Storage objects",
        "Test listing; check public ACLs",
        "gcs",
        "cloud",
    ),
    _g(
        "st-azure",
        'site:blob.core.windows.net "{brand}"',
        Phase.STORAGE,
        _H,
        "Azure blob containers",
        "Test ?restype=container&comp=list",
        "azure",
        "cloud",
    ),
    _g(
        "st-other-clouds",
        "site:digitaloceanspaces.com OR site:r2.dev OR site:backblazeb2.com OR "
        'site:wasabisys.com "{brand}"',
        Phase.STORAGE,
        _M,
        "Other object stores",
        "Test listing",
        "cloud",
    ),
    _g(
        "st-firebase",
        'site:firebaseio.com OR site:firebaseapp.com OR site:web.app "{brand}"',
        Phase.STORAGE,
        _H,
        "Firebase projects",
        "GET /.json on the database; check rules (firebase skill)",
        "firebase",
    ),
    # === panels: admin, operations and debug surfaces ============================
    _g(
        "p-admin",
        "site:{domain} (inurl:admin OR inurl:administrator OR inurl:dashboard OR inurl:cpanel "
        "OR inurl:portal OR inurl:manage OR inurl:backoffice)",
        Phase.PANELS,
        _H,
        "Admin and management interfaces",
        "Check the auth boundary; default credentials only where the program allows",
        "admin",
    ),
    _g(
        "p-ops-tools",
        'site:{domain} (intitle:"Grafana" OR intitle:"Kibana" OR intitle:"Jenkins" OR '
        'intitle:"Prometheus Time Series" OR intitle:"SonarQube" OR intitle:"Portainer" OR '
        'intitle:"Argo CD" OR intitle:"Airflow" OR intitle:"RabbitMQ Management")',
        Phase.PANELS,
        _H,
        "Operations dashboards",
        "Anonymous access is a finding; check the version for CVEs",
        "ops",
    ),
    _g(
        "p-db-admin",
        "site:{domain} (inurl:phpmyadmin OR inurl:adminer OR inurl:pgadmin OR "
        "inurl:mongo-express OR inurl:redis-commander)",
        Phase.PANELS,
        _H,
        "Database admin consoles",
        "Check exposure and auth",
        "database",
    ),
    _g(
        "p-spring-actuator",
        'site:{domain} (inurl:"/actuator" OR inurl:"/heapdump" OR inurl:"/jolokia" OR '
        'intext:"activeProfiles")',
        Phase.PANELS,
        _H,
        "Spring Boot actuators",
        "GET /actuator/env and /actuator/heapdump (secrets in memory)",
        "spring",
    ),
    _g(
        "p-debug-endpoints",
        'site:{domain} (inurl:"/_debugbar" OR inurl:"/__debug__" OR inurl:"/debug/pprof" OR '
        'inurl:"/telescope" OR inurl:"/_profiler" OR inurl:"/server-status" OR inurl:phpinfo)',
        Phase.PANELS,
        _H,
        "Debug and profiler endpoints",
        "Read for secrets, sessions and internal paths",
        "debug",
    ),
    _g(
        "p-api-consoles",
        'site:{domain} (intitle:"Swagger UI" OR inurl:"/api-docs" OR inurl:"/redoc" OR '
        'inurl:"/graphiql" OR inurl:"/altair" OR inurl:"/playground" OR inurl:"/graphql")',
        Phase.PANELS,
        _H,
        "API documentation and GraphQL consoles",
        "Pull the schema; introspection; test every route",
        "api",
    ),
    _g(
        "p-app-servers",
        'site:{domain} (inurl:"/manager/html" OR inurl:"/jmx-console" OR inurl:"/web-console" '
        'OR inurl:"/solr" OR inurl:"/_cat/indices" OR inurl:"/console/login")',
        Phase.PANELS,
        _H,
        "Application-server consoles",
        "Version check; exposed management is a finding",
        "appserver",
    ),
    _g(
        "p-wordpress",
        'site:{domain} (inurl:"/wp-admin" OR inurl:"/wp-login.php" OR inurl:"/xmlrpc.php" OR '
        'inurl:"/wp-json/wp/v2/users")',
        Phase.PANELS,
        _M,
        "WordPress installs",
        "wordpress skill: users endpoint, plugins and versions",
        "wordpress",
    ),
    _g(
        "p-listing",
        'site:{domain} intitle:"index of /"',
        Phase.PANELS,
        _M,
        "Open directory listings",
        "Walk them for sensitive files",
        "listing",
    ),
    # === surface: endpoints and parameters worth testing ==========================
    _g(
        "sf-subdomains",
        "site:*.{domain} -site:www.{domain}",
        Phase.SURFACE,
        _H,
        "Indexed subdomains",
        "record_surface each new host, then probe_hosts",
        "hosts",
    ),
    _g(
        "sf-redirect-params",
        'site:{domain} (inurl:"redirect=" OR inurl:"return=" OR inurl:"returnUrl=" OR '
        'inurl:"next=" OR inurl:"url=" OR inurl:"goto=" OR inurl:"dest=" OR inurl:"continue=")',
        Phase.SURFACE,
        _H,
        "Redirect- and SSRF-shaped parameters",
        "open_redirect and ssrf specialists",
        "redirect",
        "ssrf",
    ),
    _g(
        "sf-file-params",
        'site:{domain} (inurl:"file=" OR inurl:"path=" OR inurl:"page=" OR inurl:"include=" '
        'OR inurl:"template=" OR inurl:"download=" OR inurl:"doc=")',
        Phase.SURFACE,
        _H,
        "File and path parameters",
        "path_traversal specialist",
        "lfi",
    ),
    _g(
        "sf-id-params",
        'site:{domain} (inurl:"id=" OR inurl:"uid=" OR inurl:"order_id=" OR inurl:"account=" '
        'OR inurl:"invoice=") (ext:php OR ext:asp OR ext:aspx OR ext:jsp OR ext:cfm)',
        Phase.SURFACE,
        _H,
        "Object-id parameters on dynamic pages",
        "sql_injection and idor specialists",
        "sqli",
        "idor",
    ),
    _g(
        "sf-auth-flows",
        "site:{domain} (inurl:oauth OR inurl:authorize OR inurl:saml OR inurl:sso OR "
        "inurl:reset OR inurl:forgot OR inurl:register OR inurl:signup OR inurl:invite)",
        Phase.SURFACE,
        _H,
        "Authentication and account-recovery flows",
        "authentication and account_takeover specialists",
        "auth",
    ),
    _g(
        "sf-uploads",
        "site:{domain} (inurl:upload OR inurl:uploader OR inurl:fileupload OR inurl:import OR "
        "inurl:attachment)",
        Phase.SURFACE,
        _H,
        "Upload and import handlers",
        "insecure_file_uploads specialist",
        "upload",
    ),
    _g(
        "sf-jsonp",
        'site:{domain} (inurl:"callback=" OR inurl:"jsonp=" OR inurl:"cb=")',
        Phase.SURFACE,
        _M,
        "JSONP endpoints",
        "Cross-origin data read; XSS in the callback",
        "jsonp",
        "xss",
    ),
    _g(
        "sf-legacy-tech",
        'site:{domain} (ext:action OR ext:do OR ext:cgi OR inurl:"/cgi-bin/" OR ext:asmx OR '
        'ext:svc OR inurl:"/_layouts/")',
        Phase.SURFACE,
        _M,
        "Legacy handlers (Struts, CGI, ASMX/WCF, SharePoint)",
        "Version-match against known RCEs",
        "legacy",
    ),
    _g(
        "sf-staging",
        "site:{domain} (inurl:dev OR inurl:staging OR inurl:stage OR inurl:test OR inurl:uat "
        "OR inurl:qa OR inurl:beta OR inurl:sandbox)",
        Phase.SURFACE,
        _M,
        "Pre-production environments",
        "Weaker controls, debug on, test accounts",
        "staging",
    ),
    # === errors: leaking internals ==============================================
    _g(
        "e-sql-errors",
        'site:{domain} ("You have an error in your SQL syntax" OR "Warning: mysql_" OR '
        '"ORA-01756" OR "SQLSTATE[" OR "PG::SyntaxError" OR "Unclosed quotation mark")',
        Phase.ERRORS,
        _H,
        "Indexed SQL errors",
        "The parameter on that URL is the first SQLi candidate",
        "sqli",
        "errors",
    ),
    _g(
        "e-stack-traces",
        'site:{domain} ("Traceback (most recent call last)" OR "Whitelabel Error Page" OR '
        '"Server Error in \'/\' Application" OR "at java.lang" OR "Stack trace:")',
        Phase.ERRORS,
        _M,
        "Stack traces",
        "Framework, versions, internal paths",
        "errors",
    ),
    _g(
        "e-debug-mode",
        'site:{domain} ("DEBUG = True" OR "Whoops! There was an error" OR "RuntimeError at /" '
        'OR "Symfony Exception" OR "Werkzeug Debugger")',
        Phase.ERRORS,
        _H,
        "Frameworks running in debug mode",
        "Debug pages leak environment and secrets; Werkzeug console is RCE",
        "debug",
        "errors",
    ),
    _g(
        "e-php-errors",
        'site:{domain} ("Fatal error:" "on line" OR "Parse error:" OR "Warning: include(" OR '
        '"failed to open stream")',
        Phase.ERRORS,
        _M,
        "PHP errors",
        "Paths; include() warnings hint at LFI",
        "php",
        "errors",
    ),
    # === tech =====================================================================
    _g(
        "t-versions",
        'site:{domain} ("powered by" OR "version") (intitle:login OR intitle:admin)',
        Phase.TECH,
        _L,
        "Version strings on login and admin pages",
        "Feed to cve_queue",
        "versions",
    ),
)


_TOKEN_RE = re.compile(r"\{(\w+)\}")


def _supported_tokens(query: str) -> set[str]:
    return set(_TOKEN_RE.findall(query))


def all_dorks() -> tuple[Dork, ...]:
    return _DORKS


def by_phase(phase: str | Phase) -> tuple[Dork, ...]:
    """Dorks for one phase, value-ordered."""
    want = str(phase).lower()
    return tuple(d for d in _DORKS if d.phase.value == want)


def search(
    *,
    phase: str | None = None,
    min_value: str | None = None,
    tags: list[str] | None = None,
    hits_secret: bool | None = None,
    limit: int | None = None,
) -> list[Dork]:
    """Filter the arsenal; value is a floor, tags are an AND."""
    floor = Value(min_value).value if min_value else None
    order = {Value.HIGH: 0, Value.MEDIUM: 1, Value.LOW: 2}

    out: list[Dork] = []
    for dork in _DORKS:
        if phase and dork.phase.value != phase:
            continue
        if floor and order[dork.value] > order[Value(floor)]:
            continue
        if tags and not all(t in dork.tags for t in tags):
            continue
        if hits_secret is not None and dork.hits_secret is not hits_secret:
            continue
        out.append(dork)
        if limit and len(out) >= limit:
            break
    return out


def plan_for(**tokens: str) -> list[dict[str, Any]]:
    """A ready-to-run plan: every dork, ordered by phase then value, rendered.

    Unknown tokens stay as placeholders so the caller can see what is missing
    rather than silently running a half-rendered query.
    """
    plan: list[dict[str, Any]] = []
    for dork in _DORKS:
        missing = _supported_tokens(dork.query) - set(tokens)
        plan.append(
            {
                **dork.to_wire(),
                "rendered": dork.render(**tokens),
                "missing_tokens": sorted(missing),
            }
        )
    return plan
