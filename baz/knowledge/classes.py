"""Map external vulnerability vocabularies onto Baz's skill names.

Disclosed reports carry HackerOne weakness names ("Cross-site Scripting (XSS) -
Stored"); PayloadsAllTheThings is organised by directory ("XSS Injection").
Agents think in Baz skill names ("xss"). Searches accept the skill name and are
expanded here, so `search_disclosed_reports(vuln_class="idor")` finds every
report HackerOne filed as IDOR, BOLA or improper authorization.
"""

from __future__ import annotations

import re


# Baz class -> substrings matched (case-insensitive) against HackerOne vuln_type.
REPORT_CLASSES: dict[str, tuple[str, ...]] = {
    "xss": ("cross-site scripting", "xss"),
    "idor": ("insecure direct object reference", "idor"),
    "access_control": (
        "improper access control",
        "improper authorization",
        "privilege escalation",
        "incorrect authorization",
        "missing authorization",
        "forced browsing",
        "client-side enforcement",
        "missing authentication for critical",
        "improper privilege management",
        "untrusted inputs in a security decision",
        "cookies without validation",
    ),
    "authentication": (
        "improper authentication",
        "authentication bypass",
        "weak password",
        "improper restriction of authentication attempts",
        "brute force",
        "insufficiently protected credentials",
    ),
    "account_takeover": (
        "account takeover",
        "password reset",
        "session fixation",
        "insufficient session expiration",
        "unverified password change",
    ),
    "csrf": ("cross-site request forgery", "csrf"),
    "ssrf": ("server-side request forgery", "ssrf"),
    "sql_injection": ("sql injection",),
    "nosql_injection": ("nosql",),
    "rce": ("code injection", "command injection", "remote code execution", "os command"),
    "ssti": ("template injection",),
    "path_traversal": (
        "path traversal",
        "file inclusion",
        "directory traversal",
        "external control of file name",
    ),
    "open_redirect": ("open redirect",),
    "information_disclosure": (
        "information disclosure",
        "information exposure",
        "privacy violation",
        "cleartext",
        "sensitive information",
        "hard-coded credentials",
        "password in configuration",
        "plaintext storage",
        "data element to wrong session",
    ),
    "business_logic": ("business logic", "violation of secure design"),
    "request_smuggling": ("request smuggling",),
    "header_injection": ("crlf", "http response splitting", "host header"),
    "xxe": ("xml external entit", "xxe", "xml injection"),
    "deserialization": ("deserialization",),
    "clickjacking": ("clickjacking", "ui redressing"),
    "file_upload": ("unrestricted upload", "file upload"),
    "cache_poisoning": ("cache poisoning", "cache deception"),
    "race_conditions": ("race condition", "time-of-check"),
    "cors": ("cors", "origin validation", "permissive cross-domain"),
    "subdomain_takeover": ("subdomain takeover",),
    "jwt": ("jwt", "json web token"),
    "oauth": ("oauth",),
    "saml": ("saml",),
    "graphql": ("graphql",),
    "crypto": (
        "cryptographic",
        "insecure randomness",
        "weak randomness",
        "certificate",
        "insufficiently random",
        "encryption",
        "weak cryptography",
        "nonce",
        "man-in-the-middle",
    ),
    "denial_of_service": (
        "uncontrolled resource consumption",
        "denial of service",
        "regular expression",
        "allocation of resources",
    ),
    "memory_safety": (
        "memory corruption",
        "buffer",
        "use after free",
        "out-of-bounds",
        "null pointer",
        "integer overflow",
        "heap overflow",
        "stack overflow",
        "double free",
        "underflow",
        "null termination",
        "type confusion",
        "format string",
        "off-by-one",
    ),
    "misconfiguration": ("misconfiguration", "security misconfiguration"),
    "prototype_pollution": ("prototype pollution",),
    "mass_assignment": ("mass assignment",),
    "ldap_injection": ("ldap injection",),
}

# Fallback for reports filed without a weakness: words in the title.
# Skill names whose reports were filed under another class.
SKILL_ALIASES: dict[str, tuple[str, ...]] = {
    "application_dos": ("denial_of_service",),
    "cryptographic_failures": ("crypto",),
}

TITLE_HINTS: dict[str, tuple[str, ...]] = {
    "subdomain_takeover": ("subdomain takeover",),
    "account_takeover": ("account takeover", "ato ", "password reset"),
    "request_smuggling": ("smuggling", "desync"),
    "cache_poisoning": ("cache poisoning", "cache deception"),
    "ssti": ("template injection", "ssti"),
    "ssrf": ("ssrf", "server-side request", "server side request"),
    "xxe": ("xxe", "external entit"),
    "sql_injection": ("sql injection", "sqli"),
    "rce": ("rce", "remote code", "command injection"),
    "idor": ("idor", "insecure direct object"),
    "xss": ("xss", "cross-site scripting", "cross site scripting"),
    "csrf": ("csrf", "cross-site request", "cross site request"),
    "open_redirect": ("open redirect",),
    "cors": ("cors",),
    "oauth": ("oauth",),
    "saml": ("saml",),
    "jwt": ("jwt",),
    "graphql": ("graphql",),
    "race_conditions": ("race condition",),
    "path_traversal": ("path traversal", "directory traversal", "lfi"),
    "information_disclosure": ("leak", "disclos", "exposed", "exposure"),
    "access_control": ("privilege escalation", "unauthorized", "bypass"),
    "rate_limit_bypass": ("rate limit", "rate-limit", "brute force", "bruteforce", "otp bypass"),
    "postmessage_and_window_attacks": (
        "postmessage",
        "post message",
        "tabnabbing",
        "window.opener",
    ),
    "import_export_features": (" import", " export", "importer"),
    "team_and_invitation_flows": (
        "invitation",
        "invite",
        "team member",
        "organization",
        "workspace member",
    ),
    "html_and_email_injection": ("html injection", "content spoofing", "email injection", "smtp"),
    "application_dos": ("denial of service", "redos", "pixel flood", "resource exhaustion"),
    "markup_rendering": ("markdown", "mermaid", "wiki page", "rdoc", "asciidoc", "katex"),
    "data_platforms": ("airflow", "zeppelin", "jupyter", "flink", "kibana", "druid", "superset"),
}

# Baz class -> PayloadsAllTheThings directories.
PAYLOAD_TOPICS: dict[str, tuple[str, ...]] = {
    "xss": ("XSS Injection",),
    "idor": ("Insecure Direct Object References",),
    "account_takeover": ("Account Takeover",),
    "csrf": ("Cross-Site Request Forgery",),
    "ssrf": ("Server Side Request Forgery",),
    "sql_injection": ("SQL Injection",),
    "nosql_injection": ("NoSQL Injection",),
    "rce": ("Command Injection",),
    "ssti": ("Server Side Template Injection",),
    "path_traversal": ("Directory Traversal", "File Inclusion"),
    "open_redirect": ("Open Redirect",),
    "request_smuggling": ("Request Smuggling",),
    "header_injection": ("CRLF Injection",),
    "xxe": ("XXE Injection",),
    "deserialization": ("Insecure Deserialization",),
    "clickjacking": ("Clickjacking",),
    "file_upload": ("Upload Insecure Files", "Zip Slip"),
    "cache_poisoning": ("Web Cache Deception",),
    "race_conditions": ("Race Condition",),
    "cors": ("CORS Misconfiguration",),
    "jwt": ("JSON Web Token",),
    "oauth": ("OAuth Misconfiguration",),
    "saml": ("SAML Injection",),
    "graphql": ("GraphQL Injection",),
    "crypto": ("Insecure Randomness",),
    "denial_of_service": ("Denial of Service", "Regular Expression"),
    "prototype_pollution": ("Prototype Pollution",),
    "mass_assignment": ("Mass Assignment",),
    "business_logic": ("Business Logic Errors",),
    "type_juggling": ("Type Juggling",),
    "websocket": ("Web Sockets",),
    "ldap_injection": ("LDAP Injection",),
    "xpath_injection": ("XPATH Injection",),
    "xslt_injection": ("XSLT Injection",),
    "ssi_injection": ("Server Side Include Injection",),
    "csv_injection": ("CSV Injection",),
    "latex_injection": ("LaTeX Injection",),
    "dom_clobbering": ("DOM Clobbering",),
    "client_side_path_traversal": ("Client Side Path Traversal",),
    "xs_leaks": ("XS-Leak",),
    "tabnabbing": ("Tabnabbing",),
    "dns_rebinding": ("DNS Rebinding",),
    "dependency_confusion": ("Dependency Confusion",),
    "api_key_leaks": ("API Key Leaks",),
    "hidden_parameters": ("Hidden Parameters",),
    "insecure_management_interface": ("Insecure Management Interface",),
    "source_code_management": ("Insecure Source Code Management",),
    "reverse_proxy": ("Reverse Proxy Misconfigurations",),
    "orm_leak": ("ORM Leak",),
    "rate_limit": ("Brute Force Rate Limit",),
    "css_injection": ("CSS Injection",),
    "parameter_pollution": ("HTTP Parameter Pollution",),
    "encoding": ("Encoding Transformations",),
    "virtual_hosts": ("Virtual Hosts",),
    "headless_browser": ("Headless Browser",),
    "prompt_injection": ("Prompt Injection",),
    "cve_exploits": ("CVE Exploits",),
    "java_rmi": ("Java RMI",),
}


def report_patterns(vuln_class: str) -> tuple[str, ...]:
    key = normalize(vuln_class)
    return REPORT_CLASSES.get(key, (vuln_class.lower(),))


def payload_dirs(topic: str) -> tuple[str, ...]:
    return PAYLOAD_TOPICS.get(normalize(topic), ())


def classify_report(vuln_type: str, title: str = "") -> str:
    """The Baz class a report belongs to: by weakness, else by title ("" when none fits)."""
    text = vuln_type.lower()
    for name, needles in REPORT_CLASSES.items():
        if any(needle in text for needle in needles):
            return name
    if text:
        return ""
    words = f" {title.lower()} "
    for name, needles in TITLE_HINTS.items():
        if any(needle in words for needle in needles):
            return name
    return ""


def classify_payload_dir(directory: str) -> str:
    for name, dirs in PAYLOAD_TOPICS.items():
        if directory in dirs:
            return name
    return normalize(directory)


def normalize(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", name.lower()).strip("_")
