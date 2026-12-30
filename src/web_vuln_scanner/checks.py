"""Individual vulnerability checks.

Each check is a small, testable function. Checks that need HTTP traffic
(reflected XSS, SQL injection indicators) receive a ``fetch`` callable
from the scanner, which keeps the detection logic unit-testable without
a live server.
"""

from __future__ import annotations

import re
import uuid
from typing import Callable, Mapping
from urllib.parse import parse_qsl, urlencode, urlparse, urlunparse

from .findings import Finding, Severity

# fetch(url, method, data) -> (status_code, headers, body_text)
Fetch = Callable[[str, str, dict[str, str] | None], tuple[int, Mapping[str, str], str]]

# ---------------------------------------------------------------------------
# Security headers
# ---------------------------------------------------------------------------

# header -> (severity, why it matters, remediation)
SECURITY_HEADERS: dict[str, tuple[Severity, str, str]] = {
    "Content-Security-Policy": (
        Severity.MEDIUM,
        "Without a Content-Security-Policy, injected scripts face fewer "
        "restrictions if an XSS flaw exists elsewhere.",
        "Add a Content-Security-Policy header, starting from "
        "\"default-src 'self'\" and tightening it for your site's needs.",
    ),
    "X-Content-Type-Options": (
        Severity.LOW,
        "Without 'nosniff', browsers may guess a response's content type, "
        "which can turn uploaded files into executable content.",
        "Send 'X-Content-Type-Options: nosniff' on all responses.",
    ),
    "X-Frame-Options": (
        Severity.MEDIUM,
        "Without frame protection the page can be embedded in an attacker's "
        "site for clickjacking. (A CSP frame-ancestors directive also satisfies this.)",
        "Send 'X-Frame-Options: DENY' (or SAMEORIGIN), or set CSP frame-ancestors.",
    ),
    "Referrer-Policy": (
        Severity.LOW,
        "Without a Referrer-Policy, full URLs (which may contain tokens) can "
        "leak to third-party sites through the Referer header.",
        "Send 'Referrer-Policy: strict-origin-when-cross-origin' or stricter.",
    ),
    "Permissions-Policy": (
        Severity.LOW,
        "Without a Permissions-Policy, embedded content can request powerful "
        "browser features such as camera or geolocation.",
        "Send a Permissions-Policy that disables features the site does not use.",
    ),
}

HSTS = (
    Severity.MEDIUM,
    "The site is served over HTTPS but does not send Strict-Transport-Security, "
    "so a first visit can still be downgraded to HTTP.",
    "Send 'Strict-Transport-Security: max-age=31536000; includeSubDomains' over HTTPS.",
)


def check_security_headers(url: str, headers: Mapping[str, str]) -> list[Finding]:
    """Report missing hardening headers on one response."""
    present = {name.lower(): value for name, value in headers.items()}
    findings: list[Finding] = []

    for header, (severity, why, fix) in SECURITY_HEADERS.items():
        if header.lower() in present:
            continue
        # CSP frame-ancestors is the modern replacement for X-Frame-Options.
        if header == "X-Frame-Options" and "frame-ancestors" in present.get(
            "content-security-policy", ""
        ):
            continue
        findings.append(
            Finding(
                check="missing_security_header",
                title=f"Missing {header} header",
                severity=severity,
                url=url,
                description=why,
                evidence=f"Response from {url} did not include a {header} header.",
                remediation=fix,
            )
        )

    if urlparse(url).scheme == "https" and "strict-transport-security" not in present:
        severity, why, fix = HSTS
        findings.append(
            Finding(
                check="missing_security_header",
                title="Missing Strict-Transport-Security header",
                severity=severity,
                url=url,
                description=why,
                evidence=f"HTTPS response from {url} had no Strict-Transport-Security header.",
                remediation=fix,
            )
        )
    return findings


# ---------------------------------------------------------------------------
# Cookies
# ---------------------------------------------------------------------------


def check_cookies(url: str, set_cookie_headers: list[str]) -> list[Finding]:
    """Report session-cookie flags that are missing (HttpOnly/Secure/SameSite)."""
    findings: list[Finding] = []
    is_https = urlparse(url).scheme == "https"

    for raw in set_cookie_headers:
        parts = [part.strip() for part in raw.split(";")]
        if not parts or "=" not in parts[0]:
            continue
        name = parts[0].split("=", 1)[0]
        attributes = {part.split("=", 1)[0].lower() for part in parts[1:]}

        if "httponly" not in attributes:
            findings.append(
                Finding(
                    check="insecure_cookie",
                    title=f"Cookie '{name}' missing HttpOnly flag",
                    severity=Severity.MEDIUM,
                    url=url,
                    description=(
                        "JavaScript can read this cookie, so an XSS flaw could "
                        "steal it. Session cookies should not be script-readable."
                    ),
                    evidence=f"Set-Cookie: {raw}",
                    remediation=f"Set the HttpOnly flag on the '{name}' cookie.",
                    parameter=name,
                )
            )
        if is_https and "secure" not in attributes:
            findings.append(
                Finding(
                    check="insecure_cookie",
                    title=f"Cookie '{name}' missing Secure flag",
                    severity=Severity.MEDIUM,
                    url=url,
                    description=(
                        "This cookie can be sent over plain HTTP, where it can "
                        "be intercepted on the network."
                    ),
                    evidence=f"Set-Cookie: {raw}",
                    remediation=f"Set the Secure flag on the '{name}' cookie.",
                    parameter=name,
                )
            )
        if "samesite" not in attributes:
            findings.append(
                Finding(
                    check="insecure_cookie",
                    title=f"Cookie '{name}' missing SameSite attribute",
                    severity=Severity.LOW,
                    url=url,
                    description=(
                        "Without SameSite, the cookie is sent on cross-site "
                        "requests, weakening CSRF defences."
                    ),
                    evidence=f"Set-Cookie: {raw}",
                    remediation=f"Set SameSite=Lax (or Strict) on the '{name}' cookie.",
                    parameter=name,
                )
            )
    return findings


# ---------------------------------------------------------------------------
# Reflected XSS
# ---------------------------------------------------------------------------


def xss_payload() -> str:
    """A unique, harmless marker containing characters that must be escaped.

    If the exact payload comes back in the HTML, the application reflected
    user input without encoding — the core condition for reflected XSS.
    The payload itself executes nothing.
    """
    token = uuid.uuid4().hex[:10]
    return f'wvs{token}"><svg>'


def is_reflected_unescaped(payload: str, body: str) -> bool:
    return payload in body


def test_reflected_xss(
    fetch: Fetch,
    url: str,
    method: str,
    params: dict[str, str],
) -> list[Finding]:
    """Inject the marker into each parameter and look for unescaped reflection."""
    findings: list[Finding] = []
    for name in params:
        payload = xss_payload()
        trial = dict(params)
        trial[name] = payload
        status, _headers, body = _send(fetch, url, method, trial)
        if status == 200 and is_reflected_unescaped(payload, body):
            findings.append(
                Finding(
                    check="reflected_xss",
                    title="Reflected cross-site scripting (XSS) indicator",
                    severity=Severity.HIGH,
                    url=url,
                    parameter=name,
                    description=(
                        f"Input in the '{name}' parameter was reflected in the "
                        "response without HTML encoding. An attacker could craft "
                        "a link that runs script in a victim's browser."
                    ),
                    evidence=f"Payload {payload!r} sent in '{name}' was reflected verbatim.",
                    remediation=(
                        "HTML-encode all user input before rendering it, use a "
                        "templating engine with auto-escaping, and add a "
                        "Content-Security-Policy as defence in depth."
                    ),
                )
            )
    return findings


# ---------------------------------------------------------------------------
# SQL injection indicators (error-based)
# ---------------------------------------------------------------------------

SQL_ERROR_SIGNATURES = [
    r"you have an error in your sql syntax",
    r"warning:\s*mysql",
    r"mysql_fetch|mysqli_sql_exception",
    r"postgresql.*error|pg_query\(\)|psycopg2\.errors",
    r"sqlite3\.operationalerror|sqlite error|unrecognized token",
    r"ora-\d{5}",
    r"microsoft ole db|odbc sql server|sql server.*error",
    r"unclosed quotation mark",
    r"syntax error at or near",
]
_SQL_ERROR_RE = re.compile("|".join(SQL_ERROR_SIGNATURES), re.IGNORECASE)


def find_sql_error(body: str) -> str | None:
    """Return the matched database error signature, if any."""
    match = _SQL_ERROR_RE.search(body)
    return match.group(0) if match else None


def test_sql_injection(
    fetch: Fetch,
    url: str,
    method: str,
    params: dict[str, str],
) -> list[Finding]:
    """Error-based SQL injection *indicator* test.

    A single quote is appended to each parameter. If the response then
    contains a database error that the normal response did not, the input
    is probably reaching a SQL query unsanitised. This is an indicator
    for manual confirmation, not proof of exploitability.
    """
    findings: list[Finding] = []
    _status, _headers, baseline_body = _send(fetch, url, method, dict(params))
    baseline_error = find_sql_error(baseline_body)

    for name, value in params.items():
        trial = dict(params)
        trial[name] = f"{value}'"
        _status, _headers, body = _send(fetch, url, method, trial)
        error = find_sql_error(body)
        if error and error != baseline_error:
            findings.append(
                Finding(
                    check="sql_injection_indicator",
                    title="Possible SQL injection (database error indicator)",
                    severity=Severity.HIGH,
                    url=url,
                    parameter=name,
                    description=(
                        f"Adding a quote to the '{name}' parameter produced a "
                        "database error, suggesting input reaches a SQL query "
                        "without parameterisation. Confirm manually in a lab "
                        "before treating this as a confirmed vulnerability."
                    ),
                    evidence=f"Database error signature in response: {error!r}",
                    remediation=(
                        "Use parameterised queries / prepared statements for all "
                        "database access, and return generic error pages that do "
                        "not expose database details."
                    ),
                )
            )
    return findings


# ---------------------------------------------------------------------------
# Exposed sensitive paths
# ---------------------------------------------------------------------------

# path -> (severity, content signature or None, description)
SENSITIVE_PATHS: dict[str, tuple[Severity, str | None, str]] = {
    "/.env": (
        Severity.CRITICAL,
        r"(?m)^[A-Z][A-Z0-9_]*=",
        "Environment files often contain API keys, database passwords and other secrets.",
    ),
    "/.git/config": (
        Severity.HIGH,
        r"\[core\]",
        "An exposed .git directory can let anyone download the full source code and history.",
    ),
    "/.git/HEAD": (
        Severity.HIGH,
        r"ref:\s*refs/",
        "An exposed .git directory can let anyone download the full source code and history.",
    ),
    "/backup.sql": (
        Severity.CRITICAL,
        r"(?i)create table|insert into",
        "A downloadable database backup exposes the entire database contents.",
    ),
    "/phpinfo.php": (
        Severity.MEDIUM,
        r"phpinfo\(\)|PHP Version",
        "phpinfo pages disclose server configuration that helps attackers plan attacks.",
    ),
    "/.DS_Store": (
        Severity.LOW,
        r"Bud1",  # magic bytes in the .DS_Store binary format
        ".DS_Store files leak directory listings and file names.",
    ),
    "/config.php.bak": (
        Severity.HIGH,
        r"<\?php",
        "Backup copies of config files are often served as plain text, exposing credentials.",
    ),
    "/wp-config.php.bak": (
        Severity.HIGH,
        r"<\?php|DB_PASSWORD",
        "Backup copies of config files are often served as plain text, exposing credentials.",
    ),
}


def check_sensitive_paths(fetch: Fetch, base_url: str) -> list[Finding]:
    """Request well-known sensitive paths and verify content signatures.

    A bare HTTP 200 is not enough: many sites return a friendly error page
    with status 200 ("soft 404"). Where a signature is known, the body
    must match it before a finding is reported.
    """
    findings: list[Finding] = []
    parsed = urlparse(base_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"

    for path, (severity, signature, why) in SENSITIVE_PATHS.items():
        url = origin + path
        status, _headers, body = fetch(url, "GET", None)
        if status != 200:
            continue
        if signature is not None and not re.search(signature, body):
            continue
        findings.append(
            Finding(
                check="exposed_sensitive_path",
                title=f"Exposed sensitive path: {path}",
                severity=severity,
                url=url,
                description=why,
                evidence=f"GET {path} returned HTTP 200 with matching content.",
                remediation=(
                    "Remove the file from the web root or block access to it in "
                    "the server configuration, and rotate any secrets it contained."
                ),
            )
        )
    return findings


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------


def _send(
    fetch: Fetch, url: str, method: str, params: dict[str, str]
) -> tuple[int, Mapping[str, str], str]:
    if method.upper() == "GET":
        parsed = urlparse(url)
        query = urlencode(params)
        return fetch(urlunparse(parsed._replace(query=query)), "GET", None)
    return fetch(url, "POST", params)


def params_from_url(url: str) -> dict[str, str]:
    """Query-string parameters of a URL as a dict."""
    return dict(parse_qsl(urlparse(url).query, keep_blank_values=True))
