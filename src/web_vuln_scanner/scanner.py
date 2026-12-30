"""Scan orchestration, including the authorisation safety guard."""

from __future__ import annotations

import ipaddress
from urllib.parse import urlparse

import requests

from . import checks
from .crawler import crawl
from .findings import Finding, ScanResult

USER_AGENT = "web-vuln-scanner/1.0 (authorised security testing)"


class AuthorisationError(RuntimeError):
    """Raised when a non-local target is scanned without confirmation."""


def is_local_target(url: str) -> bool:
    """True for localhost and private/loopback IP targets (labs, demos)."""
    host = (urlparse(url).hostname or "").lower()
    if host in {"localhost", ""} or host.endswith(".local"):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False  # a public DNS name: treat as non-local
    return address.is_loopback or address.is_private


def validate_target(url: str, authorised: bool) -> str:
    """Check the URL is scannable and the user confirmed authorisation.

    Local targets (your own machine / lab network) are always allowed.
    Anything else requires the explicit ``--authorized`` confirmation,
    which the user gives only for systems they own or have written
    permission to test.
    """
    parsed = urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise ValueError(f"Target must be an http(s) URL, got: {url!r}")
    if not is_local_target(url) and not authorised:
        raise AuthorisationError(
            f"{url} is not a local target. Only scan systems you own or have "
            "written permission to test. If that applies, re-run with --authorized."
        )
    return url


class Scanner:
    """Crawls a target and runs every check against what it finds."""

    def __init__(
        self,
        max_pages: int = 25,
        timeout: float = 10.0,
        session: requests.Session | None = None,
    ) -> None:
        self.max_pages = max_pages
        self.timeout = timeout
        self.session = session or requests.Session()
        self.session.headers.setdefault("User-Agent", USER_AGENT)

    # -- HTTP plumbing ------------------------------------------------------

    def _fetch_page(self, url: str) -> tuple[int, dict[str, str], list[str], str]:
        try:
            response = self.session.get(url, timeout=self.timeout)
        except requests.RequestException:
            return 0, {}, [], ""
        cookies = response.raw.headers.getlist("Set-Cookie") if response.raw else []
        return response.status_code, dict(response.headers), cookies, response.text

    def _fetch(
        self, url: str, method: str, data: dict[str, str] | None
    ) -> tuple[int, dict[str, str], str]:
        try:
            if method.upper() == "POST":
                response = self.session.post(url, data=data or {}, timeout=self.timeout)
            else:
                response = self.session.get(url, timeout=self.timeout)
        except requests.RequestException:
            return 0, {}, ""
        return response.status_code, dict(response.headers), response.text

    # -- main entry point ---------------------------------------------------

    def scan(self, target: str, authorised: bool = False) -> ScanResult:
        target = validate_target(target, authorised)
        result = ScanResult(target=target)
        findings: list[Finding] = []

        pages = crawl(target, self._fetch_page, max_pages=self.max_pages)
        result.pages_crawled = [page.url for page in pages if page.status == 200]

        if pages:
            # Header and cookie posture is a site-wide property: check the
            # entry page once instead of repeating identical findings.
            entry = pages[0]
            findings.extend(checks.check_security_headers(entry.url, entry.headers))
            findings.extend(checks.check_cookies(entry.url, entry.set_cookie_headers))

        # Parameter tests: query strings discovered while crawling, plus forms.
        tested: set[tuple[str, str, tuple[str, ...]]] = set()
        for page in pages:
            if page.status != 200:
                continue
            params = checks.params_from_url(page.url)
            if params:
                self._test_parameters(findings, tested, page.url, "GET", params)
            for form in page.forms:
                self._test_parameters(findings, tested, form.action, form.method, form.fields)

        findings.extend(checks.check_sensitive_paths(self._fetch, target))

        # Deduplicate identical findings (same check, URL, parameter, title).
        seen: set[tuple[str, str, str | None, str]] = set()
        for finding in findings:
            if finding.dedupe_key() not in seen:
                seen.add(finding.dedupe_key())
                result.findings.append(finding)
        return result

    def _test_parameters(
        self,
        findings: list[Finding],
        tested: set[tuple[str, str, tuple[str, ...]]],
        url: str,
        method: str,
        params: dict[str, str],
    ) -> None:
        # Strip the query string for the identity of a test target so the
        # same endpoint reached with different values is tested once.
        parsed = urlparse(url)
        base_url = parsed._replace(query="", fragment="").geturl()
        key = (method, base_url, tuple(sorted(params)))
        if key in tested:
            return
        tested.add(key)
        findings.extend(checks.test_reflected_xss(self._fetch, base_url, method, params))
        findings.extend(checks.test_sql_injection(self._fetch, base_url, method, params))
