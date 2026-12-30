"""Unit tests for the individual checks, using fake fetch functions."""

from web_vuln_scanner import checks


def test_missing_headers_reported():
    findings = checks.check_security_headers("http://127.0.0.1/", {})
    titles = {f.title for f in findings}
    assert "Missing Content-Security-Policy header" in titles
    assert "Missing X-Frame-Options header" in titles
    # HSTS only applies to HTTPS targets.
    assert not any("Strict-Transport" in title for title in titles)


def test_present_headers_and_csp_frame_ancestors_pass():
    headers = {
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "Referrer-Policy": "no-referrer",
        "Permissions-Policy": "camera=()",
        "Strict-Transport-Security": "max-age=31536000",
    }
    # No X-Frame-Options, but CSP frame-ancestors covers clickjacking.
    assert checks.check_security_headers("https://example.test/", headers) == []


def test_hsts_required_on_https():
    findings = checks.check_security_headers("https://example.test/", {})
    assert any("Strict-Transport-Security" in f.title for f in findings)


def test_insecure_cookie_flags():
    findings = checks.check_cookies(
        "https://example.test/", ["session=abc123; Path=/"]
    )
    titles = " ".join(f.title for f in findings)
    assert "HttpOnly" in titles
    assert "Secure" in titles
    assert "SameSite" in titles


def test_secure_cookie_passes():
    cookie = "session=abc123; Path=/; HttpOnly; Secure; SameSite=Lax"
    assert checks.check_cookies("https://example.test/", [cookie]) == []


def test_reflected_xss_detected_when_unescaped():
    def fetch(url, method, data):
        # Simulate a page that reflects the q parameter verbatim.
        from urllib.parse import parse_qs, urlparse

        value = parse_qs(urlparse(url).query)["q"][0]
        return 200, {}, f"<h1>Results for {value}</h1>"

    findings = checks.test_reflected_xss(
        fetch, "http://127.0.0.1/search", "GET", {"q": "hello"}
    )
    assert len(findings) == 1
    assert findings[0].check == "reflected_xss"
    assert findings[0].parameter == "q"


def test_reflected_xss_not_reported_when_encoded():
    def fetch(url, method, data):
        return 200, {}, "<h1>Results for wvs123&quot;&gt;&lt;svg&gt;</h1>"

    assert (
        checks.test_reflected_xss(fetch, "http://127.0.0.1/search", "GET", {"q": "x"})
        == []
    )


def test_sql_error_signatures():
    assert checks.find_sql_error("You have an error in your SQL syntax near ''")
    assert checks.find_sql_error("sqlite3.OperationalError: unrecognized token")
    assert checks.find_sql_error("<h1>Welcome to our shop</h1>") is None


def test_sql_injection_indicator_needs_new_error():
    def fetch(url, method, data):
        if "%27" in url or "'" in url:
            return 500, {}, "You have an error in your SQL syntax"
        return 200, {}, "<h1>Product 1</h1>"

    findings = checks.test_sql_injection(
        fetch, "http://127.0.0.1/product", "GET", {"id": "1"}
    )
    assert len(findings) == 1
    assert findings[0].check == "sql_injection_indicator"


def test_sql_injection_ignores_preexisting_error_page():
    def fetch(url, method, data):
        return 500, {}, "You have an error in your SQL syntax"

    assert (
        checks.test_sql_injection(fetch, "http://127.0.0.1/product", "GET", {"id": "1"})
        == []
    )


def test_sensitive_path_requires_content_signature():
    def soft_404(url, method, data):
        # Friendly error page served with HTTP 200 for every path.
        return 200, {}, "<h1>Sorry, that page does not exist</h1>"

    assert checks.check_sensitive_paths(soft_404, "http://127.0.0.1/") == []


def test_exposed_env_file_detected():
    def fetch(url, method, data):
        if url.endswith("/.env"):
            return 200, {}, "APP_ENV=production\nAPI_KEY=demo\n"
        return 404, {}, "not found"

    findings = checks.check_sensitive_paths(fetch, "http://127.0.0.1/")
    assert len(findings) == 1
    assert findings[0].severity.value == "critical"
    assert findings[0].url.endswith("/.env")
