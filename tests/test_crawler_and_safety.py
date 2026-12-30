"""Crawler behaviour and the authorisation safety guard."""

import pytest

from web_vuln_scanner.crawler import crawl, extract_links_and_forms, same_origin
from web_vuln_scanner.scanner import AuthorisationError, is_local_target, validate_target

HTML = """
<html><body>
  <a href="/about">About</a>
  <a href="https://other.example/page">External</a>
  <a href="mailto:someone@example.com">Mail</a>
  <form action="/search" method="get">
    <input name="q" value="">
    <input type="submit" value="Go">
  </form>
  <form action="/login" method="post">
    <input name="username"><input name="password" type="password">
  </form>
</body></html>
"""


def test_extract_links_and_forms():
    links, forms = extract_links_and_forms("http://127.0.0.1:8000/", HTML)
    assert "http://127.0.0.1:8000/about" in links
    assert not any(link.startswith("mailto:") for link in links)
    assert len(forms) == 2
    assert forms[0].method == "GET"
    assert set(forms[0].fields) == {"q"}
    assert forms[1].method == "POST"
    assert set(forms[1].fields) == {"username", "password"}


def test_crawler_stays_on_origin():
    pages_html = {
        "http://127.0.0.1:8000/": HTML,
        "http://127.0.0.1:8000/about": "<html><body>About</body></html>",
    }

    def fetch(url):
        if url in pages_html:
            return 200, {"Content-Type": "text/html"}, [], pages_html[url]
        return 404, {}, [], ""

    pages = crawl("http://127.0.0.1:8000/", fetch, max_pages=10)
    urls = [page.url for page in pages]
    assert "http://127.0.0.1:8000/about" in urls
    assert all(same_origin("http://127.0.0.1:8000/", url) for url in urls)


def test_local_targets_allowed_without_flag():
    assert is_local_target("http://127.0.0.1:3000")
    assert is_local_target("http://localhost:8765")
    assert is_local_target("http://192.168.1.50")
    assert validate_target("http://127.0.0.1:3000", authorised=False)


def test_public_target_requires_authorisation():
    assert not is_local_target("https://example.com")
    with pytest.raises(AuthorisationError):
        validate_target("https://example.com", authorised=False)
    # With explicit confirmation the scan may proceed (user's responsibility).
    assert validate_target("https://example.com", authorised=True)


def test_invalid_url_rejected():
    with pytest.raises(ValueError):
        validate_target("ftp://127.0.0.1", authorised=True)
