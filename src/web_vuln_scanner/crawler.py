"""Same-origin crawler: discovers pages, links and forms to test."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable
from urllib.parse import urljoin, urlparse

from bs4 import BeautifulSoup

# fetch(url) -> (status_code, headers, set_cookie_headers, body_text)
PageFetch = Callable[[str], tuple[int, dict[str, str], list[str], str]]


@dataclass
class Form:
    action: str
    method: str  # GET or POST
    fields: dict[str, str] = field(default_factory=dict)


@dataclass
class Page:
    url: str
    status: int
    headers: dict[str, str]
    set_cookie_headers: list[str]
    body: str
    links: list[str] = field(default_factory=list)
    forms: list[Form] = field(default_factory=list)


def normalise_url(url: str) -> str:
    """Drop the fragment; fragments are never sent to the server."""
    parsed = urlparse(url)
    return parsed._replace(fragment="").geturl()


def same_origin(url_a: str, url_b: str) -> bool:
    a, b = urlparse(url_a), urlparse(url_b)
    return (a.scheme, a.netloc) == (b.scheme, b.netloc)


def extract_links_and_forms(page_url: str, html: str) -> tuple[list[str], list[Form]]:
    """Pull same-page links and forms out of an HTML document."""
    soup = BeautifulSoup(html, "html.parser")

    links: list[str] = []
    for anchor in soup.find_all("a", href=True):
        href = anchor["href"].strip()
        if href.startswith(("mailto:", "tel:", "javascript:", "#")):
            continue
        links.append(normalise_url(urljoin(page_url, href)))

    forms: list[Form] = []
    for form in soup.find_all("form"):
        action = normalise_url(urljoin(page_url, form.get("action") or page_url))
        method = (form.get("method") or "GET").upper()
        fields: dict[str, str] = {}
        for field_tag in form.find_all(["input", "textarea", "select"]):
            name = field_tag.get("name")
            if not name:
                continue
            field_type = (field_tag.get("type") or "text").lower()
            if field_type in {"submit", "button", "image", "file"}:
                continue
            fields[name] = field_tag.get("value") or "test"
        if fields:
            forms.append(Form(action=action, method=method, fields=fields))

    return links, forms


def crawl(start_url: str, fetch: PageFetch, max_pages: int = 25) -> list[Page]:
    """Breadth-first crawl restricted to the start URL's origin.

    Staying on one origin is both a safety property (the scanner never
    wanders onto third-party sites) and a correctness one (findings are
    about the target you authorised).
    """
    start_url = normalise_url(start_url)
    queue: list[str] = [start_url]
    seen: set[str] = set()
    pages: list[Page] = []

    while queue and len(pages) < max_pages:
        url = queue.pop(0)
        if url in seen or not same_origin(start_url, url):
            continue
        seen.add(url)

        status, headers, cookies, body = fetch(url)
        page = Page(
            url=url,
            status=status,
            headers=headers,
            set_cookie_headers=cookies,
            body=body,
        )
        if status == 200 and "html" in headers.get("Content-Type", "text/html"):
            page.links, page.forms = extract_links_and_forms(url, body)
            for link in page.links:
                if link not in seen and same_origin(start_url, link):
                    queue.append(link)
        pages.append(page)

    return pages
