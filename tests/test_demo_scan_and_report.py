"""End-to-end test: scan the bundled vulnerable demo target offline."""

import json
import threading

import pytest

from web_vuln_scanner.demo_target import make_server
from web_vuln_scanner.report import render_html, render_json, write_reports
from web_vuln_scanner.scanner import Scanner


@pytest.fixture(scope="module")
def demo_result():
    server = make_server(port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield Scanner(max_pages=25).scan(f"http://127.0.0.1:{port}")
    finally:
        server.shutdown()
        server.server_close()


def test_demo_scan_finds_each_intentional_weakness(demo_result):
    checks_found = {finding.check for finding in demo_result.findings}
    assert checks_found == {
        "missing_security_header",
        "insecure_cookie",
        "reflected_xss",
        "sql_injection_indicator",
        "exposed_sensitive_path",
    }


def test_demo_scan_specifics(demo_result):
    by_check = {}
    for finding in demo_result.findings:
        by_check.setdefault(finding.check, []).append(finding)

    xss = by_check["reflected_xss"]
    assert len(xss) == 1
    assert xss[0].parameter == "q"
    assert xss[0].url.endswith("/search")

    sqli = by_check["sql_injection_indicator"]
    assert len(sqli) == 1
    assert sqli[0].parameter == "id"

    exposed = by_check["exposed_sensitive_path"]
    assert len(exposed) == 1
    assert exposed[0].url.endswith("/.env")
    assert exposed[0].severity.value == "critical"

    # The /safe control page encodes input: no XSS finding for 'msg'.
    assert all(f.parameter != "msg" for f in demo_result.findings)
    # Every finding carries evidence and remediation advice.
    assert all(f.evidence and f.remediation for f in demo_result.findings)
    assert len(demo_result.pages_crawled) >= 4


def test_reports_render_and_escape(demo_result, tmp_path):
    html_report = render_html(demo_result)
    assert "Web Vulnerability Scan Report" in html_report
    assert "Reflected cross-site scripting" in html_report
    # The raw XSS payload must never appear unescaped in the report.
    assert '"><svg>' not in html_report

    data = json.loads(render_json(demo_result))
    assert data["target"] == demo_result.target
    assert data["severity_counts"]["critical"] == 1
    assert len(data["findings"]) == len(demo_result.findings)
    assert all("remediation" in finding for finding in data["findings"])

    html_path, json_path = write_reports(demo_result, tmp_path)
    assert html_path.is_file() and json_path.is_file()
