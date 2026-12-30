# Web Application Vulnerability Scanner

> ⚠️ **Safety warning:** Only scan systems you own or have **written permission** to test. Scanning systems without authorisation may be illegal and can cause harm. This scanner enforces that rule in code: localhost and private-network targets are allowed by default, and any other target requires an explicit `--authorized` confirmation flag.

A Python scanner that crawls a target website, tests it for common web vulnerabilities, and produces a clean HTML + JSON report with severity, evidence, affected URL, and remediation advice for every finding. It ships with a deliberately vulnerable local demo site, so it can be tested safely offline with one command.

## Why I built it

Web applications are where most organisations are attacked, and the same classes of flaw — cross-site scripting, SQL injection, missing security headers, insecure cookies, exposed configuration files — keep appearing. I built this scanner to learn how those vulnerabilities actually work and how automated tools detect them, while studying networking (CCNA) and preparing for a first cybersecurity role. Building the detector (and a safe target to test it against) taught me more than running someone else's scanner would have.

This is a learning project built with AI assistance and verified with automated tests against the bundled demo target. It complements, and does not replace, professional tools such as OWASP ZAP or Burp Suite.

## Features

- **Same-origin crawler** — breadth-first crawl that discovers pages, links, and HTML forms, and never wanders onto third-party sites.
- **Reflected XSS detection** — injects a unique, harmless marker containing characters that must be HTML-encoded, and reports parameters that reflect it verbatim.
- **SQL injection indicators** — error-based testing: a quote is appended to each parameter and the response is checked for database error signatures that were not in the baseline response. Reported as an indicator for manual confirmation, not proof.
- **Missing security headers** — Content-Security-Policy, X-Content-Type-Options, X-Frame-Options (or CSP `frame-ancestors`), Referrer-Policy, Permissions-Policy, and Strict-Transport-Security on HTTPS.
- **Insecure cookies** — missing `HttpOnly`, `Secure` (on HTTPS), and `SameSite` attributes.
- **Exposed sensitive paths** — `/.env`, `/.git/config`, `/.git/HEAD`, `/backup.sql`, `/phpinfo.php`, `/.DS_Store`, and config-file backups, verified by content signatures so "soft 404" pages do not cause false positives.
- **HTML and JSON reports** — severity counts, evidence, affected URL/parameter, and remediation advice; all target-derived text is escaped in the HTML report so the scanner cannot become an XSS vector itself.
- **Authorisation guard** — non-local targets are refused unless `--authorized` is passed.
- **Bundled vulnerable demo target** — a localhost-only test site with one intentional weakness per check, plus a properly encoded "safe" control page.
- **20 pytest unit tests**, including an end-to-end scan of the demo target.

## Architecture / how it works

```text
Target URL ─> authorisation guard ─> same-origin crawler ─> pages, links, forms
                                                              │
        ┌─────────────────────────────────────────────────────┤
        ▼                    ▼                    ▼           ▼
  header check        cookie check      parameter tests   sensitive-path
  (entry page)        (entry page)      (XSS + SQLi)      probes
        └─────────────────────────────────────────────────────┘
                                                              │
                                          deduplicated findings
                                                              ▼
                                              report.html + report.json
```

| Component | File | Responsibility |
|---|---|---|
| Crawler | `src/web_vuln_scanner/crawler.py` | Same-origin BFS crawl; link and form extraction |
| Checks | `src/web_vuln_scanner/checks.py` | Headers, cookies, reflected XSS, SQLi indicators, sensitive paths |
| Scanner | `src/web_vuln_scanner/scanner.py` | Orchestration, HTTP session, authorisation guard |
| Reports | `src/web_vuln_scanner/report.py` | Escaped HTML report and JSON report |
| Demo target | `src/web_vuln_scanner/demo_target.py` | Deliberately vulnerable localhost test site |
| CLI | `src/web_vuln_scanner/cli.py` | `scan`, `demo-scan`, and `demo-target` commands |

## Tech stack

Python 3.10+, requests, BeautifulSoup, pytest. The demo target uses only the Python standard library.

## Screenshots

Report preview generated from an actual scan of the bundled demo target (the same findings written to `report.html` / `report.json`; regenerate with `python scripts/generate_report_preview.py`):

![Web vulnerability scan report preview](docs/images/report-preview.svg)

## Installation

```bash
git clone https://github.com/russellinfosec/web-vuln-scan.git
cd web-vuln-scan
python -m venv .venv
```

Activate the virtual environment:

- Windows (PowerShell): `.venv\Scripts\Activate.ps1`
- macOS / Linux: `source .venv/bin/activate`

Then install the project:

```bash
pip install -r requirements.txt
pip install -e .
```

## How to run it

### 1. Demo mode (start here — completely safe, works offline)

```bash
web-vuln-scanner demo-scan
```

This starts the bundled vulnerable demo site on a free localhost port, scans it, prints a summary, and writes `reports/report.html` and `reports/report.json`. Open the HTML report in a browser to see every finding with evidence and remediation advice.

To explore the demo site yourself:

```bash
web-vuln-scanner demo-target          # http://127.0.0.1:8765
web-vuln-scanner scan http://127.0.0.1:8765
```

### 2. Scan a local lab (Juice Shop / DVWA)

```bash
docker run --rm -p 3000:3000 bkimminich/juice-shop
web-vuln-scanner scan http://127.0.0.1:3000
```

See [docs/local-labs.md](docs/local-labs.md) for OWASP Juice Shop and DVWA setup, including what this scanner can and cannot see in each.

### 3. Scan a system you own or are authorised to test

```bash
web-vuln-scanner scan https://your-own-site.example --authorized --max-pages 50
```

The `--authorized` flag is your confirmation that you own the target or have written permission to test it. Without it, non-local targets are refused.

> If the `web-vuln-scanner` command is not on your PATH, use `python -m web_vuln_scanner` with the same arguments.

## Example output

```text
$ web-vuln-scanner demo-scan
SAFETY: only scan systems you own or have written permission to test. Unauthorised scanning may be illegal.
Target: http://127.0.0.1:40695
Pages crawled: 5
Findings: critical=1, high=2, medium=3, low=4
  [CRITICAL] Exposed sensitive path: /.env — http://127.0.0.1:40695/.env
  [HIGH] Reflected cross-site scripting (XSS) indicator — http://127.0.0.1:40695/search (parameter: q)
  [HIGH] Possible SQL injection (database error indicator) — http://127.0.0.1:40695/product (parameter: id)
  [MEDIUM] Cookie 'session' missing HttpOnly flag — http://127.0.0.1:40695 (parameter: session)
  [MEDIUM] Missing Content-Security-Policy header — http://127.0.0.1:40695
  ...
Reports written: reports/report.html and reports/report.json
```

Example finding from `report.json`:

```json
{
  "check": "reflected_xss",
  "title": "Reflected cross-site scripting (XSS) indicator",
  "severity": "high",
  "url": "http://127.0.0.1:8765/search",
  "parameter": "q",
  "description": "Input in the 'q' parameter was reflected in the response without HTML encoding...",
  "evidence": "Payload 'wvs1a2b3c4d5e\"><svg>' sent in 'q' was reflected verbatim.",
  "remediation": "HTML-encode all user input before rendering it, use a templating engine with auto-escaping, and add a Content-Security-Policy as defence in depth."
}
```

## Running the tests

```bash
pip install -r requirements-dev.txt
python -m pytest
```

All 20 tests pass. They cover each check in isolation (including false-positive guards: encoded reflection, pre-existing error pages, soft-404s), crawler origin restrictions, the authorisation guard, an end-to-end demo scan, and report rendering/escaping.

## What I learned / key concepts

- How reflected XSS works mechanically: unencoded reflection of input into HTML, and why output encoding (not input filtering) is the fix.
- Why error-based SQL injection detection is only an *indicator*, and how baseline comparison reduces false positives.
- What each security header and cookie flag actually defends against, including CSP `frame-ancestors` replacing `X-Frame-Options`.
- Why content-signature verification matters: a bare HTTP 200 from a "soft 404" page would otherwise flag every sensitive path.
- Designing safety into a security tool: same-origin crawling, an authorisation guard, harmless payloads, and escaping report output.
- Honest tool limitations: no JavaScript rendering, no authenticated scanning, no stored/DOM XSS or blind SQL injection detection.

## Future improvements

- Authenticated scanning (session cookie / login form support) for labs like DVWA.
- Stored XSS and DOM-based checks; boolean/time-based SQL injection confirmation.
- JavaScript rendering for single-page applications such as Juice Shop.
- Rate limiting and concurrency controls for larger targets.
- SARIF report export for CI integration.

## Safety / legal disclaimer

**Only scan systems you own or have written permission to test.** Unauthorised scanning or probing of systems you do not control may violate computer-misuse laws and the target's terms of service. The demo target is deliberately vulnerable: it binds to localhost only, contains only fake demo values, and must never be deployed anywhere reachable. Treat scan reports as sensitive documents — the `reports/` directory is git-ignored, and it should stay that way.

## License

[MIT](LICENSE)
