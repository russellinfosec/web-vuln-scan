"""Generate docs/images/report-preview.svg from a real demo scan.

The preview is rendered from the findings the scanner actually produces
against the bundled demo target (the same data written to report.html /
report.json), so the README image cannot drift from the code. Re-run
after changing checks or the demo target:

    python scripts/generate_report_preview.py
"""

from __future__ import annotations

import sys
import threading
from html import escape
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from web_vuln_scanner.demo_target import make_server  # noqa: E402
from web_vuln_scanner.report import render_html  # noqa: E402
from web_vuln_scanner.scanner import Scanner  # noqa: E402

SEVERITY_COLOURS = {
    "critical": "#dc2626",
    "high": "#ea580c",
    "medium": "#ca8a04",
    "low": "#0284c7",
}


def main() -> int:
    server = make_server(port=0)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        result = Scanner().scan(f"http://127.0.0.1:{port}")
    finally:
        server.shutdown()
        server.server_close()

    # Prove the real HTML report renders this exact result first.
    assert "Web Vulnerability Scan Report" in render_html(result)

    counts = result.severity_counts()
    findings = result.sorted_findings()
    width = 1100
    height = 300 + len(findings) * 40 + 60

    parts = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" '
        f'viewBox="0 0 {width} {height}" font-family="system-ui, sans-serif">',
        f'<rect width="{width}" height="{height}" rx="16" fill="#ffffff"/>',
        '<text x="40" y="56" font-size="32" font-weight="700" fill="#1e293b">'
        "Web Vulnerability Scan Report</text>",
        f'<text x="40" y="86" font-size="16" fill="#64748b">'
        f"Demo target scan — {len(result.pages_crawled)} pages crawled, "
        f"{len(findings)} findings</text>",
    ]

    for index, level in enumerate(["critical", "high", "medium", "low"]):
        x = 40 + index * 262
        parts.append(
            f'<rect x="{x}" y="110" width="242" height="100" rx="12" '
            'fill="#ffffff" stroke="#e2e8f0"/>'
        )
        parts.append(
            f'<text x="{x + 121}" y="158" font-size="38" font-weight="700" '
            f'text-anchor="middle" fill="{SEVERITY_COLOURS[level]}">{counts[level]}</text>'
        )
        parts.append(
            f'<text x="{x + 121}" y="188" font-size="16" text-anchor="middle" '
            f'fill="#1e293b">{level.capitalize()}</text>'
        )

    y = 262
    parts.append(
        f'<text x="40" y="{y}" font-size="22" font-weight="700" fill="#1e293b">Findings</text>'
    )
    for finding in findings:
        y += 40
        colour = SEVERITY_COLOURS[finding.severity.value]
        parts.append(
            f'<rect x="40" y="{y - 22}" width="118" height="26" rx="6" fill="{colour}"/>'
            f'<text x="99" y="{y - 4}" font-size="13" font-weight="700" '
            f'text-anchor="middle" fill="#ffffff">{finding.severity.value.upper()}</text>'
        )
        label = finding.title
        if finding.parameter:
            label += f"  (parameter: {finding.parameter})"
        parts.append(
            f'<text x="176" y="{y - 4}" font-size="16" fill="#1e293b">{escape(label)}</text>'
        )

    parts.append("</svg>")
    output = Path(__file__).resolve().parents[1] / "docs" / "images" / "report-preview.svg"
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text("\n".join(parts), encoding="utf-8")
    print(f"Wrote {output} from {len(findings)} demo findings")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
