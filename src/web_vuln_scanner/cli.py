"""Command-line interface: ``web-vuln-scanner <command>``."""

from __future__ import annotations

import argparse
import threading

from .demo_target import make_server, serve
from .findings import ScanResult
from .report import write_reports
from .scanner import AuthorisationError, Scanner

SAFETY_BANNER = (
    "SAFETY: only scan systems you own or have written permission to test. "
    "Unauthorised scanning may be illegal."
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="web-vuln-scanner",
        description="Web application vulnerability scanner for authorised testing. " + SAFETY_BANNER,
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan = sub.add_parser("scan", help="Scan a target you own or are authorised to test")
    scan.add_argument("url", help="Target URL, e.g. http://127.0.0.1:3000")
    scan.add_argument("--output-dir", default="reports", help="Report directory (default: reports)")
    scan.add_argument("--max-pages", type=int, default=25, help="Maximum pages to crawl")
    scan.add_argument(
        "--authorized",
        action="store_true",
        help="Confirm you own the target or have written permission to test it "
        "(required for non-local targets)",
    )

    demo = sub.add_parser(
        "demo-scan",
        help="Start the bundled vulnerable demo site, scan it, and write reports",
    )
    demo.add_argument("--output-dir", default="reports", help="Report directory (default: reports)")
    demo.add_argument("--max-pages", type=int, default=25)

    target = sub.add_parser("demo-target", help="Run only the vulnerable demo site")
    target.add_argument("--port", type=int, default=8765)

    return parser


def _print_summary(result: ScanResult, output_dir: str) -> None:
    counts = result.severity_counts()
    print(f"Target: {result.target}")
    print(f"Pages crawled: {len(result.pages_crawled)}")
    print(
        "Findings: "
        + ", ".join(f"{level}={counts[level]}" for level in ("critical", "high", "medium", "low"))
    )
    for finding in result.sorted_findings():
        location = finding.url + (f" (parameter: {finding.parameter})" if finding.parameter else "")
        print(f"  [{finding.severity.value.upper()}] {finding.title} — {location}")
    html_path, json_path = write_reports(result, output_dir)
    print(f"Reports written: {html_path} and {json_path}")


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    print(SAFETY_BANNER)

    if args.command == "demo-target":
        serve(port=args.port)
        return 0

    if args.command == "demo-scan":
        server = make_server(port=0)  # free localhost port, chosen by the OS
        port = server.server_address[1]
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            result = Scanner(max_pages=args.max_pages).scan(f"http://127.0.0.1:{port}")
        finally:
            server.shutdown()
            server.server_close()
        _print_summary(result, args.output_dir)
        return 0

    if args.command == "scan":
        try:
            result = Scanner(max_pages=args.max_pages).scan(
                args.url, authorised=args.authorized
            )
        except (AuthorisationError, ValueError) as error:
            print(f"Refusing to scan: {error}")
            return 2
        _print_summary(result, args.output_dir)
        return 0

    return 1  # pragma: no cover - argparse enforces the choices above


if __name__ == "__main__":
    raise SystemExit(main())
