"""Allow ``python -m web_vuln_scanner`` as an alternative entry point."""

from .cli import main

if __name__ == "__main__":
    raise SystemExit(main())
