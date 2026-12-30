"""Finding and scan-result data models."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

    @property
    def rank(self) -> int:
        return {"low": 1, "medium": 2, "high": 3, "critical": 4}[self.value]


@dataclass
class Finding:
    """One reported weakness, with evidence and remediation advice."""

    check: str  # machine-readable check name, e.g. "reflected_xss"
    title: str
    severity: Severity
    url: str
    description: str
    evidence: str
    remediation: str
    parameter: str | None = None

    def dedupe_key(self) -> tuple[str, str, str | None, str]:
        return (self.check, self.url, self.parameter, self.title)

    def to_dict(self) -> dict[str, Any]:
        return {
            "check": self.check,
            "title": self.title,
            "severity": self.severity.value,
            "url": self.url,
            "parameter": self.parameter,
            "description": self.description,
            "evidence": self.evidence,
            "remediation": self.remediation,
        }


@dataclass
class ScanResult:
    """Everything one scan learned about a target."""

    target: str
    started_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    pages_crawled: list[str] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)

    def severity_counts(self) -> dict[str, int]:
        counts = {level.value: 0 for level in Severity}
        for finding in self.findings:
            counts[finding.severity.value] += 1
        return counts

    def sorted_findings(self) -> list[Finding]:
        """Most severe first, then grouped by check name."""
        return sorted(
            self.findings, key=lambda f: (-f.severity.rank, f.check, f.url)
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "started_at": self.started_at.astimezone(timezone.utc).isoformat(),
            "pages_crawled": self.pages_crawled,
            "severity_counts": self.severity_counts(),
            "findings": [finding.to_dict() for finding in self.sorted_findings()],
        }
