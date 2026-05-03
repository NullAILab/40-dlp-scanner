"""DLP Scanner data models."""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import List, Optional


class Severity(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class Regulation(str, Enum):
    """Compliance regulation that a data type falls under."""
    GDPR = "GDPR"
    HIPAA = "HIPAA"
    PCI_DSS = "PCI-DSS"
    CCPA = "CCPA"
    GENERAL = "GENERAL"


class DataCategory(str, Enum):
    """Classification of the sensitive data found."""
    PII = "PII"                     # Personally Identifiable Information
    PHI = "PHI"                     # Protected Health Information
    FINANCIAL = "FINANCIAL"         # Credit card, bank, financial data
    CREDENTIALS = "CREDENTIALS"     # Passwords, secrets, API keys
    GOVERNMENT_ID = "GOVERNMENT_ID" # SSN, passport, national IDs
    CONTACT = "CONTACT"             # Email, phone, address


@dataclass
class Match:
    """A single PII/sensitive data match in a file."""
    rule_name: str
    category: DataCategory
    regulations: List[Regulation]
    severity: Severity
    line_number: int
    column: int
    redacted_value: str             # Value with middle chars masked
    context: str                    # Surrounding text (redacted)
    file_path: str = ""

    def to_dict(self) -> dict:
        return {
            "rule": self.rule_name,
            "category": self.category.value,
            "regulations": [r.value for r in self.regulations],
            "severity": self.severity.value,
            "line": self.line_number,
            "column": self.column,
            "value": self.redacted_value,
            "context": self.context,
            "file": self.file_path,
        }


@dataclass
class FileScanResult:
    """Scan result for one file."""
    file_path: str
    matches: List[Match] = field(default_factory=list)
    error: Optional[str] = None

    @property
    def match_count(self) -> int:
        return len(self.matches)

    def to_dict(self) -> dict:
        return {
            "file": self.file_path,
            "match_count": self.match_count,
            "matches": [m.to_dict() for m in self.matches],
            "error": self.error,
        }


@dataclass
class ScanReport:
    """Aggregated report across all scanned files."""
    results: List[FileScanResult] = field(default_factory=list)

    @property
    def total_matches(self) -> int:
        return sum(r.match_count for r in self.results)

    @property
    def affected_files(self) -> int:
        return sum(1 for r in self.results if r.match_count > 0)

    @property
    def by_category(self) -> dict:
        counts: dict = {}
        for r in self.results:
            for m in r.matches:
                key = m.category.value
                counts[key] = counts.get(key, 0) + 1
        return counts

    @property
    def by_regulation(self) -> dict:
        counts: dict = {}
        for r in self.results:
            for m in r.matches:
                for reg in m.regulations:
                    counts[reg.value] = counts.get(reg.value, 0) + 1
        return counts

    @property
    def by_severity(self) -> dict:
        counts: dict = {s.value: 0 for s in Severity}
        for r in self.results:
            for m in r.matches:
                counts[m.severity.value] += 1
        return counts

    def to_dict(self) -> dict:
        return {
            "summary": {
                "total_matches": self.total_matches,
                "affected_files": self.affected_files,
                "files_scanned": len(self.results),
                "by_severity": self.by_severity,
                "by_category": self.by_category,
                "by_regulation": self.by_regulation,
            },
            "results": [r.to_dict() for r in self.results],
        }
