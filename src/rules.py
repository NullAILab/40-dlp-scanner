"""
DLP detection rules — regex patterns for PII, PHI, financial, and credential data.

Each rule defines:
  name        — human-readable name
  pattern     — compiled regex
  category    — DataCategory
  regulations — list of applicable Regulation enum values
  severity    — how sensitive this data type is
  validator   — optional callable(match_str) -> bool for false-positive reduction
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Callable, List, Optional

from src.models import DataCategory, Regulation, Severity


@dataclass
class Rule:
    name: str
    pattern: re.Pattern
    category: DataCategory
    regulations: List[Regulation]
    severity: Severity
    validator: Optional[Callable[[str], bool]] = None


def _r(
    name: str,
    regex: str,
    category: DataCategory,
    regulations: List[Regulation],
    severity: Severity,
    validator: Optional[Callable] = None,
) -> Rule:
    return Rule(
        name=name,
        pattern=re.compile(regex, re.IGNORECASE),
        category=category,
        regulations=regulations,
        severity=severity,
        validator=validator,
    )


# ---------------------------------------------------------------------------
# Luhn algorithm for credit card validation
# ---------------------------------------------------------------------------

def _luhn_check(number: str) -> bool:
    """Return True if the digit string passes the Luhn algorithm."""
    digits = [int(d) for d in number if d.isdigit()]
    if len(digits) < 13:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def _validate_cc(match_str: str) -> bool:
    digits_only = re.sub(r"[\s\-]", "", match_str)
    return _luhn_check(digits_only)


# ---------------------------------------------------------------------------
# SSN validator
# ---------------------------------------------------------------------------

def _validate_ssn(match_str: str) -> bool:
    """Basic SSN validation — reject all-same, sequential, and invalid area codes."""
    digits = re.sub(r"[\-\s]", "", match_str)
    if len(digits) != 9:
        return False
    # Reject 000-xx-xxxx, 666-xx-xxxx, 900-999-xx-xxxx
    area = int(digits[:3])
    if area in (0, 666) or 900 <= area <= 999:
        return False
    # Reject all-same digits
    if len(set(digits)) == 1:
        return False
    # Reject sequential (123456789)
    if digits == "123456789":
        return False
    return True


# ---------------------------------------------------------------------------
# Rule registry
# ---------------------------------------------------------------------------

RULES: List[Rule] = [
    # --- Government ID ---
    _r(
        "US Social Security Number",
        r"\b(?!000|666|9\d{2})\d{3}[-\s](?!00)\d{2}[-\s](?!0000)\d{4}\b",
        DataCategory.GOVERNMENT_ID,
        [Regulation.GDPR, Regulation.CCPA],
        Severity.CRITICAL,
        validator=_validate_ssn,
    ),
    _r(
        "UK National Insurance Number",
        r"\b[A-CEGHJ-PR-TW-Z]{2}\s?\d{2}\s?\d{2}\s?\d{2}\s?[A-D]\b",
        DataCategory.GOVERNMENT_ID,
        [Regulation.GDPR],
        Severity.CRITICAL,
    ),
    _r(
        "Passport Number (US)",
        r"\b[A-Z]{1,2}[0-9]{6,9}\b",
        DataCategory.GOVERNMENT_ID,
        [Regulation.GDPR, Regulation.CCPA],
        Severity.HIGH,
    ),

    # --- Financial ---
    _r(
        "Credit Card Number",
        r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13}|"
        r"3(?:0[0-5]|[68][0-9])[0-9]{11}|6(?:011|5[0-9]{2})[0-9]{12})\b",
        DataCategory.FINANCIAL,
        [Regulation.PCI_DSS, Regulation.GDPR],
        Severity.CRITICAL,
        validator=_validate_cc,
    ),
    _r(
        "IBAN",
        r"\b[A-Z]{2}\d{2}[A-Z0-9]{4}\d{7}(?:[A-Z0-9]?){0,16}\b",
        DataCategory.FINANCIAL,
        [Regulation.GDPR],
        Severity.HIGH,
    ),
    _r(
        "US Bank Routing Number",
        r"\b0[1-9][0-9]{7}\b",
        DataCategory.FINANCIAL,
        [Regulation.PCI_DSS],
        Severity.HIGH,
    ),

    # --- PII: Contact ---
    _r(
        "Email Address",
        r"\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b",
        DataCategory.CONTACT,
        [Regulation.GDPR, Regulation.CCPA, Regulation.HIPAA],
        Severity.MEDIUM,
    ),
    _r(
        "US Phone Number",
        r"\b(?:\+1[-.\s]?)?\(?\d{3}\)?[-.\s]\d{3}[-.\s]\d{4}\b",
        DataCategory.CONTACT,
        [Regulation.GDPR, Regulation.CCPA, Regulation.HIPAA],
        Severity.MEDIUM,
    ),
    _r(
        "IPv4 Address",
        r"\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b",
        DataCategory.PII,
        [Regulation.GDPR],
        Severity.LOW,
    ),

    # --- PHI (HIPAA) ---
    _r(
        "US Medical Record Number",
        r"\bMR[N#]?[-:\s]?\d{6,10}\b",
        DataCategory.PHI,
        [Regulation.HIPAA],
        Severity.CRITICAL,
    ),
    _r(
        "ICD-10 Diagnosis Code",
        r"\b[A-TV-Z][0-9][A-Z0-9](?:\.[A-Z0-9]{1,4})?\b",
        DataCategory.PHI,
        [Regulation.HIPAA],
        Severity.HIGH,
    ),
    _r(
        "National Provider Identifier",
        r"\bNPI[-:\s]?\d{10}\b",
        DataCategory.PHI,
        [Regulation.HIPAA],
        Severity.HIGH,
    ),

    # --- Credentials ---
    _r(
        "Password in Assignment",
        r'(?:password|passwd|pwd|secret)\s*[=:]\s*["\'][^"\']{6,}["\']',
        DataCategory.CREDENTIALS,
        [Regulation.GDPR, Regulation.GENERAL],
        Severity.HIGH,
    ),
    _r(
        "AWS Access Key",
        r"(?<![A-Z0-9])AKIA[0-9A-Z]{16}(?![A-Z0-9])",
        DataCategory.CREDENTIALS,
        [Regulation.GENERAL],
        Severity.CRITICAL,
    ),
    _r(
        "Private Key (PEM)",
        r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |)?PRIVATE KEY-----",
        DataCategory.CREDENTIALS,
        [Regulation.GENERAL],
        Severity.CRITICAL,
    ),
]
