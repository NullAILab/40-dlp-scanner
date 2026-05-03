"""
Core file scanner — runs all DLP rules against text content and returns matches.
"""

from __future__ import annotations

import os
import re
from typing import List, Optional

from src.models import Match, FileScanResult, ScanReport
from src.rules import RULES, Rule


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _redact(value: str) -> str:
    """Mask the middle section of a match value."""
    n = len(value)
    if n <= 4:
        return "*" * n
    keep = max(2, n // 5)
    return value[:keep] + "****" + value[n - keep:]


def _context_snippet(text: str, start: int, end: int, window: int = 30) -> str:
    """Return a short redacted context window around a match position."""
    lo = max(0, start - window)
    hi = min(len(text), end + window)
    snippet = text[lo:start] + "[MATCH]" + text[end:hi]
    # Remove potential multi-line content for readability
    return re.sub(r"\s+", " ", snippet).strip()


def _line_and_col(text: str, offset: int) -> tuple[int, int]:
    """Return (1-based line number, 1-based column) for a byte offset in text."""
    before = text[:offset]
    line = before.count("\n") + 1
    col = offset - before.rfind("\n")
    return line, col


# ---------------------------------------------------------------------------
# Public scanner functions
# ---------------------------------------------------------------------------

def scan_text(
    text: str,
    file_path: str = "",
    rules: Optional[List[Rule]] = None,
) -> List[Match]:
    """
    Scan a string of text and return all DLP matches.

    Args:
        text: Content to scan.
        file_path: Source file path (stored in Match.file_path).
        rules: List of Rule objects to apply; defaults to RULES.
    """
    if rules is None:
        rules = RULES

    matches: List[Match] = []
    for rule in rules:
        for m in rule.pattern.finditer(text):
            value = m.group(0)
            # Apply validator if present
            if rule.validator and not rule.validator(value):
                continue
            line, col = _line_and_col(text, m.start())
            context = _context_snippet(text, m.start(), m.end())
            matches.append(Match(
                rule_name=rule.name,
                category=rule.category,
                regulations=rule.regulations,
                severity=rule.severity,
                line_number=line,
                column=col,
                redacted_value=_redact(value),
                context=context,
                file_path=file_path,
            ))

    return matches


# Skip these extensions — binary or irrelevant
_BINARY_EXTENSIONS = {
    ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".webp", ".ico",
    ".mp4", ".mp3", ".avi", ".mkv", ".mov", ".ogg", ".wav",
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx",
    ".zip", ".tar", ".gz", ".bz2", ".7z", ".rar",
    ".exe", ".dll", ".so", ".dylib", ".bin", ".o", ".a",
    ".ttf", ".otf", ".woff", ".woff2",
    ".pyc", ".pyo", ".class",
    ".db", ".sqlite", ".sqlite3",
    ".lock",
}

_SKIP_DIRS = {
    ".git", ".svn", "__pycache__", "node_modules", ".venv",
    "venv", "vendor", "dist", "build", ".tox",
}


def _is_text_file(path: str) -> bool:
    """Heuristic: return True if the file is likely text-based."""
    _, ext = os.path.splitext(path.lower())
    if ext in _BINARY_EXTENSIONS:
        return False
    return True


def scan_file(
    file_path: str,
    rules: Optional[List[Rule]] = None,
    max_size: int = 10 * 1024 * 1024,  # 10 MB
) -> FileScanResult:
    """Read a file from disk and scan it for PII/sensitive data."""
    if not _is_text_file(file_path):
        return FileScanResult(file_path=file_path)
    try:
        size = os.path.getsize(file_path)
        if size > max_size:
            return FileScanResult(
                file_path=file_path,
                error=f"File too large ({size:,} bytes > {max_size:,} limit)",
            )
        with open(file_path, "r", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError as exc:
        return FileScanResult(file_path=file_path, error=str(exc))

    matches = scan_text(text, file_path=file_path, rules=rules)
    return FileScanResult(file_path=file_path, matches=matches)


def scan_directory(
    directory: str,
    rules: Optional[List[Rule]] = None,
    recursive: bool = True,
) -> ScanReport:
    """Walk a directory tree and scan every text file."""
    report = ScanReport()
    for root, dirs, files in os.walk(directory):
        # Prune skip dirs in-place
        dirs[:] = [d for d in dirs if d not in _SKIP_DIRS]
        for filename in files:
            path = os.path.join(root, filename)
            result = scan_file(path, rules=rules)
            report.results.append(result)
        if not recursive:
            break
    return report


def scan_text_as_file(
    text: str,
    file_path: str = "<stdin>",
    rules: Optional[List[Rule]] = None,
) -> FileScanResult:
    """Convenience wrapper: scan an in-memory string as if it were a file."""
    matches = scan_text(text, file_path=file_path, rules=rules)
    return FileScanResult(file_path=file_path, matches=matches)
