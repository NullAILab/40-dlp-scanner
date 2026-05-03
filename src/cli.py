"""CLI entry point for the DLP Scanner."""

from __future__ import annotations

import argparse
import sys

from src.scanner import scan_file, scan_directory, scan_text_as_file
from src.report import render_text, render_json
from src.models import ScanReport


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(
        prog="dlp-scan",
        description="Data Loss Prevention scanner — detects PII, PHI, financial data, and credentials",
    )
    parser.add_argument(
        "target", nargs="?",
        help="File or directory to scan (omit to read from stdin)",
    )
    parser.add_argument(
        "--json", "-j", action="store_true",
        help="Output results as JSON",
    )
    parser.add_argument(
        "--min-severity",
        choices=["CRITICAL", "HIGH", "MEDIUM", "LOW"],
        default="LOW",
        help="Minimum severity to report (default: LOW)",
    )
    parser.add_argument(
        "--no-recursive", action="store_true",
        help="Do not recurse into subdirectories",
    )
    parser.add_argument(
        "--regulation",
        choices=["GDPR", "HIPAA", "PCI-DSS", "CCPA", "GENERAL"],
        help="Filter findings to a specific regulation",
    )
    args = parser.parse_args(argv)

    import os
    if not args.target:
        text = sys.stdin.read()
        result = scan_text_as_file(text, "<stdin>")
        report = ScanReport(results=[result])
    elif os.path.isfile(args.target):
        result = scan_file(args.target)
        report = ScanReport(results=[result])
    elif os.path.isdir(args.target):
        report = scan_directory(args.target, recursive=not args.no_recursive)
    else:
        print(f"Error: {args.target!r} not found", file=sys.stderr)
        return 1

    # Apply severity filter
    from src.models import Severity
    sev_order = [Severity.LOW, Severity.MEDIUM, Severity.HIGH, Severity.CRITICAL]
    min_sev = Severity(args.min_severity)
    min_idx = sev_order.index(min_sev)
    for result in report.results:
        result.matches = [
            m for m in result.matches
            if sev_order.index(m.severity) >= min_idx
        ]

    # Apply regulation filter
    if args.regulation:
        from src.models import Regulation
        try:
            reg_filter = Regulation(args.regulation)
        except ValueError:
            pass
        else:
            for result in report.results:
                result.matches = [
                    m for m in result.matches
                    if reg_filter in m.regulations
                ]

    if args.json:
        print(render_json(report))
    else:
        print(render_text(report))

    return 1 if report.total_matches > 0 else 0


if __name__ == "__main__":
    sys.exit(main())
