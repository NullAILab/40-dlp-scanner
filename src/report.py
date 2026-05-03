"""Report rendering — plain text and JSON output."""

from __future__ import annotations

import json

from src.models import ScanReport, Severity


_SEV_ICON = {
    Severity.CRITICAL: "!!",
    Severity.HIGH:     " !",
    Severity.MEDIUM:   "  ",
    Severity.LOW:      "  ",
}


def render_text(report: ScanReport) -> str:
    lines = []
    s = report.to_dict()["summary"]

    lines.append("=" * 68)
    lines.append("  DATA LOSS PREVENTION SCAN REPORT")
    lines.append("=" * 68)
    lines.append(
        f"  Files scanned   : {s['files_scanned']}\n"
        f"  Affected files  : {s['affected_files']}\n"
        f"  Total matches   : {s['total_matches']}"
    )
    sev = s["by_severity"]
    lines.append(
        f"  Severity        : "
        f"{sev.get('CRITICAL',0)} CRITICAL  "
        f"{sev.get('HIGH',0)} HIGH  "
        f"{sev.get('MEDIUM',0)} MEDIUM  "
        f"{sev.get('LOW',0)} LOW"
    )
    if s["by_regulation"]:
        regs = "  ".join(f"{k}:{v}" for k, v in s["by_regulation"].items())
        lines.append(f"  Regulations     : {regs}")
    lines.append("")

    for result in report.results:
        if not result.matches and not result.error:
            continue
        lines.append(f"  FILE: {result.file_path}")
        if result.error:
            lines.append(f"       Error: {result.error}")
            continue
        for m in result.matches:
            icon = _SEV_ICON.get(m.severity, "  ")
            regs = ",".join(r.value for r in m.regulations)
            lines.append(
                f"  {icon}[{m.severity.value:8}] [{m.category.value}] "
                f"{m.rule_name}  line {m.line_number}"
            )
            lines.append(f"       Value   : {m.redacted_value}")
            lines.append(f"       Context : {m.context}")
            lines.append(f"       Regs    : {regs}")
        lines.append("")

    return "\n".join(lines)


def render_json(report: ScanReport) -> str:
    return json.dumps(report.to_dict(), indent=2)
