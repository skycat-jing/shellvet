"""Text and JSON rendering for shellvet."""

from __future__ import annotations

import json
from typing import Dict, List

from .rules import Finding

SEVERITY_TAG = {"high": "HIGH", "medium": "MED", "low": "LOW"}
SEVERITY_RANK = {"low": 1, "medium": 2, "high": 3}


def count_by_severity(findings: List[Finding]) -> dict:
    return {
        "high": sum(1 for f in findings if f.severity == "high"),
        "medium": sum(1 for f in findings if f.severity == "medium"),
        "low": sum(1 for f in findings if f.severity == "low"),
    }


def render_text(findings: List[Finding], files_scanned: int) -> str:
    if not findings:
        return f"shellvet: no findings in {files_scanned} file(s)"
    lines: List[str] = []
    by_path: Dict[str, List[Finding]] = {}
    for finding in findings:
        by_path.setdefault(finding.path, []).append(finding)

    def worst(items: List[Finding]) -> int:
        return -max(SEVERITY_RANK.get(f.severity, 0) for f in items)

    for path in sorted(by_path, key=lambda p: (worst(by_path[p]), p)):
        lines.append("")
        lines.append(path)
        for finding in by_path[path]:
            tag = SEVERITY_TAG.get(finding.severity, finding.severity.upper())
            lines.append(f"  {tag:<4} line {finding.line:<4} {finding.rule}")
            lines.append(f"       {finding.message}")
            if finding.snippet:
                lines.append(f"       | {finding.snippet}")
    counts = count_by_severity(findings)
    lines.append("")
    lines.append(
        f"summary: {counts['high']} high, {counts['medium']} medium, "
        f"{counts['low']} low in {files_scanned} file(s)"
    )
    return "\n".join(lines)


def render_json(findings: List[Finding], files_scanned: int) -> str:
    return json.dumps(
        {
            "files_scanned": files_scanned,
            "summary": count_by_severity(findings),
            "findings": [f.as_dict() for f in findings],
        },
        indent=2,
    )
