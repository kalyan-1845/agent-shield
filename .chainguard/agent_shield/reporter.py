"""Formats agent-shield findings for humans, AI coding agents, JSON, and SARIF."""

from __future__ import annotations

import json
from typing import Any, Dict, List

from . import __version__
from .rules import Finding


def format_text(findings: List[Finding], mode: str, files_scanned: int) -> str:
    """Render clear, agent-actionable text output with exact file:line:col pointers."""
    if not findings:
        return (
            f"agent-shield v{__version__} [{mode}]\n"
            f"PASS: Scanned {files_scanned} file(s). Zero prompt-injection or hidden Unicode threats found."
        )

    critical_count = sum(1 for item in findings if item.severity == "CRITICAL")
    high_count = sum(1 for item in findings if item.severity == "HIGH")

    lines = [
        f"agent-shield v{__version__} [{mode}]",
        f"FAIL: Found {len(findings)} issue(s) across {files_scanned} scanned file(s) "
        f"({critical_count} CRITICAL, {high_count} HIGH).",
        "",
    ]

    for idx, finding in enumerate(findings, start=1):
        lines.append(
            f"[{idx}] {finding.severity} {finding.rule_id}  "
            f"{finding.file}:{finding.line}:{finding.column}"
        )
        lines.append(f"    Issue : {finding.message}")
        if finding.decoded_payload:
            lines.append(f"    Hidden: {finding.decoded_payload}")
        lines.append(f"    Line  : {finding.snippet}")
        lines.append(f"    Fix   : {finding.remediation}")
        lines.append("")

    lines.append("Fix the flagged lines above and push again. Re-run locally with:")
    lines.append("  python3 .chainguard/agent_shield/cli.py --all")
    return "\n".join(lines)


def format_json(findings: List[Finding], mode: str, files_scanned: int) -> str:
    """Render machine-readable JSON output for agents and CI integrations."""
    payload: Dict[str, Any] = {
        "tool": "agent-shield",
        "version": __version__,
        "mode": mode,
        "files_scanned": files_scanned,
        "passed": len(findings) == 0,
        "finding_count": len(findings),
        "findings": [
            {
                "rule_id": item.rule_id,
                "severity": item.severity,
                "file": item.file,
                "line": item.line,
                "column": item.column,
                "message": item.message,
                "decoded_payload": item.decoded_payload,
                "snippet": item.snippet,
                "remediation": item.remediation,
            }
            for item in findings
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False)


def format_sarif(findings: List[Finding]) -> str:
    """Render SARIF 2.1.0 output compatible with GitHub Code Scanning and editors."""
    results = [
        {
            "ruleId": item.rule_id,
            "level": "error" if item.severity == "CRITICAL" else "warning",
            "message": {"text": f"{item.message} Fix: {item.remediation}"},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": item.file},
                        "region": {
                            "startLine": item.line,
                            "startColumn": item.column,
                        },
                    }
                }
            ],
        }
        for item in findings
    ]
    sarif: Dict[str, Any] = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "agent-shield",
                        "version": __version__,
                        "informationUri": "https://github.com/kalyan-1845/agent-shield",
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif, indent=2, ensure_ascii=False)
