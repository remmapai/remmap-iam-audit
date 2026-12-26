"""Text, JSON, and SARIF 2.1.0 report formatters for remmap-iam-audit."""

from __future__ import annotations

import json
from typing import Any

from . import __version__
from .engine import AuditReport
from .rules import RULES, SARIF_LEVEL


def format_text(report: AuditReport) -> str:
    counts = report.counts()
    lines = [
        f"remmap-iam-audit {__version__}: files={report.files_scanned}, docs={report.documents_audited}, "
        f"findings={len(report.findings)} (critical={counts['critical']}, high={counts['high']}, "
        f"medium={counts['medium']}, low={counts['low']})"
    ]
    for err in report.errors:
        lines.append(f"ERROR: {err}")
    for f in report.findings:
        lines.append(f"  [{f.severity.upper():8s}] {f.rule_id} ({f.provider}) {f.path}: {f.message}")
    return "\n".join(lines) + "\n"


def format_json(report: AuditReport) -> str:
    payload: dict[str, Any] = {
        "tool": "remmap-iam-audit",
        "version": __version__,
        "summary": {
            "files_scanned": report.files_scanned,
            "documents_audited": report.documents_audited,
            "total_findings": len(report.findings),
            **report.counts(),
        },
        "errors": report.errors,
        "findings": [f.to_dict() for f in report.findings],
    }
    return json.dumps(payload, indent=2) + "\n"


def format_sarif(report: AuditReport) -> str:
    rules_arr = [
        {
            "id": rid,
            "name": meta["title"],
            "shortDescription": {"text": meta["title"]},
            "fullDescription": {"text": meta["help"]},
            "defaultConfiguration": {"level": SARIF_LEVEL.get(meta["severity"], "warning")},
            "properties": {
                "provider": meta["provider"],
                "severity": meta["severity"],
                "tags": ["security", "iam", meta["provider"]],
            },
        }
        for rid, meta in RULES.items()
    ]
    results_arr = [
        {
            "ruleId": f.rule_id,
            "level": SARIF_LEVEL.get(f.severity, "warning"),
            "message": {"text": f.message},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": f.path},
                    }
                }
            ],
            "properties": {"provider": f.provider, "severity": f.severity, "resource": f.resource},
        }
        for f in report.findings
    ]
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "remmap-iam-audit",
                        "version": __version__,
                        "informationUri": "https://github.com/remmapai/remmap-iam-audit",
                        "rules": rules_arr,
                    }
                },
                "results": results_arr,
            }
        ],
    }
    return json.dumps(sarif, indent=2) + "\n"
