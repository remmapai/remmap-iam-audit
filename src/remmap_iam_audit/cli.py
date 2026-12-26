"""Command-line interface for remmap-iam-audit."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__
from .engine import audit_paths, audit_text, AuditReport
from .report import format_json, format_sarif, format_text
from .rules import RULES, meets_threshold


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="remmap-iam-audit",
        description="Offline multi-cloud IAM least-privilege & blast-radius auditor for AWS, GCP, and Azure.",
    )
    p.add_argument("paths", nargs="*", help="JSON files, directories, or '-' for stdin")
    p.add_argument(
        "--provider",
        choices=["auto", "aws", "gcp", "azure"],
        default="auto",
        help="Cloud provider filter (default: auto)",
    )
    p.add_argument(
        "--format",
        choices=["text", "json", "sarif"],
        default="text",
        help="Output format (default: text)",
    )
    p.add_argument(
        "--fail-on",
        choices=["critical", "high", "medium", "low", "none"],
        default="high",
        help="Exit with code 2 if any finding meets or exceeds this severity (default: high)",
    )
    p.add_argument(
        "--ignore",
        action="append",
        default=[],
        metavar="RULE_ID",
        help="Rule ID to ignore (repeatable, e.g. --ignore IAM017)",
    )
    p.add_argument("--output", "-o", default="", help="Optional file path to write output")
    p.add_argument("--list-rules", action="store_true", help="List all built-in rules and exit")
    p.add_argument("--version", action="version", version=f"remmap-iam-audit {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.list_rules:
        for rid, meta in RULES.items():
            print(f"{rid}  {meta['severity']:8s}  [{meta['provider']:5s}]  {meta['title']}")
        return 0

    if not args.paths:
        parser.print_help(sys.stderr)
        return 1

    ignore_set = {r.upper() for r in args.ignore}

    if args.paths == ["-"]:
        raw = sys.stdin.read()
        report = AuditReport(files_scanned=1)
        try:
            n_docs, fnds = audit_text(raw, "<stdin>", provider=args.provider, ignore_rules=ignore_set)
            report.documents_audited = n_docs
            report.findings = fnds
        except ValueError as exc:
            report.errors.append(f"Invalid JSON on stdin: {exc}")
    else:
        report = audit_paths(args.paths, provider=args.provider, ignore_rules=ignore_set)

    if args.format == "json":
        rendered = format_json(report)
    elif args.format == "sarif":
        rendered = format_sarif(report)
    else:
        rendered = format_text(report)

    if args.output:
        Path(args.output).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

    if report.errors:
        return 1
    if any(meets_threshold(f.severity, args.fail_on) for f in report.findings):
        return 2
    return 0
