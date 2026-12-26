"""Core audit orchestrator for remmap-iam-audit."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from .audit_aws import audit_aws_document
from .audit_azure import audit_azure_document
from .audit_gcp import audit_gcp_document
from .loader import extract_documents
from .rules import Finding


@dataclass
class AuditReport:
    files_scanned: int = 0
    documents_audited: int = 0
    findings: list[Finding] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    def counts(self) -> dict[str, int]:
        c = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in self.findings:
            if f.severity in c:
                c[f.severity] += 1
        return c


def discover_files(paths: list[str]) -> list[Path]:
    found: list[Path] = []
    seen: set[Path] = set()
    for raw in paths:
        p = Path(raw)
        if p.is_file():
            rp = p.resolve()
            if rp not in seen:
                seen.add(rp)
                found.append(p)
        elif p.is_dir():
            for child in sorted(p.rglob("*.json")):
                if child.is_file():
                    rp = child.resolve()
                    if rp not in seen:
                        seen.add(rp)
                        found.append(child)
        else:
            found.append(p)  # preserve missing path so caller records error
    return found


def audit_text(
    text: str,
    path: str = "<stdin>",
    provider: str = "auto",
    ignore_rules: set[str] | None = None,
) -> tuple[int, list[Finding]]:
    docs = extract_documents(text, provider_override=provider)
    ignore = {r.upper() for r in (ignore_rules or set())}
    findings: list[Finding] = []
    for doc in docs:
        if doc.provider == "aws":
            res = audit_aws_document(doc.data, path, doc.resource, is_trust=(doc.kind == "aws_trust"))
        elif doc.provider == "gcp":
            res = audit_gcp_document(doc.data, path, doc.resource)
        elif doc.provider == "azure":
            res = audit_azure_document(doc.data, path, doc.resource)
        else:
            res = []
        for f in res:
            if f.rule_id.upper() not in ignore:
                findings.append(f)
    return len(docs), findings


def audit_paths(
    paths: list[str],
    provider: str = "auto",
    ignore_rules: set[str] | None = None,
) -> AuditReport:
    report = AuditReport()
    for p in discover_files(paths):
        if not p.exists():
            report.errors.append(f"Path not found: {p}")
            continue
        try:
            text = p.read_text(encoding="utf-8")
        except OSError as exc:
            report.errors.append(f"Could not read {p}: {exc}")
            continue
        try:
            n_docs, fnds = audit_text(text, str(p), provider=provider, ignore_rules=ignore_rules)
        except ValueError as exc:
            report.errors.append(f"Invalid JSON in {p}: {exc}")
            continue
        report.files_scanned += 1
        report.documents_audited += n_docs
        report.findings.extend(fnds)
    return report
