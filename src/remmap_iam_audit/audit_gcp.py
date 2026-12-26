"""GCP IAM policy binding audit rules (IAM014-IAM017)."""

from __future__ import annotations

from typing import Any

from .rules import RULES, Finding

PUBLIC_MEMBERS = {"allUsers", "allAuthenticatedUsers"}
PRIMITIVE_ROLES = {"roles/owner", "roles/editor"}
ESCALATION_ROLES = {
    "roles/iam.serviceAccountTokenCreator",
    "roles/iam.serviceAccountKeyAdmin",
    "roles/iam.securityAdmin",
    "roles/iam.workloadIdentityUser",
    "roles/resourcemanager.organizationAdmin",
    "roles/resourcemanager.projectIamAdmin",
    "roles/resourcemanager.folderIamAdmin",
}


def _add(findings: list[Finding], rule_id: str, path: str, message: str, resource: str = "") -> None:
    findings.append(Finding(
        rule_id=rule_id,
        provider="gcp",
        severity=RULES[rule_id]["severity"],
        path=path,
        message=message,
        resource=resource,
    ))


def _has_condition(binding: dict[str, Any]) -> bool:
    cond = binding.get("condition")
    return isinstance(cond, dict) and bool(str(cond.get("expression", "")).strip())


def audit_gcp_document(doc: dict[str, Any], path: str, resource: str = "") -> list[Finding]:
    findings: list[Finding] = []
    bindings = doc.get("bindings")
    if not isinstance(bindings, list):
        return findings

    for idx, binding in enumerate(bindings):
        if not isinstance(binding, dict):
            continue
        role = str(binding.get("role", "")).strip()
        members = [str(m) for m in (binding.get("members") or []) if m is not None]
        if not role or not members:
            continue
        loc = f"{resource}:bindings[{idx}]" if resource else f"bindings[{idx}]"
        has_cond = _has_condition(binding)

        # IAM014: Public members
        pub = [m for m in members if m in PUBLIC_MEMBERS]
        if pub:
            _add(findings, "IAM014", path, f"{loc}: Role '{role}' is granted to public member(s): {', '.join(pub)}.", loc)

        # IAM015: Primitive Owner/Editor roles
        if role in PRIMITIVE_ROLES:
            _add(findings, "IAM015", path, f"{loc}: Primitive role '{role}' granted to {len(members)} member(s); replace with least-privilege predefined or custom roles.", loc)

        # IAM016: Impersonation / privilege escalation roles without IAM condition
        if role in ESCALATION_ROLES and not has_cond:
            _add(findings, "IAM016", path, f"{loc}: High-risk escalation/impersonation role '{role}' granted without an IAM condition.", loc)
        # IAM017: Other *Admin / *.admin roles without IAM condition
        elif (role.endswith("Admin") or role.endswith(".admin")) and role not in ESCALATION_ROLES and not has_cond:
            _add(findings, "IAM017", path, f"{loc}: Administrative role '{role}' granted without an IAM condition.", loc)

    return findings
