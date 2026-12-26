"""Azure RBAC custom role definition audit rules (IAM018-IAM022)."""

from __future__ import annotations

from typing import Any

from .rules import RULES, Finding

DANGEROUS_AUTH_ACTIONS = {
    "microsoft.authorization/*",
    "microsoft.authorization/roleassignments/write",
    "microsoft.authorization/roleassignments/*",
    "microsoft.authorization/roledefinitions/write",
    "microsoft.authorization/roledefinitions/*",
    "microsoft.authorization/elevateaccess/action",
}

SENSITIVE_SECRET_ACTIONS = {
    "microsoft.keyvault/vaults/secrets/getsecret/action",
    "microsoft.keyvault/vaults/secrets/read",
    "microsoft.keyvault/vaults/secrets/*",
    "microsoft.storage/storageaccounts/listkeys/action",
}


def _str_list(val: Any) -> list[str]:
    if not isinstance(val, list):
        return []
    return [str(x) for x in val if x is not None]


def _add(findings: list[Finding], rule_id: str, path: str, message: str, resource: str = "") -> None:
    findings.append(Finding(
        rule_id=rule_id,
        provider="azure",
        severity=RULES[rule_id]["severity"],
        path=path,
        message=message,
        resource=resource,
    ))


def _collect_permissions(doc: dict[str, Any]) -> tuple[list[str], list[str], list[str], str]:
    props = doc.get("properties") if isinstance(doc.get("properties"), dict) else doc
    role_name = str(props.get("roleName") or props.get("Name") or props.get("name") or doc.get("name") or "CustomRole")
    scopes = _str_list(props.get("assignableScopes") or props.get("AssignableScopes") or props.get("assignable_scopes"))

    actions: list[str] = []
    data_actions: list[str] = []

    perms = props.get("permissions") or props.get("Permissions")
    if isinstance(perms, list):
        for p in perms:
            if not isinstance(p, dict):
                continue
            actions.extend(_str_list(p.get("actions") or p.get("Actions")))
            data_actions.extend(_str_list(p.get("dataActions") or p.get("DataActions") or p.get("data_actions")))
    else:
        actions.extend(_str_list(props.get("actions") or props.get("Actions")))
        data_actions.extend(_str_list(props.get("dataActions") or props.get("DataActions") or props.get("data_actions")))

    return actions, data_actions, scopes, role_name


def audit_azure_document(doc: dict[str, Any], path: str, resource: str = "") -> list[Finding]:
    findings: list[Finding] = []
    actions, data_actions, scopes, role_name = _collect_permissions(doc)
    loc = f"{resource}:{role_name}" if resource else role_name

    actions_lower = [a.lower() for a in actions]
    data_lower = [a.lower() for a in data_actions]

    # IAM018: Wildcard control-plane actions
    if "*" in actions_lower:
        _add(findings, "IAM018", path, f"{loc}: Custom role grants wildcard control-plane actions ('*').", loc)

    # IAM019: Wildcard data-plane actions
    if "*" in data_lower or any(a.endswith("/*") and ("blob" in a or "keyvault" in a) for a in data_lower):
        _add(findings, "IAM019", path, f"{loc}: Custom role grants wildcard data-plane actions ({', '.join(data_actions[:3])}).", loc)

    # IAM020: Dangerous Microsoft.Authorization write/elevate permissions
    auth_hits = sorted(set(a for a in actions_lower if a in DANGEROUS_AUTH_ACTIONS))
    if auth_hits:
        _add(findings, "IAM020", path, f"{loc}: Custom role grants dangerous authorization/RBAC write permission(s): {', '.join(auth_hits)}.", loc)

    # IAM021: Overly broad assignableScopes ('/' or management group)
    broad_scopes = [
        s for s in scopes
        if s.strip() == "/" or s.lower().startswith("/providers/microsoft.management/managementgroups/")
    ]
    if broad_scopes:
        _add(findings, "IAM021", path, f"{loc}: Custom role has overly broad assignableScopes ({', '.join(broad_scopes)}); restrict to specific subscriptions or resource groups.", loc)

    # IAM022: Broad secret / storage key read permissions
    sec_hits = sorted(set(a for a in (actions_lower + data_lower) if a in SENSITIVE_SECRET_ACTIONS))
    if sec_hits:
        _add(findings, "IAM022", path, f"{loc}: Custom role grants sensitive secret/key extraction permission(s): {', '.join(sec_hits)}.", loc)

    return findings
