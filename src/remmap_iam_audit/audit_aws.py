"""AWS IAM policy and trust-policy audit rules (IAM001-IAM013)."""

from __future__ import annotations

import re
from typing import Any

from .rules import RULES, Finding

HIGH_IMPACT_SERVICES = {
    "iam", "s3", "ec2", "sts", "kms", "secretsmanager", "lambda", "organizations",
}

ESCALATION_ACTIONS = {
    "iam:createpolicyversion",
    "iam:setdefaultpolicyversion",
    "iam:attachuserpolicy",
    "iam:attachrolepolicy",
    "iam:attachgrouppolicy",
    "iam:putuserpolicy",
    "iam:putrolepolicy",
    "iam:putgrouppolicy",
}

COMPUTE_EXEC_ACTIONS = {
    "lambda:createfunction",
    "lambda:updatefunctioncode",
    "ec2:runinstances",
    "ecs:registertaskdefinition",
    "ecs:runtask",
    "glue:createdevendpoint",
}

SECRET_READ_ACTIONS = {
    "kms:decrypt",
    "secretsmanager:getsecretvalue",
    "ssm:getparameter",
    "ssm:getparameters",
    "ssm:getparametersbypath",
}

POLICY_MOD_ACTIONS = {
    "s3:putbucketpolicy",
    "s3:putbucketacl",
    "kms:putkeypolicy",
    "kms:creategrant",
}

CRED_ESCALATION_ACTIONS = {
    "iam:createaccesskey",
    "iam:createloginprofile",
    "iam:updateloginprofile",
    "iam:addusertogroup",
}

RESTRICTIVE_CONDITION_KEYS = {
    "aws:principalorgid",
    "aws:principalorgpaths",
    "aws:principalaccount",
    "aws:principalarn",
    "aws:sourceaccount",
    "aws:sourcearn",
    "aws:sourcevpc",
    "aws:sourcevpce",
    "aws:sourceip",
    "sts:externalid",
}

TRUST_DEPUTY_KEYS = {
    "sts:externalid",
    "aws:principalorgid",
    "aws:principalorgpaths",
    "aws:principalarn",
}

_WRITE_WILDCARD_RE = re.compile(r"^[a-z0-9*-]+:(?:delete|put|create|update|write|modify|attach|detach)[a-z0-9*]*\*$", re.I)


def _as_list(val: Any) -> list[Any]:
    if val is None:
        return []
    if isinstance(val, list):
        return val
    return [val]


def _str_list(val: Any) -> list[str]:
    return [str(x) for x in _as_list(val) if x is not None]


def _condition_keys(stmt: dict[str, Any]) -> set[str]:
    cond = stmt.get("Condition")
    keys: set[str] = set()
    if not isinstance(cond, dict):
        return keys
    for op_map in cond.values():
        if isinstance(op_map, dict):
            for k in op_map.keys():
                keys.add(str(k).lower())
    return keys


def _has_wildcard_resource(stmt: dict[str, Any]) -> bool:
    resources = _str_list(stmt.get("Resource"))
    return any(r == "*" or r.endswith(":*") for r in resources)


def _is_public_principal(stmt: dict[str, Any]) -> bool:
    principal = stmt.get("Principal")
    if principal == "*":
        return True
    if isinstance(principal, dict):
        for v in principal.values():
            if any(p == "*" for p in _str_list(v)):
                return True
    return False


def _external_aws_principals(stmt: dict[str, Any]) -> list[str]:
    principal = stmt.get("Principal")
    if not isinstance(principal, dict):
        return []
    aws_vals = _str_list(principal.get("AWS"))
    external: list[str] = []
    for p in aws_vals:
        if p == "*":
            continue
        if re.match(r"^(?:arn:aws[a-z-]*:iam::\d{12}:.+|\d{12})$", p):
            external.append(p)
    return external


def _add(findings: list[Finding], rule_id: str, path: str, message: str, resource: str = "") -> None:
    findings.append(Finding(
        rule_id=rule_id,
        provider="aws",
        severity=RULES[rule_id]["severity"],
        path=path,
        message=message,
        resource=resource,
    ))


def audit_aws_document(doc: dict[str, Any], path: str, resource: str = "", is_trust: bool = False) -> list[Finding]:
    findings: list[Finding] = []
    raw_stmts = doc.get("Statement")
    stmts = _as_list(raw_stmts)

    all_allow_actions: set[str] = set()
    has_passrole = False

    for idx, stmt in enumerate(stmts):
        if not isinstance(stmt, dict):
            continue
        effect = str(stmt.get("Effect", "")).strip().lower()
        if effect != "allow":
            continue

        sid = str(stmt.get("Sid") or f"Statement[{idx}]")
        loc = f"{resource}:{sid}" if resource else sid
        actions = _str_list(stmt.get("Action"))
        actions_lower = [a.lower() for a in actions]
        all_allow_actions.update(actions_lower)
        wildcard_res = _has_wildcard_resource(stmt)
        cond_keys = _condition_keys(stmt)

        # IAM007: NotAction with Allow
        if "NotAction" in stmt and stmt["NotAction"]:
            _add(findings, "IAM007", path, f"{loc}: Effect 'Allow' uses NotAction, implicitly granting all unlisted AWS actions.", loc)

        # IAM008: Public / anonymous principal without restrictive Condition
        if _is_public_principal(stmt):
            if not (cond_keys & RESTRICTIVE_CONDITION_KEYS):
                _add(findings, "IAM008", path, f"{loc}: Principal '*' is allowed without a restrictive Condition (e.g., aws:PrincipalOrgID, aws:SourceAccount, aws:SourceVpce).", loc)

        # IAM009: Cross-account trust policy missing confused-deputy protection
        if is_trust or any(a.startswith("sts:assumerole") for a in actions_lower):
            ext = _external_aws_principals(stmt)
            if ext and not (cond_keys & TRUST_DEPUTY_KEYS):
                _add(findings, "IAM009", path, f"{loc}: Cross-account AssumeRole trust for {', '.join(ext[:2])} lacks sts:ExternalId or aws:PrincipalOrgID condition.", loc)

        # IAM001: Full admin wildcard
        has_full_wildcard = "*" in actions_lower or "*:*" in actions_lower
        if has_full_wildcard and wildcard_res:
            _add(findings, "IAM001", path, f"{loc}: Grants full administrator wildcard (Action '*' on Resource '*').", loc)
            continue  # Don't double-count every narrower rule on the exact same * / * statement

        # IAM002: High-impact service wildcard on *
        if wildcard_res:
            svc_wildcards = []
            for a in actions_lower:
                if a.endswith(":*"):
                    svc = a.split(":", 1)[0]
                    if svc in HIGH_IMPACT_SERVICES:
                        svc_wildcards.append(a)
            if svc_wildcards:
                _add(findings, "IAM002", path, f"{loc}: Grants high-impact service wildcard ({', '.join(sorted(set(svc_wildcards)))}) on Resource '*'.", loc)

        # IAM003: iam:PassRole on *
        if any(a in ("iam:passrole", "iam:*") for a in actions_lower):
            has_passrole = True
            if wildcard_res and "iam:passrole" in actions_lower:
                _add(findings, "IAM003", path, f"{loc}: Grants iam:PassRole on Resource '*'; restrict to specific role ARNs.", loc)

        # IAM004: Policy modification escalation primitives
        esc = sorted(set(a for a in actions_lower if a in ESCALATION_ACTIONS))
        if esc:
            _add(findings, "IAM004", path, f"{loc}: Grants IAM policy modification primitive(s): {', '.join(esc)}.", loc)

        # IAM006: sts:AssumeRole on *
        if wildcard_res and "sts:assumerole" in actions_lower:
            _add(findings, "IAM006", path, f"{loc}: Grants sts:AssumeRole on Resource '*'; restrict to specific role ARNs.", loc)

        # IAM010: Unconstrained secret/KMS decryption on *
        if wildcard_res:
            sec_acts = sorted(set(a for a in actions_lower if a in SECRET_READ_ACTIONS or a == "ssm:getparameter*"))
            if sec_acts:
                _add(findings, "IAM010", path, f"{loc}: Grants unconstrained secret/key read ({', '.join(sec_acts)}) on Resource '*'.", loc)

        # IAM011: Broad S3/KMS policy modification on *
        if wildcard_res:
            pmod = sorted(set(a for a in actions_lower if a in POLICY_MOD_ACTIONS))
            if pmod:
                _add(findings, "IAM011", path, f"{loc}: Grants broad resource-policy modification ({', '.join(pmod)}) on Resource '*'.", loc)

        # IAM012: Credential creation / group escalation on *
        if wildcard_res:
            creds = sorted(set(a for a in actions_lower if a in CRED_ESCALATION_ACTIONS))
            if creds:
                _add(findings, "IAM012", path, f"{loc}: Grants credential/group escalation ({', '.join(creds)}) on Resource '*'.", loc)

        # IAM013: Wildcard write/delete pattern on *
        if wildcard_res:
            w_wild = sorted(set(a for a in actions_lower if _WRITE_WILDCARD_RE.match(a)))
            if w_wild:
                _add(findings, "IAM013", path, f"{loc}: Grants wildcard write/delete action pattern ({', '.join(w_wild)}) on Resource '*'.", loc)

    # IAM005: Policy-level compute + iam:PassRole combination
    if has_passrole:
        matched_compute = sorted(a for a in all_allow_actions if a in COMPUTE_EXEC_ACTIONS)
        if matched_compute:
            _add(
                findings,
                "IAM005",
                path,
                f"Policy combines iam:PassRole with compute execution ({', '.join(matched_compute)}), enabling role-assumption escalation.",
                resource,
            )

    return findings
