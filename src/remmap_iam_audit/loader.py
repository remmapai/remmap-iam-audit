"""Document loader and provider/format auto-detection for remmap-iam-audit."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any


@dataclass
class ExtractedDoc:
    provider: str  # aws | gcp | azure
    kind: str      # aws_policy | aws_trust | gcp_policy | azure_role
    data: dict[str, Any]
    resource: str = ""


def _parse_json_maybe(val: Any) -> dict[str, Any] | None:
    if isinstance(val, dict):
        return val
    if isinstance(val, str):
        try:
            parsed = json.loads(val)
            if isinstance(parsed, dict):
                return parsed
        except (ValueError, TypeError):
            return None
    return None


def _is_aws_policy(d: dict[str, Any]) -> bool:
    stmts = d.get("Statement")
    if isinstance(stmts, (list, dict)):
        return True
    return False


def _is_aws_trust_policy(d: dict[str, Any]) -> bool:
    stmts = d.get("Statement")
    if isinstance(stmts, dict):
        stmts = [stmts]
    if not isinstance(stmts, list):
        return False
    for s in stmts:
        if not isinstance(s, dict):
            continue
        if "Principal" in s or "NotPrincipal" in s:
            acts = s.get("Action", [])
            if isinstance(acts, str):
                acts = [acts]
            if any(isinstance(a, str) and a.lower().startswith("sts:assumerole") for a in acts):
                return True
    return False


def _is_gcp_policy(d: dict[str, Any]) -> bool:
    bindings = d.get("bindings")
    if isinstance(bindings, list) and any(
        isinstance(b, dict) and "role" in b and "members" in b for b in bindings
    ):
        return True
    return False


def _is_azure_role(d: dict[str, Any]) -> bool:
    # Supports both flat ARM custom role JSON and nested properties.permissions format
    props = d.get("properties") if isinstance(d.get("properties"), dict) else d
    if isinstance(props.get("permissions"), list) or isinstance(props.get("Permissions"), list):
        return True
    if any(k in props for k in ("Actions", "actions", "DataActions", "dataActions", "AssignableScopes", "assignableScopes")):
        return True
    return False


def _extract_cloudformation(d: dict[str, Any]) -> list[ExtractedDoc]:
    docs: list[ExtractedDoc] = []
    resources = d.get("Resources")
    if not isinstance(resources, dict):
        return docs
    for logical_id, res in resources.items():
        if not isinstance(res, dict):
            continue
        rtype = str(res.get("Type", ""))
        props = res.get("Properties")
        if not isinstance(props, dict):
            continue
        if "AssumeRolePolicyDocument" in props:
            pol = _parse_json_maybe(props["AssumeRolePolicyDocument"])
            if pol and _is_aws_policy(pol):
                docs.append(ExtractedDoc("aws", "aws_trust", pol, f"{logical_id}.AssumeRolePolicyDocument"))
        if "PolicyDocument" in props:
            pol = _parse_json_maybe(props["PolicyDocument"])
            if pol and _is_aws_policy(pol):
                kind = "aws_trust" if _is_aws_trust_policy(pol) else "aws_policy"
                docs.append(ExtractedDoc("aws", kind, pol, f"{logical_id}.PolicyDocument"))
        if isinstance(props.get("Policies"), list):
            for idx, p in enumerate(props["Policies"]):
                if isinstance(p, dict) and "PolicyDocument" in p:
                    pol = _parse_json_maybe(p["PolicyDocument"])
                    if pol and _is_aws_policy(pol):
                        pname = p.get("PolicyName", f"Policy[{idx}]")
                        docs.append(ExtractedDoc("aws", "aws_policy", pol, f"{logical_id}.{pname}"))
        if rtype in ("AWS::S3::BucketPolicy", "AWS::KMS::Key"):
            for key in ("PolicyDocument", "KeyPolicy"):
                if key in props and key != "PolicyDocument":
                    pol = _parse_json_maybe(props[key])
                    if pol and _is_aws_policy(pol):
                        docs.append(ExtractedDoc("aws", "aws_policy", pol, f"{logical_id}.{key}"))
    return docs


def _walk_terraform_module(mod: dict[str, Any], docs: list[ExtractedDoc]) -> None:
    for res in mod.get("resources", []) if isinstance(mod.get("resources"), list) else []:
        if not isinstance(res, dict):
            continue
        addr = str(res.get("address", res.get("type", "resource")))
        rtype = str(res.get("type", ""))
        vals = res.get("values")
        if not isinstance(vals, dict):
            continue
        if rtype.startswith("aws_"):
            for key in ("policy", "assume_role_policy", "json"):
                if key in vals:
                    pol = _parse_json_maybe(vals[key])
                    if pol and _is_aws_policy(pol):
                        kind = "aws_trust" if (key == "assume_role_policy" or _is_aws_trust_policy(pol)) else "aws_policy"
                        docs.append(ExtractedDoc("aws", kind, pol, f"{addr}.{key}"))
        elif rtype.startswith("google_") and "policy_data" in vals:
            pol = _parse_json_maybe(vals["policy_data"])
            if pol and _is_gcp_policy(pol):
                docs.append(ExtractedDoc("gcp", "gcp_policy", pol, addr))
        elif rtype == "azurerm_role_definition":
            docs.append(ExtractedDoc("azure", "azure_role", vals, addr))
    for child in mod.get("child_modules", []) if isinstance(mod.get("child_modules"), list) else []:
        if isinstance(child, dict):
            _walk_terraform_module(child, docs)


def _extract_terraform(d: dict[str, Any]) -> list[ExtractedDoc]:
    docs: list[ExtractedDoc] = []
    # terraform show -json (state or plan)
    for root_key in ("planned_values", "values"):
        section = d.get(root_key)
        if isinstance(section, dict) and isinstance(section.get("root_module"), dict):
            _walk_terraform_module(section["root_module"], docs)
    # resource_changes in terraform plan JSON
    if not docs and isinstance(d.get("resource_changes"), list):
        for rc in d["resource_changes"]:
            if not isinstance(rc, dict):
                continue
            addr = str(rc.get("address", rc.get("type", "resource")))
            rtype = str(rc.get("type", ""))
            change = rc.get("change")
            after = change.get("after") if isinstance(change, dict) else None
            if not isinstance(after, dict):
                continue
            if rtype.startswith("aws_"):
                for key in ("policy", "assume_role_policy", "json"):
                    if key in after:
                        pol = _parse_json_maybe(after[key])
                        if pol and _is_aws_policy(pol):
                            kind = "aws_trust" if (key == "assume_role_policy" or _is_aws_trust_policy(pol)) else "aws_policy"
                            docs.append(ExtractedDoc("aws", kind, pol, f"{addr}.{key}"))
            elif rtype.startswith("google_") and "policy_data" in after:
                pol = _parse_json_maybe(after["policy_data"])
                if pol and _is_gcp_policy(pol):
                    docs.append(ExtractedDoc("gcp", "gcp_policy", pol, addr))
            elif rtype == "azurerm_role_definition":
                docs.append(ExtractedDoc("azure", "azure_role", after, addr))
    return docs


def extract_documents(raw_text: str, provider_override: str = "auto") -> list[ExtractedDoc]:
    """Parse JSON text and extract one or more cloud IAM documents."""
    data = json.loads(raw_text)
    docs: list[ExtractedDoc] = []

    if isinstance(data, list):
        for idx, item in enumerate(data):
            if isinstance(item, dict):
                for sub in _extract_from_dict(item):
                    sub.resource = sub.resource or f"[{idx}]"
                    docs.append(sub)
    elif isinstance(data, dict):
        docs.extend(_extract_from_dict(data))

    if provider_override != "auto":
        docs = [d for d in docs if d.provider == provider_override]
    return docs


def _extract_from_dict(d: dict[str, Any]) -> list[ExtractedDoc]:
    # 1. Terraform show/plan JSON
    if "terraform_version" in d or "planned_values" in d or "resource_changes" in d:
        tf_docs = _extract_terraform(d)
        if tf_docs:
            return tf_docs
    # 2. CloudFormation JSON
    if "AWSTemplateFormatVersion" in d or (isinstance(d.get("Resources"), dict) and any(
        isinstance(v, dict) and str(v.get("Type", "")).startswith("AWS::")
        for v in d["Resources"].values()
    )):
        cfn_docs = _extract_cloudformation(d)
        if cfn_docs:
            return cfn_docs
    # 3. Direct AWS IAM policy or trust policy
    if _is_aws_policy(d):
        kind = "aws_trust" if _is_aws_trust_policy(d) else "aws_policy"
        return [ExtractedDoc("aws", kind, d)]
    # 4. Direct GCP IAM policy bindings
    if _is_gcp_policy(d):
        return [ExtractedDoc("gcp", "gcp_policy", d)]
    # 5. Direct Azure RBAC custom role
    if _is_azure_role(d):
        return [ExtractedDoc("azure", "azure_role", d)]
    return []
