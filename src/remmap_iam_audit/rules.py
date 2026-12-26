"""Rule catalog and finding model for remmap-iam-audit."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

SEVERITIES = ["critical", "high", "medium", "low"]
SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "none": 0}
SARIF_LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}

RULES: dict[str, dict[str, str]] = {
    # AWS IAM
    "IAM001": {
        "provider": "aws",
        "severity": "critical",
        "title": "AWS full administrator wildcard policy",
        "help": "Granting Action '*' on Resource '*' gives unrestricted administrative control over the AWS account. Scope both actions and resource ARNs to the minimum required.",
    },
    "IAM002": {
        "provider": "aws",
        "severity": "high",
        "title": "AWS high-impact service wildcard on all resources",
        "help": "Granting service-wide wildcards (such as iam:*, s3:*, ec2:*, sts:*, kms:*, secretsmanager:*, lambda:*, organizations:*) on Resource '*' creates excessive blast radius.",
    },
    "IAM003": {
        "provider": "aws",
        "severity": "critical",
        "title": "AWS unrestricted iam:PassRole on all resources",
        "help": "Allowing iam:PassRole on Resource '*' permits passing privileged execution roles to compute services. Restrict Resource to specific role ARNs and add an iam:PassedToService condition.",
    },
    "IAM004": {
        "provider": "aws",
        "severity": "critical",
        "title": "AWS IAM policy modification privilege escalation primitive",
        "help": "Permissions such as iam:CreatePolicyVersion, iam:AttachRolePolicy, iam:PutRolePolicy, and iam:AttachUserPolicy allow a principal to escalate to full administrator.",
    },
    "IAM005": {
        "provider": "aws",
        "severity": "high",
        "title": "AWS compute + iam:PassRole privilege escalation combination",
        "help": "Combining iam:PassRole with compute creation (lambda:CreateFunction, ec2:RunInstances, ecs:RunTask, glue:CreateDevEndpoint) lets a caller execute code under another role.",
    },
    "IAM006": {
        "provider": "aws",
        "severity": "high",
        "title": "AWS unrestricted sts:AssumeRole on all resources",
        "help": "Allowing sts:AssumeRole on Resource '*' lets the principal assume any role in the account or any trusting external account. Specify exact role ARNs.",
    },
    "IAM007": {
        "provider": "aws",
        "severity": "high",
        "title": "AWS NotAction combined with Effect Allow",
        "help": "Effect: Allow with NotAction implicitly grants every current and future AWS action not listed. Replace with an explicit Action allow-list or use Effect: Deny.",
    },
    "IAM008": {
        "provider": "aws",
        "severity": "critical",
        "title": "AWS public or anonymous Principal without restrictive Condition",
        "help": "Principal '*' or {'AWS': '*'} exposes the resource or role to any AWS account or the public internet unless constrained by a Condition such as aws:PrincipalOrgID, aws:SourceAccount, or aws:SourceVpce.",
    },
    "IAM009": {
        "provider": "aws",
        "severity": "high",
        "title": "AWS cross-account trust policy missing confused-deputy protection",
        "help": "Cross-account sts:AssumeRole trust policies should require sts:ExternalId, aws:PrincipalOrgID, or aws:PrincipalArn in Condition to prevent confused-deputy attacks.",
    },
    "IAM010": {
        "provider": "aws",
        "severity": "high",
        "title": "AWS unconstrained secret or KMS decryption on all resources",
        "help": "Granting kms:Decrypt, secretsmanager:GetSecretValue, or ssm:GetParameter* on Resource '*' allows reading every secret or encrypted object in the account.",
    },
    "IAM011": {
        "provider": "aws",
        "severity": "high",
        "title": "AWS broad S3 or KMS policy modification on all resources",
        "help": "Allowing s3:PutBucketPolicy, s3:PutBucketAcl, kms:PutKeyPolicy, or kms:CreateGrant on Resource '*' enables an attacker to make any bucket or key publicly accessible.",
    },
    "IAM012": {
        "provider": "aws",
        "severity": "medium",
        "title": "AWS credential creation or group membership escalation on all resources",
        "help": "Allowing iam:CreateAccessKey, iam:CreateLoginProfile, iam:UpdateLoginProfile, or iam:AddUserToGroup on Resource '*' permits creating long-lived credentials for other users.",
    },
    "IAM013": {
        "provider": "aws",
        "severity": "medium",
        "title": "AWS wildcard write or delete action on all resources",
        "help": "Wildcard write/delete action patterns (such as *:Delete*, *:Put*, *:Create*, *:Update*) on Resource '*' grant overly broad mutating privileges across services.",
    },
    # GCP IAM
    "IAM014": {
        "provider": "gcp",
        "severity": "critical",
        "title": "GCP IAM binding grants access to public member",
        "help": "Granting roles to allUsers or allAuthenticatedUsers exposes GCP resources to the public internet or any Google account.",
    },
    "IAM015": {
        "provider": "gcp",
        "severity": "high",
        "title": "GCP primitive role (Owner or Editor) granted",
        "help": "Primitive roles (roles/owner, roles/editor) grant thousands of broad permissions across all GCP services. Replace with least-privilege predefined or custom roles.",
    },
    "IAM016": {
        "provider": "gcp",
        "severity": "high",
        "title": "GCP privilege-escalation or impersonation role granted without condition",
        "help": "Roles such as roles/iam.serviceAccountTokenCreator, roles/iam.serviceAccountKeyAdmin, roles/iam.securityAdmin, and roles/resourcemanager.projectIamAdmin enable impersonation or policy takeover and should be narrowly scoped with IAM conditions.",
    },
    "IAM017": {
        "provider": "gcp",
        "severity": "medium",
        "title": "GCP administrative role granted without IAM condition",
        "help": "Administrative roles (*Admin / *.admin) should be bounded by an IAM CEL condition (time-limited or resource-scoped) to minimize standing privilege.",
    },
    # Azure RBAC
    "IAM018": {
        "provider": "azure",
        "severity": "critical",
        "title": "Azure RBAC custom role grants wildcard control-plane actions",
        "help": "Granting actions: ['*'] gives full control-plane privileges across every resource provider in the assignable scope.",
    },
    "IAM019": {
        "provider": "azure",
        "severity": "high",
        "title": "Azure RBAC custom role grants wildcard data-plane actions",
        "help": "Granting dataActions: ['*'] exposes all data-plane operations (storage blobs, Key Vault secrets, databases) in the assignable scope.",
    },
    "IAM020": {
        "provider": "azure",
        "severity": "critical",
        "title": "Azure RBAC custom role grants role-assignment or authorization write",
        "help": "Permissions such as Microsoft.Authorization/roleAssignments/write, Microsoft.Authorization/roleDefinitions/write, Microsoft.Authorization/elevateAccess/Action, or Microsoft.Authorization/* allow escalating to Owner.",
    },
    "IAM021": {
        "provider": "azure",
        "severity": "high",
        "title": "Azure RBAC custom role assignable at root or management group scope",
        "help": "Setting assignableScopes to '/' or a management group widens blast radius across subscriptions. Restrict assignableScopes to specific subscriptions or resource groups.",
    },
    "IAM022": {
        "provider": "azure",
        "severity": "medium",
        "title": "Azure RBAC custom role grants broad Key Vault secret or Storage key read",
        "help": "Permissions like Microsoft.KeyVault/vaults/secrets/getSecret/action or Microsoft.Storage/storageAccounts/listkeys/action allow extracting credentials and should be tightly scoped.",
    },
}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    provider: str
    severity: str
    path: str
    message: str
    resource: str = ""

    def to_dict(self) -> dict[str, Any]:
        meta = RULES.get(self.rule_id, {})
        d: dict[str, Any] = {
            "rule_id": self.rule_id,
            "provider": self.provider,
            "severity": self.severity,
            "title": meta.get("title", self.rule_id),
            "path": self.path,
            "message": self.message,
        }
        if self.resource:
            d["resource"] = self.resource
        return d


def meets_threshold(severity: str, fail_on: str) -> bool:
    if fail_on == "none":
        return False
    return SEVERITY_RANK.get(severity, 0) >= SEVERITY_RANK.get(fail_on, 99)
