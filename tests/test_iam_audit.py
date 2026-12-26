"""Comprehensive unit tests for remmap-iam-audit."""

from __future__ import annotations

import io
import json
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path

from remmap_iam_audit import __version__
from remmap_iam_audit.cli import main
from remmap_iam_audit.engine import audit_paths, audit_text
from remmap_iam_audit.rules import RULES

EXAMPLES_DIR = Path(__file__).resolve().parent.parent / "examples"


class TestRuleCatalog(unittest.TestCase):
    def test_rule_count_and_ids(self):
        self.assertEqual(len(RULES), 22)
        self.assertEqual(list(RULES.keys()), [f"IAM{i:03d}" for i in range(1, 23)])


class TestAwsRules(unittest.TestCase):
    def _rules(self, doc: dict) -> set[str]:
        _, findings = audit_text(json.dumps(doc), "policy.json")
        return {f.rule_id for f in findings}

    def test_iam001_full_admin_wildcard(self):
        doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}
        self.assertEqual(self._rules(doc), {"IAM001"})

    def test_iam002_service_wildcard(self):
        doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": ["s3:*", "ec2:*"], "Resource": "*"}]}
        self.assertIn("IAM002", self._rules(doc))

    def test_iam003_and_iam005_passrole_and_compute(self):
        doc = {
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": ["iam:PassRole", "lambda:CreateFunction"], "Resource": "*"}
            ],
        }
        rules = self._rules(doc)
        self.assertIn("IAM003", rules)
        self.assertIn("IAM005", rules)

    def test_iam004_policy_escalation(self):
        doc = {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "iam:CreatePolicyVersion", "Resource": "arn:aws:iam::111122223333:policy/app"}],
        }
        self.assertIn("IAM004", self._rules(doc))

    def test_iam006_assume_role_wildcard(self):
        doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"}]}
        self.assertIn("IAM006", self._rules(doc))

    def test_iam007_not_action_allow(self):
        doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}]}
        self.assertIn("IAM007", self._rules(doc))

    def test_iam008_public_principal_with_and_without_condition(self):
        bad = {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}]}
        self.assertIn("IAM008", self._rules(bad))
        good = {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::b/*",
                "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-1234567890"}},
            }],
        }
        self.assertNotIn("IAM008", self._rules(good))

    def test_iam009_cross_account_trust(self):
        bad = {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::111122223333:root"}, "Action": "sts:AssumeRole"}],
        }
        self.assertIn("IAM009", self._rules(bad))
        good = {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::111122223333:root"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"sts:ExternalId": "ext-123"}},
            }],
        }
        self.assertNotIn("IAM009", self._rules(good))

    def test_iam010_iam011_iam012_iam013(self):
        doc = {
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["kms:Decrypt", "s3:PutBucketPolicy", "iam:CreateAccessKey", "dynamodb:Delete*"],
                "Resource": "*",
            }],
        }
        rules = self._rules(doc)
        for expected in ("IAM010", "IAM011", "IAM012", "IAM013"):
            self.assertIn(expected, rules)

    def test_deny_statement_not_flagged(self):
        doc = {"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}
        self.assertEqual(self._rules(doc), set())

    def test_cloudformation_and_terraform_extraction(self):
        cfn = {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "AppRole": {
                    "Type": "AWS::IAM::Role",
                    "Properties": {
                        "AssumeRolePolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [{"Effect": "Allow", "Principal": {"AWS": "111122223333"}, "Action": "sts:AssumeRole"}],
                        },
                        "Policies": [{
                            "PolicyName": "InlineAdmin",
                            "PolicyDocument": {"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]},
                        }],
                    },
                }
            },
        }
        n_docs, findings = audit_text(json.dumps(cfn), "template.json")
        self.assertEqual(n_docs, 2)
        self.assertEqual({f.rule_id for f in findings}, {"IAM001", "IAM009"})

        tf = {
            "terraform_version": "1.9.0",
            "planned_values": {
                "root_module": {
                    "resources": [{
                        "address": "aws_iam_policy.bad",
                        "type": "aws_iam_policy",
                        "values": {
                            "policy": json.dumps({"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole", "Resource": "*"}]})
                        },
                    }]
                }
            },
        }
        n_docs_tf, findings_tf = audit_text(json.dumps(tf), "plan.json")
        self.assertEqual(n_docs_tf, 1)
        self.assertIn("IAM006", {f.rule_id for f in findings_tf})


class TestGcpRules(unittest.TestCase):
    def test_gcp_vulnerable_and_safe(self):
        bad = {
            "bindings": [
                {"role": "roles/storage.objectViewer", "members": ["allUsers"]},
                {"role": "roles/editor", "members": ["user:a@example.com"]},
                {"role": "roles/iam.serviceAccountTokenCreator", "members": ["group:eng@example.com"]},
                {"role": "roles/compute.networkAdmin", "members": ["user:net@example.com"]},
            ]
        }
        _, findings = audit_text(json.dumps(bad), "gcp.json")
        self.assertEqual({f.rule_id for f in findings}, {"IAM014", "IAM015", "IAM016", "IAM017"})

        good = {
            "bindings": [
                {"role": "roles/viewer", "members": ["serviceAccount:app@proj.iam.gserviceaccount.com"]},
                {
                    "role": "roles/compute.networkAdmin",
                    "members": ["user:net@example.com"],
                    "condition": {"title": "temp", "expression": "request.time < timestamp('2027-01-01T00:00:00Z')"},
                },
            ]
        }
        _, findings_good = audit_text(json.dumps(good), "gcp-safe.json")
        self.assertEqual(findings_good, [])


class TestAzureRules(unittest.TestCase):
    def test_azure_vulnerable_and_safe(self):
        bad = {
            "properties": {
                "roleName": "SuperCustom",
                "assignableScopes": ["/"],
                "permissions": [{
                    "actions": ["*", "Microsoft.Authorization/roleAssignments/write", "Microsoft.Storage/storageAccounts/listkeys/action"],
                    "dataActions": ["*"],
                }],
            }
        }
        _, findings = audit_text(json.dumps(bad), "azure.json")
        self.assertEqual({f.rule_id for f in findings}, {"IAM018", "IAM019", "IAM020", "IAM021", "IAM022"})

        good = {
            "Name": "ReaderCustom",
            "Actions": ["Microsoft.Compute/virtualMachines/read"],
            "DataActions": [],
            "AssignableScopes": ["/subscriptions/00000000-0000-0000-0000-000000000001"],
        }
        _, findings_good = audit_text(json.dumps(good), "azure-safe.json")
        self.assertEqual(findings_good, [])


class TestExamplesAndCli(unittest.TestCase):
    def test_safe_examples_pass(self):
        for name in ("aws-policy-safe.json", "aws-trust-safe.json", "gcp-iam-safe.json", "azure-rbac-safe.json"):
            rep = audit_paths([str(EXAMPLES_DIR / name)])
            self.assertEqual(rep.errors, [])
            self.assertEqual(rep.findings, [], f"Unexpected findings in {name}: {rep.findings}")

    def test_vulnerable_examples_flag(self):
        for name in ("aws-policy-vulnerable.json", "aws-trust-vulnerable.json", "gcp-iam-vulnerable.json", "azure-rbac-vulnerable.json"):
            rep = audit_paths([str(EXAMPLES_DIR / name)])
            self.assertEqual(rep.errors, [])
            self.assertGreater(len(rep.findings), 0, f"Expected findings in {name}")

    def test_cli_formats_and_flags(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            rc = main([str(EXAMPLES_DIR / "aws-policy-vulnerable.json"), "--format", "json", "--fail-on", "critical"])
        self.assertEqual(rc, 2)
        parsed = json.loads(buf.getvalue())
        self.assertEqual(parsed["version"], __version__)
        self.assertGreater(parsed["summary"]["total_findings"], 0)

        # --ignore suppresses rule
        buf2 = io.StringIO()
        with redirect_stdout(buf2):
            rc2 = main([
                str(EXAMPLES_DIR / "aws-policy-vulnerable.json"),
                "--ignore", "IAM001", "--ignore", "IAM003", "--ignore", "IAM004",
                "--fail-on", "critical",
            ])
        self.assertEqual(rc2, 0)

        # SARIF output to file
        with tempfile.TemporaryDirectory() as td:
            out_sarif = Path(td) / "out.sarif"
            rc3 = main([str(EXAMPLES_DIR), "--format", "sarif", "--fail-on", "none", "--output", str(out_sarif)])
            self.assertEqual(rc3, 0)
            sarif = json.loads(out_sarif.read_text(encoding="utf-8"))
            self.assertEqual(sarif["version"], "2.1.0")
            self.assertEqual(len(sarif["runs"][0]["tool"]["driver"]["rules"]), 22)
            self.assertGreater(len(sarif["runs"][0]["results"]), 5)


if __name__ == "__main__":
    unittest.main()
