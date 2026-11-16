"""Unit tests for the Python custom rule CKV_CB_4 (TLS-only bucket policy)."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest
from checkov.common.models.enums import CheckResult

ROOT = Path(__file__).resolve().parent.parent
RULE_FILE = ROOT / "policy" / "checkov" / "cb_4_tls_only_bucket_policy.py"

spec = importlib.util.spec_from_file_location("cb_4_tls_only_bucket_policy", RULE_FILE)
rule = importlib.util.module_from_spec(spec)
spec.loader.exec_module(rule)

BUCKET = "arn:aws:s3:::example"


def tls_deny(**overrides):
    statement = {
        "Sid": "DenyInsecureTransport",
        "Effect": "Deny",
        "Principal": "*",
        "Action": "s3:*",
        "Resource": [BUCKET, f"{BUCKET}/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
    }
    statement.update(overrides)
    return statement


def scan(statements) -> CheckResult:
    policy = json.dumps({"Version": "2012-10-17", "Statement": statements})
    # Checkov hands a resource check its attributes wrapped in one-element lists.
    return rule.check.scan_resource_conf({"bucket": ["example"], "policy": [policy]})


def test_rule_metadata():
    assert rule.check.id == "CKV_CB_4"
    assert rule.check.supported_resources == ("aws_s3_bucket_policy",)


def test_passes_with_a_full_tls_deny():
    assert scan([tls_deny()]) == CheckResult.PASSED


def test_passes_when_the_deny_sits_among_other_statements():
    allow = {"Effect": "Allow", "Principal": {"Service": "logging.s3.amazonaws.com"}, "Action": "s3:PutObject", "Resource": [f"{BUCKET}/logs/*"]}
    assert scan([allow, tls_deny()]) == CheckResult.PASSED


def test_passes_with_wildcard_resource_and_aws_star_principal():
    assert scan([tls_deny(Resource="*", Principal={"AWS": "*"})]) == CheckResult.PASSED


@pytest.mark.parametrize(
    "statement",
    [
        pytest.param({"Effect": "Allow", "Principal": "*", "Action": "s3:GetObject", "Resource": f"{BUCKET}/*"}, id="no-deny-at-all"),
        pytest.param(tls_deny(Effect="Allow"), id="allow-instead-of-deny"),
        pytest.param(tls_deny(Condition={"Bool": {"aws:SecureTransport": "true"}}), id="condition-is-true-not-false"),
        pytest.param(tls_deny(Condition={}), id="no-condition"),
        pytest.param(tls_deny(Action="s3:GetObject"), id="only-one-action"),
        pytest.param(tls_deny(Resource=[f"{BUCKET}/*"]), id="objects-only"),
        pytest.param(tls_deny(Resource=[BUCKET]), id="bucket-only"),
        pytest.param(tls_deny(Principal={"AWS": "arn:aws:iam::111122223333:role/someone"}), id="one-principal-only"),
        pytest.param(tls_deny(Condition={"NumericLessThan": {"s3:TlsVersion": "1.2"}}), id="tls-version-rule-alone"),
    ],
)
def test_fails_when_the_deny_is_missing_or_too_narrow(statement):
    assert scan([statement]) == CheckResult.FAILED


def test_fails_on_an_empty_statement_list():
    assert scan([]) == CheckResult.FAILED


def test_unknown_when_the_policy_cannot_be_read():
    result = rule.check.scan_resource_conf({"policy": ["${jsonencode(local.something_unresolved)}"]})
    assert result == CheckResult.UNKNOWN


def test_unknown_when_there_is_no_policy_attribute():
    assert rule.check.scan_resource_conf({"bucket": ["example"]}) == CheckResult.UNKNOWN


def test_reads_the_shape_checkov_passes_in_an_hcl_scan():
    """Observed, not assumed: in an HCL scan Checkov has already turned jsonencode({...})
    into a dict, wraps it in a one-element list, and has turned "false" into False."""
    parsed = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Sid": "DenyInsecureTransport",
                "Effect": "Deny",
                "Principal": "*",
                "Action": "s3:*",
                "Resource": [BUCKET, f"{BUCKET}/*"],
                "Condition": {"Bool": {"aws:SecureTransport": False}},
            }
        ],
    }
    assert rule.check.scan_resource_conf({"policy": [parsed]}) == CheckResult.PASSED
    parsed["Statement"][0]["Effect"] = "Allow"
    assert rule.check.scan_resource_conf({"policy": [parsed]}) == CheckResult.FAILED


def test_boolean_false_in_the_condition_counts():
    assert scan([tls_deny(Condition={"Bool": {"aws:SecureTransport": False}})]) == CheckResult.PASSED
