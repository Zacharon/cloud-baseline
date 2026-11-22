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
SERVICE_EXEMPTION = {"BoolIfExists": {"aws:PrincipalIsAWSService": "false"}}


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


def scan(statements, bucket="example") -> CheckResult:
    policy = json.dumps({"Version": "2012-10-17", "Statement": statements})
    # Checkov hands a resource check its attributes wrapped in one-element lists.
    return rule.check.scan_resource_conf({"bucket": [bucket], "policy": [policy]})


def test_rule_metadata():
    assert rule.check.id == "CKV_CB_4"
    assert rule.check.supported_resources == ("aws_s3_bucket_policy",)


# --- What passes ---------------------------------------------------------------------


def test_passes_with_a_full_tls_deny():
    assert scan([tls_deny()]) == CheckResult.PASSED


def test_passes_when_the_deny_sits_among_other_statements():
    allow = {"Effect": "Allow", "Principal": {"Service": "logging.s3.amazonaws.com"}, "Action": "s3:PutObject", "Resource": [f"{BUCKET}/logs/*"]}
    assert scan([allow, tls_deny()]) == CheckResult.PASSED


def test_passes_with_wildcard_resource_and_aws_star_principal():
    assert scan([tls_deny(Resource="*", Principal={"AWS": "*"})]) == CheckResult.PASSED


def test_passes_with_the_documented_service_principal_exemption():
    """The log bucket's form: the deny does not apply to AWS service principals."""
    condition = {"Bool": {"aws:SecureTransport": "false"}, **SERVICE_EXEMPTION}
    assert scan([tls_deny(Condition=condition)]) == CheckResult.PASSED


def test_passes_with_any_partition_including_an_unresolved_one():
    """An HCL scan can leave the partition as an expression, as observed in this repo."""
    unresolved = "arn:data.aws_partition.current.partition:s3:::example"
    assert scan([tls_deny(Resource=[unresolved, f"{unresolved}/*"])]) == CheckResult.PASSED
    china = "arn:aws-cn:s3:::example"
    assert scan([tls_deny(Resource=[china, f"{china}/*"])]) == CheckResult.PASSED


# --- What fails ----------------------------------------------------------------------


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
        # Review finding 1, counterexample 1: a deny that covers one prefix only.
        pytest.param(tls_deny(Resource=[BUCKET, f"{BUCKET}/protected-only/*"]), id="prefix-only"),
        pytest.param(tls_deny(Resource=[f"{BUCKET}/protected-only/*"]), id="prefix-only-without-bucket"),
        # Review finding 1, counterexample 2: an extra condition that narrows the deny.
        pytest.param(
            tls_deny(Condition={"Bool": {"aws:SecureTransport": "false"}, "IpAddress": {"aws:SourceIp": "203.0.113.0/24"}}),
            id="narrowed-by-source-ip",
        ),
        pytest.param(
            tls_deny(Condition={"Bool": {"aws:SecureTransport": "false", "aws:ViaAWSService": "false"}}),
            id="narrowed-inside-the-bool-block",
        ),
        pytest.param(
            tls_deny(Condition={"Bool": {"aws:SecureTransport": "false"}, "StringNotEquals": {"aws:SourceVpc": "vpc-1"}}),
            id="narrowed-by-vpc",
        ),
        # Found while verifying finding 1: the old rule never compared bucket names.
        pytest.param(tls_deny(Resource=["arn:aws:s3:::other", "arn:aws:s3:::other/*"]), id="another-buckets-arn"),
        pytest.param(tls_deny(Resource=["arn:aws:s3:::example-old", "arn:aws:s3:::example-old/*"]), id="similar-bucket-name"),
        # The exemption must be BoolIfExists. A plain Bool is false for anonymous
        # requests, which carry no aws:PrincipalIsAWSService key, so the deny would
        # stop applying to them.
        pytest.param(
            tls_deny(Condition={"Bool": {"aws:SecureTransport": "false", "aws:PrincipalIsAWSService": "false"}}),
            id="service-exemption-as-plain-bool",
        ),
        pytest.param(
            tls_deny(Condition={"Bool": {"aws:SecureTransport": "false"}, "BoolIfExists": {"aws:PrincipalIsAWSService": "true"}}),
            id="exemption-inverted",
        ),
        pytest.param(
            tls_deny(Condition={"Bool": {"aws:SecureTransport": "false"}, "BoolIfExists": {"aws:PrincipalIsAWSService": "false", "aws:ViaAWSService": "false"}}),
            id="exemption-with-an-extra-key",
        ),
        pytest.param({**tls_deny(), "NotResource": [f"{BUCKET}/public/*"]}, id="not-resource"),
        pytest.param({k: v for k, v in tls_deny(NotPrincipal={"AWS": "arn:aws:iam::111122223333:root"}).items() if k != "Principal"}, id="not-principal"),
    ],
)
def test_fails_when_the_deny_is_missing_too_narrow_or_for_another_bucket(statement):
    assert scan([statement]) == CheckResult.FAILED


def test_fails_on_an_empty_statement_list():
    assert scan([]) == CheckResult.FAILED


def test_a_full_deny_for_another_bucket_does_not_count_for_this_one():
    other = "arn:aws:s3:::other"
    assert scan([tls_deny(Resource=[other, f"{other}/*"])], bucket="other") == CheckResult.PASSED
    assert scan([tls_deny(Resource=[other, f"{other}/*"])], bucket="example") == CheckResult.FAILED


# --- What cannot be judged ------------------------------------------------------------


def test_unknown_when_the_policy_cannot_be_read():
    result = rule.check.scan_resource_conf({"bucket": ["example"], "policy": ["${jsonencode(local.something_unresolved)}"]})
    assert result == CheckResult.UNKNOWN


@pytest.mark.parametrize(
    "statement",
    [
        "concat([{'Sid': 'DenyInsecureTransport'}], local.bucket_admin_statements)",
        ["${local.some_statement}"],
    ],
    ids=["statement-list-is-an-expression", "statement-is-an-expression"],
)
def test_unknown_when_the_statements_are_unevaluated_expressions(statement):
    """Observed in this repo: Checkov's HCL evaluator returned a dict whose Statement was
    the unevaluated concat() text. That is UNKNOWN, not a policy that failed."""
    parsed = {"Version": "2012-10-17", "Statement": statement}
    assert rule.check.scan_resource_conf({"bucket": ["example"], "policy": [parsed]}) == CheckResult.UNKNOWN


def test_unknown_when_there_is_no_policy_attribute():
    assert rule.check.scan_resource_conf({"bucket": ["example"]}) == CheckResult.UNKNOWN


@pytest.mark.parametrize("bucket", [None, "aws_s3_bucket.this.id", "${aws_s3_bucket.this.id}", ""])
def test_unknown_when_the_bucket_name_is_not_resolved(bucket):
    """Observed: with `bucket = aws_s3_bucket.this.id` Checkov passes the reference
    string itself, in HCL and plan scans alike. The rule cannot match ARNs to that."""
    policy = json.dumps({"Statement": [tls_deny()]})
    conf = {"policy": [policy]} if bucket is None else {"bucket": [bucket], "policy": [policy]}
    assert rule.check.scan_resource_conf(conf) == CheckResult.UNKNOWN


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
                "Condition": {"Bool": {"aws:SecureTransport": False}, "BoolIfExists": {"aws:PrincipalIsAWSService": False}},
            }
        ],
    }
    assert rule.check.scan_resource_conf({"bucket": ["example"], "policy": [parsed]}) == CheckResult.PASSED
    parsed["Statement"][0]["Effect"] = "Allow"
    assert rule.check.scan_resource_conf({"bucket": ["example"], "policy": [parsed]}) == CheckResult.FAILED


def test_boolean_false_in_the_condition_counts():
    assert scan([tls_deny(Condition={"Bool": {"aws:SecureTransport": False}})]) == CheckResult.PASSED


# --- Sprint review, 2026-11-21 ---------------------------------------------------------


def test_fails_when_the_bucket_and_its_objects_are_named_in_different_partitions():
    """A deny on arn:aws:...:::example and arn:aws-cn:...:::example/* covers neither bucket whole."""
    mixed = ["arn:aws:s3:::example", "arn:aws-cn:s3:::example/*"]
    assert scan([tls_deny(Resource=mixed)]) == CheckResult.FAILED


def test_fails_when_the_service_principal_exemption_is_present_but_null():
    condition = {"Bool": {"aws:SecureTransport": "false"}, "BoolIfExists": None}
    assert scan([tls_deny(Condition=condition)]) == CheckResult.FAILED
