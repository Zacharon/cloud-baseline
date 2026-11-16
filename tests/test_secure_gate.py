"""The gate must PASS on the secure module and example, for the right reasons."""

from __future__ import annotations

import json

import pytest

import demo


def test_every_secure_step_passes(results):
    for step in results["steps"]:
        if step["target"] in ("repo", "module", "secure"):
            assert step["observed"] == "pass", f"{step['target']}: {step['check']}: {step['summary']}"
            assert step["ok"]


def test_verdict(results):
    assert results["verdict"]["secure_gate_passed"] is True
    assert results["verdict"]["ok"] is True


def test_nothing_was_applied(results):
    assert results["applied_to_aws"] is False
    assert results["aws_credentials_used"] is False


# Every resource on the secure path that a custom rule applies to, by rule. Two buckets,
# one role and one policy, two bucket policies.
SECURE_CUSTOM_PAIRS = {
    ("CKV2_CB_1", "module.bucket.aws_s3_bucket.this"),
    ("CKV2_CB_1", "module.bucket.aws_s3_bucket.logs"),
    ("CKV2_CB_2", "module.bucket.aws_s3_bucket.this"),
    ("CKV2_CB_2", "module.bucket.aws_s3_bucket.logs"),
    ("CKV2_CB_2", "module.bucket.aws_iam_role.reader"),
    ("CKV2_CB_2", "module.bucket.aws_iam_policy.reader"),
    ("CKV2_CB_3", "module.bucket.aws_s3_bucket.this"),
    ("CKV2_CB_3", "module.bucket.aws_s3_bucket.logs"),
    ("CKV_CB_4", "module.bucket.aws_s3_bucket_policy.this"),
    ("CKV_CB_4", "module.bucket.aws_s3_bucket_policy.logs"),
}


def test_every_custom_rule_passed_on_every_resource_in_the_plan_scan(steps):
    """Review finding 2: a rule that returned UNKNOWN on one resource used to hide
    behind the same rule passing on another. In the plan scan every pair must pass."""
    details = steps[("secure", "Checkov (plan JSON)")]["details"]
    assert details["custom_rules_not_passed"] == []
    assert details["custom_rules_deferred_to_plan_scan"] == []
    assert details["custom_rule_pairs_required"] == len(SECURE_CUSTOM_PAIRS)
    assert details["failed"] == 0


def test_hcl_scan_passes_every_pair_except_the_named_deferrals(steps):
    details = steps[("secure", "Checkov (HCL)")]["details"]
    deferred = {f"{rule} on {resource}" for rule, resource in demo.DEFERRED_TO_PLAN_SCAN}
    assert set(details["custom_rules_deferred_to_plan_scan"]) == deferred
    assert details["custom_rules_not_passed"] == []
    assert details["custom_rule_pairs_required"] == len(SECURE_CUSTOM_PAIRS) - len(deferred)
    assert details["failed"] == 0, "a deferred pair may be UNKNOWN in the HCL scan, never FAILED"


def test_checks_the_hcl_scan_cannot_see_still_pass_in_the_plan_scan(steps):
    """Forwarding kms_key_arn (default null) through the example root leaves these two
    unreadable to Checkov's HCL evaluator. The README says the plan scan covers them."""
    plan_passed = set(steps[("secure", "Checkov (plan JSON)")]["details"]["passed_check_ids"])
    assert {"CKV_AWS_19", "CKV2_AWS_40", "CKV_AWS_70"} <= plan_passed


def test_deferral_list_is_exactly_the_two_module_policies():
    """The exception is narrow and named. Widening it should be a visible change."""
    assert set(demo.DEFERRED_TO_PLAN_SCAN) == {
        ("CKV_CB_4", "module.bucket.aws_s3_bucket_policy.this"),
        ("CKV_CB_4", "module.bucket.aws_s3_bucket_policy.logs"),
    }
    assert all(len(reason) > 20 for reason in demo.DEFERRED_TO_PLAN_SCAN.values())


def test_a_deferred_pair_that_fails_still_fails_the_scan():
    pair = ("CKV_CB_4", "module.bucket.aws_s3_bucket_policy.logs")
    step = demo.judge_scan(
        "secure",
        "Checkov (HCL)",
        "pass",
        passed=[{"id": i, "resource": r} for i, r in SECURE_CUSTOM_PAIRS - {pair}],
        failed=[{"id": pair[0], "resource": pair[1]}],
        skipped=[],
        passed_count=9,
        suppressed=0,
        must_pass=sorted(SECURE_CUSTOM_PAIRS),
        deferred=[pair],
    )
    assert step["observed"] == "fail"
    assert step["ok"] is False


def test_applicable_pairs_come_from_the_plan():
    plan = demo.BUILD_DIR / "secure.plan.json"
    if not plan.exists():
        pytest.skip("no secure plan in .build; run python demo.py first")
    assert set(demo.applicable_custom_pairs(plan)) == SECURE_CUSTOM_PAIRS


def secure_scan(passed_pairs, skipped_pairs=()):
    return demo.judge_scan(
        "secure",
        "Checkov (plan JSON)",
        "pass",
        passed=[{"id": i, "resource": r} for i, r in passed_pairs],
        failed=[],
        skipped=[{"id": i, "resource": r, "reason": "x"} for i, r in skipped_pairs],
        passed_count=len(passed_pairs),
        suppressed=len(skipped_pairs),
        must_pass=sorted(SECURE_CUSTOM_PAIRS),
    )


def test_unknown_on_one_resource_is_not_hidden_by_a_pass_on_another():
    """CKV_CB_4 passes on the data bucket policy and returns UNKNOWN (no result) on the
    log bucket policy. By check ID alone this looked like a pass."""
    reported = SECURE_CUSTOM_PAIRS - {("CKV_CB_4", "module.bucket.aws_s3_bucket_policy.logs")}
    step = secure_scan(reported)
    assert step["observed"] == "pass"
    assert step["ok"] is False
    assert step["details"]["custom_rules_not_passed"] == ["CKV_CB_4 on module.bucket.aws_s3_bucket_policy.logs"]


def test_a_suppressed_custom_rule_does_not_count_as_passed():
    pair = ("CKV2_CB_1", "module.bucket.aws_s3_bucket.logs")
    step = secure_scan(SECURE_CUSTOM_PAIRS - {pair}, skipped_pairs=[pair])
    assert step["ok"] is False


def test_all_pairs_passed_is_ok():
    assert secure_scan(SECURE_CUSTOM_PAIRS)["ok"] is True


def test_no_plan_means_custom_coverage_cannot_be_claimed():
    assert demo.applicable_custom_pairs(None) == []


def test_logging_is_ordered_after_the_log_bucket_policy():
    """Review finding 5. terraform test cannot see depends_on, so this reads it from the
    plan's configuration. That the ordering prevents a real first-apply failure is
    reasoning: the provider retries PutBucketLogging only on NoSuchBucket."""
    plan = demo.BUILD_DIR / "secure.plan.json"
    if not plan.exists():
        pytest.skip("no secure plan in .build; run python demo.py first")
    config = json.loads(plan.read_text(encoding="utf-8"))["configuration"]
    resources = config["root_module"]["module_calls"]["bucket"]["module"]["resources"]
    logging = next(r for r in resources if r["address"] == "aws_s3_bucket_logging.this")
    assert "aws_s3_bucket_policy.logs" in logging.get("depends_on", [])


def test_offline_plan_was_produced_without_credentials(steps):
    step = steps[("secure", "terraform plan (offline, no credentials)")]
    assert step["observed"] == "pass", step["summary"]
    # Two buckets with seven settings each, one logging link, and three IAM resources.
    assert step["details"]["aws_resources_to_create"] == 18


def test_terraform_test_suite_ran_and_passed(steps):
    step = steps[("module", "terraform test (mocked provider)")]
    counts = step["details"]["counts"]
    assert counts["failed"] == 0 and counts["errored"] == 0 and counts["skipped"] == 0
    statuses = {r["run"]: r["status"] for r in step["details"]["runs"]}
    assert len(statuses) == counts["passed"]
    for run in (
        "public_access_is_fully_blocked",
        "non_tls_requests_are_denied",
        "encryption_defaults_to_sse_s3",
        "versioning_is_enabled",
        "access_logs_go_to_the_separate_log_bucket",
        "reader_policy_is_least_privilege",
        "reader_role_trusts_only_named_principals",
        "rejects_wildcard_reader_principal",
        "rejects_account_root_reader_principal",
        "rejects_missing_required_tag",
    ):
        assert statuses.get(run) == "pass", f"terraform test run '{run}' did not pass"


def test_lock_file_is_honoured(steps):
    for target in ("module", "secure", "insecure"):
        assert steps[(target, "terraform init (lock file read-only)")]["observed"] == "pass"
