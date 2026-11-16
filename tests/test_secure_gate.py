"""The gate must PASS on the secure module and example, for the right reasons."""

from __future__ import annotations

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


@pytest.mark.parametrize("check", ["Checkov (HCL)", "Checkov (plan JSON)"])
def test_custom_rules_were_evaluated_on_the_secure_example(steps, check):
    """A rule that never runs cannot fail. Each custom rule must be among the PASSED checks."""
    step = steps[("secure", check)]
    assert step["details"]["custom_rules_not_evaluated"] == []
    assert step["details"]["failed"] == 0
    assert step["details"]["passed"] > 0


def test_missing_custom_rule_makes_the_secure_scan_not_ok():
    step = demo.judge_scan(
        "secure",
        "Checkov (plan JSON)",
        "pass",
        passed_ids={"CKV2_CB_1", "CKV2_CB_2", "CKV2_CB_3"},
        failed=[],
        suppressed=0,
        passed_count=40,
        must_pass=sorted(demo.CUSTOM_RULES),
        must_fail=[],
    )
    assert step["observed"] == "pass"
    assert step["ok"] is False
    assert step["details"]["custom_rules_not_evaluated"] == ["CKV_CB_4"]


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
