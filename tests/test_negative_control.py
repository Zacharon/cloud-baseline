"""The gate must FAIL on examples/insecure, with every expected check named.

If any scanner passes on the insecure example, or stops reporting one of the expected
check IDs, these tests fail and so does the build.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

import demo

ROOT = Path(__file__).resolve().parent.parent
EXPECTED = json.loads((ROOT / "examples" / "insecure" / "expected_findings.json").read_text(encoding="utf-8"))

SCANNER_CHECKS = ["Checkov (HCL)", "Checkov (plan JSON)", "Trivy config (HCL)"]


@pytest.mark.parametrize("check", SCANNER_CHECKS)
def test_scanner_fails_on_insecure_example(steps, check):
    step = steps[("insecure", check)]
    assert step["expected"] == "fail"
    assert step["observed"] == "fail", f"{check} did not fail on the insecure example: {step['summary']}"
    assert step["ok"], step["summary"]


@pytest.mark.parametrize("entry", EXPECTED["checkov"], ids=lambda e: e["id"])
@pytest.mark.parametrize("check", ["Checkov (HCL)", "Checkov (plan JSON)"])
def test_expected_checkov_check_fails(steps, check, entry):
    failed = steps[("insecure", check)]["details"]["failed_check_ids"]
    assert entry["id"] in failed, f"{entry['id']} did not fail in {check}. It should catch: {entry['catches']}"


@pytest.mark.parametrize("entry", EXPECTED["trivy"], ids=lambda e: e["id"])
def test_expected_trivy_check_fails(steps, entry):
    failed = steps[("insecure", "Trivy config (HCL)")]["details"]["failed_check_ids"]
    assert entry["id"] in failed, f"{entry['id']} did not fail in Trivy. It should catch: {entry['catches']}"


def test_every_custom_rule_is_in_the_expected_failures():
    expected_custom = {e["id"] for e in EXPECTED["checkov"] if e["custom"]}
    assert expected_custom == set(demo.CUSTOM_RULES)


@pytest.mark.parametrize("rule_id", sorted(demo.CUSTOM_RULES))
@pytest.mark.parametrize("check", ["Checkov (HCL)", "Checkov (plan JSON)"])
def test_custom_rule_fails_on_insecure_example(steps, check, rule_id):
    assert rule_id in steps[("insecure", check)]["details"]["failed_check_ids"]


def test_negative_control_table_has_no_missing_rows(results):
    for row in results["negative_control"]:
        assert row["failed_in_hcl_scan"], f"{row['id']} missing from the HCL scan"
        if row["scanner"] == "checkov":
            assert row["failed_in_plan_scan"], f"{row['id']} missing from the plan scan"


def test_verdict_says_negative_control_was_caught(results):
    assert results["verdict"]["negative_control_caught"] is True


@pytest.mark.parametrize("check", ["terraform validate", "tflint", "terraform plan (offline, no credentials)"])
def test_insecure_example_is_otherwise_valid_terraform(steps, check):
    """It formats, validates, lints and plans cleanly. Only the policy gate stops it."""
    step = steps[("insecure", check)]
    assert step["observed"] == "pass", step["summary"]


def test_apply_of_insecure_example_is_refused(steps):
    step = steps[("insecure", "terraform test (mocked provider)")]
    assert step["observed"] == "pass", step["summary"]
    runs = {r["run"]: r["status"] for r in step["details"]["runs"]}
    assert runs.get("apply_is_refused_by_the_guard") == "pass"


def test_insecure_example_has_no_suppressions():
    """A suppression in the fixture would let a real finding hide."""
    for path in (ROOT / "examples" / "insecure").rglob("*.tf"):
        if ".terraform" in path.parts:
            continue
        assert demo.find_suppressions(path.read_text(encoding="utf-8"), path.name) == []


def test_insecure_example_is_not_on_the_secure_path():
    secure_main = (ROOT / "examples" / "secure" / "main.tf").read_text(encoding="utf-8")
    assert "insecure" not in secure_main
    module_text = "".join(p.read_text(encoding="utf-8") for p in (ROOT / "modules" / "secure-bucket").glob("*.tf"))
    assert "insecure" not in module_text


# --- The same rule, without running any scanner ----------------------------------------


def scan_step(target: str, expected: str, failed_ids: list[str], must_fail: list[str]) -> dict:
    return demo.judge_scan(
        target,
        "Checkov (HCL)",
        expected,
        passed_ids=set(),
        failed=[{"id": i, "resource": "aws_s3_bucket.x"} for i in failed_ids],
        suppressed=0,
        passed_count=5,
        must_pass=[],
        must_fail=must_fail,
    )


def test_gate_passing_on_insecure_example_is_not_ok():
    step = scan_step("insecure", "fail", failed_ids=[], must_fail=["CKV2_CB_1"])
    assert step["observed"] == "pass"
    assert step["ok"] is False


def test_gate_failing_without_an_expected_check_is_not_ok():
    step = scan_step("insecure", "fail", failed_ids=["CKV_AWS_21"], must_fail=["CKV2_CB_1", "CKV_AWS_21"])
    assert step["observed"] == "fail"
    assert step["ok"] is False
    assert step["details"]["missing_expected"] == ["CKV2_CB_1"]


def test_gate_failing_with_every_expected_check_is_ok():
    step = scan_step("insecure", "fail", failed_ids=["CKV2_CB_1", "CKV_AWS_21", "CKV_AWS_999"], must_fail=["CKV2_CB_1", "CKV_AWS_21"])
    assert step["ok"] is True


def test_overall_verdict_is_not_ok_when_insecure_example_passes():
    expected = {"checkov": [{"id": "CKV2_CB_1", "custom": True, "catches": "x"}], "trivy": []}
    steps = [
        demo.make_step("secure", "Checkov (HCL)", "pass", "pass", "fine"),
        scan_step("insecure", "fail", failed_ids=[], must_fail=["CKV2_CB_1"]),
    ]
    results = demo.build_results(steps, [], [], expected, {})
    assert results["verdict"]["negative_control_caught"] is False
    assert results["verdict"]["ok"] is False
