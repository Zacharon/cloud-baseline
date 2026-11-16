"""The gate must FAIL on examples/insecure, with every expected finding named.

A finding is a (check ID, resource) pair. Asserting check IDs alone would let a rule
stop detecting one planted defect as long as it still fails on some other resource.
If any scanner passes on the insecure example, or stops reporting one of the expected
pairs, these tests fail and so does the build.
"""

from __future__ import annotations

import json
from collections import Counter
from pathlib import Path

import pytest

import demo

ROOT = Path(__file__).resolve().parent.parent
EXPECTED = json.loads((ROOT / "examples" / "insecure" / "expected_findings.json").read_text(encoding="utf-8"))

SCANNER_CHECKS = ["Checkov (HCL)", "Checkov (plan JSON)", "Trivy config (HCL)"]


def entry_id(entry: dict) -> str:
    return f"{entry['id']}@{entry['resource']}"


def failed_pairs(step: dict) -> set[tuple[str, str]]:
    return {(p[0], p[1]) for p in step["details"]["failed_pairs"]}


@pytest.mark.parametrize("check", SCANNER_CHECKS)
def test_scanner_fails_on_insecure_example(steps, check):
    step = steps[("insecure", check)]
    assert step["expected"] == "fail"
    assert step["observed"] == "fail", f"{check} did not fail on the insecure example: {step['summary']}"
    assert step["ok"], step["summary"]


@pytest.mark.parametrize("entry", EXPECTED["checkov"], ids=entry_id)
@pytest.mark.parametrize("check", ["Checkov (HCL)", "Checkov (plan JSON)"])
def test_expected_checkov_finding_fails_on_its_resource(steps, check, entry):
    pair = (entry["id"], entry["resource"])
    assert pair in failed_pairs(steps[("insecure", check)]), (
        f"{entry['id']} did not fail on {entry['resource']} in {check}. It should catch: {entry['catches']}"
    )


@pytest.mark.parametrize("entry", EXPECTED["trivy"], ids=entry_id)
def test_expected_trivy_finding_fails_on_its_resource(steps, entry):
    pair = (entry["id"], entry["resource"])
    assert pair in failed_pairs(steps[("insecure", "Trivy config (HCL)")]), (
        f"{entry['id']} did not fail on {entry['resource']} in Trivy. It should catch: {entry['catches']}"
    )


def test_expected_findings_are_unique_pairs():
    for scanner in ("checkov", "trivy"):
        counts = Counter((e["id"], e["resource"]) for e in EXPECTED[scanner])
        assert [p for p, n in counts.items() if n > 1] == []


def test_expected_resources_exist_in_the_insecure_example():
    text = "".join(p.read_text(encoding="utf-8") for p in (ROOT / "examples" / "insecure").glob("*.tf"))
    for entry in EXPECTED["checkov"] + EXPECTED["trivy"]:
        rtype, name = entry["resource"].split(".", 1)
        assert f'resource "{rtype}" "{name}"' in text, entry["resource"]


def test_every_custom_rule_is_in_the_expected_failures():
    expected_custom = {e["id"] for e in EXPECTED["checkov"] if e["custom"]}
    assert expected_custom == set(demo.CUSTOM_RULES)


# One planted defect per resource for every custom rule. These counts are the design
# of the fixture: each public access block setting alone, each tag alone (missing,
# empty, whitespace), and each kind of too-narrow TLS deny.
CUSTOM_DEFECTS = {
    "CKV2_CB_1": {
        "aws_s3_bucket.public",
        "aws_s3_bucket.forgotten",
        "aws_s3_bucket.pab_acls_not_blocked",
        "aws_s3_bucket.pab_policy_not_blocked",
        "aws_s3_bucket.pab_acls_not_ignored",
        "aws_s3_bucket.pab_buckets_not_restricted",
    },
    "CKV2_CB_2": {
        "aws_s3_bucket.public",
        "aws_iam_policy.admin",
        "aws_iam_role.anyone",
        "aws_s3_bucket.forgotten",
        "aws_iam_policy.tag_owner_empty",
        "aws_iam_policy.tag_owner_whitespace",
        "aws_iam_policy.tag_environment_missing",
        "aws_iam_policy.tag_environment_whitespace",
        "aws_iam_policy.tag_classification_missing",
        "aws_iam_policy.tag_classification_empty",
    },
    "CKV2_CB_3": {"aws_s3_bucket.forgotten"},
    "CKV_CB_4": {
        "aws_s3_bucket_policy.public",
        "aws_s3_bucket_policy.tls_prefix_only",
        "aws_s3_bucket_policy.tls_narrowed",
        "aws_s3_bucket_policy.tls_wrong_bucket",
    },
}


# Each required tag, each way it can be wrong, and the one resource that carries it.
TAG_CASES = {
    ("Owner", "missing"): "aws_iam_policy.admin",
    ("Owner", "empty"): "aws_iam_policy.tag_owner_empty",
    ("Owner", "whitespace"): "aws_iam_policy.tag_owner_whitespace",
    ("Environment", "missing"): "aws_iam_policy.tag_environment_missing",
    ("Environment", "empty"): "aws_iam_role.anyone",
    ("Environment", "whitespace"): "aws_iam_policy.tag_environment_whitespace",
    ("DataClassification", "missing"): "aws_iam_policy.tag_classification_missing",
    ("DataClassification", "empty"): "aws_iam_policy.tag_classification_empty",
    ("DataClassification", "whitespace"): "aws_s3_bucket.forgotten",
}


def test_every_tag_is_covered_missing_empty_and_whitespace():
    tags = {"Owner", "Environment", "DataClassification"}
    assert set(TAG_CASES) == {(t, m) for t in tags for m in ("missing", "empty", "whitespace")}
    assert len(set(TAG_CASES.values())) == len(TAG_CASES), "each case must be on its own resource"
    assert set(TAG_CASES.values()) <= CUSTOM_DEFECTS["CKV2_CB_2"]


@pytest.mark.parametrize("case", sorted(TAG_CASES), ids=lambda c: f"{c[0]}-{c[1]}")
def test_tag_case_resource_carries_exactly_that_defect(case):
    """Reads the planned tags, so the table above cannot drift from the fixture."""
    plan = demo.BUILD_DIR / "insecure.plan.json"
    if not plan.exists():
        pytest.skip("no insecure plan in .build; run python demo.py first")
    changes = {c["address"]: c for c in json.loads(plan.read_text(encoding="utf-8"))["resource_changes"]}
    tags = (changes[TAG_CASES[case]]["change"]["after"] or {}).get("tags") or {}
    tag, mode = case
    if mode == "missing":
        assert tag not in tags
    elif mode == "empty":
        assert tags.get(tag) == ""
    else:
        assert tags.get(tag, "x").strip() == "" and tags[tag] != ""
    others = {"Owner", "Environment", "DataClassification"} - {tag}
    assert all(tags.get(o, "").strip() for o in others), f"{TAG_CASES[case]} should have only one tag defect"


@pytest.mark.parametrize("rule_id", sorted(CUSTOM_DEFECTS))
def test_each_custom_rule_defect_has_its_own_expected_pair(rule_id):
    listed = {e["resource"] for e in EXPECTED["checkov"] if e["id"] == rule_id}
    assert listed == CUSTOM_DEFECTS[rule_id]


@pytest.mark.parametrize("check", ["Checkov (HCL)", "Checkov (plan JSON)"])
def test_custom_rules_gave_a_result_on_every_insecure_resource(steps, check):
    """UNKNOWN on the insecure side would mean the rule could not read the resource."""
    details = steps[("insecure", check)]["details"]
    assert details["custom_rules_unresolved"] == []
    assert details["custom_rule_pairs_required"] > 0


def test_built_in_check_misses_what_the_custom_rule_catches(steps):
    """The reason CKV2_CB_1 exists: built-in CKV2_AWS_6 reads only two of the four
    settings, so it passes a block whose only fault is ignore_public_acls or
    restrict_public_buckets."""
    pairs = failed_pairs(steps[("insecure", "Checkov (plan JSON)")])
    for bucket in ("aws_s3_bucket.pab_acls_not_ignored", "aws_s3_bucket.pab_buckets_not_restricted"):
        assert ("CKV2_CB_1", bucket) in pairs
        assert ("CKV2_AWS_6", bucket) not in pairs


def test_negative_control_table_has_no_missing_rows(results):
    for row in results["negative_control"]:
        where = f"{row['id']} on {row['resource']}"
        assert row["failed_in_hcl_scan"], f"{where} missing from the HCL scan"
        if row["scanner"] == "checkov":
            assert row["failed_in_plan_scan"], f"{where} missing from the plan scan"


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


def test_every_insecure_bucket_waits_for_the_apply_guard():
    for path in (ROOT / "examples" / "insecure").glob("*.tf"):
        blocks = path.read_text(encoding="utf-8").split('\nresource "')
        for block in blocks[1:]:
            if block.startswith('aws_s3_bucket" ') or block.startswith('aws_iam_'):
                if block.startswith("aws_iam_role_policy_attachment"):
                    continue
                assert "depends_on = [terraform_data.apply_guard]" in block, block.splitlines()[0]


def test_insecure_example_has_no_suppressions():
    """A suppression in the fixture would let a real finding hide."""
    for path in (ROOT / "examples" / "insecure").rglob("*.tf"):
        if ".terraform" in path.parts:
            continue
        assert demo.find_suppressions(path.read_text(encoding="utf-8"), path.name) == []


def test_insecure_example_is_not_on_the_secure_path():
    """Nothing on the secure path refers to the insecure example's folder. (The word
    "insecure" itself is fine: the module has a local named deny_insecure_transport.)"""
    texts = [(ROOT / "examples" / "secure" / "main.tf").read_text(encoding="utf-8")]
    texts += [p.read_text(encoding="utf-8") for p in (ROOT / "modules" / "secure-bucket").glob("*.tf")]
    for text in texts:
        for reference in ("examples/insecure", "../insecure", "/insecure"):
            assert reference not in text
    assert "examples/insecure" not in demo.SECURE_DIR


# --- The same rules, without running any scanner ---------------------------------------


def scan_step(target, expected, failed, must_fail=(), passed=(), must_pass=(), must_resolve=()):
    """failed / passed: (check ID, resource) pairs the fake scanner reported."""
    return demo.judge_scan(
        target,
        "Checkov (HCL)",
        expected,
        passed=[{"id": i, "resource": r} for i, r in passed],
        failed=[{"id": i, "resource": r} for i, r in failed],
        skipped=[],
        passed_count=len(passed),
        suppressed=0,
        must_pass=list(must_pass),
        must_fail=list(must_fail),
        must_resolve=list(must_resolve),
    )


def test_gate_passing_on_insecure_example_is_not_ok():
    step = scan_step("insecure", "fail", failed=[], must_fail=[("CKV2_CB_1", "aws_s3_bucket.public")])
    assert step["observed"] == "pass"
    assert step["ok"] is False


def test_failing_on_another_resource_does_not_satisfy_an_expected_pair():
    """Review finding 3: CKV2_CB_1 still fails on 'forgotten' but has stopped catching
    the false flags on 'public'. Matching by check ID would call that a pass."""
    step = scan_step(
        "insecure",
        "fail",
        failed=[("CKV2_CB_1", "aws_s3_bucket.forgotten")],
        must_fail=[("CKV2_CB_1", "aws_s3_bucket.public"), ("CKV2_CB_1", "aws_s3_bucket.forgotten")],
    )
    assert step["observed"] == "fail"
    assert step["ok"] is False
    assert step["details"]["missing_expected"] == ["CKV2_CB_1 on aws_s3_bucket.public"]


def test_gate_failing_with_every_expected_pair_is_ok():
    must_fail = [("CKV2_CB_1", "aws_s3_bucket.public"), ("CKV_AWS_21", "aws_s3_bucket.public")]
    step = scan_step("insecure", "fail", failed=[*must_fail, ("CKV_AWS_999", "aws_s3_bucket.x")], must_fail=must_fail)
    assert step["ok"] is True


def test_unresolved_custom_rule_on_insecure_side_is_not_ok():
    step = scan_step(
        "insecure",
        "fail",
        failed=[("CKV_CB_4", "aws_s3_bucket_policy.public")],
        must_fail=[("CKV_CB_4", "aws_s3_bucket_policy.public")],
        must_resolve=[("CKV_CB_4", "aws_s3_bucket_policy.public"), ("CKV_CB_4", "aws_s3_bucket_policy.other")],
    )
    assert step["ok"] is False
    assert step["details"]["custom_rules_unresolved"] == ["CKV_CB_4 on aws_s3_bucket_policy.other"]


def test_overall_verdict_is_not_ok_when_insecure_example_passes():
    expected = {"checkov": [{"id": "CKV2_CB_1", "resource": "aws_s3_bucket.public", "custom": True, "catches": "x"}], "trivy": []}
    steps = [
        demo.make_step("secure", "Checkov (HCL)", "pass", "pass", "fine"),
        scan_step("insecure", "fail", failed=[], must_fail=[("CKV2_CB_1", "aws_s3_bucket.public")]),
    ]
    results = demo.build_results(steps, [], [], expected, {})
    assert results["verdict"]["negative_control_caught"] is False
    assert results["verdict"]["ok"] is False
