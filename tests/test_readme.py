"""The README's control table must point at things that exist and passed."""

from __future__ import annotations

import re
from pathlib import Path

import pytest

import demo

ROOT = Path(__file__).resolve().parent.parent
README = (ROOT / "README.md").read_text(encoding="utf-8")


def control_table_rows() -> list[list[str]]:
    section = README.split("## Control table", 1)[1].split("\n## ", 1)[0]
    rows = []
    for line in section.splitlines():
        if line.startswith("|") and not line.startswith("|---") and not line.startswith("| Property"):
            rows.append([cell.strip() for cell in line.strip().strip("|").split("|")])
    return rows


ROWS = control_table_rows()


def test_readme_results_block_matches_this_run(results):
    assert demo.render_readme_block(results) in README, "README results block is stale. Run `python demo.py` and commit."


def test_control_table_was_found():
    assert len(ROWS) >= 10
    assert all(len(row) == 4 for row in ROWS)


@pytest.mark.parametrize("row", ROWS, ids=lambda r: r[0][:40])
def test_named_terraform_test_runs_exist_and_passed(steps, row):
    runs = {r["run"]: r["status"] for r in steps[("module", "terraform test (mocked provider)")]["details"]["runs"]}
    named = re.findall(r"`([a-z0-9_]+)`", row[2])
    assert named, f"row '{row[0]}' names no terraform test run"
    for run in named:
        assert runs.get(run) == "pass", f"README names terraform test run '{run}', which did not pass or does not exist"


@pytest.mark.parametrize("row", ROWS, ids=lambda r: r[0][:40])
def test_named_policy_checks_passed_on_the_secure_example(steps, row):
    hcl_passed = set(steps[("secure", "Checkov (HCL)")]["details"]["passed_check_ids"])
    plan_passed = set(steps[("secure", "Checkov (plan JSON)")]["details"]["passed_check_ids"])
    # A rule whose every secure resource is in DEFERRED_TO_PLAN_SCAN is judged on the
    # plan alone, as the README states. Everything else must pass in both scans.
    plan_only = {rule for rule, _ in demo.DEFERRED_TO_PLAN_SCAN}
    trivy_passed = set(steps[("secure", "Trivy config (HCL)")]["details"]["passed_check_ids"])
    for check_id in re.findall(r"`(CKV2?_[A-Z]+_\d+)`", row[3]):
        assert check_id in plan_passed, f"README names {check_id}, which did not pass in the plan scan"
        if check_id not in plan_only:
            assert check_id in hcl_passed, f"README names {check_id}, which did not pass in the HCL scan"
    for check_id in re.findall(r"`(AWS-\d{4})`", row[3]):
        assert check_id in trivy_passed, f"README names Trivy {check_id}, which did not pass"


def test_plan_scan_evaluates_iam_checks_the_hcl_scan_does_not(steps):
    """Backs the README sentence about checks that only ran on the plan."""
    hcl = set(steps[("secure", "Checkov (HCL)")]["details"]["passed_check_ids"])
    plan = set(steps[("secure", "Checkov (plan JSON)")]["details"]["passed_check_ids"])
    for check_id in ("CKV_AWS_355", "CKV_AWS_290"):
        assert check_id in plan and check_id not in hcl
        assert check_id not in steps[("secure", "Checkov (HCL)")]["details"]["failed_check_ids"]


def test_every_custom_rule_appears_in_the_control_table():
    table_text = " ".join(row[3] for row in ROWS)
    for rule_id in ("CKV2_CB_1", "CKV2_CB_2", "CKV2_CB_3", "CKV_CB_4"):
        assert f"`{rule_id}` *custom*" in table_text


def test_readme_states_what_was_not_done():
    assert "Nothing here has been applied to AWS" in README
    assert "CI runs on GitHub, but nothing enforces it" in README
    assert "Written by an AI agent" in README
    assert "synthetic" in README


def test_readme_has_no_status_badge_and_no_hype():
    lowered = README.lower()
    assert "badge.svg" not in lowered and "shields.io" not in lowered
    for word in ("production-ready", "enterprise-grade", "blazing", "robust", "seamless"):
        assert word not in lowered
    assert chr(0x2014) not in README, "no em dashes"


def test_readme_has_mermaid_diagrams():
    assert README.count("```mermaid") >= 2
