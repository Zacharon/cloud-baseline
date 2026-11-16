"""No scanner check is switched off without a written reason, next to the resource."""

from __future__ import annotations

import re
from pathlib import Path

import demo

ROOT = Path(__file__).resolve().parent.parent


def test_every_suppression_has_a_real_reason(results):
    assert results["suppressions"], "expected the documented suppressions to be listed"
    for item in results["suppressions"]:
        assert len(item["reason"]) >= 30, f"{item['tool']} {item['id']} on {item['resource']} has no real reason"
        assert item["resource"], f"{item['tool']} {item['id']} is not attached to a resource"


def test_suppressions_checkov_honoured_are_all_in_the_inventory(results, steps):
    assert results["verdict"]["suppressions_all_have_reasons"] is True
    listed = sum(1 for s in results["suppressions"] if s["tool"] == "checkov")
    for check in ("Checkov (HCL)", "Checkov (plan JSON)"):
        assert steps[("secure", check)]["details"]["suppressed"] == listed


def test_checkov_config_has_no_global_skip_list():
    text = (ROOT / demo.CHECKOV_CONFIG).read_text(encoding="utf-8")
    active = [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]
    for line in active:
        assert not re.match(r"\s*(skip-check|check|skip-path|skip-framework|baseline)\s*:", line), line
    assert "soft-fail: false" in active


def test_trivy_has_no_ignore_file():
    assert not list(ROOT.glob(".trivyignore*"))
    assert 'ignorefile: ""' in (ROOT / demo.TRIVY_CONFIG).read_text(encoding="utf-8")


def test_trivy_fails_on_every_severity():
    text = (ROOT / demo.TRIVY_CONFIG).read_text(encoding="utf-8")
    assert "exit-code: 1" in text
    for severity in ("UNKNOWN", "LOW", "MEDIUM", "HIGH", "CRITICAL"):
        assert f"- {severity}" in text


# --- The parser itself: a suppression without a reason must be visible as such ---------

SAMPLE = """
# trivy:ignore reason: The log bucket cannot log to itself.
#trivy:ignore:AWS-0089
resource "aws_s3_bucket" "logs" {
  #checkov:skip=CKV_AWS_144:Replication is out of scope for a single-region baseline.
  #checkov:skip=CKV_AWS_145
  bucket = "x"
}

#trivy:ignore:AWS-0132
resource "aws_s3_bucket" "other" {
  bucket = "y"
}
"""


def test_parser_finds_every_suppression_and_its_resource():
    found = demo.find_suppressions(SAMPLE, "sample.tf")
    assert [(s["tool"], s["id"], s["resource"]) for s in found] == [
        ("trivy", "AWS-0089", "aws_s3_bucket.logs"),
        ("checkov", "CKV_AWS_144", "aws_s3_bucket.logs"),
        ("checkov", "CKV_AWS_145", "aws_s3_bucket.logs"),
        ("trivy", "AWS-0132", "aws_s3_bucket.other"),
    ]


def test_parser_reports_a_missing_reason_as_empty():
    by_id = {s["id"]: s["reason"] for s in demo.find_suppressions(SAMPLE, "sample.tf")}
    assert by_id["AWS-0089"] == "The log bucket cannot log to itself."
    assert by_id["CKV_AWS_144"].startswith("Replication is out of scope")
    assert by_id["CKV_AWS_145"] == ""
    assert by_id["AWS-0132"] == ""


def test_a_suppression_without_a_reason_fails_the_verdict():
    suppressions = demo.find_suppressions(SAMPLE, "sample.tf")
    results = demo.build_results([], suppressions, [], {"checkov": [], "trivy": []}, {})
    assert results["verdict"]["suppressions_all_have_reasons"] is False
    assert results["verdict"]["ok"] is False


def test_a_suppression_checkov_honoured_but_not_in_source_fails_the_verdict():
    honoured = [{"id": "CKV_AWS_18", "resource": "module.bucket.aws_s3_bucket.this", "reason": "from somewhere else"}]
    results = demo.build_results([], [], honoured, {"checkov": [], "trivy": []}, {})
    assert results["verdict"]["suppressions_all_have_reasons"] is False
