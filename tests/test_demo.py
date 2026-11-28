"""demo.py itself: parsing, output, error handling, and that committed reports are current."""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

import demo

ROOT = Path(__file__).resolve().parent.parent


# --- Committed artefacts match a real run ---------------------------------------------


def test_committed_json_report_matches_this_run(results):
    committed = json.loads((ROOT / "reports" / "results.json").read_text(encoding="utf-8"))
    assert committed == json.loads(json.dumps(results)), "reports/results.json is stale. Run `python demo.py` and commit."


def test_committed_markdown_report_matches_this_run(results):
    committed = (ROOT / "reports" / "results.md").read_text(encoding="utf-8")
    assert committed == demo.render_report_md(results), "reports/results.md is stale. Run `python demo.py` and commit."


def test_reports_hold_no_machine_specific_text(results):
    text = json.dumps(results)
    for needle in (str(ROOT), str(ROOT).replace("\\", "/"), str(ROOT).replace("\\", "\\\\"), os.path.expanduser("~")):
        assert needle not in text
    assert "timestamp" not in text.lower()


# --- Human and JSON output come from the same results ----------------------------------


def test_text_output_shows_every_step(results):
    text = demo.render_text(results)
    for step in results["steps"]:
        assert step["check"] in text
    assert text.rstrip().endswith("RESULT: OK")


def test_text_output_says_not_ok_when_verdict_is_not_ok(results):
    broken = json.loads(json.dumps(results))
    broken["verdict"]["ok"] = False
    assert demo.render_text(broken).rstrip().endswith("RESULT: NOT OK")


def test_negative_control_report_distinguishes_missing_and_unavailable_findings(
    monkeypatch, capsys, tmp_path
):
    expected = {
        "checkov": [{"id": "CKV_FIXTURE", "resource": "fixture.checkov", "catches": "fixture"}],
        "trivy": [{"id": "AWS-0001", "resource": "fixture.trivy", "catches": "fixture"}],
    }
    steps = [
        demo.make_step("insecure", "Checkov (HCL)", "fail", "error", "fixture scanner error"),
        demo.skipped_step("insecure", "Checkov (plan JSON)", "fail", "no plan was produced"),
        demo.make_step("insecure", "Trivy config (HCL)", "fail", "fail", "fixture scan completed", ok=False),
    ]
    versions = dict.fromkeys(("terraform", "aws_provider", "checkov", "trivy", "tflint"), "fixture")
    results = demo.build_results(steps, [], [], expected, versions)
    monkeypatch.setattr(demo, "find_tool", lambda name, override=None: name)
    monkeypatch.setattr(demo, "run_all", lambda terraform, tflint, trivy: results)
    monkeypatch.setattr(demo, "BUILD_DIR", tmp_path / "build")

    assert demo.main(["--no-write"]) == 1
    console = capsys.readouterr().out
    checkov_line = next(line for line in console.splitlines() if "fixture.checkov" in line)
    trivy_line = next(line for line in console.splitlines() if "fixture.trivy" in line)
    assert "HCL: UNAVAILABLE" in checkov_line and "plan: NOT RUN" in checkov_line
    assert "HCL: MISSING" in trivy_line and "plan: n/a" in trivy_line

    markdown = demo.render_report_md(results)
    assert "| fixture | UNAVAILABLE | NOT RUN |" in markdown
    assert "| fixture | MISSING | not scanned |" in markdown
    assert demo.main(["--json", "--no-write"]) == 1
    assert json.loads(capsys.readouterr().out) == results
    assert results["negative_control"][0]["failed_in_hcl_scan"] is False
    assert results["negative_control"][0]["failed_in_plan_scan"] is False
    assert results["negative_control"][1]["failed_in_plan_scan"] is None


@pytest.fixture
def scratch_build_dir(monkeypatch, tmp_path):
    """main() records its run in the build folder. Tests that call main() with fake
    results must not overwrite the record of the real run."""
    monkeypatch.setattr(demo, "BUILD_DIR", tmp_path / "build")
    return tmp_path / "build"


def test_json_flag_prints_the_results_document(monkeypatch, capsys, results, scratch_build_dir):
    monkeypatch.setattr(demo, "find_tool", lambda name, override=None: name)
    monkeypatch.setattr(demo, "run_all", lambda terraform, tflint, trivy: results)
    exit_code = demo.main(["--json", "--no-write"])
    printed = json.loads(capsys.readouterr().out)
    assert printed == json.loads(json.dumps(results))
    assert exit_code == 0


def test_exit_code_is_1_when_the_verdict_is_not_ok(monkeypatch, capsys, results, scratch_build_dir):
    broken = json.loads(json.dumps(results))
    broken["verdict"]["ok"] = False
    monkeypatch.setattr(demo, "find_tool", lambda name, override=None: name)
    monkeypatch.setattr(demo, "run_all", lambda terraform, tflint, trivy: broken)
    assert demo.main(["--no-write"]) == 1
    assert "RESULT: NOT OK" in capsys.readouterr().out
    assert json.loads((scratch_build_dir / "last_run.json").read_text(encoding="utf-8"))["verdict"]["ok"] is False


# --- Errors are understandable and non-zero --------------------------------------------


def test_missing_tool_gives_a_clear_error_and_exit_code_2(monkeypatch, capsys, scratch_build_dir):
    monkeypatch.setenv("PATH", "")
    for env_var in demo.TOOL_ENV.values():
        monkeypatch.delenv(env_var, raising=False)
    assert demo.main(["--no-write"]) == 2
    err = capsys.readouterr().err
    assert "terraform was not found on PATH" in err
    assert "TERRAFORM_BIN" in err


def test_bad_tool_override_is_rejected(monkeypatch):
    monkeypatch.setenv("TRIVY_BIN", str(ROOT / "no-such-binary"))
    with pytest.raises(demo.GateError, match="TRIVY_BIN"):
        demo.find_tool("trivy")


def test_tool_override_by_environment_variable(monkeypatch, tools):
    monkeypatch.setenv("TERRAFORM_BIN", tools["terraform"])
    monkeypatch.setenv("PATH", "")
    assert Path(demo.find_tool("terraform")) == Path(tools["terraform"]).resolve()


# --- No real AWS credentials can reach a child process ---------------------------------


def test_child_environment_drops_real_aws_settings(monkeypatch):
    monkeypatch.setenv("AWS_PROFILE", "real-profile")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "real-token")
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "real-key-id")
    env = demo.offline_env()
    assert "AWS_PROFILE" not in env
    assert "AWS_SESSION_TOKEN" not in env
    assert env["AWS_ACCESS_KEY_ID"] == "offline-plan-placeholder"
    assert env["AWS_SECRET_ACCESS_KEY"] == "offline-plan-placeholder"
    assert env["AWS_SHARED_CREDENTIALS_FILE"] == os.devnull
    assert env["AWS_CONFIG_FILE"] == os.devnull
    assert env["AWS_EC2_METADATA_DISABLED"] == "true"


# --- Parsers ---------------------------------------------------------------------------


def test_parse_checkov_sorts_and_keeps_suppression_reasons():
    report = {
        "check_type": "terraform",
        "results": {
            "passed_checks": [{"check_id": "CKV_B", "resource": "r2"}, {"check_id": "CKV_A", "resource": "r1"}],
            "failed_checks": [{"check_id": "CKV_F", "resource": "r1", "check_name": "bad thing"}],
            "skipped_checks": [{"check_id": "CKV_S", "resource": "r1", "check_result": {"suppress_comment": " why "}}],
            "parsing_errors": [],
        },
    }
    parsed = demo.parse_checkov(json.dumps(report))
    assert [p["id"] for p in parsed["passed"]] == ["CKV_A", "CKV_B"]
    assert parsed["failed"] == [{"id": "CKV_F", "resource": "r1", "name": "bad thing"}]
    assert parsed["skipped"] == [{"id": "CKV_S", "resource": "r1", "reason": "why"}]


def test_parse_checkov_rejects_output_with_no_results():
    assert demo.parse_checkov("not json") is None
    assert demo.parse_checkov(json.dumps({"passed": 0, "failed": 0})) is None


def test_parse_trivy_counts_passes_and_lists_failures():
    report = {
        "Results": [
            {"Misconfigurations": [{"ID": "AWS-0001", "Status": "PASS"}]},
            {
                "Misconfigurations": [
                    {"ID": "AWS-0090", "Status": "FAIL", "Title": "t", "Severity": "MEDIUM", "CauseMetadata": {"Resource": "aws_s3_bucket.b"}},
                    {"ID": "AWS-0086", "Status": "FAIL", "Title": "t", "Severity": "HIGH", "CauseMetadata": {"Resource": "aws_s3_bucket.a"}},
                ]
            },
        ]
    }
    parsed = demo.parse_trivy(json.dumps(report))
    assert parsed["passed"] == [{"id": "AWS-0001", "resource": ""}]
    assert parsed["passed_ids"] == ["AWS-0001"]
    assert [f["id"] for f in parsed["failed"]] == ["AWS-0086", "AWS-0090"]


def test_parse_terraform_test_reads_runs_and_summary():
    stream = "\n".join(
        [
            json.dumps({"type": "version", "terraform": "1.17.2"}),
            json.dumps({"type": "test_run", "test_run": {"path": "tests\\a.tftest.hcl", "run": "one", "progress": "starting"}}),
            json.dumps({"type": "test_run", "test_run": {"path": "tests\\a.tftest.hcl", "run": "one", "progress": "complete", "status": "pass"}}),
            json.dumps({"type": "test_run", "test_run": {"path": "tests\\a.tftest.hcl", "run": "two", "progress": "complete", "status": "fail"}}),
            "not json at all",
            json.dumps({"type": "test_summary", "test_summary": {"status": "fail", "passed": 1, "failed": 1, "errored": 0, "skipped": 0}}),
        ]
    )
    parsed = demo.parse_terraform_test(stream)
    assert parsed["runs"] == [
        {"file": "tests/a.tftest.hcl", "run": "one", "status": "pass"},
        {"file": "tests/a.tftest.hcl", "run": "two", "status": "fail"},
    ]
    assert parsed["summary"]["failed"] == 1


def test_terraform_test_step_tells_a_verdict_from_a_tool_failure(monkeypatch):
    def fake_run(stdout: str, returncode: int = 1):
        return lambda terraform, args, cwd, env=None: demo.subprocess.CompletedProcess(args, returncode, stdout, "")

    summary = {"type": "test_summary", "test_summary": {"status": "error", "passed": 0, "failed": 0, "errored": 1, "skipped": 0}}
    missing_expected_failure = chr(10).join(
        [
            json.dumps({"type": "test_run", "test_run": {"path": "t.tftest.hcl", "run": "rejects_x", "progress": "complete", "status": "error"}}),
            json.dumps({"type": "diagnostic", "@level": "error", "diagnostic": {"summary": "Missing expected failure"}}),
            json.dumps(summary),
        ]
    )
    monkeypatch.setattr(demo, "run_terraform", fake_run(missing_expected_failure))
    step = demo.step_terraform_test("terraform", "module", "modules/secure-bucket")
    assert step["observed"] == "fail" and step["ok"] is False
    assert "Missing expected failure" in step["summary"]

    plugin_never_started = chr(10).join(
        [
            json.dumps({"type": "diagnostic", "@level": "error", "diagnostic": {"summary": "could not create provider instance"}}),
            json.dumps(summary),
        ]
    )
    monkeypatch.setattr(demo, "run_terraform", fake_run(plugin_never_started))
    step = demo.step_terraform_test("terraform", "module", "modules/secure-bucket")
    assert step["observed"] == "error" and step["ok"] is False

    monkeypatch.setattr(demo, "run_terraform", fake_run("no json here"))
    assert demo.step_terraform_test("terraform", "module", "modules/secure-bucket")["observed"] == "error"


def test_readme_block_is_replaced_in_place(tmp_path, results):
    readme = tmp_path / "README.md"
    readme.write_text(f"before\n\n{demo.README_BEGIN}\nold numbers\n{demo.README_END}\n\nafter\n", encoding="utf-8")
    assert demo.sync_readme(results, readme) is True
    text = readme.read_text(encoding="utf-8")
    assert text.startswith("before\n") and text.endswith("\nafter\n")
    assert "old numbers" not in text
    assert demo.render_readme_block(results) in text
    assert demo.sync_readme(results, readme) is False
