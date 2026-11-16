"""Static checks on the CI workflow: pinned actions, read-only token, no credentials."""

from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORKFLOWS = sorted((ROOT / ".github" / "workflows").glob("*.yml"))


def active_lines(text: str) -> list[str]:
    return [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]


def test_there_is_exactly_one_workflow_and_it_is_the_ci_gate():
    assert [w.name for w in WORKFLOWS] == ["ci.yml"]


def test_every_action_is_pinned_to_a_full_commit_sha_with_a_version_comment():
    for workflow in WORKFLOWS:
        uses = [line.strip() for line in active_lines(workflow.read_text(encoding="utf-8")) if "uses:" in line]
        assert uses
        for line in uses:
            assert re.search(r"uses: [\w.-]+/[\w./-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+$", line), line


def test_token_is_read_only_everywhere():
    for workflow in WORKFLOWS:
        text = workflow.read_text(encoding="utf-8")
        assert re.search(r"^permissions:\n  contents: read\n", text, re.MULTILINE)
        lines = active_lines(text)
        assert not any("write" in line for line in lines), "no job may ask for a write permission"
        assert sum(1 for line in lines if line.startswith("permissions:")) == 1


def test_workflow_holds_no_cloud_credentials_and_never_applies():
    for workflow in WORKFLOWS:
        text = "\n".join(active_lines(workflow.read_text(encoding="utf-8")))
        for forbidden in (
            "secrets.",
            "id-token",
            "aws-actions/",
            "AWS_ACCESS_KEY_ID",
            "AWS_SECRET_ACCESS_KEY",
            "role-to-assume",
            "terraform apply",
            "pull_request_target",
        ):
            assert forbidden not in text, f"{workflow.name} must not contain '{forbidden}'"


def test_workflow_calls_the_same_entry_point_as_a_laptop():
    text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    assert "python demo.py" in text
    assert "python -m pytest" in text
    assert "actionlint" in text
    assert "--require-hashes" in text


def test_tool_installer_pins_a_version_and_checksum_for_each_tool():
    text = (ROOT / "ci" / "install-tools.sh").read_text(encoding="utf-8")
    for tool in ("TERRAFORM", "TFLINT", "TRIVY", "ACTIONLINT"):
        assert re.search(rf'^{tool}_VERSION="\d+\.\d+\.\d+"$', text, re.MULTILINE)
        assert re.search(rf'^{tool}_SHA256="[0-9a-f]{{64}}"$', text, re.MULTILINE)
    assert "sha256sum --check --strict" in text


def workflow_job_names() -> set[str]:
    """Each job's display name, which is the status check context GitHub reports."""
    text = (ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8")
    jobs_section = text.split("\njobs:\n", 1)[1]
    job_ids = re.findall(r"^  ([A-Za-z0-9_-]+):\s*$", jobs_section, re.MULTILINE)
    names = set(re.findall(r"^    name: (.+)$", jobs_section, re.MULTILINE))
    assert len(names) == len(job_ids), "every job needs an explicit name: so its check context is stable"
    return {n.strip().strip('"') for n in names}


def test_ruleset_requires_exactly_the_checks_the_workflow_produces():
    """A required check that no job produces would block every merge. A job that is not
    required blocks nothing. Both directions are checked."""
    ruleset = json.loads((ROOT / ".github" / "rulesets" / "main.json").read_text(encoding="utf-8"))
    rules = {r["type"]: r for r in ruleset["rules"]}
    contexts = {c["context"] for c in rules["required_status_checks"]["parameters"]["required_status_checks"]}
    assert contexts == workflow_job_names() == {"Offline checks and policy gate"}


def test_ruleset_protects_the_default_branch_with_no_bypass():
    ruleset = json.loads((ROOT / ".github" / "rulesets" / "main.json").read_text(encoding="utf-8"))
    assert ruleset["target"] == "branch"
    assert ruleset["enforcement"] == "active"
    assert ruleset["bypass_actors"] == []
    assert ruleset["conditions"]["ref_name"]["include"] == ["~DEFAULT_BRANCH"]
    rules = {r["type"]: r for r in ruleset["rules"]}
    assert {"deletion", "non_fast_forward", "pull_request", "required_status_checks"} <= set(rules)
    checks = rules["required_status_checks"]["parameters"]
    assert checks["strict_required_status_checks_policy"] is True
    # 15368 is the GitHub Actions app (gh api apps/github-actions). Pinning it means a
    # status posted by some other integration under the same name does not count.
    assert all(c["integration_id"] == 15368 for c in checks["required_status_checks"])


def test_readme_says_the_ruleset_is_not_applied_and_how_to_apply_it():
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    assert "gh api --method POST repos/<owner>/cloud-baseline/rulesets --input .github/rulesets/main.json" in readme
    assert "The ruleset is not applied" in readme


def test_oidc_deploy_example_is_documentation_only():
    doc = (ROOT / "docs" / "deploy-with-oidc.md").read_text(encoding="utf-8")
    assert "Nothing in this file runs" in doc
    assert "id-token: write" in doc
    assert "aws-access-key-id" not in doc
    assert not (ROOT / ".github" / "workflows" / "deploy.yml").exists()
