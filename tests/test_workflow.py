"""Static checks on the CI workflow: pinned actions, read-only token, no credentials."""

from __future__ import annotations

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


def test_oidc_deploy_example_is_documentation_only():
    doc = (ROOT / "docs" / "deploy-with-oidc.md").read_text(encoding="utf-8")
    assert "Nothing in this file runs" in doc
    assert "id-token: write" in doc
    assert "aws-access-key-id" not in doc
    assert not (ROOT / ".github" / "workflows" / "deploy.yml").exists()
