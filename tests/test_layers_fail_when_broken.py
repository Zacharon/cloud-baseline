"""Each non-scanner layer must be shown failing, not only passing.

The policy scanners have examples/insecure as their negative control. These tests are
the negative controls for the other layers: formatting, linting, the Terraform test
suite and the apply guard. Each test copies real files to a temporary folder, breaks
one thing, and requires the layer to notice. Nothing in the repository is modified.
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

import demo

ROOT = Path(__file__).resolve().parent.parent
MODULE = ROOT / "modules" / "secure-bucket"
INSECURE = ROOT / "examples" / "insecure"


def copy_terraform_dir(source: Path, dest: Path) -> Path:
    shutil.copytree(source, dest, ignore=shutil.ignore_patterns(".terraform"))
    return dest


def env_reusing_init(source: Path) -> dict[str, str]:
    """Point the copy at the provider that `terraform init` already installed for the
    original directory, so the copy needs no init and no second provider download."""
    data_dir = source / ".terraform"
    if not data_dir.exists():
        pytest.fail(f"{source} is not initialised. Run `python demo.py` once first.", pytrace=False)
    env = demo.offline_env()
    env["TF_DATA_DIR"] = str(data_dir)
    return env


def replace_once(path: Path, old: str, new: str) -> None:
    text = path.read_text(encoding="utf-8")
    assert text.count(old) >= 1, f"mutation target not found in {path.name}: {old!r}"
    path.write_text(text.replace(old, new, 1), encoding="utf-8")


# --- terraform fmt ---------------------------------------------------------------------


def test_fmt_check_fails_on_unformatted_file(tools, tmp_path):
    (tmp_path / "bad.tf").write_text('variable   "x" {\ntype=string\n}\n', encoding="utf-8")
    step = demo.step_fmt(tools["terraform"], tmp_path)
    assert step["observed"] == "fail"
    assert step["details"]["unformatted"] == ["bad.tf"]


# --- tflint ----------------------------------------------------------------------------


def test_tflint_fails_on_unused_variable(tools, tmp_path):
    copy = copy_terraform_dir(MODULE, tmp_path / "module")
    with (copy / "variables.tf").open("a", encoding="utf-8") as handle:
        handle.write('\nvariable "never_used" {\n  description = "Nothing reads this."\n  type        = string\n}\n')
    step = demo.step_tflint(tools["tflint"], "mutant", copy)
    assert step["observed"] == "fail"
    assert "terraform_unused_declarations" in {i["rule"] for i in step["details"]["issues"]}


# --- terraform test: weaken the module, the matching run must fail ----------------------

MUTATIONS = [
    pytest.param(
        "main.tf",
        "  restrict_public_buckets = true",
        "  restrict_public_buckets = false",
        "public_access_is_fully_blocked",
        id="public-access-block-flag-off",
    ),
    pytest.param(
        "main.tf",
        'Condition = { Bool = { "aws:SecureTransport" = "false" } }',
        'Condition = { Bool = { "aws:SecureTransport" = "true" } }',
        "non_tls_requests_are_denied",
        id="tls-deny-inverted",
    ),
    # Sprint review, 2026-11-21: the TLS-version denies were checked for their
    # version on one bucket and their count on the other, so each of these passed.
    pytest.param(
        "main.tf",
        '    Resource  = [local.bucket_arn, "${local.bucket_arn}/*"]\n    Condition = { NumericLessThan = { "s3:TlsVersion" = "1.2" } }',
        '    Resource  = ["${local.bucket_arn}/public/*"]\n    Condition = { NumericLessThan = { "s3:TlsVersion" = "1.2" } }',
        "non_tls_requests_are_denied",
        id="tls-version-deny-narrowed-to-one-prefix",
    ),
    pytest.param(
        "main.tf",
        '      NumericLessThan = { "s3:TlsVersion" = "1.2" }\n      BoolIfExists',
        '      NumericLessThan = { "s3:TlsVersion" = "1.0" }\n      BoolIfExists',
        "non_tls_requests_are_denied",
        id="log-bucket-tls-minimum-lowered",
    ),
    # Repair review, 2026-11-22: an extra key inside the condition block narrows when
    # a deny applies, and the assertions checked only the one key they expected.
    pytest.param(
        "main.tf",
        'Condition = { NumericLessThan = { "s3:TlsVersion" = "1.2" } }',
        'Condition = { NumericLessThan = { "s3:TlsVersion" = "1.2", "s3:signatureAge" = "600000" } }',
        "non_tls_requests_are_denied",
        id="tls-version-deny-narrowed-by-an-extra-key",
    ),
    pytest.param(
        "main.tf",
        'Condition = { Bool = { "aws:SecureTransport" = "false" } }',
        'Condition = { Bool = { "aws:SecureTransport" = "false", "aws:ViaAWSService" = "false" } }',
        "non_tls_requests_are_denied",
        id="plain-http-deny-narrowed-by-an-extra-key",
    ),
    # Second repair review: the same two cases on the log bucket, so each of the four
    # one-key assertions is guarded by a mutation of its own.
    pytest.param(
        "main.tf",
        '      NumericLessThan = { "s3:TlsVersion" = "1.2" }\n      BoolIfExists',
        '      NumericLessThan = { "s3:TlsVersion" = "1.2", "s3:signatureAge" = "600000" }\n      BoolIfExists',
        "non_tls_requests_are_denied",
        id="log-bucket-tls-version-deny-narrowed-by-an-extra-key",
    ),
    pytest.param(
        "main.tf",
        '      Bool         = { "aws:SecureTransport" = "false" }',
        '      Bool         = { "aws:SecureTransport" = "false", "aws:ViaAWSService" = "false" }',
        "non_tls_requests_are_denied",
        id="log-bucket-plain-http-deny-narrowed-by-an-extra-key",
    ),
    pytest.param(
        "main.tf",
        '    status = "Enabled"\n  }\n}',
        '    status = "Suspended"\n  }\n}',
        "versioning_is_enabled",
        id="versioning-suspended",
    ),
    pytest.param(
        "iam.tf",
        'Action   = ["s3:GetObject"]',
        'Action   = ["s3:*"]',
        "reader_policy_is_least_privilege",
        id="reader-gets-wildcard-action",
    ),
    pytest.param(
        "admin_lock_actions.json",
        '    {"action": "s3:PutBucketRequestPayment", "why": "Requester Pays on the log bucket stops log delivery (S3 logging guide: the destination must not have Requester Pays enabled)."},\n',
        "",
        "admin_lock_denies_everyone_but_the_named_roles",
        id="admin-lock-drops-requester-pays",
    ),
    pytest.param(
        "variables.tf",
        'can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:(role|user)/[A-Za-z0-9+=,.@_/-]+$", arn))',
        "true",
        "rejects_account_root_reader_principal",
        id="principal-arn-validation-removed",
    ),
]


@pytest.mark.parametrize("file_name, old, new, failing_run", MUTATIONS)
def test_terraform_test_catches_a_weakened_module(tools, tmp_path, file_name, old, new, failing_run):
    copy = copy_terraform_dir(MODULE, tmp_path / "module")
    replace_once(copy / file_name, old, new)
    step = demo.step_terraform_test(tools["terraform"], "mutant", copy, env=env_reusing_init(MODULE))
    assert step["observed"] == "fail", f"the test suite still passed after: {old!r} -> {new!r} ({step['summary']})"
    statuses = {r["run"]: r["status"] for r in step["details"]["runs"]}
    # "fail" is a failed assertion. "error" is how Terraform reports a run whose
    # expected validation failure did not happen.
    assert statuses.get(failing_run) in ("fail", "error"), f"expected run '{failing_run}' to fail, got {statuses}"


# --- the apply guard on the insecure example --------------------------------------------


def test_apply_guard_test_fails_if_the_guard_is_removed(tools, tmp_path):
    """If the guard stops firing, the test that expects its refusal must stop passing.
    The provider is mocked, so nothing is created."""
    copy = copy_terraform_dir(INSECURE, tmp_path / "insecure")
    # Flip the comparison, so the condition holds for every real id and the guard never fires.
    replace_once(
        copy / "main.tf",
        'condition     = self.id == "never-apply-the-insecure-example"',
        'condition     = self.id != "never-apply-the-insecure-example"',
    )
    step = demo.step_terraform_test(tools["terraform"], "mutant", copy, env=env_reusing_init(INSECURE))
    assert step["observed"] == "fail", step["summary"]
    statuses = {r["run"]: r["status"] for r in step["details"]["runs"]}
    # With the guard gone the simulated apply carries on into the mocked AWS resources
    # and ends some other way, so the run that expects the guard's refusal cannot pass.
    assert statuses.get("apply_is_refused_by_the_guard") in ("fail", "error")
    assert "must never be applied" not in step["summary"]
