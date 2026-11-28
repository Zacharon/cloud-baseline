#!/usr/bin/env python3
"""Run every offline check in this repository and report what happened.

    python demo.py            human-readable table, writes reports/
    python demo.py --json     the same results as JSON on stdout

The checks run against three Terraform directories:

    modules/secure-bucket   the module, with its `terraform test` suite
    examples/secure         the module instantiated; the gate must PASS here
    examples/insecure       the negative control; the gate must FAIL here

Nothing is applied to AWS. No AWS credentials are read: every Terraform call runs with
placeholder credentials and with the shared AWS config files pointed at the null
device, so a real profile on the machine cannot be picked up by accident.

Exit code 0 means every step did what was expected of it, including the policy
scanners failing on the insecure example with every expected (check, resource) pair,
and each custom rule passing on every secure resource it applies to. Exit code 1
means at least one step did something else. Exit code 2 means the run could not start
(a tool is missing).

CI calls this same script, so local and CI results come from one code path.
"""

from __future__ import annotations

import argparse
import importlib.metadata
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent
BUILD_DIR = ROOT / ".build"
REPORTS_DIR = ROOT / "reports"
README = ROOT / "README.md"

MODULE_DIR = "modules/secure-bucket"
SECURE_DIR = "examples/secure"
INSECURE_DIR = "examples/insecure"
SECURE_VAR_FILE = "examples/secure/offline.tfvars"
EXPECTED_FINDINGS = ROOT / INSECURE_DIR / "expected_findings.json"

CHECKOV_CONFIG = ".checkov.yaml"
TRIVY_CONFIG = "trivy.yaml"
TFLINT_CONFIG = ".tflint.hcl"
CHECKOV_HCL_CHECK = "Checkov (HCL)"
CHECKOV_PLAN_CHECK = "Checkov (plan JSON)"
TRIVY_HCL_CHECK = "Trivy config (HCL)"
NOT_RUN_PREFIX = "not run: "

# The custom rules in policy/checkov, and the resource types each applies to. On the
# secure example each rule must PASS on every resource of those types in the plan, in
# both Checkov scans. On the insecure example each must give a definite result on every
# such resource. A rule that returns UNKNOWN for one resource cannot hide behind
# another resource that passed.
CUSTOM_RULES = {
    "CKV2_CB_1": {
        "name": "Every S3 bucket has a public access block with all four settings on",
        "resource_types": ("aws_s3_bucket",),
    },
    "CKV2_CB_2": {
        "name": "Buckets, IAM roles and IAM policies carry non-blank Owner, Environment and DataClassification tags",
        "resource_types": ("aws_s3_bucket", "aws_iam_role", "aws_iam_policy"),
    },
    "CKV2_CB_3": {
        "name": "Every S3 bucket has a bucket policy attached",
        "resource_types": ("aws_s3_bucket",),
    },
    "CKV_CB_4": {
        "name": "Every S3 bucket policy denies requests that are not sent over TLS",
        "resource_types": ("aws_s3_bucket_policy",),
    },
}

# The one exception to "every pair must pass in both scans", stated in full. The
# module's two bucket policies add the optional admin-lock statements with concat().
# Probed in this repo: Checkov's HCL evaluator leaves any concat(), conditional or for
# expression in a statement list as unevaluated text, so CKV_CB_4 cannot read these two
# policies in the HCL scan and returns UNKNOWN. Each pair below must therefore not FAIL
# in the HCL scan, and must PASS in the plan scan, which holds the resolved JSON. A test
# keeps this list to exactly these two pairs.
DEFERRED_TO_PLAN_SCAN = {
    ("CKV_CB_4", "module.bucket.aws_s3_bucket_policy.this"): "policy assembled with concat(); the HCL evaluator does not resolve it",
    ("CKV_CB_4", "module.bucket.aws_s3_bucket_policy.logs"): "policy assembled with concat(); the HCL evaluator does not resolve it",
}

# tool name -> environment variable that overrides the PATH lookup
TOOL_ENV = {
    "terraform": "TERRAFORM_BIN",
    "tflint": "TFLINT_BIN",
    "trivy": "TRIVY_BIN",
}

README_BEGIN = "<!-- BEGIN GENERATED RESULTS (python demo.py) -->"
README_END = "<!-- END GENERATED RESULTS -->"

PLUGIN_START_TIMEOUT = "timeout while waiting for plugin to start"


class GateError(Exception):
    """The run cannot start or continue. The message is shown to the user as is."""


# --------------------------------------------------------------------------------------
# Running tools
# --------------------------------------------------------------------------------------


def find_tool(name: str, override: str | None = None) -> str:
    """Return the path of a tool: explicit flag, then env var, then PATH."""
    env_var = TOOL_ENV[name]
    candidate = override or os.environ.get(env_var)
    if candidate:
        resolved = shutil.which(candidate) or (candidate if Path(candidate).is_file() else None)
        if not resolved:
            raise GateError(f"{name}: '{candidate}' (from --{name} or {env_var}) is not an executable file.")
        return str(Path(resolved).resolve())
    found = shutil.which(name)
    if not found:
        raise GateError(
            f"{name} was not found on PATH. Install it, or point to the binary with --{name} or the "
            f"{env_var} environment variable."
        )
    return found


def checkov_command() -> list[str]:
    """Checkov is a Python package, so it runs under the interpreter running this script."""
    try:
        importlib.metadata.version("checkov")
    except importlib.metadata.PackageNotFoundError as exc:
        raise GateError(
            "Checkov is not installed for this Python interpreter. Create the virtual environment, "
            "run `pip install -r requirements.txt`, and run demo.py with that environment's python."
        ) from exc
    return [sys.executable, "-m", "checkov.main"]


def offline_env() -> dict[str, str]:
    """Environment for every child process: no real AWS credentials can reach a tool."""
    env = {k: v for k, v in os.environ.items() if not k.upper().startswith("AWS_")}
    env.update(
        {
            # Placeholders. The offline plan never sends them anywhere.
            "AWS_ACCESS_KEY_ID": "offline-plan-placeholder",
            "AWS_SECRET_ACCESS_KEY": "offline-plan-placeholder",
            "AWS_EC2_METADATA_DISABLED": "true",
            "AWS_SHARED_CREDENTIALS_FILE": os.devnull,
            "AWS_CONFIG_FILE": os.devnull,
            "TF_IN_AUTOMATION": "1",
            "TF_INPUT": "0",
            "CHECKPOINT_DISABLE": "1",
            "PYTHONUTF8": "1",
            "NO_COLOR": "1",
        }
    )
    return env


def run(cmd: list[str], cwd: Path | str = ROOT, env: dict[str, str] | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env or offline_env(),
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        check=False,
    )


def run_terraform(
    terraform: str, args: list[str], cwd: Path | str, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess[str]:
    """Run Terraform, retrying once if the provider plugin was too slow to start.

    That one error is the machine being short of memory, not a finding. Any other
    failure is returned to the caller untouched.
    """
    proc = run([terraform, *args], cwd=cwd, env=env)
    if proc.returncode != 0 and PLUGIN_START_TIMEOUT in (proc.stdout + proc.stderr):
        log("    provider plugin was slow to start; retrying once")
        proc = run([terraform, *args], cwd=cwd, env=env)
    return proc


def log(message: str) -> None:
    print(message, file=sys.stderr, flush=True)


def posix(path: str) -> str:
    return path.replace("\\", "/").lstrip("/")


def last_lines(text: str, count: int = 6) -> str:
    lines = [line.rstrip() for line in text.strip().splitlines() if line.strip()]
    return "\n".join(lines[-count:])


def save_raw(name: str, text: str) -> None:
    BUILD_DIR.mkdir(exist_ok=True)
    (BUILD_DIR / name).write_text(text, encoding="utf-8")


# --------------------------------------------------------------------------------------
# Step results
# --------------------------------------------------------------------------------------


def make_step(
    target: str,
    check: str,
    expected: str,
    observed: str,
    summary: str,
    ok: bool | None = None,
    **details: Any,
) -> dict[str, Any]:
    """One row of the results table.

    expected / observed are "pass" or "fail"; observed can also be "error" when the tool
    itself did not run cleanly. ok means the step did what was expected of it.
    """
    if ok is None:
        ok = observed == expected
    return {
        "target": target,
        "check": check,
        "expected": expected,
        "observed": observed,
        "ok": bool(ok),
        "summary": summary,
        "details": details,
    }


def skipped_step(target: str, check: str, expected: str, reason: str) -> dict[str, Any]:
    return make_step(target, check, expected, "error", NOT_RUN_PREFIX + reason, ok=False)


# --------------------------------------------------------------------------------------
# Terraform steps
# --------------------------------------------------------------------------------------


def step_fmt(terraform: str, directory: Path | str = ROOT, target: str = "repo") -> dict[str, Any]:
    proc = run_terraform(terraform, ["fmt", "-check", "-recursive", "-no-color"], cwd=directory)
    unformatted = sorted(posix(line.strip()) for line in proc.stdout.splitlines() if line.strip())
    if proc.returncode == 0:
        return make_step(target, "terraform fmt -check", "pass", "pass", "all files formatted")
    if proc.returncode == 3:
        return make_step(
            target,
            "terraform fmt -check",
            "pass",
            "fail",
            f"{len(unformatted)} file(s) need formatting",
            unformatted=unformatted,
        )
    return make_step(target, "terraform fmt -check", "pass", "error", last_lines(proc.stderr or proc.stdout, 3))


def step_init(terraform: str, target: str, directory: str) -> dict[str, Any]:
    # -lockfile=readonly: the committed lock file decides the provider build. If it does
    # not cover this platform or its hashes do not match, init fails instead of quietly
    # rewriting the file.
    proc = run_terraform(
        terraform, ["init", "-input=false", "-no-color", "-lockfile=readonly", "-backend=false"], cwd=ROOT / directory
    )
    if proc.returncode == 0:
        return make_step(target, "terraform init (lock file read-only)", "pass", "pass", "providers match the lock file")
    return make_step(
        target, "terraform init (lock file read-only)", "pass", "error", last_lines(proc.stderr or proc.stdout, 4)
    )


def step_validate(terraform: str, target: str, directory: str) -> dict[str, Any]:
    proc = run_terraform(terraform, ["validate", "-json"], cwd=ROOT / directory)
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        return make_step(target, "terraform validate", "pass", "error", last_lines(proc.stderr or proc.stdout, 4))
    if data.get("valid"):
        return make_step(target, "terraform validate", "pass", "pass", "configuration is valid")
    messages = sorted(d.get("summary", "") for d in data.get("diagnostics", []) if d.get("severity") == "error")
    return make_step(
        target, "terraform validate", "pass", "fail", f"{data.get('error_count', 0)} error(s)", errors=messages
    )


def parse_terraform_test(stdout: str) -> dict[str, Any]:
    """Read the machine-readable stream that `terraform test -json` prints."""
    runs: list[dict[str, str]] = []
    summary: dict[str, Any] | None = None
    errors: list[str] = []
    for line in stdout.splitlines():
        try:
            event = json.loads(line)
        except ValueError:
            continue
        kind = event.get("type")
        if kind == "test_run" and event["test_run"].get("progress") == "complete":
            info = event["test_run"]
            runs.append({"file": posix(info["path"]), "run": info["run"], "status": info["status"]})
        elif kind == "test_summary":
            summary = event["test_summary"]
        elif kind == "diagnostic" and event.get("@level") == "error":
            errors.append(event.get("diagnostic", {}).get("summary", event.get("@message", "")))
    return {"runs": runs, "summary": summary, "errors": errors}


def step_terraform_test(
    terraform: str,
    target: str,
    directory: Path | str,
    env: dict[str, str] | None = None,
    extra_args: list[str] | None = None,
) -> dict[str, Any]:
    check = "terraform test (mocked provider)"
    proc = run_terraform(terraform, ["test", "-json", *(extra_args or [])], cwd=ROOT / directory, env=env)
    parsed = parse_terraform_test(proc.stdout)
    summary = parsed["summary"]
    if summary is None:
        return make_step(target, check, "pass", "error", last_lines(proc.stderr or proc.stdout, 4))
    counts = {k: summary.get(k, 0) for k in ("passed", "failed", "errored", "skipped")}
    text = f"{counts['passed']} passed, {counts['failed']} failed, {counts['errored']} errored, {counts['skipped']} skipped"
    # A run that finishes with "fail" or "error" is a verdict from the test suite (an
    # assertion failed, or an expected failure did not happen). No finished run at all
    # means Terraform itself could not run the suite.
    verdicts = [r for r in parsed["runs"] if r["status"] in ("fail", "error")]
    if summary.get("status") == "pass" and proc.returncode == 0 and counts["passed"] > 0:
        observed = "pass"
    elif verdicts:
        observed = "fail"
    else:
        observed = "error"
    if observed != "pass" and parsed["errors"]:
        text += "; " + parsed["errors"][0]
    return make_step(target, check, "pass", observed, text, counts=counts, runs=parsed["runs"])


def step_tflint(tflint: str, target: str, directory: Path | str) -> dict[str, Any]:
    proc = run(
        [tflint, "--config", str(ROOT / TFLINT_CONFIG), "--chdir", str(ROOT / directory), "--format", "json"],
        cwd=ROOT,
    )
    try:
        data = json.loads(proc.stdout)
    except ValueError:
        return make_step(target, "tflint", "pass", "error", last_lines(proc.stderr or proc.stdout, 4))
    issues = sorted(
        {(i["rule"]["name"], posix(i["range"]["filename"]), i["message"]) for i in data.get("issues", [])}
    )
    errors = [e.get("message", "") for e in data.get("errors", [])]
    if errors:
        return make_step(target, "tflint", "pass", "error", errors[0], errors=errors)
    if issues:
        return make_step(
            target,
            "tflint",
            "pass",
            "fail",
            f"{len(issues)} issue(s)",
            issues=[{"rule": r, "file": f, "message": m} for r, f, m in issues],
        )
    return make_step(target, "tflint", "pass", "pass", "no issues")


def step_plan(terraform: str, target: str, directory: str, var_file: str | None) -> tuple[dict[str, Any], Path | None]:
    """Produce a plan with no credentials and convert it to JSON for the scanners."""
    check = "terraform plan (offline, no credentials)"
    BUILD_DIR.mkdir(exist_ok=True)
    plan_file = BUILD_DIR / f"{target}.tfplan"
    plan_json = BUILD_DIR / f"{target}.plan.json"
    args = ["plan", "-input=false", "-no-color", "-refresh=false", "-lock=false", f"-out={plan_file}"]
    if var_file:
        args.append(f"-var-file={ROOT / var_file}")
    proc = run_terraform(terraform, args, cwd=ROOT / directory)
    if proc.returncode != 0:
        return make_step(target, check, "pass", "error", last_lines(proc.stderr or proc.stdout, 4)), None
    show = run_terraform(terraform, ["show", "-json", str(plan_file)], cwd=ROOT / directory)
    if show.returncode != 0:
        return make_step(target, check, "pass", "error", last_lines(show.stderr or show.stdout, 4)), None
    plan_json.write_text(show.stdout, encoding="utf-8")
    plan = json.loads(show.stdout)
    changes = [c for c in plan.get("resource_changes", []) if c.get("type", "").startswith("aws_")]
    creates = sum(1 for c in changes if c["change"]["actions"] == ["create"])
    step = make_step(
        target,
        check,
        "pass",
        "pass",
        f"plan produced: {creates} AWS resources to create",
        aws_resources_to_create=creates,
    )
    return step, plan_json


# --------------------------------------------------------------------------------------
# Policy scanners
# --------------------------------------------------------------------------------------


def parse_checkov(stdout: str) -> dict[str, Any] | None:
    """Reduce Checkov's JSON report to sorted, path-independent facts."""
    try:
        data = json.loads(stdout)
    except ValueError:
        return None
    reports = data if isinstance(data, list) else [data]
    passed: list[dict[str, str]] = []
    failed: list[dict[str, str]] = []
    skipped: list[dict[str, str]] = []
    parsing_errors = 0
    seen_results = False
    for report in reports:
        results = report.get("results")
        if results is None:
            continue
        seen_results = True
        parsing_errors += len(results.get("parsing_errors") or [])
        for item in results.get("passed_checks", []):
            passed.append({"id": item["check_id"], "resource": item["resource"]})
        for item in results.get("failed_checks", []):
            failed.append({"id": item["check_id"], "resource": item["resource"], "name": item["check_name"]})
        for item in results.get("skipped_checks", []):
            reason = (item.get("check_result") or {}).get("suppress_comment") or ""
            skipped.append({"id": item["check_id"], "resource": item["resource"], "reason": reason.strip()})
    if not seen_results:
        return None

    def key(item: dict[str, str]) -> tuple[str, str]:
        return (item["id"], item["resource"])

    return {
        "passed": sorted(passed, key=key),
        "failed": sorted(failed, key=key),
        "skipped": sorted(skipped, key=key),
        "parsing_errors": parsing_errors,
    }


Pair = tuple[str, str]  # (check ID, resource address)


def pair_text(pair: Pair) -> str:
    return f"{pair[0]} on {pair[1]}"


def applicable_custom_pairs(plan_json: Path | None) -> list[Pair]:
    """Every (custom rule, resource) the rule applies to, read from the plan.

    A scanner reports a result only for what it evaluated. A rule that returns UNKNOWN,
    or never runs on a resource, leaves no trace in its report. Listing the resources
    from the plan is what makes that absence visible.
    """
    if plan_json is None or not plan_json.exists():
        return []
    plan = json.loads(plan_json.read_text(encoding="utf-8"))
    pairs = set()
    for change in plan.get("resource_changes", []):
        if change.get("mode") != "managed":
            continue
        for rule_id, rule in CUSTOM_RULES.items():
            if change.get("type") in rule["resource_types"]:
                pairs.add((rule_id, change["address"]))
    return sorted(pairs)


def judge_scan(
    target: str,
    check: str,
    expected: str,
    passed: list[dict[str, str]],
    failed: list[dict[str, str]],
    skipped: list[dict[str, str]],
    passed_count: int,
    suppressed: int,
    must_pass: list[Pair] | None = None,
    must_fail: list[Pair] | None = None,
    must_resolve: list[Pair] | None = None,
    deferred: list[Pair] | None = None,
) -> dict[str, Any]:
    """Turn a scanner's findings into a step. Shared by Checkov and Trivy.

    Every requirement is a (check ID, resource) pair, never a check ID alone: one
    resource passing a rule must not stand in for another resource it did not pass.

    must_pass:    pairs that have to be PASSED (custom rules on the secure example).
                  A pair that failed, was suppressed, or produced no result at all
                  (UNKNOWN) counts against the gate.
    must_fail:    pairs that have to be FAILED (the negative control).
    must_resolve: pairs that have to produce a definite result, pass or fail.
    deferred:     pairs excused from must_pass in this scan only (DEFERRED_TO_PLAN_SCAN).
                  Being listed here does not excuse a FAILED result.
    """
    passed_pairs = {(p["id"], p["resource"]) for p in passed}
    failed_pairs = {(f["id"], f["resource"]) for f in failed}
    skipped_pairs = {(s["id"], s["resource"]) for s in skipped}
    deferred = sorted(set(deferred or []) & set(must_pass or []))
    must_pass = sorted(set(must_pass or []) - set(deferred))
    must_fail = sorted(set(must_fail or []))
    must_resolve = sorted(set(must_resolve or []))

    not_passed = [p for p in must_pass if p not in passed_pairs]
    missing_expected = [p for p in must_fail if p not in failed_pairs]
    unresolved = [p for p in must_resolve if p not in passed_pairs | failed_pairs | skipped_pairs]

    observed = "fail" if failed else "pass"
    ok = observed == expected and not not_passed and not missing_expected and not unresolved
    summary = f"{passed_count} passed, {len(failed)} failed, {suppressed} suppressed"
    if must_pass:
        summary += f"; custom rules passed on {len(must_pass) - len(not_passed)} of {len(must_pass)} resources they apply to"
    if deferred:
        summary += f"; {len(deferred)} deferred to the plan scan: " + ", ".join(pair_text(p) for p in deferred)
    if expected == "fail" and observed == "fail" and must_fail:
        summary += f"; {len(must_fail) - len(missing_expected)} of {len(must_fail)} expected findings failed"
    if not_passed:
        summary += "; custom rule did not pass: " + ", ".join(pair_text(p) for p in not_passed)
    if missing_expected:
        summary += "; expected findings missing: " + ", ".join(pair_text(p) for p in missing_expected)
    if unresolved:
        summary += "; no result (UNKNOWN or not evaluated): " + ", ".join(pair_text(p) for p in unresolved)
    return make_step(
        target,
        check,
        expected,
        observed,
        summary,
        ok=ok,
        passed=passed_count,
        failed=len(failed),
        suppressed=suppressed,
        passed_check_ids=sorted({p[0] for p in passed_pairs}),
        failed_check_ids=sorted({p[0] for p in failed_pairs}),
        failed_pairs=[list(p) for p in sorted(failed_pairs)],
        failed_checks=failed,
        custom_rule_pairs_required=len(must_pass) + len(must_resolve),
        custom_rules_deferred_to_plan_scan=[pair_text(p) for p in deferred],
        custom_rules_not_passed=[pair_text(p) for p in not_passed],
        custom_rules_unresolved=[pair_text(p) for p in unresolved],
        missing_expected=[pair_text(p) for p in missing_expected],
    )


def step_checkov(
    target: str,
    mode: str,
    path: str | Path,
    expected: str,
    var_file: str | None = None,
    must_pass: list[Pair] | None = None,
    must_fail: list[Pair] | None = None,
    must_resolve: list[Pair] | None = None,
    deferred: list[Pair] | None = None,
) -> tuple[dict[str, Any], list[dict[str, str]]]:
    """Run Checkov on an HCL directory (mode "hcl") or a plan JSON file (mode "plan")."""
    check = CHECKOV_HCL_CHECK if mode == "hcl" else CHECKOV_PLAN_CHECK
    cmd = [*checkov_command(), "--config-file", CHECKOV_CONFIG, "--output", "json"]
    if mode == "hcl":
        cmd += ["--directory", str(path), "--framework", "terraform"]
        if var_file:
            cmd += ["--var-file", var_file]
    else:
        # The plan has resolved values but no comments. Pointing Checkov back at the
        # source lets it honour the inline suppressions and report source lines.
        cmd += ["--file", str(path), "--framework", "terraform_plan", "--repo-root-for-plan-enrichment", "."]
    proc = run(cmd, cwd=ROOT)
    save_raw(f"{target}.checkov-{mode}.json", proc.stdout)
    save_raw(f"{target}.checkov-{mode}.stderr.txt", proc.stderr)
    parsed = parse_checkov(proc.stdout)
    if parsed is None or proc.returncode not in (0, 1):
        return make_step(target, check, expected, "error", last_lines(proc.stderr or proc.stdout, 4), ok=False), []
    if parsed["parsing_errors"]:
        return (
            make_step(target, check, expected, "error", f"{parsed['parsing_errors']} file(s) could not be parsed", ok=False),
            [],
        )
    step = judge_scan(
        target,
        check,
        expected,
        passed=parsed["passed"],
        failed=parsed["failed"],
        skipped=parsed["skipped"],
        passed_count=len(parsed["passed"]),
        suppressed=len(parsed["skipped"]),
        must_pass=must_pass,
        must_fail=must_fail,
        must_resolve=must_resolve,
        deferred=deferred,
    )
    return step, parsed["skipped"]


def parse_trivy(text: str) -> dict[str, Any] | None:
    try:
        data = json.loads(text)
    except ValueError:
        return None
    passed: list[dict[str, str]] = []
    failed: list[dict[str, str]] = []
    for result in data.get("Results") or []:
        for item in result.get("Misconfigurations") or []:
            cause = item.get("CauseMetadata") or {}
            if item.get("Status") == "PASS":
                passed.append({"id": item["ID"], "resource": cause.get("Resource", "")})
            elif item.get("Status") == "FAIL":
                failed.append(
                    {
                        "id": item["ID"],
                        "resource": cause.get("Resource", ""),
                        "name": item.get("Title", ""),
                        "severity": item.get("Severity", ""),
                    }
                )
    passed.sort(key=lambda p: (p["id"], p["resource"]))
    failed.sort(key=lambda f: (f["id"], f["resource"]))
    return {"passed": passed, "passed_ids": sorted({p["id"] for p in passed}), "failed": failed}


def step_trivy(
    trivy: str,
    target: str,
    directory: str,
    expected: str,
    var_file: str | None = None,
    must_fail: list[Pair] | None = None,
    suppressed: int = 0,
) -> dict[str, Any]:
    check = TRIVY_HCL_CHECK
    BUILD_DIR.mkdir(exist_ok=True)
    out_file = BUILD_DIR / f"{target}.trivy.json"
    out_file.unlink(missing_ok=True)
    cmd = [trivy, "config", "--config", TRIVY_CONFIG, "--format", "json", "--output", str(out_file)]
    if var_file:
        cmd += ["--tf-vars", var_file]
    cmd.append(directory)
    proc = run(cmd, cwd=ROOT)
    parsed = parse_trivy(out_file.read_text(encoding="utf-8")) if out_file.exists() else None
    if parsed is None or proc.returncode not in (0, 1):
        return make_step(target, check, expected, "error", last_lines(proc.stderr or proc.stdout, 4), ok=False)
    if len(parsed["passed"]) + len(parsed["failed"]) == 0:
        return make_step(target, check, expected, "error", "Trivy evaluated no checks", ok=False)
    return judge_scan(
        target,
        check,
        expected,
        passed=parsed["passed"],
        failed=parsed["failed"],
        skipped=[],
        passed_count=len(parsed["passed"]),
        suppressed=suppressed,
        must_fail=must_fail,
    )


# --------------------------------------------------------------------------------------
# Suppressions
# --------------------------------------------------------------------------------------

CHECKOV_SKIP_RE = re.compile(r"checkov:skip=([A-Za-z0-9_]+)(?::(.*))?$")
TRIVY_IGNORE_RE = re.compile(r"^\s*#\s*trivy:ignore:(\S+)\s*$")
TRIVY_REASON_RE = re.compile(r"^\s*#\s*trivy:ignore reason:\s*(.*)$")
RESOURCE_RE = re.compile(r'^\s*resource\s+"([^"]+)"\s+"([^"]+)"')


def find_suppressions(text: str, file_label: str) -> list[dict[str, str]]:
    """List every inline scanner suppression in one Terraform file, with its reason.

    Checkov:  #checkov:skip=<ID>:<reason>        (inside the resource block)
    Trivy:    # trivy:ignore reason: <reason>    (the line directly above)
              #trivy:ignore:<ID>                 (directly above the resource block)
    """
    found: list[dict[str, str]] = []
    lines = text.splitlines()
    current_resource = ""
    for index, line in enumerate(lines):
        resource = RESOURCE_RE.match(line)
        if resource:
            current_resource = f"{resource.group(1)}.{resource.group(2)}"
        skip = CHECKOV_SKIP_RE.search(line.strip())
        if skip and line.strip().startswith("#"):
            found.append(
                {
                    "tool": "checkov",
                    "id": skip.group(1),
                    "file": file_label,
                    "resource": current_resource,
                    "reason": (skip.group(2) or "").strip(),
                }
            )
        ignore = TRIVY_IGNORE_RE.match(line)
        if ignore:
            reason_match = TRIVY_REASON_RE.match(lines[index - 1]) if index > 0 else None
            next_resource = ""
            for later in lines[index + 1 : index + 4]:
                match = RESOURCE_RE.match(later)
                if match:
                    next_resource = f"{match.group(1)}.{match.group(2)}"
                    break
            found.append(
                {
                    "tool": "trivy",
                    "id": ignore.group(1),
                    "file": file_label,
                    "resource": next_resource,
                    "reason": reason_match.group(1).strip() if reason_match else "",
                }
            )
    return found


def collect_suppressions(directories: list[str]) -> list[dict[str, str]]:
    found: list[dict[str, str]] = []
    for directory in directories:
        for path in sorted((ROOT / directory).rglob("*.tf")):
            if ".terraform" in path.parts:
                continue
            label = posix(str(path.relative_to(ROOT)))
            found.extend(find_suppressions(path.read_text(encoding="utf-8"), label))
    return sorted(found, key=lambda s: (s["tool"], s["id"], s["file"], s["resource"]))


# --------------------------------------------------------------------------------------
# The whole run
# --------------------------------------------------------------------------------------


def load_expected_findings() -> dict[str, Any]:
    return json.loads(EXPECTED_FINDINGS.read_text(encoding="utf-8"))


def tool_versions(terraform: str, tflint: str, trivy: str) -> dict[str, str]:
    versions: dict[str, str] = {}
    proc = run([terraform, "version", "-json"], cwd=ROOT / SECURE_DIR)
    try:
        data = json.loads(proc.stdout)
        versions["terraform"] = data.get("terraform_version", "unknown")
        selections = data.get("provider_selections") or {}
        versions["aws_provider"] = selections.get("registry.terraform.io/hashicorp/aws", "unknown")
    except ValueError:
        versions["terraform"] = versions["aws_provider"] = "unknown"
    proc = run([tflint, "--version"])
    match = re.search(r"TFLint version (\S+)", proc.stdout)
    versions["tflint"] = match.group(1) if match else "unknown"
    proc = run([trivy, "--version"])
    match = re.search(r"Version:\s*(\S+)", proc.stdout)
    versions["trivy"] = match.group(1) if match else "unknown"
    digest = re.search(r"trivy-checks:\S*@(sha256:[0-9a-f]{64})", (ROOT / TRIVY_CONFIG).read_text(encoding="utf-8"))
    versions["trivy_checks_bundle"] = digest.group(1) if digest else "not pinned"
    versions["checkov"] = importlib.metadata.version("checkov")
    return versions


def run_all(terraform: str, tflint: str, trivy: str) -> dict[str, Any]:
    """Run every check and return one results document. Human and JSON output both
    render this same document."""
    checkov_command()  # fail early, with a clear message, if Checkov is missing
    expected = load_expected_findings()
    checkov_must_fail = [(e["id"], e["resource"]) for e in expected["checkov"]]
    trivy_must_fail = [(e["id"], e["resource"]) for e in expected["trivy"]]
    steps: list[dict[str, Any]] = []

    def add(step: dict[str, Any]) -> dict[str, Any]:
        steps.append(step)
        mark = "ok" if step["ok"] else "UNEXPECTED"
        log(f"  [{mark}] {step['target']}: {step['check']} -> {step['observed']} ({step['summary']})")
        return step

    log("Formatting")
    add(step_fmt(terraform))

    ready: dict[str, bool] = {}
    for target, directory in (("module", MODULE_DIR), ("secure", SECURE_DIR), ("insecure", INSECURE_DIR)):
        log(f"Terraform checks: {directory}")
        init = add(step_init(terraform, target, directory))
        ready[target] = init["ok"]
        if not init["ok"]:
            add(skipped_step(target, "terraform validate", "pass", "init failed"))
        else:
            add(step_validate(terraform, target, directory))
        add(step_tflint(tflint, target, directory))
        # Every directory has a terraform test suite: the module's properties, the
        # example root's forwarding of optional inputs, and the insecure apply guard.
        if target in ("module", "secure", "insecure"):
            if init["ok"]:
                add(step_terraform_test(terraform, target, directory))
            else:
                add(skipped_step(target, "terraform test (mocked provider)", "pass", "init failed"))

    suppressions = collect_suppressions([MODULE_DIR, SECURE_DIR])
    trivy_suppressed = sum(1 for s in suppressions if s["tool"] == "trivy")
    checkov_skips: list[dict[str, str]] = []

    for target, directory, var_file, want in (
        ("secure", SECURE_DIR, SECURE_VAR_FILE, "pass"),
        ("insecure", INSECURE_DIR, None, "fail"),
    ):
        log(f"Policy gate: {directory} (expected to {want})")
        must_fail = checkov_must_fail if want == "fail" else []

        plan_json: Path | None = None
        if ready[target]:
            plan_step, plan_json = step_plan(terraform, target, directory, var_file)
            add(plan_step)
        else:
            add(skipped_step(target, "terraform plan (offline, no credentials)", "pass", "init failed"))

        # The custom rules' applicable resources come from the plan. Secure: each must
        # PASS. Insecure: each must give a definite result. Without a plan they are
        # unknown, which is itself recorded as a gap rather than silently skipped.
        applicable = applicable_custom_pairs(plan_json) or [("custom rules", "no plan, so their resources are unknown")]
        must_pass = applicable if want == "pass" else []
        must_resolve = applicable if want == "fail" else []

        step, skips = step_checkov(
            target, "hcl", directory, want, var_file, must_pass, must_fail, must_resolve, deferred=sorted(DEFERRED_TO_PLAN_SCAN)
        )
        add(step)
        checkov_skips += skips

        if plan_json is not None:
            step, skips = step_checkov(target, "plan", plan_json, want, None, must_pass, must_fail, must_resolve)
            add(step)
            checkov_skips += skips
        else:
            add(skipped_step(target, CHECKOV_PLAN_CHECK, want, "no plan was produced"))

        add(
            step_trivy(
                trivy,
                target,
                directory,
                want,
                var_file,
                trivy_must_fail if want == "fail" else [],
                suppressed=trivy_suppressed if target == "secure" else 0,
            )
        )

    return build_results(steps, suppressions, checkov_skips, expected, tool_versions(terraform, tflint, trivy))


def build_results(
    steps: list[dict[str, Any]],
    suppressions: list[dict[str, str]],
    checkov_skips: list[dict[str, str]],
    expected: dict[str, Any],
    versions: dict[str, str],
) -> dict[str, Any]:
    by_key = {(s["target"], s["check"]): s for s in steps}

    def failed_pairs(target: str, check: str) -> set[Pair]:
        details = by_key.get((target, check), {}).get("details", {})
        return {(p[0], p[1]) for p in details.get("failed_pairs", [])}

    hcl_failed = failed_pairs("insecure", CHECKOV_HCL_CHECK)
    plan_failed = failed_pairs("insecure", CHECKOV_PLAN_CHECK)
    trivy_failed = failed_pairs("insecure", TRIVY_HCL_CHECK)

    negative_control = []
    for entry in expected["checkov"]:
        pair = (entry["id"], entry["resource"])
        negative_control.append(
            {
                "scanner": "checkov",
                "id": entry["id"],
                "resource": entry["resource"],
                "custom": bool(entry.get("custom")),
                "catches": entry["catches"],
                "failed_in_hcl_scan": pair in hcl_failed,
                "failed_in_plan_scan": pair in plan_failed,
            }
        )
    for entry in expected["trivy"]:
        pair = (entry["id"], entry["resource"])
        negative_control.append(
            {
                "scanner": "trivy",
                "id": entry["id"],
                "resource": entry["resource"],
                "custom": False,
                "catches": entry["catches"],
                "failed_in_hcl_scan": pair in trivy_failed,
                "failed_in_plan_scan": None,
            }
        )

    # Every suppression Checkov actually honoured must also be visible in the source,
    # and every suppression must carry a reason.
    reported = {(s["id"], s["resource"].split(".", 2)[-1] if s["resource"].startswith("module.") else s["resource"]) for s in checkov_skips}
    in_source = {(s["id"], s["resource"]) for s in suppressions if s["tool"] == "checkov"}
    without_reason = [s for s in suppressions if not s["reason"]]
    suppressions_ok = not without_reason and reported <= in_source

    secure_steps = [s for s in steps if s["target"] in ("repo", "module", "secure")]
    insecure_scans = [s for s in steps if s["target"] == "insecure" and s["expected"] == "fail"]
    insecure_other = [s for s in steps if s["target"] == "insecure" and s["expected"] == "pass"]
    control_caught = bool(insecure_scans) and all(s["ok"] for s in insecure_scans)

    verdict = {
        "secure_gate_passed": all(s["ok"] for s in secure_steps),
        "negative_control_caught": control_caught,
        "insecure_example_is_valid_terraform": all(s["ok"] for s in insecure_other),
        "suppressions_all_have_reasons": suppressions_ok,
    }
    verdict["ok"] = all(verdict.values())

    return {
        "schema": 2,
        "applied_to_aws": False,
        "aws_credentials_used": False,
        "tools": versions,
        "verdict": verdict,
        "steps": steps,
        "negative_control": negative_control,
        "suppressions": suppressions,
    }


# --------------------------------------------------------------------------------------
# Rendering
# --------------------------------------------------------------------------------------


def step_rows(results: dict[str, Any]) -> list[list[str]]:
    rows = []
    for step in results["steps"]:
        rows.append(
            [
                step["target"],
                step["check"],
                step["expected"],
                step["observed"],
                "ok" if step["ok"] else "UNEXPECTED",
                step["summary"].replace("\n", " "),
            ]
        )
    return rows


def negative_control_rows(results: dict[str, Any]) -> list[tuple[dict[str, Any], str, str | None]]:
    scans = {step["check"]: step for step in results["steps"] if step["target"] == "insecure"}

    def finding_status(check: str, failed: bool) -> str:
        step = scans.get(check)
        if step is None or step["summary"].startswith(NOT_RUN_PREFIX):
            return "NOT RUN"
        if step["observed"] == "error":
            return "UNAVAILABLE"
        return "FAILED" if failed else "MISSING"

    rows = []
    for item in results["negative_control"]:
        hcl_check = CHECKOV_HCL_CHECK if item["scanner"] == "checkov" else TRIVY_HCL_CHECK
        hcl = finding_status(hcl_check, item["failed_in_hcl_scan"])
        plan_failed = item["failed_in_plan_scan"]
        plan = None if plan_failed is None else finding_status(CHECKOV_PLAN_CHECK, plan_failed)
        rows.append((item, hcl, plan))
    return rows


def render_text(results: dict[str, Any]) -> str:
    headers = ["Target", "Check", "Expected", "Observed", "Result", "Detail"]
    rows = step_rows(results)
    widths = [max(len(str(r[i])) for r in [headers, *rows]) for i in range(5)]
    lines = []

    def fmt(row: list[str]) -> str:
        return "  ".join(str(row[i]).ljust(widths[i]) for i in range(5)) + "  " + row[5]

    lines.append(fmt(headers))
    lines.append("  ".join("-" * w for w in widths) + "  ------")
    lines += [fmt(r) for r in rows]
    lines.append("")
    lines.append("Negative control (examples/insecure): each check that must fail, on each resource")
    for item, hcl, plan in negative_control_rows(results):
        tag = " (custom)" if item["custom"] else ""
        lines.append(
            f"  {item['scanner']:<8}{item['id'] + tag:<22}{item['resource']:<58}"
            f"HCL: {hcl + ' ':<8}plan: {(plan or 'n/a') + ' ':<8}{item['catches']}"
        )
    lines.append("")
    lines.append(f"Suppressions on the secure path: {len(results['suppressions'])}, each with a reason")
    for item in results["suppressions"]:
        lines.append(f"  {item['tool']:<8}{item['id']:<13}{item['resource']:<62}{item['reason']}")
    lines.append("")
    verdict = results["verdict"]
    lines.append(f"Secure gate passed:                  {yes_no(verdict['secure_gate_passed'])}")
    lines.append(f"Negative control caught:             {yes_no(verdict['negative_control_caught'])}")
    lines.append(f"Insecure example is valid Terraform: {yes_no(verdict['insecure_example_is_valid_terraform'])}")
    lines.append(f"Every suppression has a reason:      {yes_no(verdict['suppressions_all_have_reasons'])}")
    lines.append("Applied to AWS:                      no (nothing here has been applied to a real account)")
    lines.append("")
    lines.append("RESULT: " + ("OK" if verdict["ok"] else "NOT OK"))
    return "\n".join(lines)


def yes_no(value: bool) -> str:
    return "yes" if value else "NO"


def md_table(headers: list[str], rows: list[list[str]]) -> str:
    def cell(value: Any) -> str:
        return str(value).replace("|", "\\|").replace("\n", " ")

    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    out += ["| " + " | ".join(cell(v) for v in row) + " |" for row in rows]
    return "\n".join(out)


def render_steps_md(results: dict[str, Any]) -> str:
    rows = [[t, c, e, o, r, d] for t, c, e, o, r, d in step_rows(results)]
    return md_table(["Target", "Check", "Expected", "Observed", "Result", "Detail"], rows)


def render_negative_control_md(results: dict[str, Any]) -> str:
    rows = []
    for item, hcl, plan in negative_control_rows(results):
        rows.append(
            [
                item["scanner"],
                f"`{item['id']}`",
                "custom" if item["custom"] else "built-in",
                f"`{item['resource']}`",
                item["catches"],
                hcl,
                plan or "not scanned",
            ]
        )
    return md_table(["Scanner", "Check", "Rule", "Resource", "Planted misconfiguration", "HCL scan", "Plan scan"], rows)


def render_suppressions_md(results: dict[str, Any]) -> str:
    rows = [[s["tool"], f"`{s['id']}`", f"`{s['resource']}`", s["reason"]] for s in results["suppressions"]]
    return md_table(["Scanner", "Check", "Resource", "Reason"], rows)


def render_terraform_tests_md(results: dict[str, Any]) -> str:
    rows = []
    for step in results["steps"]:
        for item in step["details"].get("runs", []):
            rows.append([step["target"], f"`{item['file']}`", f"`{item['run']}`", item["status"]])
    return md_table(["Target", "Test file", "Run", "Status"], rows)


def render_readme_block(results: dict[str, Any]) -> str:
    """The part of the README that holds numbers. Regenerated by every `python demo.py`."""
    tools = results["tools"]
    verdict = results["verdict"]
    return "\n".join(
        [
            README_BEGIN,
            "",
            "Generated by `python demo.py`. Do not edit by hand.",
            "",
            f"Tools: Terraform {tools['terraform']}, AWS provider {tools['aws_provider']}, "
            f"Checkov {tools['checkov']}, Trivy {tools['trivy']}, TFLint {tools['tflint']}.",
            "",
            f"- Secure gate passed: **{yes_no(verdict['secure_gate_passed'])}**",
            f"- Negative control caught (the gate failed on `examples/insecure` with every expected finding, on its resource): "
            f"**{yes_no(verdict['negative_control_caught'])}**",
            f"- Every suppression has a reason: **{yes_no(verdict['suppressions_all_have_reasons'])}**",
            "- Applied to AWS: **no**",
            "",
            "#### Every step",
            "",
            render_steps_md(results),
            "",
            "#### Negative control: checks that must fail on `examples/insecure`",
            "",
            render_negative_control_md(results),
            "",
            "#### Suppressed built-in checks on the secure path",
            "",
            render_suppressions_md(results),
            "",
            README_END,
        ]
    )


def render_report_md(results: dict[str, Any]) -> str:
    block = render_readme_block(results)
    block = block.replace(README_BEGIN + "\n\n", "").replace("\n\n" + README_END, "")
    return "\n".join(
        [
            "# Results",
            "",
            block,
            "",
            "#### Terraform test runs",
            "",
            render_terraform_tests_md(results),
            "",
        ]
    )


def sync_readme(results: dict[str, Any], readme: Path = README) -> bool:
    """Replace the generated block in the README. Returns True if the file changed."""
    if not readme.exists():
        return False
    text = readme.read_text(encoding="utf-8")
    pattern = re.compile(re.escape(README_BEGIN) + r".*?" + re.escape(README_END), re.DOTALL)
    if not pattern.search(text):
        return False
    updated = pattern.sub(lambda _: render_readme_block(results), text)
    if updated != text:
        readme.write_text(updated, encoding="utf-8", newline="\n")
        return True
    return False


def write_reports(results: dict[str, Any]) -> None:
    REPORTS_DIR.mkdir(exist_ok=True)
    (REPORTS_DIR / "results.json").write_text(
        json.dumps(results, indent=2, sort_keys=True) + "\n", encoding="utf-8", newline="\n"
    )
    (REPORTS_DIR / "results.md").write_text(render_report_md(results), encoding="utf-8", newline="\n")
    sync_readme(results)


# --------------------------------------------------------------------------------------
# Command line
# --------------------------------------------------------------------------------------


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the offline Terraform checks and the policy gate on the secure module and on the insecure example.",
    )
    parser.add_argument("--json", action="store_true", help="print the results as JSON on stdout instead of a table")
    parser.add_argument("--no-write", action="store_true", help="do not rewrite reports/ and the README results block")
    for tool, env_var in TOOL_ENV.items():
        parser.add_argument(f"--{tool}", metavar="PATH", help=f"path to the {tool} binary (default: PATH, or ${env_var})")
    args = parser.parse_args(argv)

    try:
        terraform = find_tool("terraform", args.terraform)
        tflint = find_tool("tflint", args.tflint)
        trivy = find_tool("trivy", args.trivy)
        results = run_all(terraform, tflint, trivy)
    except GateError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    BUILD_DIR.mkdir(exist_ok=True)
    (BUILD_DIR / "last_run.json").write_text(json.dumps(results, indent=2, sort_keys=True), encoding="utf-8")
    if not args.no_write:
        write_reports(results)

    if args.json:
        print(json.dumps(results, indent=2, sort_keys=True))
    else:
        print(render_text(results))
    return 0 if results["verdict"]["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
