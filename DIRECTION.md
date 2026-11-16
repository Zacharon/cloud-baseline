# Direction

How this repository came to be: what was asked for, what was decided and why, what went
wrong on the way, and how to check each claim the README makes.

## 1. Goal brief

The project definition, verbatim from the owner's brief:

> 3. Cloud Security Baseline
>    - What it is: Use a free cloud tier (like AWS Free Tier) to set up a basic, secure cloud environment.
>    - Why it stands out: Cloud security is a massive area of need, and this shows you can manage infrastructure securely.
>    - How to build it: Use Terraform to define a simple cloud resource (like a private S3 bucket) and show how you enforce security policies to prevent misconfigurations.

Key tips from the same brief: keep it simple (one or two core concepts per project),
document everything, use free tools, include Mermaid architecture diagrams.

One constraint shaped everything else: there is no AWS account or credential for this
work and none was created. Nothing is applied to a real cloud. Every claim had to be
checkable offline, and the README had to say what that leaves unproven.

## 2. Decisions

### Scope

| Decision | Alternatives | Why |
|---|---|---|
| One module: a private S3 bucket, its log bucket and one read-only IAM role | A wider "landing zone" (VPC, CloudTrail, account settings) | The brief asks for one simple resource and enforced policy. A reader has ten minutes. The interesting part is the gate, not the resource count. |
| Security settings are hardcoded in the module, not inputs | Variables such as `block_public_acls` with safe defaults | An input that can switch a control off has to be defended everywhere it is used. With no such input there is nothing to validate and nothing to forget. |
| No ACL input at all | An `acl` variable with a validation rejecting public values | ACLs are disabled outright with `BucketOwnerEnforced`, which is stronger than validating an ACL value. The input validations guard the inputs that do exist: reader principals (no wildcard, no account root), required tags, bucket name, account ID, KMS key ARN, retention days. |
| Policies are written with `jsonencode`, and ARNs are built from the bucket name | `aws_iam_policy_document` data sources and `aws_s3_bucket.this.arn` | A mocked provider also mocks data sources, so a policy built by a data source would be a random string in tests. And an ARN read from the bucket is unknown at plan time, which would hide every policy from the plan scan. Built from the name, each policy is plain JSON in the plan. |
| `account_id` is an input | `data.aws_caller_identity` | That data source calls AWS STS, which would make a credential-less plan impossible. |
| The reader gets `s3:ListBucket` and `s3:GetObject` only | Also `s3:GetObjectVersion`, `s3:GetBucketLocation` | Least privilege for "read the current objects". Anything more is a separate decision by whoever needs it. |
| Reader principals must be specific role or user ARNs | Allow account-root ARNs | A root ARN trusts every identity in that account that has been granted `sts:AssumeRole`. Naming roles is narrower. |

### Encryption: SSE-S3 by default, SSE-KMS opt-in

| Option | For | Against |
|---|---|---|
| SSE-S3 (`AES256`), **the default here** | No key charge, so it stays inside a free-tier budget. No extra permission for readers. It is what S3 applies anyway. | The key is managed entirely by AWS. No separate key policy, no per-key audit trail in CloudTrail, no way to cut off access by disabling a key. |
| SSE-KMS with a customer-managed key, **opt-in via `kms_key_arn`** | A second, independent access control (the key policy). Key use is logged. The key can be disabled or rotated on your schedule. | About 1 USD a month per key, prorated hourly, plus request charges past the free allowance (KMS pricing page, checked 2026-11-16). Readers also need `kms:Decrypt`, which the module adds only in this mode. |

The default is SSE-S3 because the brief targets a free tier and a recurring key charge
is the wrong default for a portfolio project someone might actually apply. The module
does not create a KMS key: a key should outlive any one bucket and be owned by whoever
owns key policy. When `kms_key_arn` is set the data bucket uses it with S3 Bucket Keys
on, to reduce KMS request charges.

The log bucket is always SSE-S3. S3 does not support SSE-KMS on a server access logging
destination bucket. Trivy's own description of its check `AWS-0132` says the same.

The scanner checks that demand KMS (`CKV_AWS_145`, Trivy `AWS-0132`) are suppressed
inline with these reasons.

### Verification approach

| Decision | Alternatives | Why |
|---|---|---|
| `terraform test` with `mock_provider`, every run `command = plan` | Apply against LocalStack; Terratest | Needs no credentials, no Docker (not available on the build machine) and no extra language. Terraform's own test framework is the least surprising choice for a Terraform reader. |
| An offline `terraform plan` with placeholder credentials and the provider's `skip_*` flags, converted to JSON and scanned | Scan HCL only | It worked, so it is used. The plan has resolved values. It caught a case the HCL scan passed wrongly (see section 4). |
| `offline_plan` variable in `examples/secure` toggles the `skip_*` flags | Hardcode the flags; a separate copy of the config; an override file | The scanned config is the config that would be applied, and the flags are off unless asked for. The cost is one variable that must not be set for an apply, and it says so. |
| `demo.py` strips every `AWS_*` variable and points the AWS config files at the null device for all child processes | Trust that the machine has no credentials | "No credentials" should be enforced by the script, not assumed about the machine. |
| `terraform init -lockfile=readonly` | Plain `init` | The committed lock file decides the provider build. If it does not match, init fails instead of rewriting it. |
| Lock file committed in all three Terraform directories, with hashes for Windows, Linux and macOS (arm64) | Lock file only in the examples | `terraform test` needs an initialised directory, so the module is a root for that purpose. Hashes for other platforms were added with `terraform providers lock`. |

### Policy gate

| Decision | Alternatives | Why |
|---|---|---|
| Checkov as the main scanner, on HCL and on the plan | Trivy only; OPA/Conftest on the plan | Checkov scans both HCL and plan JSON, and has two custom-policy formats (YAML and Python), which lets the repository show both. |
| Trivy as a second scanner, built-in rules only | Custom Rego rules for Trivy too | A second opinion from an independent rule set, for little cost. Custom rules in two languages for two scanners would be scope creep. |
| TFLint with only its bundled Terraform ruleset | Add the AWS ruleset plugin | The AWS ruleset is a download and mostly validates values such as instance types. It adds little for S3 and IAM. |
| Four custom rules (`CKV2_CB_1` to `CKV2_CB_3` in YAML, `CKV_CB_4` in Python) | Fewer | Each fills a gap found by reading the built-in check's source, stated in the README. The Python one exists because a YAML rule cannot parse a JSON policy string. |
| The gate requires each custom rule to appear among the PASSED checks on the secure example | Only require zero failures | A rule that fails to load, or returns "unknown", produces zero failures too. Requiring a pass proves it ran. |
| Suppressions are inline, per resource, with a reason. No global skip list, no `.trivyignore` | `skip-check` in `.checkov.yaml`; `.trivyignore.yaml` | A global skip hides the check on every resource, including future ones. Inline, the reason sits next to the thing it excuses, and a test can require it. |
| Any failed check of any severity fails the gate | Fail on HIGH and above | The secure path is small enough to hold to zero. A threshold is a suppression without a reason. |
| Trivy's rule bundle is pinned by digest in `trivy.yaml`; Checkov by version | Let each fetch its latest rules | Otherwise the same commit could pass today and fail next month, and the committed report would not be reproducible. The price is that new rules arrive only when someone bumps the pin. |

### Negative control

| Decision | Alternatives | Why |
|---|---|---|
| `examples/insecure` is standalone resources, not the module | Call the module with bad inputs | The module cannot be made insecure through inputs. That is the point of it. |
| The expected failing checks are listed in `examples/insecure/expected_findings.json` | Only require "some failure" | "The gate failed" is weak. A scanner can fail for the wrong reason. Naming the checks, including all four custom rules, makes the control specific. |
| The insecure example is valid, formatted, lint-clean and plannable | A plan-time precondition that blocks it | The plan scan needs a negative control too, and that needs a plan. It also makes a point: nothing but the policy gate stops this configuration. |
| An apply guard: a `terraform_data` postcondition that is unknown at plan time and false at apply time, with every AWS resource depending on it | Warnings only | A reader with real credentials could otherwise create a public bucket by running one command in the wrong folder. |
| The guard is proven with one `terraform test` run using `command = apply` against a mocked provider | Leave the guard unproven | A guard nobody has seen work is a comment. This is the only apply-mode run in the repository. The provider is mocked and the environment carries no credentials, so it creates nothing. In verbose output the state after the refused apply holds only the guard resource. |

### Tooling and dependencies

| Tool | Version | Role |
|---|---|---|
| Terraform | 1.17.2 | The configuration language, `fmt`, `validate`, `test`, `plan` |
| `hashicorp/aws` provider | 6.73.0 (constraint `>= 6.0.0, < 7.0.0`) | Schema for the resources. Never talks to AWS here. |
| Checkov | 3.4.5 | Policy scanner, HCL and plan, with the custom rules |
| Trivy | 0.76.2 | Second policy scanner, HCL |
| TFLint | 0.66.0 | Terraform linter |
| actionlint | 1.7.12 | Workflow linter |
| pytest | 9.1.1 | Tests for `demo.py` and the gate |
| uv | build-time only | Creates the virtual environment and compiles `requirements.txt` with hashes |

- **Terraform or OpenTofu.** This targets HashiCorp Terraform, which is under the
  Business Source License. OpenTofu is the open-source fork. OpenTofu was **not
  tested**, so no compatibility is claimed. The `terraform test` mocking syntax used
  here is the part most likely to differ.
- **`required_version = ">= 1.11.0, < 2.0.0"`.** The lower bound comes from the
  documentation for `override_during`, used in the tests. Only 1.17.2 was run.
- **Python dependencies** are compiled from `requirements.in` into `requirements.txt`
  with hashes for all platforms, and CI installs with `--require-hashes`.
- **CI tools** are downloaded from each project's release page by
  `ci/install-tools.sh` and checked against SHA-256 values copied from the published
  checksum files. Chosen over third-party setup actions so that fewer actions need
  trusting and the verification is visible in the repository.
- **GitHub Actions** are pinned to full commit SHAs looked up with
  `gh api repos/<owner>/<repo>/git/ref/tags/<tag>`.
- **`demo.py` is the single entry point**, called by a laptop, the Makefile and CI.
  It finds tools on `PATH` first and accepts `TERRAFORM_BIN`, `TFLINT_BIN`, `TRIVY_BIN`
  or flags.
- **Reports are deterministic**: no timestamps, durations or machine paths, sorted
  lists. Rerunning does not change the diff unless a result changed. CI fails if the
  committed reports differ from its own run.

## 3. Corrections

> **Status: no owner review of this code yet.** This repository was built by an AI agent from the brief above in one autonomous run. Entries below are real or absent. The owner adds entries as they review.

## 4. What the AI got wrong

Real failures from the build, in the order they happened.

1. **Assumed a mock makes computed values known at plan time.** The first
   `terraform test` run ended `21 passed, 1 failed, 5 skipped` with "Unknown condition
   value" on `aws_s3_bucket.logs.id`. I had read `override_during = plan` on the
   `mock_provider` block as covering generated values. It did not make the generated
   `id` known.
2. **Second attempt at the same test also failed.** I added `override_resource` blocks
   with explicit ids. Same error. A file-level override does not inherit the mock
   provider's setting: each override needs its own `override_during = plan`. Third run:
   `27 passed, 0 failed`.
3. **Expected the HCL scan and the plan scan to agree.** Checkov's `CKV_AWS_145` passed
   the data bucket when scanning HCL and failed it on the plan. The HCL scan had not
   resolved the conditional that picks the encryption algorithm, so its pass was wrong.
   Trivy showed the same blind spot on the same resource. This is now the README's
   example of why the plan is scanned.
4. **Called Checkov the wrong way for Windows.** `.venv/Scripts/checkov.exe` does not
   exist on Windows (the entry point is a script). `demo.py` runs
   `python -m checkov.main`, which works on both systems.
5. **Used a Trivy flag from memory that does not exist.** `trivy config
   --show-suppressed` is rejected by Trivy 0.76.2 ("unknown flag"). Trivy drops
   suppressed findings from its JSON, so the suppression inventory is read from the
   source comments.
6. **The insecure example failed TFLint.** Two `terraform_standard_module_structure`
   warnings (no `variables.tf`, no `outputs.tf`) made TFLint exit 2. For the claim "only
   the policy gate stops it" to be true the example had to be lint-clean, so two
   intentionally empty files were added.
7. **A Terraform run failed for a reason that was not a finding.** Under memory
   pressure `terraform test` once ended with "timeout while waiting for plugin to
   start" and `0 passed`. `demo.py` now retries once on that exact message and on
   nothing else.
8. **Wrote a mutation test that could not fail.** The first version removed the
   "no wildcard" validation on reader principals and expected a test to notice. It
   would not have: the ARN-format validation rejects `*` as well. The wildcard rule is
   kept for its clearer error message, but it is not independently proven. The
   mutation test now removes the ARN-format rule, which a test does catch.
9. **Left large files behind.** `terraform providers lock` and the first `init` left
   provider archives of about 170 MB each in the system temp folder. They were found
   and deleted by hand.
10. **Lost work to a bad shell command.** One early command meant to write several
    files failed on quoting and wrote none of them. The files were rewritten one at a
    time.

11. **Wrote a unit test for a data shape I had invented.** A test for the Python rule
    fed it a policy with every value wrapped in a list, on the guess that Checkov might
    pass that. The rule failed the test (`1 failed, 16 passed`). Dumping what Checkov
    really passes in an HCL scan showed a plain dict in a one-element list, with
    `"false"` already turned into the boolean `False`. The test now uses that observed
    shape and the guess is gone.

12. **Three wrong guesses in the "break it and see" tests.** (a) I expected a test run
    whose expected validation failure did not happen to be counted as failed.
    Terraform counts it as errored ("Missing expected failure"), and `demo.py` was
    reporting that as a tool error instead of a test verdict. It now reports any
    finished run with status fail or error as a failed suite. (b) To disable the apply
    guard I replaced its condition with `true`, which Terraform rejects ("Invalid
    postcondition expression"), so the test was not testing what I meant. It now flips
    the comparison instead. (c) I expected the guard-less apply to end with "Missing
    expected failure". It ended on a different error from deeper in the mocked apply.
    The test now asserts only what is true: the run that expects the refusal no longer
    passes.

13. **Two wrong entries in the README control table.** I listed Trivy `AWS-0089` as
    enforcing access logging and Checkov `CKV_AWS_355` as enforcing the reader policy.
    `tests/test_readme.py` failed on both (`2 failed, 162 passed`). Trivy does not
    report `AWS-0089` as passed on the secure example, because its finding on the log
    bucket is suppressed. `CKV_AWS_355` and `CKV_AWS_290` only produce a result on the
    plan scan, not on the HCL. Both entries were removed from the table and the
    plan-only behaviour is now stated in the README and tested.

14. **A test overwrote the record of the real run.** Two tests call `demo.main()` with
    deliberately broken results, and `main()` saved them to `.build/last_run.json`,
    the file the suite reuses when asked to. The next reuse run read a "NOT OK"
    verdict and four tests failed (`4 failed, 161 passed`). Those tests now redirect
    the build folder to a temporary directory. The committed reports were not affected.

The build was also interrupted twice by a usage limit. Each time, the state on disk
was re-checked before anything else was done, and no step was assumed complete.

## 5. Verification

Every number in the README sits in the block between the `GENERATED RESULTS` markers,
which `python demo.py` writes. To regenerate it and check it:

```sh
python demo.py          # rewrites reports/results.json, reports/results.md and the README block
git diff --stat         # empty if nothing changed
python -m pytest        # includes tests that the committed block and reports match a fresh run
```

| README claim | Command that checks it |
|---|---|
| The results block (every step, counts, tool versions) | `python demo.py`, then `python -m pytest tests/test_readme.py tests/test_demo.py` |
| The gate passes on the secure example | `python -m pytest tests/test_secure_gate.py` |
| The gate fails on the insecure example with every expected check, including the custom rules | `python -m pytest tests/test_negative_control.py` |
| The insecure example cannot be applied | `terraform -chdir=examples/insecure test` (run `terraform init` there first) |
| Every `terraform test` run and check ID in the control table exists and passed | `python -m pytest tests/test_readme.py` |
| Security properties of the module, and rejected inputs | `terraform -chdir=modules/secure-bucket test` |
| Weakening the module makes a test fail | `python -m pytest tests/test_layers_fail_when_broken.py` |
| Every suppression has a reason; no global skip list | `python -m pytest tests/test_suppressions.py` |
| `CKV_CB_4` accepts and rejects the right policies | `python -m pytest tests/test_custom_tls_rule.py` |
| Actions pinned to SHAs, read-only token, no credentials in the workflow | `python -m pytest tests/test_workflow.py` and `actionlint` |
| An offline plan is possible with no credentials | The `terraform plan (offline, no credentials)` rows of `python demo.py` |
| `CKV2_AWS_6` checks only two of the four settings; `CKV_AWS_379` only looks at public-ACL buckets | Read the two check sources inside the installed `checkov` package: `terraform/checks/graph_checks/aws/S3BucketHasPublicAccessBlock.json` and `terraform/checks/resource/aws/S3SecureDataTransport.py` |
| `CKV_AWS_19` passes on the insecure example | `python demo.py`, then look for `CKV_AWS_19` under `passed_check_ids` for the insecure steps in `reports/results.json` |

Figures in the README that are not generated: the AWS Free Tier terms and the KMS
price. They were read from the linked AWS pages on 2026-11-16 and are marked with that
date. Retention defaults (90 and 365 days) are the variable defaults in
`modules/secure-bucket/variables.tf`.

Fresh-clone check, run once on the build machine (Windows) after the last code change:
the repository was cloned into an empty temporary folder, a new Python 3.11 virtual
environment was created, `requirements.txt` was installed with hash checking, and then

```sh
python demo.py        # exit code 0, RESULT: OK
git status --short    # empty: the regenerated reports and README block matched the commit byte for byte
python -m pytest      # 165 passed, with the gate run again from scratch by the test session
```

The Terraform provider came from a shared plugin cache, not a second download. The
temporary clone was deleted afterwards.

Not verified, stated here so it is not mistaken for verified:

- Nothing was applied to AWS. No IAM policy was evaluated by AWS.
- The GitHub Actions workflow has not run. `actionlint` passed locally, without
  ShellCheck installed, so the `run:` scripts were not shell-linted.
- Nothing was run on Linux or macOS. The lock file hashes for those platforms came
  from `terraform providers lock`, not from an init on those systems.
- OpenTofu was not tested.
- The fresh-clone check installed the dependencies with `uv pip install
  --require-hashes`. The `python -m venv` and `pip install --require-hashes` commands
  shown in the README and used by CI read the same file but were not themselves run.

## 6. Out of scope

- Applying to AWS, and anything that needs an account: real IAM evaluation, cost
  measurement, drift detection.
- Account-level controls: account-wide public access block, CloudTrail, AWS Config,
  GuardDuty, service control policies.
- A remote state backend.
- A deployment workflow. `docs/deploy-with-oidc.md` describes one and runs nowhere.
- Creating a KMS key, cross-region replication, object lock, event notifications.
- Custom Trivy (Rego) rules, the TFLint AWS ruleset, OPA/Conftest.
- Any compliance mapping.
