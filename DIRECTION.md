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
| A cross-account reader is rejected unless `reader_external_id` is set, and then the trust policy requires it | Accept any account silently; always require an external ID | Trusting another account should be a visible decision. Requiring an external ID only when it matters keeps the same-account case simple. MFA and session-name conditions are documented, not built: automation roles cannot present MFA. |
| Optional `admin_role_arns`, empty by default, adds Deny statements on bucket-configuration actions, `s3:DeleteObjectVersion`, and log deletion for everyone else | Always on; document only; a separate "admin" module | Off by default because a wrong list locks people out (the README says how to recover). Implemented rather than only documented because it was a small, testable change. Action names were checked against AWS's machine-readable S3 service reference; the `ArnNotLike aws:PrincipalArn` form against the IAM docs. |
| Optional `reader_permissions_boundary_arn` on the reader role | No boundary support | A deploy role that may only create roles carrying a boundary (`docs/deploy-with-oidc.md`) could not otherwise create the reader role. |
| Bucket names refuse the AWS-reserved prefixes and suffixes | Leave it to S3 to reject at apply time | Fails at plan time instead, and the rule list is the documented one, checked 2026-11-16. |
| Bucket policies use `bucket = aws_s3_bucket.<name>.bucket`, not `.id` | `.id` | The name is known at plan time; `.id` is not. Checkov passes `.id` to a rule as the literal reference string, so `CKV_CB_4` could not tell which bucket a policy belongs to. Observed in both scan modes. |
| The module's two bucket policies are checked by `CKV_CB_4` in the plan scan only, by a named two-entry exception in `demo.py` (`DEFERRED_TO_PLAN_SCAN`). Each must not FAIL in the HCL scan and must PASS in the plan scan | Drop the optional admin lock; two count-switched policy resources per bucket; require the HCL scan anyway and accept a red gate | A probe showed Checkov's HCL evaluator resolves a statement list only when it is a plain list literal. `concat()`, a conditional and a `for` expression all stay unevaluated text. An optional statement therefore cannot be read in the HCL scan. The plan holds the resolved JSON, so it is the right place to judge these two. The exception is listed, reasoned and pinned by a test; every other pair must pass in both scans. This partly departs from review finding 2 as written, with that probe as the evidence. |

### Encryption: SSE-S3 by default, SSE-KMS opt-in

| Option | For | Against |
|---|---|---|
| SSE-S3 (`AES256`), **the default here** | No key charge, so it stays inside a free-tier budget. No extra permission for readers. It is what S3 applies anyway. | The key is managed entirely by AWS. No separate key policy, no per-key audit trail in CloudTrail, no way to cut off access by disabling a key. |
| SSE-KMS with an existing customer-managed key, **opt-in via `kms_key_arn`** | A second, independent access control (the key policy). Key use is logged. The key can be disabled or rotated on your schedule. | A key costs about 1 USD a month, prorated hourly, if one is created for this; `kms_key_arn` itself only selects an existing key. KMS request charges apply past the free allowance (KMS pricing page, checked 2026-11-16). Readers also need `kms:Decrypt`, which the module adds only in this mode. |

The default is SSE-S3 because the brief targets a free tier and a recurring key charge
is the wrong default for a portfolio project someone might actually apply. The module
does not create a KMS key: a key should outlive any one bucket and be owned by whoever
owns key policy. When `kms_key_arn` is set the data bucket uses it with S3 Bucket Keys
on, to reduce KMS request charges.

The reader's `kms:Decrypt` is conditioned on `kms:ViaService = s3.<region>.amazonaws.com`
(the region taken from the key ARN, since SSE-KMS requires the key to be in the bucket's
region) and on `kms:EncryptionContext:aws:s3:arn` matching this bucket. The S3 docs say
that with S3 Bucket Keys the encryption context is the bucket ARN, not the object ARN;
the condition also accepts `<bucket ARN>/*` for any object written with Bucket Keys
turned off for that request. A shared key is therefore usable by the reader only through
S3, for this bucket. This is reasoning from the documentation; no AWS authorization was
observed. Prerequisite, not done by the module: the key policy must allow this account's
IAM policies to grant `kms:Decrypt`, or name the reader role.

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
| The gate requires each custom rule to PASS on every resource it applies to, in both Checkov scans of the secure example, and to give a definite result on every such resource of the insecure example. The resources are listed from the plan | Require the rule ID to appear among the passed checks; only require zero failures | A rule that fails to load, or returns UNKNOWN, produces zero failures, and Checkov does not report UNKNOWN at all. Checking by rule ID let one resource's pass hide another resource's UNKNOWN (section 4). Per resource, nothing can hide. |
| `CKV_CB_4` requires the deny to cover the bucket it is attached to and all of its objects, and rejects any narrowing condition. The one accepted extra is `BoolIfExists aws:PrincipalIsAWSService = false` | Accept any statement that mentions `aws:SecureTransport` | A deny on one prefix, on another bucket, or only from one network looks right and protects little. The exemption is the documented way to keep AWS service principals such as log delivery from being blocked; it must be `BoolIfExists`, because a plain `Bool` is false for anonymous requests and would switch the deny off for them. |
| The log bucket's transport denies carry that exemption; the data bucket's do not | Exempt both; exempt neither | The S3 logging guide warns that Deny statements must not prevent log delivery. Nothing on AWS's side needs plain HTTP to the data bucket. That log delivery would otherwise have been blocked is not established: AWS does not say whether it uses TLS. The exemption grants nothing, because the policy's only Allow is for log delivery. |
| Logging depends on the log bucket's policy | Rely on implicit ordering | Nothing orders them otherwise, and the pinned provider retries `PutBucketLogging` only on `NoSuchBucket` (read in its source). Whether S3 would reject the call without the policy is not documented, so this is a reasoned precaution. |
| A branch ruleset JSON is committed, requiring the workflow's one job by name and the GitHub Actions app ID, and is not applied | Rely on CI alone; apply it now | A check nobody is required to pass blocks nothing. Applying it needs a pushed repository and the owner's account, so the command is documented. A test keeps the required names equal to the job names. |
| Suppressions are inline, per resource, with a reason. No global skip list, no `.trivyignore` | `skip-check` in `.checkov.yaml`; `.trivyignore.yaml` | A global skip hides the check on every resource, including future ones. Inline, the reason sits next to the thing it excuses, and a test can require it. |
| Any failed check of any severity fails the gate | Fail on HIGH and above | The secure path is small enough to hold to zero. A threshold is a suppression without a reason. |
| Trivy's rule bundle is pinned by digest in `trivy.yaml`; Checkov by version | Let each fetch its latest rules | Otherwise the same commit could pass today and fail next month, and the committed report would not be reproducible. The price is that new rules arrive only when someone bumps the pin. |

### Negative control

| Decision | Alternatives | Why |
|---|---|---|
| `examples/insecure` is standalone resources, not the module | Call the module with bad inputs | The module cannot be made insecure through inputs. That is the point of it. |
| The expected findings are listed in `examples/insecure/expected_findings.json` as `(check, resource)` pairs, one per planted defect, and `rule_cases.tf` isolates one defect per resource for each custom rule | Only require "some failure"; list check IDs | "The gate failed" is weak, and a check ID alone is too: a rule can stop catching one defect while it still fails on another resource. One pair per defect makes each defect its own assertion. |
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

### Negative-control report status

| Option | Decision and rationale |
|---|---|
| Delete the per-finding status columns and rely on the step table | A reader would lose the rule-and-resource evidence that makes the negative control disprovable. |
| Add a scanner availability field to every finding in schema 2 | The step records already carry scan completion evidence. An additional machine field would require a compatibility decision for stored JSON and its consumers. |
| Interpret scan availability once in the reporting layer | Chosen. Both human views can use existing step evidence to distinguish an observed failure, an absent result after a completed scan, a tool error, and a skipped scan. Structured consumers still receive the schema-2 step records and finding booleans. |

`render_text` serves the default CLI output. `render_negative_control_md` serves both
the standalone Markdown report and the generated README block. Both use the same
status projection. A synthetic CLI test exercises a scanner error, a skipped scan and
a completed scan with an absent finding. The historical report fixture renders the
same successful run before and after the change. [Run evidence](docs/architecture-progress.md)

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

### Round 2: caught by the cross-vendor review

An independent review by a different vendor's model (GPT-6.1 Sol) of commit `3c83844`
returned CHANGES. Every finding was re-checked here before it was fixed. These are the
AI's mistakes that review caught; none is an owner correction.

15. **`CKV_CB_4` accepted TLS denies that protect little.** It passed a deny covering
    only `<bucket>/protected-only/*`, a deny narrowed by an extra source-IP condition,
    and (found while checking) a deny naming a different bucket: it never compared the
    statement's resources with the bucket the policy is attached to. Reproduced, then
    fixed in `policy/checkov/cb_4_tls_only_bucket_policy.py` (`covers_whole_bucket`,
    `condition_is_exactly_tls`, `bucket_name`). Against the unit tests as first written
    the old rule failed 15 of 37; against the final 39 it fails 17. The new rule passes
    all 39. (A commit message first said "15 of 39", a number I had not observed. It was
    corrected before anything else was committed.)
16. **Custom-rule coverage was checked by rule ID across the whole scan.** One policy
    passing `CKV_CB_4` could hide another returning UNKNOWN. `demo.py` now lists each
    custom rule's resources from the plan (`applicable_custom_pairs`) and `judge_scan`
    requires every `(rule, resource)` pair to pass on the secure example and to give a
    definite result on the insecure one. The new check found a real case on its first
    run (entry 27).
17. **The negative control asserted check IDs, not resources.** `CKV2_CB_1` could have
    stopped catching the false flags on `public` while still failing on `forgotten`.
    `expected_findings.json` now holds 35 Checkov and 15 Trivy `(check, resource)`
    pairs, one per defect; `rule_cases.tf` isolates each public access block setting
    and three kinds of too-narrow TLS deny on their own resources.
18. **The optional KMS grant was unconditioned `kms:Decrypt` on the key.** With a shared
    key that reaches beyond this bucket. Now conditioned on `kms:ViaService` and the S3
    encryption context, checked against the S3 docs (with Bucket Keys the context is the
    bucket ARN). Asserted by `kms_decrypt_is_limited_to_this_bucket_through_s3`.
19. **Logging had no ordering against the log bucket's policy.** Confirmed in the
    provider source that `PutBucketLogging` is retried only on `NoSuchBucket`. Added
    `depends_on`; asserted from the plan's configuration in
    `test_logging_is_ordered_after_the_log_bucket_policy`. Whether S3 would have
    rejected the call is not established, so this is recorded as reasoned.
20. **The log bucket's transport denies also applied to AWS service principals.** The
    S3 logging guide says Deny statements must not prevent log delivery. Added the
    documented `BoolIfExists aws:PrincipalIsAWSService = false` exemption to those two
    denies only. I chose `BoolIfExists` deliberately: a plain `Bool` is false for
    anonymous requests and would have switched the deny off for them. `CKV_CB_4`
    accepts exactly that form and rejects the plain `Bool` one.
21. **Two wrong wordings.** The README said "only log delivery may write" to the log
    bucket, and a suppression reason called its policy "Deny-only". Both false: log
    delivery is the bucket policy's only Allow, and same-account identities can still
    get write access through IAM.
22. **`CKV2_CB_2` accepted empty and whitespace tag values.** It now needs `exists`
    plus a non-blank `regex_match` per tag. Both are needed: Checkov compares
    `str(value)`, so a missing tag becomes `"None"` and would match a regex alone.
    The insecure example now has a missing, an empty and a whitespace-only tag.
23. **The bucket-name validation accepted AWS-reserved names** such as `xn--bad` and
    names ending `--x-s3`. The rule list was re-read from the current S3 naming page;
    eight validation runs cover each prefix and suffix.
24. **The OIDC doc assumed the legacy name-only `sub` claim.** GitHub's reference says
    repositories created after 15 July 2026 use an immutable subject with owner and
    repository IDs. The doc now says to match the real format and explains that an
    environment subject restricts repository and environment only, not branch or
    workflow. The KMS cost wording also implied `kms_key_arn` creates a key; it selects
    an existing one.
25. **The opening sentence implied an apply path** ("stops an insecure version of it
    before anything is applied"). Found by a separate agent reading the README.
    Reworded: the gate rejects an insecure configuration offline, and there is no
    apply path.

### Round 2: found by the threat-model pass

A threat model of this repository at commit `3c83844` raised five findings. Checked here
first, then fixed. None is an owner correction.

- **F-CB-1, MEDIUM: any in-account identity with broad S3 rights could undo the
  controls.** Implemented the optional `admin_role_arns` lock rather than only
  documenting it. Action names checked against AWS's machine-readable S3 service
  reference; the `ArnNotLike aws:PrincipalArn` form and its behaviour when the key is
  missing (true, so anonymous requests are denied too) against the IAM docs; the
  root-user recovery path against the S3 troubleshooting page.
- **F-CB-2, MEDIUM: the data bucket policy restricts transport, not who may read.**
  Stated under Known limits, with the note that the admin lock's pattern extends to
  reads. Not built.
- **F-CB-3, MEDIUM: the documented deploy path trusted any branch, applied an unscanned
  plan, and had no permissions boundary.** `docs/deploy-with-oidc.md` now restricts the
  environment to `main` with deployment-branch rules, scans the saved plan before
  applying that same file, and requires a boundary on the deploy role and on any role
  it creates. The module gained `reader_permissions_boundary_arn` so that last rule
  can work. Documentation only; nothing is wired up.
- **F-CB-4, MEDIUM: the CI gate blocked nothing without a branch ruleset.** Added
  `.github/rulesets/main.json` and a test that its required check names equal the
  workflow's job names. Not applied; the command is in the README.
- **F-CB-5, LOW: the reader trust policy had no conditions.** Cross-account principals
  are now rejected unless `reader_external_id` is set. MFA and session-name options
  are documented, not built.

### Round 2: my own failures

26. **Wrote a regex Terraform cannot compile.** The external-ID validation used
    `{2,1224}`; Terraform's RE2 engine refuses a repeat count above 1000, so `can()`
    was always false and a valid ID was rejected (`45 passed, 1 failed, 1 skipped`).
    The length is now checked outside the regex.
27. **Made the policies unreadable to the HCL scan, then misread my own probe.**
    Adding the admin lock with `concat()` left Checkov's HCL evaluator with an
    unevaluated string, so `CKV_CB_4` returned UNKNOWN on both module policies. The new
    per-resource check reported it at once ("custom rules passed on 8 of 10
    resources"); under the old by-ID check the plan scan's pass would have hidden it.
    I then probed alternative shapes, but printed only the type of the whole policy
    document. `{"Statement": "concat(...)"}` is a dict too, so every shape looked
    resolved. I restructured the module on that basis and the next gate run still
    failed. A second probe that printed the type of the statement list itself showed
    only a plain list literal resolves. The module keeps the readable
    statement-per-local layout; the two policies are judged in the plan scan by a
    named exception (section 2, Policy gate).
28. **Repeated the round-1 shell mistake.** Two heredoc-driven edit commands failed on
    quoting or on a wrong regex. Neither changed a file (checked each time with `git
    status`); the edits were redone with the editor.
29. **The rule called an unreadable policy FAILED.** With the statement list still an
    expression, `CKV_CB_4` iterated over the characters of a string and reported
    FAILED. A wrong FAIL is caught by the gate, but it is not an honest result: that
    is UNKNOWN. `load_policy` now returns nothing for an unevaluated statement list;
    two unit tests pin it.

### Round 3: caught by the cross-vendor re-review

A second review by the same other-vendor model of `3c83844..344dc92` confirmed the rest
of round 2 and returned three findings. Each was re-checked here first. None is an
owner correction.

30. **The admin lock left two ways to stop log delivery.** It did not deny
    `s3:PutBucketRequestPayment` or `s3:PutBucketObjectLockConfiguration`. The S3
    logging guide says a destination must not have Requester Pays enabled, and that a
    bucket with Object Lock enabled cannot be a destination. I had picked the ten
    actions from memory of "the security settings" and never looked for actions that
    break logging. The list now lives in `modules/secure-bucket/admin_lock_actions.json`,
    which classifies all 34 non-read bucket actions in AWS's machine-readable S3
    service reference (23 denied, 11 not, each with a reason). That adds replication,
    inventory, notifications, metadata export, tagging and ABAC as well. The terraform
    test compares the policy with that file instead of a count of ten, and names the
    logging breakers explicitly. Before: the new test run failed against the old list
    (`47 passed, 1 failed`). After: `48 passed`. A mutation test deletes Requester Pays
    from the file and requires the run to fail.
31. **The documented deployment could not switch on the optional protections.**
    `examples/secure` neither declared nor forwarded `kms_key_arn`,
    `reader_external_id`, `reader_permissions_boundary_arn` or `admin_role_arns`, yet
    `docs/deploy-with-oidc.md` told the reader to set the boundary in `production.tfvars`.
    A deploy role that enforces the documented boundary would have refused to create
    the reader role. The root now declares all four with the module's defaults and
    forwards them. `examples/secure/tests/optional_inputs.tftest.hcl` reads three new
    module outputs derived from the planned resources. Before, against the old root:
    `1 passed, 2 failed, 2 skipped`. After: `5 passed`. The scanned example's inputs
    are unchanged; `demo.py` now also runs this suite.
32. **Tag coverage was one failure mode per tag.** Owner was tested only as missing,
    Environment only as empty and DataClassification only as whitespace, so dropping
    one tag's non-blank check could go unnoticed. Six more single-defect IAM policies
    in `rule_cases.tf` complete the 3 x 3 grid, each with its own expected pair.
    `test_tag_case_resource_carries_exactly_that_defect` reads the planned tags, so
    the table in the test cannot drift from the fixture. I chose the fixture over a
    unit test of the YAML rule because a YAML rule cannot be unit-tested without
    running Checkov anyway. Checked once by hand: with Owner's non-blank condition
    removed from a scratch copy of the rule, the empty and whitespace-only Owner cases
    PASS and only the missing-Owner case still fails, which is all round 2's fixture
    had. With the real rule all three fail.

### Round 3: my own failures

33. **Two fixes each cost the HCL scan results, and I nearly committed the new count
    without asking why.** After the first regenerated run the secure HCL scan showed 45
    passed, not 49, though its inputs had not changed. Scanning combinations isolated
    two causes. Reading the action list with `file()` in `main.tf` made both bucket
    policies unreadable to Checkov's HCL evaluator, losing `CKV_AWS_70` twice. The JSON
    stays the source of record, but `main.tf` now holds a literal copy, and
    `test_main_tf_list_is_exactly_the_files_denied_list` requires the two to match.
    Forwarding `kms_key_arn` (default null) through the example root lost `CKV_AWS_19`
    on the data bucket and `CKV2_AWS_40` on the reader policy. Writing the nulls into the
    tfvars did not help. That cost is accepted and stated in the README; both still pass
    in the plan scan (`test_checks_the_hcl_scan_cannot_see_still_pass_in_the_plan_scan`).
    The HCL scan settles at 47.
34. **Wrote a raw tab into a fixture.** The script that generated the whitespace-only
    Environment value wrote a literal tab inside the string. Terraform accepts it, but
    an invisible character in a test fixture is a trap for the next reader. Replaced
    with spaces.
35. **Wrote a scanner's output into its own rules folder.** For the hand check in entry
    32, the first run put Checkov's JSON output inside the scratch rules folder. Checkov
    loads every `.json` file there as a policy, read its own empty output file, and
    crashed. Output now goes elsewhere.

### Review pass, 2026-11-20

A review pass over all six portfolio repositories (claims against evidence, then a code
review) found one wording fault here. `docs/deploy-with-oidc.md` presented
`repo:octo-org@123456/octo-repo@456789:environment:Production` as an example from
GitHub's OIDC reference. That page, read again on 2026-11-20, gives the ID-based
format with a branch example only (`...:ref:refs/heads/main`); the environment form
was this repository's extrapolation. The page now says which is which, and that the
format is not available on GitHub Enterprise Server. No code or result changed.

An independent review by another AI vendor in the same pass found more, each
checked here first:

- **The TLS-version denies were checked loosely** (major). The data bucket's
  `terraform test` assertion checked only Effect and the version, so a deny narrowed
  to one prefix passed; the log bucket's version was not checked at all, so "1.0"
  passed. Both now get the same full check as the plain-HTTP denies (everyone, every
  S3 action, the bucket and all of its objects, version 1.2). Two new mutations in
  `tests/test_layers_fail_when_broken.py`, `tls-version-deny-narrowed-to-one-prefix`
  and `log-bucket-tls-minimum-lowered`, failed against the old assertions and pass
  now. The control table now says that no scanner checks the TLS 1.2 deny.
- **`CKV_CB_4` accepted two forms beyond its docstring** (minor). A bucket named in
  one partition with its objects in another passed, and a null `BoolIfExists` block
  counted as absent. Both now fail, with a unit test each; each test fails with the
  exact old code put back. My first remove-once attempt for the null case used a
  different substitute that did not reproduce the old behaviour, so it proved
  nothing; the second used the old lines verbatim.
- **Five README statements said more than the policies** (minor, wording).
  `CKV_AWS_70` checks only that no statement allows any principal; the log bucket's
  transport denies exempt every AWS service principal, not only log delivery; the
  admin lock covers the actions in `admin_lock_actions.json`, and CORS and website
  settings are left out on purpose; the reader may also decrypt with the key in
  SSE-KMS mode; and a replaced or deleted log object is kept 30 more days as a
  noncurrent version. Each row now says so.

A review of those repairs by the same vendor found that the new assertions
still checked only the one key they expected inside each condition block, so an
extra key (for example `s3:signatureAge` next to `s3:TlsVersion`, or
`aws:ViaAWSService` next to `aws:SecureTransport`) narrowed a deny and passed.
All four transport assertions now require their key to be the only one in its
block; two more mutations, `tls-version-deny-narrowed-by-an-extra-key` and
`plain-http-deny-narrowed-by-an-extra-key`, failed against the previous
assertions. The README's TLS row now names the log bucket's exemption.
A second review asked for the same two mutations on the log bucket, so that each
of the four one-key assertions is guarded by a mutation of its own:
`log-bucket-tls-version-deny-narrowed-by-an-extra-key` and
`log-bucket-plain-http-deny-narrowed-by-an-extra-key`.

The first `python demo.py` of that pass failed one step: `terraform validate` on the
insecure example reported "Failed to load plugin schemas" while the machine had about
1.2 GB of memory free and several other jobs running. Every other step of that run
matched the committed results. After the edit, with more memory free, `python demo.py`
passed with the committed reports unchanged, `python -m pytest` (reusing that run, as
CI does) gave 280 passed, and actionlint reported nothing.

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
| The gate fails on the insecure example with every expected `(check, resource)` pair, including the custom rules | `python -m pytest tests/test_negative_control.py` |
| Each custom rule passed on every secure resource it applies to, in both scans | `python -m pytest tests/test_secure_gate.py -k custom` |
| `CKV2_AWS_6` misses a block whose only fault is `ignore_public_acls` or `restrict_public_buckets` | `python -m pytest tests/test_negative_control.py -k built_in_check_misses` |
| Logging is ordered after the log bucket's policy | `python -m pytest tests/test_secure_gate.py -k logging_is_ordered` |
| The ruleset requires exactly the workflow's check names | `python -m pytest tests/test_workflow.py -k ruleset` |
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

Fresh-clone check, run on the build machine (Windows) after the last code change of
each round: the repository was cloned into an empty temporary folder, a new Python 3.11
virtual environment was created, `requirements.txt` was installed with hash checking,
and then

```sh
python demo.py        # exit code 0, RESULT: OK
git status --short    # empty: the regenerated reports and README block matched the commit byte for byte
python -m pytest      # round 1 (3c83844): 165. Round 2 (366d94f): 252. Round 3 (f00de87): 280. Gate run from scratch each time
```

The Terraform provider came from a shared plugin cache, not a second download. The
temporary clone was deleted afterwards. The commits after `366d94f` and after `f00de87` change only this
file.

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
- Round 2's five commits were each preceded by that layer's tests, run against the
  final working tree. The intermediate commits were not checked out and tested on
  their own; the full suite and the fresh clone ran on the last one.
- The branch ruleset, the environment settings and the deploy workflow in
  `docs/deploy-with-oidc.md` have never been applied or run on GitHub.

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
