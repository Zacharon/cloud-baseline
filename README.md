# Cloud Security Baseline

Terraform for a small, private AWS S3 setup, and a policy gate that stops an insecure
version of it before anything is applied. The gate is shown passing on the secure
configuration and failing on a deliberately insecure one, with the failing checks named.

**Read this first**

- **Nothing here has been applied to AWS.** No AWS account or credential exists for
  this work. Every check runs offline against Terraform's own plan and against mocked
  providers. No resource in this repository is deployed anywhere.
- **Not yet run on GitHub.** The workflow in `.github/workflows/ci.yml` has been linted
  with `actionlint` but has never executed, because this repository has not been pushed.
- **Written by an AI agent** (Claude) under the direction of the repository owner. The
  owner had not reviewed the code when this was committed. See
  [DIRECTION.md](DIRECTION.md) for every decision, and for what the AI got wrong.
- **All data is synthetic.** Account ID `111122223333` is the placeholder AWS uses in
  its own documentation. Bucket names, role names and tags are invented.
- This is not a compliance claim of any kind.

## What it builds

One reusable module, [`modules/secure-bucket`](modules/secure-bucket), which creates a
private data bucket, a separate bucket for its access logs, and a read-only IAM role.

```mermaid
flowchart LR
    analyst["Named IAM principal<br/>(for example role/data-analyst)"]
    anyone["Any request over plain HTTP<br/>or TLS below 1.2"]
    logsvc["S3 log delivery service"]

    subgraph iam["IAM"]
        role["Reader role<br/>trusts named principals only<br/>1 hour sessions"]
        policy["Reader policy<br/>s3:ListBucket on the bucket<br/>s3:GetObject on its objects"]
    end

    subgraph data["Data bucket"]
        bucket[("aws_s3_bucket.this")]
        dsettings["Public access block: all four on<br/>ACLs disabled<br/>Versioning on<br/>SSE-S3 by default, SSE-KMS opt-in<br/>Lifecycle rule<br/>Bucket policy: Deny only"]
    end

    subgraph logs["Access-log bucket"]
        logbucket[("aws_s3_bucket.logs")]
        lsettings["Public access block: all four on<br/>ACLs disabled<br/>Versioning on<br/>SSE-S3<br/>Logs expire<br/>Only log delivery may write"]
    end

    analyst -- "sts:AssumeRole" --> role
    role --- policy
    policy -- "read only" --> bucket
    anyone -. "denied by bucket policy" .-> bucket
    bucket -- "server access logs" --> logbucket
    logsvc -- "s3:PutObject, only for this bucket<br/>and this account" --> logbucket
    bucket --- dsettings
    logbucket --- lsettings
```

None of the security settings is a module input. A caller cannot turn off the public
access block or the TLS rule by passing a variable. They would have to edit the module,
and the gate reads the module.

## How the gate works

```mermaid
flowchart TD
    change["A Terraform change"] --> fmt["terraform fmt -check"]
    fmt --> init["terraform init<br/>lock file read-only"]
    init --> validate["terraform validate"]
    validate --> lint["tflint"]
    lint --> tftest["terraform test<br/>mocked AWS provider, plan only"]
    tftest --> plan["terraform plan<br/>no credentials, placeholder keys"]
    plan --> planjson["plan as JSON"]

    subgraph gate["Policy gate: built-in checks plus four custom rules"]
        ckhcl["Checkov on the HCL"]
        ckplan["Checkov on the plan JSON"]
        trivy["Trivy on the HCL"]
    end

    lint --> ckhcl
    lint --> trivy
    planjson --> ckplan

    ckhcl --> verdict{"Any failed check?"}
    ckplan --> verdict
    trivy --> verdict
    verdict -- "yes" --> stop["Stop. Exit code 1."]
    verdict -- "no" --> ok["Gate passes.<br/>This repository stops here:<br/>there is no apply step."]
```

`python demo.py` runs this whole flow twice: once on `examples/secure`, where every
step must pass, and once on `examples/insecure`, where the three scanner steps must
fail. CI runs the same script.

What each layer adds:

| Layer | What it catches | What it cannot catch |
|---|---|---|
| `terraform fmt`, `validate`, `tflint` | Malformed, invalid or untidy Terraform | Anything about security. The insecure example passes all three. |
| `terraform test` with a mocked provider | A change to the module that weakens a property, and inputs the module must refuse | What AWS does with the configuration |
| Checkov and Trivy on the HCL | Misconfigurations visible in the source, with suppressions read from inline comments | Values that are only known once variables and conditionals are resolved |
| Checkov on the plan JSON | Misconfigurations in the resolved values Terraform would actually send | Anything the provider only decides during apply |

The plan scan earned its place during the build. Scanning the HCL alone, Checkov's
"encrypt with KMS" check passed the data bucket, because the encryption algorithm is a
conditional expression it did not resolve. On the plan, where the value is plainly
`AES256`, the same check fired and had to be answered with a written suppression.
Some built-in IAM policy checks, `CKV_AWS_355` and `CKV_AWS_290` among them, gave no
result at all on the HCL and were only evaluated on the plan.

## Control table

Each row is a security property, the Terraform that sets it, the `terraform test` run
that asserts it, and the policy check that enforces it. Check IDs marked *custom* are
rules written for this repository in [`policy/checkov`](policy/checkov).
`tests/test_readme.py` verifies that every test run and check ID named here exists and
passed on the secure example. A Checkov ID is listed only if it passed in both the HCL
scan and the plan scan.

| Property | Terraform that sets it | `terraform test` run | Policy checks |
|---|---|---|---|
| Public access is blocked, all four settings | `aws_s3_bucket_public_access_block.this`, `.logs` | `public_access_is_fully_blocked` | `CKV2_CB_1` *custom*, `CKV_AWS_53`, `CKV_AWS_54`, `CKV_AWS_55`, `CKV_AWS_56`, `CKV2_AWS_6`, Trivy `AWS-0086`, `AWS-0087`, `AWS-0091`, `AWS-0093`, `AWS-0094` |
| ACLs are disabled | `aws_s3_bucket_ownership_controls.this`, `.logs` | `acls_are_disabled` | `CKV2_AWS_65`, `CKV_AWS_20`, Trivy `AWS-0092` |
| Requests without TLS are denied | `aws_s3_bucket_policy.this`, `.logs` | `non_tls_requests_are_denied` | `CKV2_CB_3` *custom*, `CKV_CB_4` *custom* |
| The data bucket policy grants nothing | `local.bucket_policy` in `main.tf` | `data_bucket_policy_grants_nothing` | `CKV_AWS_70` |
| Encryption at rest is declared | `aws_s3_bucket_server_side_encryption_configuration.this`, `.logs` | `encryption_defaults_to_sse_s3`, `kms_key_switches_data_bucket_to_sse_kms` | None enforces it. See "Known limits". |
| Versioning is on | `aws_s3_bucket_versioning.this`, `.logs` | `versioning_is_enabled` | `CKV_AWS_21`, Trivy `AWS-0090` |
| Access logs go to a separate bucket that only log delivery can write to | `aws_s3_bucket_logging.this`, `local.log_bucket_policy` | `access_logs_go_to_the_separate_log_bucket` | `CKV_AWS_18` |
| Old versions and failed uploads are cleaned up | `aws_s3_bucket_lifecycle_configuration.this`, `.logs` | `lifecycle_rules_are_set` | `CKV2_AWS_61`, `CKV_AWS_300` |
| The reader can list and read one bucket and nothing else | `aws_iam_policy.reader` | `reader_policy_is_least_privilege` | `CKV_AWS_62`, `CKV_AWS_63` |
| Only named principals can become the reader | `aws_iam_role.reader`, validation on `var.reader_principal_arns` | `reader_role_trusts_only_named_principals`, `rejects_wildcard_reader_principal`, `rejects_account_root_reader_principal` | `CKV_AWS_60` |
| Every resource is tagged with an owner, environment and data classification | validation on `var.tags`, `local.tags` | `required_tags_reach_every_taggable_resource`, `rejects_missing_required_tag` | `CKV2_CB_2` *custom* |
| A destroy cannot silently delete objects | `force_destroy = false` on both buckets | `buckets_cannot_be_force_destroyed` | None |

## Results

The block below is rewritten by `python demo.py`. `tests/test_readme.py` fails if it
does not match a fresh run. The full report, including every `terraform test` run, is in
[reports/results.md](reports/results.md) and [reports/results.json](reports/results.json).

<!-- BEGIN GENERATED RESULTS (python demo.py) -->

Generated by `python demo.py`. Do not edit by hand.

Tools: Terraform 1.17.2, AWS provider 6.73.0, Checkov 3.4.5, Trivy 0.76.2, TFLint 0.66.0.

- Secure gate passed: **yes**
- Negative control caught (the gate failed on `examples/insecure` with every expected check): **yes**
- Every suppression has a reason: **yes**
- Applied to AWS: **no**

#### Every step

| Target | Check | Expected | Observed | Result | Detail |
|---|---|---|---|---|---|
| repo | terraform fmt -check | pass | pass | ok | all files formatted |
| module | terraform init (lock file read-only) | pass | pass | ok | providers match the lock file |
| module | terraform validate | pass | pass | ok | configuration is valid |
| module | tflint | pass | pass | ok | no issues |
| module | terraform test (mocked provider) | pass | pass | ok | 27 passed, 0 failed, 0 errored, 0 skipped |
| secure | terraform init (lock file read-only) | pass | pass | ok | providers match the lock file |
| secure | terraform validate | pass | pass | ok | configuration is valid |
| secure | tflint | pass | pass | ok | no issues |
| insecure | terraform init (lock file read-only) | pass | pass | ok | providers match the lock file |
| insecure | terraform validate | pass | pass | ok | configuration is valid |
| insecure | tflint | pass | pass | ok | no issues |
| insecure | terraform test (mocked provider) | pass | pass | ok | 2 passed, 0 failed, 0 errored, 0 skipped |
| secure | terraform plan (offline, no credentials) | pass | pass | ok | plan produced: 18 AWS resources to create |
| secure | Checkov (HCL) | pass | pass | ok | 51 passed, 0 failed, 6 suppressed |
| secure | Checkov (plan JSON) | pass | pass | ok | 58 passed, 0 failed, 6 suppressed |
| secure | Trivy config (HCL) | pass | pass | ok | 59 passed, 0 failed, 2 suppressed |
| insecure | terraform plan (offline, no credentials) | pass | pass | ok | plan produced: 9 AWS resources to create |
| insecure | Checkov (HCL) | fail | fail | ok | 17 passed, 40 failed, 0 suppressed; 17 of 17 expected check IDs failed |
| insecure | Checkov (plan JSON) | fail | fail | ok | 17 passed, 39 failed, 0 suppressed; 17 of 17 expected check IDs failed |
| insecure | Trivy config (HCL) | fail | fail | ok | 52 passed, 16 failed, 0 suppressed; 8 of 8 expected check IDs failed |

#### Negative control: checks that must fail on `examples/insecure`

| Scanner | Check | Rule | Planted misconfiguration | HCL scan | Plan scan |
|---|---|---|---|---|---|
| checkov | `CKV2_CB_1` | custom | Bucket 'public' has a public access block with every setting off. Bucket 'forgotten' has none. | FAILED | FAILED |
| checkov | `CKV2_CB_2` | custom | No bucket, role or policy carries the Owner, Environment and DataClassification tags. | FAILED | FAILED |
| checkov | `CKV2_CB_3` | custom | Bucket 'forgotten' has no bucket policy, so nothing refuses plain HTTP. | FAILED | FAILED |
| checkov | `CKV_CB_4` | custom | The policy on bucket 'public' has no statement denying requests when aws:SecureTransport is false. | FAILED | FAILED |
| checkov | `CKV_AWS_53` | built-in | block_public_acls = false | FAILED | FAILED |
| checkov | `CKV_AWS_54` | built-in | block_public_policy = false | FAILED | FAILED |
| checkov | `CKV_AWS_55` | built-in | ignore_public_acls = false | FAILED | FAILED |
| checkov | `CKV_AWS_56` | built-in | restrict_public_buckets = false | FAILED | FAILED |
| checkov | `CKV2_AWS_6` | built-in | Buckets without an effective public access block. | FAILED | FAILED |
| checkov | `CKV_AWS_20` | built-in | acl = "public-read" on bucket 'public'. | FAILED | FAILED |
| checkov | `CKV2_AWS_65` | built-in | object_ownership = "BucketOwnerPreferred" leaves ACLs enabled. | FAILED | FAILED |
| checkov | `CKV_AWS_70` | built-in | Bucket policy allows s3:GetObject to Principal "*". | FAILED | FAILED |
| checkov | `CKV_AWS_21` | built-in | No versioning on either bucket. | FAILED | FAILED |
| checkov | `CKV_AWS_18` | built-in | No access logging on either bucket. | FAILED | FAILED |
| checkov | `CKV_AWS_62` | built-in | IAM policy allows Action "*" on Resource "*" (full admin). | FAILED | FAILED |
| checkov | `CKV_AWS_63` | built-in | IAM policy uses "*" as its action. | FAILED | FAILED |
| checkov | `CKV_AWS_60` | built-in | Role trust policy lets Principal AWS "*" assume the role. | FAILED | FAILED |
| trivy | `AWS-0086` | built-in | Public ACLs are not blocked. | FAILED | not scanned |
| trivy | `AWS-0087` | built-in | Public bucket policies are not blocked. | FAILED | not scanned |
| trivy | `AWS-0091` | built-in | Public ACLs are not ignored. | FAILED | not scanned |
| trivy | `AWS-0093` | built-in | Public buckets are not restricted. | FAILED | not scanned |
| trivy | `AWS-0094` | built-in | Bucket 'forgotten' has no public access block at all. | FAILED | not scanned |
| trivy | `AWS-0092` | built-in | acl = "public-read" on bucket 'public'. | FAILED | not scanned |
| trivy | `AWS-0090` | built-in | No versioning on either bucket. | FAILED | not scanned |
| trivy | `AWS-0089` | built-in | No access logging on either bucket. | FAILED | not scanned |

#### Suppressed built-in checks on the secure path

| Scanner | Check | Resource | Reason |
|---|---|---|---|
| checkov | `CKV2_AWS_62` | `aws_s3_bucket.logs` | Nothing consumes S3 event notifications in this baseline. |
| checkov | `CKV2_AWS_62` | `aws_s3_bucket.this` | Nothing consumes S3 event notifications in this baseline. Access is recorded by server access logging instead. |
| checkov | `CKV_AWS_144` | `aws_s3_bucket.logs` | Cross-region replication needs a second bucket, a replication role and double the storage. Out of scope for a single-region baseline. |
| checkov | `CKV_AWS_144` | `aws_s3_bucket.this` | Cross-region replication needs a second bucket, a replication role and double the storage. Out of scope for a single-region baseline. Versioning covers accidental deletes. |
| checkov | `CKV_AWS_145` | `aws_s3_bucket.logs` | S3 does not support SSE-KMS on a server access logging destination bucket, so this bucket must use SSE-S3. |
| checkov | `CKV_AWS_145` | `aws_s3_bucket.this` | SSE-S3 is the documented default here because a customer-managed KMS key costs about 1 USD a month and is not free-tier. Set kms_key_arn to switch this bucket to SSE-KMS. |
| trivy | `AWS-0089` | `aws_s3_bucket.logs` | This is the log destination. Logging it to itself would loop, and a third bucket to log the log bucket only moves the question. Its access is covered by the Deny-only policy and the public access block. |
| trivy | `AWS-0132` | `aws_s3_bucket_server_side_encryption_configuration.logs` | S3 does not support SSE-KMS on a server access logging destination bucket, so this bucket must use SSE-S3. |

<!-- END GENERATED RESULTS -->

## The custom rules

Running a scanner shows you can install one. These four rules are here to show the
policy itself being written. Each is in the scanner's own custom-policy format and is
loaded through the one committed config file, [`.checkov.yaml`](.checkov.yaml).

| Rule | Format | What it requires | Why the built-in checks were not enough |
|---|---|---|---|
| `CKV2_CB_1` | YAML, graph | Every bucket is attached to a public access block with all four settings on | Built-in `CKV2_AWS_6` accepts a block that sets only two of the four |
| `CKV2_CB_2` | YAML, attribute | Buckets, IAM roles and IAM policies carry `Owner`, `Environment` and `DataClassification` tags | No built-in check knows a project's own tag set |
| `CKV2_CB_3` | YAML, graph | Every bucket has a bucket policy attached | Built-in TLS check `CKV_AWS_379` only looks at buckets that already have a public ACL |
| `CKV_CB_4` | Python | That bucket policy denies all S3 actions, for everyone, on the bucket and its objects, when `aws:SecureTransport` is false | Same gap. A private bucket with no TLS rule passes the built-in check |

`CKV_CB_4` has its own unit tests in `tests/test_custom_tls_rule.py`, including the
policies it must reject: an Allow instead of a Deny, a single action, objects only.

## Suppressed checks

Some built-in checks are switched off on the secure path. The rule in this repository
is that a suppression is an inline comment on the one resource it applies to, with a
reason, and never an entry in a global skip list. `tests/test_suppressions.py` fails if
a suppression has no reason, if `.checkov.yaml` grows a skip list, or if a
`.trivyignore` file appears. The table of current suppressions and their reasons is in
the generated results above.

## The negative control

[`examples/insecure`](examples/insecure) is valid, formatted, lint-clean Terraform that
plans without error. It has a public ACL, a public access block with every setting off,
a second bucket with no protection at all, an anonymous-read bucket policy with no TLS
rule, no versioning, no logging, and an IAM policy and role made of wildcards.

- It is never part of the secure scan path.
- [`expected_findings.json`](examples/insecure/expected_findings.json) lists the checks
  that must fail on it, including all four custom rules, and which planted
  misconfiguration each one catches.
- `tests/test_negative_control.py` fails the build if any scanner passes on it, or if
  any expected check is missing from the failures.
- It cannot be applied. A `terraform_data` resource with a postcondition fails every
  apply before any AWS resource is created, and
  [`tests/apply_guard.tftest.hcl`](examples/insecure/tests/apply_guard.tftest.hcl)
  proves that against a mocked provider.

The other layers have negative controls too. `tests/test_layers_fail_when_broken.py`
copies the module to a temporary folder, weakens one property at a time (a public
access block flag, the TLS condition, versioning, the reader's actions, an input
validation) and requires the matching `terraform test` run to fail.

## Run it offline

You need Python 3.11 or newer, and three binaries on `PATH`: Terraform, TFLint and
Trivy. The versions used are listed in the generated results. If a binary is not on
`PATH`, point to it with `TERRAFORM_BIN`, `TFLINT_BIN` or `TRIVY_BIN`, or with the
`--terraform`, `--tflint` and `--trivy` flags. No AWS account is needed.

```sh
python -m venv .venv
. .venv/bin/activate               # Windows: .venv\Scripts\activate
python -m pip install --require-hashes -r requirements.txt

python demo.py                     # table on stdout, rewrites reports/ and the README block
python demo.py --json              # the same results as JSON
python -m pytest                   # the tests, including the negative control
```

The first `terraform init` downloads the AWS provider, which is several hundred
megabytes. Set `TF_PLUGIN_CACHE_DIR` to an existing folder to download it once and
share it between the three Terraform directories.

`demo.py` exits 0 only if the secure path passed, the insecure example failed with
every expected check, and every suppression has a reason. It never reads AWS
credentials: each tool runs with placeholder keys and with the AWS config files pointed
at the null device.

`make demo` and `make test` are thin wrappers for the same commands.

## To apply this for real

This has not been done. What it would take:

1. **An AWS account.** The owner would have to create one. As of 2026-11-16 the
   [AWS Free Tier page](https://aws.amazon.com/free/) describes new accounts as getting
   100 USD in credits, up to 200 USD, on a free plan lasting up to 6 months. Check the
   current terms before relying on that.
2. **Safe authentication.** For a person: short-lived credentials from IAM Identity
   Center (`aws sso login`), not an access key in a file. For a pipeline: GitHub OIDC to
   an IAM role, described in [docs/deploy-with-oidc.md](docs/deploy-with-oidc.md). That
   page is documentation only.
3. **A remote state backend.** `examples/secure` has no backend block, so state would
   be a local file. Add an encrypted, locked backend before the first apply.
4. **Your own inputs.** Copy `examples/secure/offline.tfvars` to a new file, remove
   `offline_plan`, and set a globally unique bucket name, your account ID, real reader
   principals (the IAM roles must already exist) and your tags.
5. **Plan, gate, apply.** `terraform plan -out`, run the gate on that plan, then
   `terraform apply` that same plan file.

**Expected cost.** With the default settings there is no fixed charge: S3 bills for
what is stored and requested, IAM is free, and SSE-S3 has no key charge. The two
buckets cost close to nothing while they are nearly empty, and grow with your data, its
old versions (kept 90 days by default) and the access logs (kept 365 days by default).
Setting `kms_key_arn` adds a customer-managed KMS key, which the
[KMS pricing page](https://aws.amazon.com/kms/pricing/) lists at 1 USD per month,
prorated hourly, plus request charges beyond 20,000 free requests a month (checked
2026-11-16). No cost was measured, because nothing was deployed.

**Teardown.** `terraform destroy` removes everything this creates. Both buckets set
`force_destroy = false`, so the destroy fails while a bucket still holds objects or
old versions. Empty the buckets first. That is deliberate.

## Known limits

What the offline checks leave unproven:

- **Real IAM evaluation.** The tests assert what the policy documents say. Whether AWS
  then grants and denies what was intended, including how the bucket policy, the
  public access block and the identity policy combine, was never evaluated.
- **Apply-time behaviour.** A plan succeeding does not mean an apply would. For
  example, IAM rejects a trust policy naming a role that does not exist, S3 rejects a
  bucket name someone else owns, and resource ordering only shows up during apply.
- **Service-side defaults.** S3 has encrypted new objects with SSE-S3 by default since
  January 2023, whatever the configuration says. The scanners therefore do not flag a
  bucket with no encryption block: Checkov's `CKV_AWS_19` passes on the insecure
  example. The only encryption checks that fire are the ones asking for KMS, and those
  are suppressed on the secure path with reasons. Declared encryption is asserted by
  `terraform test` and by nothing else.
- **Cost.** Estimated from price pages, not measured.
- **Mocked values.** The mocked provider invents IDs and ARNs. Policy documents are
  built from the bucket name, not from provider-returned ARNs, so that they are fully
  known at plan time. On a real apply those are the same string, but that equality was
  not observed.
- **CI.** The workflow, the Linux tool installer and the cross-platform lock file
  hashes are untested until the first push. The installer's checksums were verified
  against real downloads; the binaries were not executed.
- **OpenTofu.** This targets HashiCorp Terraform. OpenTofu was not tested.
- **Scanner drift.** Checkov is pinned by version and Trivy's rule bundle by digest, so
  results are repeatable, but neither is being updated automatically. New upstream
  checks do not arrive until someone bumps the pins.
- **Scope.** One bucket pattern in one region. No account-level controls (account-wide
  public access block, CloudTrail, GuardDuty, SCPs), no replication, no object lock.
- **A scanner bug seen on the way.** On the plan of the insecure example, Checkov's
  built-in TLS check `CKV_AWS_379` raises an internal error and reports nothing, while
  it fails correctly on the HCL. The custom rule `CKV_CB_4` covers the plan.

## What comes next

- Apply it once in a real account, then test the controls from outside: an anonymous
  `GET`, a plain-HTTP request, and the reader role trying to write, each expected to be
  refused.
- Turn the offline plan scan into a pull-request check that comments the failing
  checks on the diff.
- Add the account-level baseline this leaves out: account-wide S3 public access block,
  CloudTrail, and AWS Config rules that detect drift after apply.
- Run the same gate with OpenTofu and record what differs.
- Let a bot propose pin updates for Checkov, the Trivy rule bundle and the pinned
  actions, so new checks arrive as reviewed changes.

## Layout

```
modules/secure-bucket/     the module, and its terraform test suite in tests/
examples/secure/           the module instantiated; what the gate must pass
examples/insecure/         the negative control; what the gate must fail
policy/checkov/            the four custom rules
.checkov.yaml  trivy.yaml  .tflint.hcl    one config file per scanner, used locally and in CI
demo.py                    runs everything; CI calls it too
tests/                     pytest: negative control, suppressions, custom rule, demo.py
reports/                   committed results of the last run
ci/install-tools.sh        pinned, checksum-verified tool install for CI
docs/deploy-with-oidc.md   how a real deployment would authenticate (documentation only)
DIRECTION.md               goal, decisions, corrections, what the AI got wrong, verification
```

## License

MIT. See [LICENSE](LICENSE).
