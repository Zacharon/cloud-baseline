# Cloud Security Baseline

Terraform for a small, private AWS S3 setup, and an offline policy gate that rejects an
insecure configuration of it. There is no apply path in this repository: the gate runs
on the source and on a plan made without credentials, and stops there. It is shown
passing on the secure configuration and failing on a deliberately insecure one, with
each failing check named on the resource it failed.

**Read this first**

- **Nothing here has been applied to AWS.** No AWS account or credential exists for
  this work. Every check runs offline against Terraform's own plan and against mocked
  providers. No resource in this repository is deployed anywhere.
- **Not yet run on GitHub.** The workflow in `.github/workflows/ci.yml` has been linted
  with `actionlint` but has never executed, because this repository has not been pushed.
  The branch ruleset that would make it a required check is committed but not applied
  (see "Making the gate required").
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
        role["Reader role<br/>trusts named principals only<br/>other accounts need an external ID<br/>1 hour sessions"]
        policy["Reader policy<br/>s3:ListBucket on the bucket<br/>s3:GetObject on its objects<br/>kms:Decrypt only via S3, only for this bucket (SSE-KMS mode)"]
    end

    subgraph data["Data bucket"]
        bucket[("aws_s3_bucket.this")]
        dsettings["Public access block: all four on<br/>ACLs disabled<br/>Versioning on<br/>SSE-S3 by default, SSE-KMS opt-in<br/>Lifecycle rule<br/>Bucket policy: Deny statements only<br/>Optional admin lock on config and version deletes"]
    end

    subgraph logs["Access-log bucket"]
        logbucket[("aws_s3_bucket.logs")]
        lsettings["Public access block: all four on<br/>ACLs disabled<br/>Versioning on<br/>SSE-S3<br/>Logs expire<br/>Bucket policy's only Allow: S3 log delivery<br/>Optional admin lock on config and log deletes"]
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
and the gate reads the module. The optional inputs only add restrictions: a KMS key,
an external ID for cross-account readers, a permissions boundary for the reader role,
and `admin_role_arns`, described under "To apply this for real". `examples/secure`
declares and forwards all four with the module's defaults, so the scanned example is
unchanged, and `examples/secure/tests/optional_inputs.tftest.hcl` shows each one
reaching the module.

"Bucket policy's only Allow" is exact, not "only log delivery can write". The log
bucket policy grants nothing except log delivery, but an identity in the same account
can still be given write access through its own IAM policy. The optional admin lock is
what stops such an identity from deleting logs or changing the bucket's settings.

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
result at all on the HCL and were only evaluated on the plan. Forwarding the optional
inputs through `examples/secure` cost the HCL scan two more: `CKV_AWS_19` on the data
bucket and `CKV2_AWS_40` on the reader policy both depend on `kms_key_arn`, and
Checkov's HCL evaluator does not resolve a root variable whose default is null. The
plan scan still evaluates and passes both.

## Control table

Each row is a security property, the Terraform that sets it, the `terraform test` run
that asserts it, and the policy check that enforces it. Check IDs marked *custom* are
rules written for this repository in [`policy/checkov`](policy/checkov).
`tests/test_readme.py` verifies that every test run and check ID named here exists and
passed on the secure example. A Checkov ID is listed only if it passed in both the HCL
scan and the plan scan, except `CKV_CB_4`, which reads the module's two policies in the
plan scan only (see "The custom rules").

| Property | Terraform that sets it | `terraform test` run | Policy checks |
|---|---|---|---|
| Public access is blocked, all four settings | `aws_s3_bucket_public_access_block.this`, `.logs` | `public_access_is_fully_blocked` | `CKV2_CB_1` *custom*, `CKV_AWS_53`, `CKV_AWS_54`, `CKV_AWS_55`, `CKV_AWS_56`, `CKV2_AWS_6`, Trivy `AWS-0086`, `AWS-0087`, `AWS-0091`, `AWS-0093`, `AWS-0094` |
| ACLs are disabled | `aws_s3_bucket_ownership_controls.this`, `.logs` | `acls_are_disabled` | `CKV2_AWS_65`, `CKV_AWS_20`, Trivy `AWS-0092` |
| Requests over plain HTTP, or with TLS older than 1.2, are denied, on the whole bucket and every object (on the log bucket, except for AWS service principals, so these denies do not block S3 log delivery) | `aws_s3_bucket_policy.this`, `.logs` | `non_tls_requests_are_denied` | `CKV2_CB_3` *custom*, `CKV_CB_4` *custom* (the plain-HTTP deny; no scanner checks the TLS 1.2 deny, the terraform test does) |
| The log bucket's transport denies cannot block S3 log delivery. They exempt every AWS service principal, not only log delivery; the policy's only Allow is for log delivery | `local.log_deny_insecure_transport`, `local.log_deny_outdated_tls` | `log_bucket_denies_exempt_only_aws_service_principals` | `CKV_CB_4` *custom* |
| The data bucket policy grants nothing | `local.deny_insecure_transport`, `local.deny_outdated_tls` in `main.tf` | `data_bucket_policy_grants_nothing` | `CKV_AWS_70` (only that no statement allows any principal; the deny-only property is asserted by the terraform test) |
| Encryption at rest is declared | `aws_s3_bucket_server_side_encryption_configuration.this`, `.logs` | `encryption_defaults_to_sse_s3`, `kms_key_switches_data_bucket_to_sse_kms` | None enforces it. See "Known limits". |
| With SSE-KMS, the reader may decrypt only through S3, only for this bucket | `local.reader_kms_statements` in `iam.tf` | `kms_decrypt_is_limited_to_this_bucket_through_s3` | None (SSE-KMS is not on in the scanned example) |
| Versioning is on | `aws_s3_bucket_versioning.this`, `.logs` | `versioning_is_enabled` | `CKV_AWS_21`, Trivy `AWS-0090` |
| Access logs go to a separate bucket whose policy's only Allow is S3 log delivery | `aws_s3_bucket_logging.this`, `local.allow_log_delivery` | `access_logs_go_to_the_separate_log_bucket` | `CKV_AWS_18` |
| Logging is switched on only after the log bucket's policy exists | `depends_on` on `aws_s3_bucket_logging.this` | `bucket_policies_name_their_bucket_at_plan_time` (ordering itself: `tests/test_secure_gate.py`) | None |
| Old versions and failed uploads are cleaned up | `aws_s3_bucket_lifecycle_configuration.this`, `.logs` | `lifecycle_rules_are_set` | `CKV2_AWS_61`, `CKV_AWS_300` |
| The reader can list and read one bucket and nothing else (with SSE-KMS on, it may also decrypt with that one key, only through S3 for this bucket) | `aws_iam_policy.reader` | `reader_policy_is_least_privilege` | `CKV_AWS_62`, `CKV_AWS_63` |
| Only named principals can become the reader, and other accounts need an external ID | `aws_iam_role.reader`, validations on `var.reader_principal_arns` | `reader_role_trusts_only_named_principals`, `rejects_wildcard_reader_principal`, `rejects_account_root_reader_principal`, `rejects_cross_account_reader_without_external_id`, `external_id_is_required_in_the_trust_policy_when_set` | `CKV_AWS_60` |
| Optional: only named admin roles can make the bucket changes listed in `admin_lock_actions.json` (including Requester Pays and Object Lock, which would stop log delivery), delete versions or delete logs. Changes the file leaves out on purpose, such as CORS and website settings, are outside the lock | `local.bucket_admin_statements`, `local.log_bucket_admin_statements`, actions from `admin_lock_actions.json` | `admin_lock_denies_everyone_but_the_named_roles`, `no_admin_lock_by_default`, `rejects_wildcard_admin_role` | None (off in the scanned example) |
| Every resource is tagged with a non-blank owner, environment and data classification | validation on `var.tags`, `local.tags` | `required_tags_reach_every_taggable_resource`, `rejects_missing_required_tag`, `rejects_blank_required_tag` | `CKV2_CB_2` *custom* |
| Bucket names avoid the prefixes and suffixes AWS reserves | validation on `var.bucket_name` | `rejects_reserved_prefix_xn`, `rejects_reserved_suffix_x_s3`, `rejects_reserved_suffix_an` | None |
| A destroy cannot silently delete objects | `force_destroy = false` on both buckets | `buckets_cannot_be_force_destroyed` | None |

## Results

The block below is rewritten by `python demo.py`. `tests/test_readme.py` fails if it
does not match a fresh run. The full report, including every `terraform test` run, is in
[reports/results.md](reports/results.md) and [reports/results.json](reports/results.json).

<!-- BEGIN GENERATED RESULTS (python demo.py) -->

Generated by `python demo.py`. Do not edit by hand.

Tools: Terraform 1.17.2, AWS provider 6.73.0, Checkov 3.4.5, Trivy 0.76.2, TFLint 0.66.0.

- Secure gate passed: **yes**
- Negative control caught (the gate failed on `examples/insecure` with every expected finding, on its resource): **yes**
- Every suppression has a reason: **yes**
- Applied to AWS: **no**

#### Every step

| Target | Check | Expected | Observed | Result | Detail |
|---|---|---|---|---|---|
| repo | terraform fmt -check | pass | pass | ok | all files formatted |
| module | terraform init (lock file read-only) | pass | pass | ok | providers match the lock file |
| module | terraform validate | pass | pass | ok | configuration is valid |
| module | tflint | pass | pass | ok | no issues |
| module | terraform test (mocked provider) | pass | pass | ok | 48 passed, 0 failed, 0 errored, 0 skipped |
| secure | terraform init (lock file read-only) | pass | pass | ok | providers match the lock file |
| secure | terraform validate | pass | pass | ok | configuration is valid |
| secure | tflint | pass | pass | ok | no issues |
| secure | terraform test (mocked provider) | pass | pass | ok | 5 passed, 0 failed, 0 errored, 0 skipped |
| insecure | terraform init (lock file read-only) | pass | pass | ok | providers match the lock file |
| insecure | terraform validate | pass | pass | ok | configuration is valid |
| insecure | tflint | pass | pass | ok | no issues |
| insecure | terraform test (mocked provider) | pass | pass | ok | 2 passed, 0 failed, 0 errored, 0 skipped |
| secure | terraform plan (offline, no credentials) | pass | pass | ok | plan produced: 18 AWS resources to create |
| secure | Checkov (HCL) | pass | pass | ok | 47 passed, 0 failed, 6 suppressed; custom rules passed on 8 of 8 resources they apply to; 2 deferred to the plan scan: CKV_CB_4 on module.bucket.aws_s3_bucket_policy.logs, CKV_CB_4 on module.bucket.aws_s3_bucket_policy.this |
| secure | Checkov (plan JSON) | pass | pass | ok | 58 passed, 0 failed, 6 suppressed; custom rules passed on 10 of 10 resources they apply to |
| secure | Trivy config (HCL) | pass | pass | ok | 59 passed, 0 failed, 2 suppressed |
| insecure | terraform plan (offline, no credentials) | pass | pass | ok | plan produced: 29 AWS resources to create |
| insecure | Checkov (HCL) | fail | fail | ok | 122 passed, 117 failed, 0 suppressed; 41 of 41 expected findings failed |
| insecure | Checkov (plan JSON) | fail | fail | ok | 122 passed, 117 failed, 0 suppressed; 41 of 41 expected findings failed |
| insecure | Trivy config (HCL) | fail | fail | ok | 52 passed, 56 failed, 0 suppressed; 15 of 15 expected findings failed |

#### Negative control: checks that must fail on `examples/insecure`

| Scanner | Check | Rule | Resource | Planted misconfiguration | HCL scan | Plan scan |
|---|---|---|---|---|---|---|
| checkov | `CKV2_CB_1` | custom | `aws_s3_bucket.public` | Public access block with all four settings off. | FAILED | FAILED |
| checkov | `CKV2_CB_1` | custom | `aws_s3_bucket.forgotten` | No public access block at all. | FAILED | FAILED |
| checkov | `CKV2_CB_1` | custom | `aws_s3_bucket.pab_acls_not_blocked` | Only block_public_acls is off. | FAILED | FAILED |
| checkov | `CKV2_CB_1` | custom | `aws_s3_bucket.pab_policy_not_blocked` | Only block_public_policy is off. | FAILED | FAILED |
| checkov | `CKV2_CB_1` | custom | `aws_s3_bucket.pab_acls_not_ignored` | Only ignore_public_acls is off. Built-in CKV2_AWS_6 does not check this setting. | FAILED | FAILED |
| checkov | `CKV2_CB_1` | custom | `aws_s3_bucket.pab_buckets_not_restricted` | Only restrict_public_buckets is off. Built-in CKV2_AWS_6 does not check this setting. | FAILED | FAILED |
| checkov | `CKV2_CB_2` | custom | `aws_s3_bucket.public` | No tags at all. | FAILED | FAILED |
| checkov | `CKV2_CB_2` | custom | `aws_iam_policy.admin` | Owner tag missing. | FAILED | FAILED |
| checkov | `CKV2_CB_2` | custom | `aws_iam_role.anyone` | Environment tag present but empty. | FAILED | FAILED |
| checkov | `CKV2_CB_2` | custom | `aws_s3_bucket.forgotten` | DataClassification tag present but only whitespace. | FAILED | FAILED |
| checkov | `CKV2_CB_2` | custom | `aws_iam_policy.tag_owner_empty` | Owner tag present but empty. | FAILED | FAILED |
| checkov | `CKV2_CB_2` | custom | `aws_iam_policy.tag_owner_whitespace` | Owner tag present but only whitespace. | FAILED | FAILED |
| checkov | `CKV2_CB_2` | custom | `aws_iam_policy.tag_environment_missing` | Environment tag missing. | FAILED | FAILED |
| checkov | `CKV2_CB_2` | custom | `aws_iam_policy.tag_environment_whitespace` | Environment tag present but only whitespace. | FAILED | FAILED |
| checkov | `CKV2_CB_2` | custom | `aws_iam_policy.tag_classification_missing` | DataClassification tag missing. | FAILED | FAILED |
| checkov | `CKV2_CB_2` | custom | `aws_iam_policy.tag_classification_empty` | DataClassification tag present but empty. | FAILED | FAILED |
| checkov | `CKV2_CB_3` | custom | `aws_s3_bucket.forgotten` | No bucket policy, so nothing refuses plain HTTP. | FAILED | FAILED |
| checkov | `CKV_CB_4` | custom | `aws_s3_bucket_policy.public` | No statement denying requests when aws:SecureTransport is false. | FAILED | FAILED |
| checkov | `CKV_CB_4` | custom | `aws_s3_bucket_policy.tls_prefix_only` | TLS deny covers one prefix, not every object. | FAILED | FAILED |
| checkov | `CKV_CB_4` | custom | `aws_s3_bucket_policy.tls_narrowed` | TLS deny narrowed by an extra source-IP condition. | FAILED | FAILED |
| checkov | `CKV_CB_4` | custom | `aws_s3_bucket_policy.tls_wrong_bucket` | Complete TLS deny that names a different bucket. | FAILED | FAILED |
| checkov | `CKV_AWS_53` | built-in | `aws_s3_bucket_public_access_block.public` | block_public_acls = false (with the other three). | FAILED | FAILED |
| checkov | `CKV_AWS_53` | built-in | `aws_s3_bucket_public_access_block.pab_acls_not_blocked` | block_public_acls = false on its own. | FAILED | FAILED |
| checkov | `CKV_AWS_54` | built-in | `aws_s3_bucket_public_access_block.public` | block_public_policy = false (with the other three). | FAILED | FAILED |
| checkov | `CKV_AWS_54` | built-in | `aws_s3_bucket_public_access_block.pab_policy_not_blocked` | block_public_policy = false on its own. | FAILED | FAILED |
| checkov | `CKV_AWS_55` | built-in | `aws_s3_bucket_public_access_block.public` | ignore_public_acls = false (with the other three). | FAILED | FAILED |
| checkov | `CKV_AWS_55` | built-in | `aws_s3_bucket_public_access_block.pab_acls_not_ignored` | ignore_public_acls = false on its own. | FAILED | FAILED |
| checkov | `CKV_AWS_56` | built-in | `aws_s3_bucket_public_access_block.public` | restrict_public_buckets = false (with the other three). | FAILED | FAILED |
| checkov | `CKV_AWS_56` | built-in | `aws_s3_bucket_public_access_block.pab_buckets_not_restricted` | restrict_public_buckets = false on its own. | FAILED | FAILED |
| checkov | `CKV2_AWS_6` | built-in | `aws_s3_bucket.public` | Public access block that blocks nothing. | FAILED | FAILED |
| checkov | `CKV2_AWS_6` | built-in | `aws_s3_bucket.forgotten` | No public access block. | FAILED | FAILED |
| checkov | `CKV_AWS_20` | built-in | `aws_s3_bucket.public` | acl = "public-read". | FAILED | FAILED |
| checkov | `CKV2_AWS_65` | built-in | `aws_s3_bucket_ownership_controls.public` | object_ownership = "BucketOwnerPreferred" leaves ACLs enabled. | FAILED | FAILED |
| checkov | `CKV_AWS_70` | built-in | `aws_s3_bucket_policy.public` | Bucket policy allows s3:GetObject to Principal "*". | FAILED | FAILED |
| checkov | `CKV_AWS_21` | built-in | `aws_s3_bucket.public` | No versioning. | FAILED | FAILED |
| checkov | `CKV_AWS_21` | built-in | `aws_s3_bucket.forgotten` | No versioning. | FAILED | FAILED |
| checkov | `CKV_AWS_18` | built-in | `aws_s3_bucket.public` | No access logging. | FAILED | FAILED |
| checkov | `CKV_AWS_18` | built-in | `aws_s3_bucket.forgotten` | No access logging. | FAILED | FAILED |
| checkov | `CKV_AWS_62` | built-in | `aws_iam_policy.admin` | IAM policy allows Action "*" on Resource "*" (full admin). | FAILED | FAILED |
| checkov | `CKV_AWS_63` | built-in | `aws_iam_policy.admin` | IAM policy uses "*" as its action. | FAILED | FAILED |
| checkov | `CKV_AWS_60` | built-in | `aws_iam_role.anyone` | Role trust policy lets Principal AWS "*" assume the role. | FAILED | FAILED |
| trivy | `AWS-0086` | built-in | `aws_s3_bucket_public_access_block.public` | Public ACLs are not blocked. | FAILED | not scanned |
| trivy | `AWS-0086` | built-in | `aws_s3_bucket_public_access_block.pab_acls_not_blocked` | Public ACLs are not blocked (only setting off). | FAILED | not scanned |
| trivy | `AWS-0086` | built-in | `aws_s3_bucket.forgotten` | No public access block, so public ACLs are not blocked. | FAILED | not scanned |
| trivy | `AWS-0087` | built-in | `aws_s3_bucket_public_access_block.public` | Public bucket policies are not blocked. | FAILED | not scanned |
| trivy | `AWS-0087` | built-in | `aws_s3_bucket_public_access_block.pab_policy_not_blocked` | Public bucket policies are not blocked (only setting off). | FAILED | not scanned |
| trivy | `AWS-0091` | built-in | `aws_s3_bucket_public_access_block.public` | Public ACLs are not ignored. | FAILED | not scanned |
| trivy | `AWS-0091` | built-in | `aws_s3_bucket_public_access_block.pab_acls_not_ignored` | Public ACLs are not ignored (only setting off). | FAILED | not scanned |
| trivy | `AWS-0093` | built-in | `aws_s3_bucket_public_access_block.public` | Public buckets are not restricted. | FAILED | not scanned |
| trivy | `AWS-0093` | built-in | `aws_s3_bucket_public_access_block.pab_buckets_not_restricted` | Public buckets are not restricted (only setting off). | FAILED | not scanned |
| trivy | `AWS-0094` | built-in | `aws_s3_bucket.forgotten` | No public access block at all. | FAILED | not scanned |
| trivy | `AWS-0092` | built-in | `aws_s3_bucket_acl.public` | acl = "public-read". | FAILED | not scanned |
| trivy | `AWS-0090` | built-in | `aws_s3_bucket.public` | No versioning. | FAILED | not scanned |
| trivy | `AWS-0090` | built-in | `aws_s3_bucket.forgotten` | No versioning. | FAILED | not scanned |
| trivy | `AWS-0089` | built-in | `aws_s3_bucket.public` | No access logging. | FAILED | not scanned |
| trivy | `AWS-0089` | built-in | `aws_s3_bucket.forgotten` | No access logging. | FAILED | not scanned |

#### Suppressed built-in checks on the secure path

| Scanner | Check | Resource | Reason |
|---|---|---|---|
| checkov | `CKV2_AWS_62` | `aws_s3_bucket.logs` | Nothing consumes S3 event notifications in this baseline. |
| checkov | `CKV2_AWS_62` | `aws_s3_bucket.this` | Nothing consumes S3 event notifications in this baseline. Access is recorded by server access logging instead. |
| checkov | `CKV_AWS_144` | `aws_s3_bucket.logs` | Cross-region replication needs a second bucket, a replication role and double the storage. Out of scope for a single-region baseline. |
| checkov | `CKV_AWS_144` | `aws_s3_bucket.this` | Cross-region replication needs a second bucket, a replication role and double the storage. Out of scope for a single-region baseline. Versioning covers accidental deletes. |
| checkov | `CKV_AWS_145` | `aws_s3_bucket.logs` | S3 does not support SSE-KMS on a server access logging destination bucket, so this bucket must use SSE-S3. |
| checkov | `CKV_AWS_145` | `aws_s3_bucket.this` | SSE-S3 is the default because SSE-KMS needs a customer-managed key (about 1 USD a month if one is created for this, outside the free tier) and adds KMS request charges. Set kms_key_arn to an existing key to switch this bucket to SSE-KMS. |
| trivy | `AWS-0089` | `aws_s3_bucket.logs` | This is the log destination. Logging it to itself would loop, and a third bucket to log the log bucket only moves the question. Its bucket policy has one Allow, for S3 log delivery, and the public access block is fully on. |
| trivy | `AWS-0132` | `aws_s3_bucket_server_side_encryption_configuration.logs` | S3 does not support SSE-KMS on a server access logging destination bucket, so this bucket must use SSE-S3. |

<!-- END GENERATED RESULTS -->

## The custom rules

Running a scanner shows you can install one. These four rules are here to show the
policy itself being written. Each is in the scanner's own custom-policy format and is
loaded through the one committed config file, [`.checkov.yaml`](.checkov.yaml).

| Rule | Format | What it requires | Why the built-in checks were not enough |
|---|---|---|---|
| `CKV2_CB_1` | YAML, graph | Every bucket is attached to a public access block with all four settings on | Built-in `CKV2_AWS_6` reads only two of the four. The negative control shows it passing a block whose only fault is `ignore_public_acls` or `restrict_public_buckets` |
| `CKV2_CB_2` | YAML, attribute | Buckets, IAM roles and IAM policies carry `Owner`, `Environment` and `DataClassification` tags, each non-blank | No built-in check knows a project's own tag set |
| `CKV2_CB_3` | YAML, graph | Every bucket has a bucket policy attached | Built-in TLS check `CKV_AWS_379` only looks at buckets that already have a public ACL |
| `CKV_CB_4` | Python | That policy denies all S3 actions, for everyone, when `aws:SecureTransport` is false, on the very bucket it is attached to and all of its objects, with no condition that narrows it | Same gap. A private bucket with no TLS rule passes the built-in check |

`CKV_CB_4` has its own unit tests in `tests/test_custom_tls_rule.py`, including the
policies it must reject: an Allow instead of a Deny, a single action, objects only, one
prefix only, a deny for a different bucket, an extra source-IP or VPC condition, and a
service-principal exemption written as `Bool` instead of `BoolIfExists` (which would
switch the deny off for anonymous requests). The one exemption it accepts is
`BoolIfExists aws:PrincipalIsAWSService = false`, the form the IAM documentation gives
for letting AWS services such as log delivery through.

`demo.py` holds each custom rule to every resource it applies to, listed from the plan:
on the secure example each `(rule, resource)` pair must pass in both Checkov scans, and
on the insecure example each must give a definite result. A rule that cannot read a
resource returns UNKNOWN, which Checkov does not report at all; counting per resource is
what makes that visible. It caught a real case during the build (see DIRECTION.md).

There is one named exception. The module's two bucket policies are assembled with
`concat()` so the optional admin lock can add statements, and Checkov's HCL evaluator
leaves `concat()` unevaluated, so `CKV_CB_4` can read those two policies only in the
plan scan. `DEFERRED_TO_PLAN_SCAN` in `demo.py` lists exactly those two pairs: they
must not fail in the HCL scan and must pass in the plan scan. The generated results
show them as "deferred to the plan scan".

## Suppressed checks

Some built-in checks are switched off on the secure path. The rule in this repository
is that a suppression is an inline comment on the one resource it applies to, with a
reason, and never an entry in a global skip list. `tests/test_suppressions.py` fails if
a suppression has no reason, if `.checkov.yaml` grows a skip list, or if a
`.trivyignore` file appears. The table of current suppressions and their reasons is in
the generated results above.

## The negative control

[`examples/insecure`](examples/insecure) is valid, formatted, lint-clean Terraform that
plans without error. [`main.tf`](examples/insecure/main.tf) has a public ACL, a public
access block with every setting off, a second bucket with no protection at all, an
anonymous-read bucket policy with no TLS rule, no versioning, no logging, missing and
blank tags, and an IAM policy and role made of wildcards.
[`rule_cases.tf`](examples/insecure/rule_cases.tf) isolates one defect per resource for
the custom rules: each public access block setting off on its own, three TLS denies
that look right but are not (one prefix only, narrowed by a source-IP condition, naming
a different bucket), and the remaining tag cases, so that each required tag is tested
missing, empty and whitespace-only on its own resource.

- It is never part of the secure scan path.
- [`expected_findings.json`](examples/insecure/expected_findings.json) lists each
  finding that must appear as a `(check, resource)` pair, with the planted defect it
  stands for. A check that covers several defects has one pair per defect, so a rule
  that stops catching one of them cannot hide behind the others.
- `tests/test_negative_control.py` fails the build if any scanner passes on it, or if
  any expected pair is missing from the failures.
- It cannot be applied. A `terraform_data` resource with a postcondition fails every
  apply before any AWS resource is created, and
  [`tests/apply_guard.tftest.hcl`](examples/insecure/tests/apply_guard.tftest.hcl)
  proves that against a mocked provider. That proof is a mocked apply inside
  `terraform test`; no real `terraform apply` was ever run.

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

## Making the gate required

A CI check that nobody is required to pass blocks nothing: a failing run would sit
next to a merged pull request. [`.github/rulesets/main.json`](.github/rulesets/main.json)
is a branch ruleset for the default branch that requires the workflow's one job,
`Offline checks and policy gate`, reported by the GitHub Actions app, up to date with
the branch, on a pull request, with no force-push, no deletion and no bypass list.
`tests/test_workflow.py` checks that the required check names match the job names in
the workflow exactly.

**The ruleset is not applied.** The repository has not been pushed. After pushing, the
owner would apply it once with:

```sh
gh api --method POST repos/<owner>/cloud-baseline/rulesets --input .github/rulesets/main.json
```

It requires zero approving reviews, because this is a one-person repository and a
required approval would block every merge. With a second maintainer, raise it.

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
5. **Decide on the optional inputs.**
   - `kms_key_arn`: an existing customer-managed key in the bucket's region. The module
     does not create the key and does not edit its key policy. That key policy must let
     this account's IAM policies grant `kms:Decrypt` (the default key policy's account
     statement does), or name the reader role, or reads will fail.
   - `reader_external_id`: required if any reader principal is in another account.
   - MFA: the trust policy does not require it, because automation roles cannot present
     MFA. For human readers, add `Bool aws:MultiFactorAuthPresent = true` to the trust
     policy in `iam.tf`. Session names are not constrained either; an
     `sts:RoleSessionName` condition would do that.
   - `admin_role_arns`: **read the lockout warning first.** When set, every identity not
     in the list is denied the bucket-configuration actions in
     [`admin_lock_actions.json`](modules/secure-bucket/admin_lock_actions.json), on
     both buckets, plus permanently deleting object versions and deleting access logs.
     That file classifies every non-read bucket action in AWS's S3 service reference,
     with a reason for each one denied or left alone. It includes Requester Pays and
     Object Lock, which the S3 logging guide says would stop log delivery, and
     replication, inventory, notifications and metadata export, which send data or
     object keys outside these controls.
     That includes the role running Terraform, unless it is listed, and its next apply
     would fail. If the list is wrong, AWS documents one way back in: sign in as the
     account root user and delete the bucket policy.
6. **Plan, gate, apply.** `terraform plan -out`, run the gate on that plan, then
   `terraform apply` that same plan file.

**Expected cost.** With the default settings there is no fixed charge: S3 bills for
what is stored and requested, IAM is free, and SSE-S3 has no key charge. The two
buckets cost close to nothing while they are nearly empty, and grow with your data, its
old versions (kept 90 days by default) and the access logs (kept 365 days by default, and a replaced or deleted log object
another 30 days as a noncurrent version).
`kms_key_arn` selects an existing key; it does not create one, so it does not by itself
add a monthly key charge. If you create a key for this, the
[KMS pricing page](https://aws.amazon.com/kms/pricing/) lists 1 USD per key per month,
prorated hourly. Either way, SSE-KMS adds KMS request charges beyond 20,000 free
requests a month, which S3 Bucket Keys (on in this module) reduce (checked 2026-11-16).
No cost was measured, because nothing was deployed.

**Teardown.** `terraform destroy` removes everything this creates. Both buckets set
`force_destroy = false`, so the destroy fails while a bucket still holds objects or
old versions. Empty the buckets first. That is deliberate.

## Known limits

What the offline checks leave unproven:

- **Real IAM evaluation.** The tests assert what the policy documents say. Whether AWS
  then grants and denies what was intended, including how the bucket policy, the
  public access block and the identity policy combine, was never evaluated. In
  particular these are reasoning from AWS documentation, not observed results: the KMS
  conditions on the reader (`kms:ViaService`, and an encryption context of the bucket
  ARN under Bucket Keys), the log bucket's `BoolIfExists aws:PrincipalIsAWSService`
  exemption letting log delivery through, the admin lock's `ArnNotLike
  aws:PrincipalArn` matching assumed-role sessions, and logging-after-policy ordering
  preventing a first-apply failure.
- **Who may read the data bucket.** The data bucket policy restricts transport, not
  identity. Any identity in the account that is granted broad S3 read in its own IAM
  policy (for example `s3:GetObject` on `*`) can read this bucket; with SSE-KMS on, it
  also needs `kms:Decrypt` on the key. The reader role is the intended path, not the
  only possible one. The admin lock's pattern (a Deny with
  `ArnNotLike aws:PrincipalArn`) would extend to reads, limiting `s3:GetObject` to the
  reader and admin roles. That is not built here.
- **Admin lock is off by default.** Without `admin_role_arns`, any identity in the
  account with broad S3 rights can delete the bucket policy, turn off the public access
  block, suspend versioning, remove logging, or delete old versions and logs. The
  scanned example does not set it, so no scanner has read those statements; only
  `terraform test` has.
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
  against real downloads; the binaries were not executed. The branch ruleset has not
  been applied, so until it is, a failing gate blocks nothing.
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
- Let `demo.py` take any saved plan file, so the deploy path in
  `docs/deploy-with-oidc.md` gets the same per-resource custom-rule coverage as CI
  instead of a bare Checkov call.
- Extend the admin lock's pattern to reads, so only the reader and admin roles can
  `GetObject`, whatever an identity's own IAM policy says.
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
.github/rulesets/main.json branch ruleset that makes the gate required (not applied)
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
