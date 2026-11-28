# Cloud Security Baseline architecture

The project demonstrates a private S3 resource pattern and a policy gate that can reject an intentionally insecure configuration using synthetic fixtures. The resource pattern is one data bucket, a separate server access-log bucket, and one read-only IAM role. The default is SSE-S3. An existing KMS key, reader external ID, permissions boundary, and admin lock are optional. The portfolio brief calls for a small scope, reproducible evidence, free tools, and clear limits on what was observed. [Original decisions and verification](../DIRECTION.md)

This inventory covers all 56 tracked files at `ffd7934061148c923f41109df6787ca127955975`. The reporting change and its verification are recorded in [architecture progress](architecture-progress.md).

## Dependencies and state

```mermaid
flowchart LR
    CLI["demo.py CLI / Makefile / CI"] --> Pipeline["run_all"]
    Pipeline --> Root["Secure and synthetic negative-control roots"]
    Root -->|secure root only| Module["secure-bucket module"]
    Module --> Schema["AWS provider schema"]
    Pipeline -->|format / validate / test / plan| Terraform
    Terraform --> Root
    Terraform --> Module
    Terraform --> Scratch["Ignored .build files"]
    Root --> Scanners["Checkov and Trivy"]
    Scratch --> Scanners
    Pipeline --> Scanners
    Pipeline --> TFLint
    ScannerPolicy["Scanner config and policy modules"] --> Scanners
    Scanners --> Result["Schema-2 result document"]
    Pipeline --> Result
    Result --> Output["Console / JSON / README / Markdown"]
    Result --> Replay["Optional pytest replay of .build/last_run.json"]
```

Static dependency tracing found no first-party cycle. The Terraform direction is root → module → provider schema, with a single sibling edge from `aws_s3_bucket_logging.this` to the log bucket policy. Bucket policies depend on their public-access blocks, lifecycle configurations on versioning, and the IAM attachment on the role and policy. The Python driver calls the tools and loads their output. The Checkov rule imports Checkov's API and does not import the driver. Tests and report snapshots consume the driver. The test replay edge is a consumer of one prior result, outside the live run graph. No `terraform graph` evidence was collected for this pass.

| Ownership | State and contract |
|---|---|
| Reusable Terraform module | Owns resource addresses, derived names, bucket and IAM decisions, input validation, and outputs. The caller owns the provider configuration, account ID, tag values, and any existing KMS key or boundary. The input names, null and empty-list defaults, output names, and resource-address stability matter to existing callers. |
| Example roots | The secure root chooses the region, forwards the module inputs it exposes, and exports four outputs. The insecure root owns isolated synthetic negative controls and their expected `(scanner, rule ID, resource address)` findings. It has no outputs. |
| Terraform and tools | The provider locks constrain the selected AWS provider for each testable root. Terraform has no remote backend configured. Plans and raw scanner output live under ignored `.build/`. Terraform and scanner caches are tool state. A shared plugin cache is optional. |
| Gate and reporting | `demo.py` orchestrates stages, decides whether a result satisfies each expectation, and owns schema-2 JSON, the console report, Markdown, and the README results block. The committed JSON is a historical record. Fresh execution writes `.build/last_run.json`; `--no-write` prevents updates to the tracked report files and README. |
| Permissions | The AWS policies describe named reader trust, cross-account external ID, optional boundary, separate read and transport decisions, scoped log delivery, and an optional deny list for protected operations. The local CLI has no login, user store, or API server. CI's declared token is read-only. The branch ruleset and OIDC instructions are checked as repository text here. |

## Module inventory

Paths below are relative to the repository root.

| Area | Tracked files | Responsibility and callers |
|---|---|---|
| S3 configuration | `modules/secure-bucket/main.tf`, `modules/secure-bucket/admin_lock_actions.json` | Builds both buckets and policies, transport conditions, logging order, encryption, lifecycle, and optional admin denies. The JSON classifies S3 actions with rationale. The Terraform contains a pinned literal of the denied subset. The secure root, scanners, and module tests consume these declarations. |
| Reader permissions | `modules/secure-bucket/iam.tf` | Builds role trust, narrow bucket access, and optional KMS decrypt conditions from the module inputs and shared locals. The role is attached to the generated reader policy. |
| Module interface | `modules/secure-bucket/variables.tf`, `modules/secure-bucket/outputs.tf`, `modules/secure-bucket/versions.tf`, `modules/secure-bucket/.terraform.lock.hcl` | Validates naming, reader and admin principals, cross-account trust, tags, retention and ARN inputs. Exports bucket, IAM, and protection information. Declares Terraform and provider constraints and records the resolved provider. |
| Module tests | `modules/secure-bucket/tests/input_validation.tftest.hcl`, `modules/secure-bucket/tests/security_properties.tftest.hcl` | Plan-only mocked AWS tests for rejected inputs and the properties of both buckets and the reader role. |
| Secure root | `examples/secure/main.tf`, `examples/secure/variables.tf`, `examples/secure/outputs.tf`, `examples/secure/offline.tfvars`, `examples/secure/.terraform.lock.hcl`, `examples/secure/tests/optional_inputs.tftest.hcl` | Configures the credential-free planning inputs, instantiates the reusable module and re-exports selected outputs. Plan-only mock tests exercise the four optional inputs through the root. The driver scans this configuration and expects success. |
| Negative-control root | `examples/insecure/main.tf`, `examples/insecure/rule_cases.tf`, `examples/insecure/variables.tf`, `examples/insecure/outputs.tf`, `examples/insecure/.terraform.lock.hcl`, `examples/insecure/expected_findings.json`, `examples/insecure/tests/apply_guard.tftest.hcl` | Standalone synthetic misconfigurations and their expected findings. A Terraform data-resource guard is an ordering dependency of the negative-control AWS resources. The test file includes a mocked apply-mode case for the guard. The driver expects the scanner steps to reject this root. |
| Checkov rules | `policy/checkov/CB_1_public_access_block.yaml`, `policy/checkov/CB_2_required_tags.yaml`, `policy/checkov/CB_3_bucket_has_policy.yaml`, `policy/checkov/cb_4_tls_only_bucket_policy.py`, `policy/checkov/__init__.py`, `.checkov.yaml` | Graph and attribute rules check coverage of public-access blocks, required tags, and policy attachment. The Python rule uses the bucket name and decoded policy JSON to check the plain-HTTP deny. The package initializer discovers Python rules. The driver also specifies resource applicability and deferred checks. |
| Lint and secondary scan | `.tflint.hcl`, `trivy.yaml` | TFLint uses the bundled Terraform ruleset on local modules. Trivy provides a second HCL rule set, pins the rule bundle digest, and fails on every severity. The driver selects target paths and input vars for these commands. |
| Execution, utilities and presentation | `demo.py`, `Makefile` | The Python utility handles binary resolution, environment construction, subprocess execution, the one known provider-start retry, parser normalization, gate decisions, suppression inventory, reports and exit codes. The Makefile delegates to the Python CLI and pytest. Console text is the ordinary human interface. JSON is the structured command interface and uses the same result document. |
| Python integration tests | `pytest.ini`, `tests/conftest.py`, `tests/test_demo.py`, `tests/test_admin_lock_actions.py`, `tests/test_custom_tls_rule.py`, `tests/test_layers_fail_when_broken.py`, `tests/test_negative_control.py`, `tests/test_readme.py`, `tests/test_secure_gate.py`, `tests/test_suppressions.py`, `tests/test_workflow.py` | Fixtures arrange tool discovery and a fresh or replayed run. The suite checks the runner and report contracts, action manifest, custom rule, synthetic negative controls, Terraform layers, README evidence, suppressions, workflow and ruleset text. Tool-dependent fixtures are outside the pure unit subset. |
| CI and dependencies | `.github/workflows/ci.yml`, `.github/rulesets/main.json`, `ci/install-tools.sh`, `requirements.in`, `requirements.txt` | Workflow installs pinned and verified tools, lints itself, invokes the same CLI and pytest, checks report drift and uploads the committed report paths. The checked-in ruleset names the CI job. The installer and package lock own dependencies. The CI workflow can download artifacts during setup. |
| Reports and contributor records | `reports/results.json`, `reports/results.md`, `README.md`, `DIRECTION.md`, `docs/deploy-with-oidc.md`, `LICENSE`, `.gitattributes`, `.gitignore` | Results and README are generated views, with prior verification tracked in `DIRECTION.md`. The deployment document is illustrative. Git settings enforce LF and exclude plans, state, caches and scratch data. The license and attribution are part of the project record. |

## Public reporting and operational boundaries

- CLI tool overrides prefer the explicit flag, then its environment variable, then `PATH`. `demo.py --json` emits schema 2, including step rows, verdicts, finding booleans and suppressions. Exit codes are `0` for a successful aggregate verdict, `1` for an unsuccessful aggregate verdict, and `2` for a caught `GateError` such as missing tools.
- `run_all` drives both targets. Format, initialization, validation, lint, Terraform tests and plan creation supply prerequisite evidence. The parser and decision functions normalize scanner responses and check outcomes by rule ID and resource. `build_results` owns the final verdict. Reporting renders that record using the recorded outcomes.
- The driver gives child tools placeholder AWS values and null config-file locations, sets Terraform noninteractive options, and retries Terraform once on the documented provider-start timeout. Progress logs go to stderr. Tool versions, summary text and scan results drive regenerated artifacts. No database, queue, HTTP API or user session is present.
- `.build/last_run.json` replay is selected by `CLOUD_BASELINE_REUSE_RUN=1`. The fixture trusts the file to belong to the intended current run. Parallel commands share predictable `.build` paths. Raw plans, scanner output, and the cache are scratch data with no run identity contract.
- Offline policy evaluation and network-free tool acquisition are distinct. `terraform init` may resolve provider dependencies and Trivy has a remote rule-bundle reference. This pass ran no scanner, provider, Terraform test, installer or CI job. Prior run evidence stays attached to its original configuration and environment. [Historical verification](../DIRECTION.md#5-verification)

## Existing duplication and deviations

| Area | Concrete caller and tradeoff |
|---|---|
| Paired data and log resources in `main.tf` | Tests and scanner addresses name `.this` and `.logs`. A shared `for_each` would move existing resource addresses and obscure meaningful differences in retention, transport exemptions, encryption and logging permissions. Shared policy statements still need per-bucket assertions. |
| Admin action list | `main.tf` contains the denied action list consumed by both bucket policies. `admin_lock_actions.json` classifies the reference actions and explains them. `tests/test_admin_lock_actions.py` checks their equivalence. The literal keeps plan-time policy evidence legible to the existing tools. |
| Terraform and Checkov tag requirements | The Terraform module rejects bad caller inputs. The Checkov YAML checks planned or declared resources across both roots, including resources outside the module. Pytest and both Terraform/Checkov fixtures are independent callers of the same business rule with different evidence. |
| Secure root forwarding and provider requirements | Root `variables.tf` duplicates a subset of the module interface to preserve the example entry point. `optional_inputs.tftest.hcl` exercises that boundary. Each runnable Terraform root requires its own lock file. |
| HCL, plan and mock verification | HCL looks at declarations, the plan resolves values used by the Checkov rule, and mock tests assert module invariants such as TLS minimum and optional protections. `DEFERRED_TO_PLAN_SCAN` names two exact HCL exceptions. Deleting any layer would remove known unique coverage. |
| Suppression configuration and inventory | HCL comments belong to the resource. Checkov reports acknowledged suppressions, which the driver matches to source. The Trivy summary counts source annotations. A count alone establishes declarations, with scanner acceptance unobserved by that count. |
| Reporting output and stored copies | The console, JSON, Markdown and README share the assembled run. Console and Markdown now share the negative-control status projection. The committed reports duplicate the result by choice so a reader can inspect a recorded run offline. |

Technology alternatives and reasons are recorded in [the original decision log](../DIRECTION.md#2-decisions). The main viable alternatives were HCL-only policy work, a plan-only OPA/Conftest gate, Terraform with an AWS emulator, and an OpenTofu compatibility pass. The current design retains distinct source, plan and mock evidence. The emulator and OpenTofu options have no current execution evidence.
