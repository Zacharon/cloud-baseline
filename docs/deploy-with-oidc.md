# How a real deployment would authenticate (documentation only)

**Nothing in this file runs.** There is no AWS account behind this repository, no
deployment workflow in `.github/workflows/`, and no credential or secret anywhere. This
page records the pattern I would use, so the gap between "scanned offline" and
"deployed" is written down instead of implied. None of it has been tested against AWS
or GitHub.

## The pattern: GitHub OIDC to an AWS role, no stored keys

A long-lived access key in a repository secret can be copied and used from anywhere
until someone rotates it. The alternative is for the workflow to prove who it is each
time it runs:

1. GitHub issues the job a short-lived OIDC token whose claims say which repository,
   branch or environment the job belongs to.
2. The job presents that token to AWS STS (`AssumeRoleWithWebIdentity`).
3. The IAM role's trust policy accepts the token only if those claims match.
4. STS returns credentials that expire, by default after one hour.

There is no key to leak, and the trust policy decides which workflow may deploy. That
is only as strong as the claims it checks, so the setup below closes three gaps:
which branch may deploy, which plan gets applied, and how far the deploy role can
reach.

## One-time setup (by a human, not by this repository)

### 1. GitHub as an identity provider in AWS

Add an IAM OIDC identity provider: URL `https://token.actions.githubusercontent.com`,
audience `sts.amazonaws.com`.

### 2. The deploy role's trust policy: match your real subject format

The `sub` claim is what pins the role to this repository. **Match the format your
repository actually uses.** GitHub's OIDC reference (checked 2026-11-16, and again
2026-11-20) says:

- Repositories created after 15 July 2026, and repositories that opted in, use an
  immutable subject that includes the owner ID and repository ID. Its example is a
  branch subject, `repo:octo-org@123456/octo-repo@456789:ref:refs/heads/main`. The
  page gives no environment example in this format;
  `repo:octo-org@123456/octo-repo@456789:environment:Production` is that pattern
  applied to an environment, written here, not quoted from GitHub.
- Older repositories keep the name-only format, for example
  `repo:octo-org/octo-repo:environment:Production`, unless they opt in.
- The immutable format is not available on GitHub Enterprise Server.

A repository published from this one now would get the immutable format, so the example
below uses it. Read your token's real `sub` (or the repository's OIDC settings) and use
that string; a trust policy that matches the wrong format either rejects every run or,
if loosened with wildcards to "make it work", accepts runs it should not.

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
          "token.actions.githubusercontent.com:sub": "repo:<owner>@<owner_id>/cloud-baseline@<repo_id>:environment:production"
        }
      }
    }
  ]
}
```

**What an environment subject does and does not restrict.** When a job references an
environment, the subject names the repository and the environment, and nothing else.
It says nothing about the branch or the workflow file. Any branch, and any workflow in
the repository, that runs a job with `environment: production` gets a token this trust
policy accepts. The branch restriction therefore has to come from the environment
itself, in step 4.

### 3. The deploy role's permissions, and a permissions boundary

- Give the role only what this configuration creates: S3 actions on the two named
  buckets, IAM actions on the one reader role and one policy, and access to the state
  backend. Not `AdministratorAccess`.
- **Attach a permissions boundary to the deploy role itself**, so that even a mistake in
  its permissions policy cannot grant more than S3, the named IAM resources and the
  state backend.
- **Let it create roles only if they carry a boundary.** The deploy role creates the
  reader role. Without a condition, a changed plan could create a role with any
  permissions and hand it out. Allow `iam:CreateRole` and the role-policy actions only
  with the boundary attached, and deny removing or rewriting the boundary:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CreateRolesOnlyWithTheWorkloadBoundary",
      "Effect": "Allow",
      "Action": ["iam:CreateRole", "iam:PutRolePermissionsBoundary", "iam:AttachRolePolicy", "iam:PutRolePolicy"],
      "Resource": "arn:aws:iam::111122223333:role/cloud-baseline-*",
      "Condition": {
        "StringEquals": { "iam:PermissionsBoundary": "arn:aws:iam::111122223333:policy/workload-boundary" }
      }
    },
    {
      "Sid": "NeverLoosenTheBoundary",
      "Effect": "Deny",
      "Action": ["iam:DeleteRolePermissionsBoundary", "iam:CreatePolicyVersion", "iam:DeletePolicy", "iam:SetDefaultPolicyVersion"],
      "Resource": [
        "arn:aws:iam::111122223333:role/*",
        "arn:aws:iam::111122223333:policy/workload-boundary"
      ]
    }
  ]
}
```

  `examples/secure` declares and forwards this input, so set
  `reader_permissions_boundary_arn` to the boundary's ARN in `production.tfvars`. The
  same root also forwards `kms_key_arn`, `reader_external_id` and `admin_role_arns`;
  each defaults to the module's default, and
  `examples/secure/tests/optional_inputs.tftest.hcl` shows each one reaching the
  module. If you set `admin_role_arns`, the deploy role must be in that list, or its
  next apply is denied by the bucket policy it wrote.

### 4. The `production` environment: main only, with a reviewer

Restrict which branches can deploy, and require a person to approve each run. In the
repository settings, or with the REST API (shown, not run):

```sh
gh api --method PUT repos/<owner>/cloud-baseline/environments/production \
  --input - <<'JSON'
{
  "prevent_self_review": false,
  "reviewers": [{ "type": "User", "id": <your user id> }],
  "deployment_branch_policy": { "protected_branches": false, "custom_branch_policies": true }
}
JSON

gh api --method POST repos/<owner>/cloud-baseline/environments/production/deployment-branch-policies \
  -f name=main -f type=branch
```

With `custom_branch_policies` on and only `main` listed, a job on any other branch that
names `environment: production` is refused before it starts, so it never receives a
token. `prevent_self_review` is false because this is a one-person repository; with a
second maintainer, set it to true.

### 5. State

Add a remote state backend (an S3 bucket with versioning, encryption and state locking)
to `examples/secure`. This repository has none, because it never applies.

`111122223333` is the placeholder account ID AWS uses in its documentation.

## What the workflow would look like

This is an example, kept out of `.github/workflows/` on purpose so it cannot run. The
actions are pinned to commit SHAs that were looked up, not guessed. `actionlint` was
run on this snippet; the workflow itself has never run.

```yaml
name: deploy

on:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  deploy:
    name: Gate, plan, scan the plan, apply
    # Belt and braces: the environment's branch policy is what actually enforces this.
    if: github.ref == 'refs/heads/main'
    runs-on: ubuntu-latest
    timeout-minutes: 30
    # The environment allows main only and needs a reviewer's approval before the job
    # starts. Its name is also what the role's trust policy checks.
    environment: production
    permissions:
      contents: read
      id-token: write # allows this one job to request an OIDC token
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1
        with:
          persist-credentials: false

      - uses: actions/setup-python@6d4fd22b20465ccc0f7354476588e8df7c9ca0e0 # v7.1.0
        with:
          python-version: "3.11"

      - name: Install pinned tools
        run: |
          bash ci/install-tools.sh "$RUNNER_TEMP/tools"
          echo "$RUNNER_TEMP/tools" >> "$GITHUB_PATH"

      - name: Install Checkov
        run: python -m pip install --require-hashes --requirement requirements.txt

      # The same gate as CI, before any credential exists in the job.
      - name: Policy gate
        run: python demo.py --no-write

      - name: Assume the deploy role through OIDC
        uses: aws-actions/configure-aws-credentials@e1253824e5c10ff9df46874f81ed3ec929e19cfd # v6.3.0
        with:
          role-to-assume: arn:aws:iam::111122223333:role/cloud-baseline-deploy
          aws-region: us-east-1
          role-session-name: cloud-baseline-${{ github.run_id }}
          allowed-account-ids: "111122223333"

      - name: Plan
        working-directory: examples/secure
        run: |
          terraform init -input=false -lockfile=readonly
          terraform plan -input=false -var-file=production.tfvars -out=deploy.tfplan
          terraform show -json deploy.tfplan > deploy.plan.json

      # The plan that is about to be applied, scanned with the same config as the gate.
      # The gate above scanned offline.tfvars; this scans the real inputs and the real
      # provider-resolved values. Any failed check stops the job before apply.
      - name: Scan the saved plan
        run: >-
          python -m checkov.main
          --config-file .checkov.yaml
          --file examples/secure/deploy.plan.json
          --framework terraform_plan
          --repo-root-for-plan-enrichment .

      # Applies exactly the file that was scanned: a saved plan, not a fresh one.
      - name: Apply the scanned plan
        working-directory: examples/secure
        run: terraform apply -input=false deploy.tfplan
```

The plan scan above runs Checkov directly, so it lacks one check `demo.py` adds: that
each custom rule produced a result on every resource it applies to. Wiring `demo.py` to
take an arbitrary plan file would close that, and is listed under "What comes next".

## What this page does not prove

- The trust policy, permissions, boundary and conditions above have not been evaluated
  by AWS.
- The environment settings and the workflow have never run on GitHub.
- `production.tfvars`, the boundary policy and the remote backend do not exist in this
  repository.
