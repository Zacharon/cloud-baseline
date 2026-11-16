# How a real deployment would authenticate (documentation only)

**Nothing in this file runs.** There is no AWS account behind this repository, no
deployment workflow in `.github/workflows/`, and no credential or secret anywhere. This
page records the pattern I would use, so the gap between "scanned offline" and
"deployed" is written down instead of implied. None of it has been tested against AWS.

## The pattern: GitHub OIDC to an AWS role, no stored keys

A long-lived access key in a repository secret can be copied and used from anywhere
until someone rotates it. The alternative is for the workflow to prove who it is each
time it runs:

1. GitHub issues the job a short-lived OIDC token that states which repository, branch
   and environment the job belongs to.
2. The job presents that token to AWS STS (`AssumeRoleWithWebIdentity`).
3. The IAM role's trust policy accepts the token only if those claims match.
4. STS returns credentials that expire, by default after one hour.

There is no key to leak, and the trust policy decides which workflow may deploy.

## One-time setup in the AWS account (by a human, not by this repository)

1. Add GitHub as an IAM OIDC identity provider: URL
   `https://token.actions.githubusercontent.com`, audience `sts.amazonaws.com`.
2. Create a deploy role with this trust policy. The `sub` condition is what matters: it
   pins the role to one repository and one GitHub environment. A wildcard there would
   let other branches, or other repositories, assume the role.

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
          "token.actions.githubusercontent.com:sub": "repo:<owner>/cloud-baseline:environment:production"
        }
      }
    }
  ]
}
```

3. Give the role only what this configuration creates: the S3 bucket-level actions for
   the two named buckets, the IAM actions for the one role and one policy, and access
   to the state backend. Not `AdministratorAccess`.
4. In the GitHub repository, create an environment named `production` with required
   reviewers, so a person approves each deployment before the job starts.
5. Add a remote state backend (an S3 bucket with versioning, encryption and state
   locking) to `examples/secure`. This repository has none, because it never applies.

`111122223333` is the placeholder account ID AWS uses in its documentation.

## What the workflow would look like

This is an example, kept out of `.github/workflows/` on purpose so it cannot run. The
action is pinned to a commit SHA that was looked up, not guessed. `actionlint` was run
on this snippet; the workflow itself has never run.

```yaml
name: deploy

on:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  deploy:
    name: Gate, plan, apply
    runs-on: ubuntu-latest
    timeout-minutes: 30
    # Required reviewers on this environment approve the run before it starts. The
    # environment name is also what the role's trust policy checks.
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

      # A real pipeline would scan deploy.tfplan with the same Checkov command demo.py
      # uses before this step, so the plan that is applied is the plan that was scanned.
      - name: Apply the plan that was just produced
        working-directory: examples/secure
        run: terraform apply -input=false deploy.tfplan
```

## What this page does not prove

- The trust policy and role permissions above have not been evaluated by AWS.
- The workflow has never run.
- `production.tfvars` and the remote backend do not exist in this repository.
