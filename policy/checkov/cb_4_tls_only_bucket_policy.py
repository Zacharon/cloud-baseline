"""Custom rule CKV_CB_4: every S3 bucket policy denies requests not sent over TLS.

Passes an aws_s3_bucket_policy only when it contains a statement that:

  * has Effect "Deny" and Principal "*",
  * covers every S3 action ("s3:*" or "*"),
  * names the bucket and its objects (or "*") as resources, and
  * applies when aws:SecureTransport is false.

Why write it: Checkov's built-in TLS check (CKV_AWS_379) only looks at buckets that
already have a public ACL. This rule reads the policy of every bucket.

The policy must be readable. When it cannot be resolved to JSON (for example an HCL
expression Checkov did not evaluate) the result is UNKNOWN, which Checkov reports as
neither passed nor failed. The plan scan always sees resolved JSON, and the gate
requires this rule to have passed there, so UNKNOWN cannot hide a missing rule.
"""

from __future__ import annotations

import json
from typing import Any

from checkov.common.models.enums import CheckCategories, CheckResult
from checkov.terraform.checks.resource.base_resource_check import BaseResourceCheck


def unwrap(value: Any) -> Any:
    """Checkov wraps most HCL attribute values in a one-element list."""
    while isinstance(value, list) and len(value) == 1:
        value = value[0]
    return value


def as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def load_policy(raw: Any) -> dict[str, Any] | None:
    """Return the policy document as a dict, or None when it cannot be read."""
    value = unwrap(raw)
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return None
    if isinstance(value, dict) and "Statement" in value:
        return value
    return None


def is_tls_deny(statement: Any) -> bool:
    statement = unwrap(statement)
    if not isinstance(statement, dict):
        return False

    if unwrap(statement.get("Effect")) != "Deny":
        return False

    principal = unwrap(statement.get("Principal"))
    if isinstance(principal, dict):
        principal = unwrap(principal.get("AWS"))
    if principal != "*":
        return False

    actions = [unwrap(a) for a in as_list(statement.get("Action"))]
    if not any(a in ("s3:*", "*") for a in actions):
        return False

    resources = [unwrap(r) for r in as_list(statement.get("Resource"))]
    resources = [r for r in resources if isinstance(r, str)]
    covers_everything = "*" in resources
    covers_bucket = any(not r.endswith("/*") for r in resources)
    covers_objects = any(r.endswith("/*") for r in resources)
    if not (covers_everything or (covers_bucket and covers_objects)):
        return False

    condition = unwrap(statement.get("Condition"))
    if not isinstance(condition, dict):
        return False
    bool_block = unwrap(condition.get("Bool"))
    if not isinstance(bool_block, dict):
        return False
    secure_transport = unwrap(bool_block.get("aws:SecureTransport"))
    return str(secure_transport).lower() == "false"


class S3BucketPolicyDeniesInsecureTransport(BaseResourceCheck):
    def __init__(self) -> None:
        super().__init__(
            name="Every S3 bucket policy denies requests that are not sent over TLS",
            id="CKV_CB_4",
            categories=(CheckCategories.ENCRYPTION,),
            supported_resources=("aws_s3_bucket_policy",),
        )

    def scan_resource_conf(self, conf: dict[str, Any]) -> CheckResult:
        policy = load_policy(conf.get("policy"))
        if policy is None:
            return CheckResult.UNKNOWN
        statements = as_list(unwrap(policy.get("Statement")))
        if any(is_tls_deny(s) for s in statements):
            return CheckResult.PASSED
        return CheckResult.FAILED


check = S3BucketPolicyDeniesInsecureTransport()
