"""Custom rule CKV_CB_4: every S3 bucket policy denies requests not sent over TLS.

Passes an aws_s3_bucket_policy only when one of its statements, read together with the
bucket the policy is attached to (the resource's `bucket` argument), is a full TLS
deny:

  * Effect "Deny", and Principal "*" (or {"AWS": "*"}),
  * Action covers every S3 action ("s3:*" or "*"),
  * Resource covers that bucket's ARN and all of its objects ("<bucket ARN>/*"), both
    in the same partition, or is "*". A prefix such as "<bucket ARN>/logs/*", another
    bucket's ARN, or the bucket in one partition and its objects in another does not
    count,
  * Condition is Bool aws:SecureTransport = false, and nothing that narrows it.
    The one extra condition accepted is BoolIfExists aws:PrincipalIsAWSService =
    false, the documented way to keep a deny from blocking AWS service principals such
    as S3 log delivery. It must be BoolIfExists: a plain Bool on that key is false for
    anonymous requests, which would switch the deny off for them,
    and a BoolIfExists block that is present must be exactly that one key (a null
    block fails),
  * no NotPrincipal, NotAction or NotResource.

Why write it: Checkov's built-in TLS check (CKV_AWS_379) only looks at buckets that
already have a public ACL. This rule reads the policy of every bucket.

When the policy or the bucket name cannot be resolved, the result is UNKNOWN. Checkov
reports UNKNOWN as neither passed nor failed. demo.py treats a custom rule that did not
pass on an applicable resource of the secure example as a gate failure, so UNKNOWN
cannot hide a policy.
"""

from __future__ import annotations

import json
import re
from typing import Any

from checkov.common.models.enums import CheckCategories, CheckResult
from checkov.terraform.checks.resource.base_resource_check import BaseResourceCheck

# Bucket names as this module allows them, and as AWS allows them in general.
BUCKET_NAME_RE = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")

# arn:<partition>:s3:::<bucket>[/<key pattern>]. The partition is "[^:]+" because an
# HCL scan can leave it as an unresolved expression without colons.
S3_ARN_RE = re.compile(r"^arn:([^:]+):s3:::([^/]+)(/.*)?$")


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
    """Return the policy document as a dict, or None when it cannot be read.

    "Cannot be read" includes a document whose statement list is still an unevaluated
    expression. Observed: Checkov's HCL evaluator can return {"Statement": "concat(...)"}.
    Judging that string as a policy would report a FAILED that is really UNKNOWN.
    """
    value = unwrap(raw)
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            return None
    if not isinstance(value, dict) or "Statement" not in value:
        return None
    statements = as_list(unwrap(value["Statement"]))
    if not statements or not all(isinstance(unwrap(s), dict) for s in statements):
        return None if statements else value
    return value


def bucket_name(conf: dict[str, Any]) -> str | None:
    """The name of the bucket the policy is attached to, or None if unresolved."""
    value = unwrap(conf.get("bucket"))
    if isinstance(value, str) and BUCKET_NAME_RE.match(value):
        return value
    return None


def is_false(value: Any) -> bool:
    return str(unwrap(value)).lower() == "false"


def covers_whole_bucket(resources: list[Any], bucket: str) -> bool:
    """True when the resources include the bucket itself and every object in it."""
    names = [unwrap(r) for r in resources]
    if "*" in names:
        return True
    # Partitions in which the bucket, and all of its objects, are named. Both must be
    # covered in the same partition: arn:aws:s3:::b with arn:aws-cn:s3:::b/* covers
    # neither bucket whole.
    bucket_in: set[str] = set()
    objects_in: set[str] = set()
    for name in names:
        if not isinstance(name, str):
            continue
        match = S3_ARN_RE.match(name)
        if not match or match.group(2) != bucket:
            continue
        partition, key = match.group(1), match.group(3)
        if key is None:
            bucket_in.add(partition)
        elif key == "/*":
            objects_in.add(partition)
    return bool(bucket_in & objects_in)


def condition_is_exactly_tls(condition: Any) -> bool:
    """Bool aws:SecureTransport = false, plus at most the service-principal exemption."""
    condition = unwrap(condition)
    if not isinstance(condition, dict):
        return False
    operators = {k: unwrap(v) for k, v in condition.items()}

    bool_block = operators.pop("Bool", None)
    if not isinstance(bool_block, dict) or set(bool_block) != {"aws:SecureTransport"}:
        return False
    if not is_false(bool_block["aws:SecureTransport"]):
        return False

    if "BoolIfExists" in operators:
        # Present means it must be exactly the exemption. A null block is not
        # "absent": it is a policy this rule cannot vouch for.
        exemption = operators.pop("BoolIfExists")
        if not isinstance(exemption, dict) or set(exemption) != {"aws:PrincipalIsAWSService"}:
            return False
        if not is_false(exemption["aws:PrincipalIsAWSService"]):
            return False

    # Anything left (IpAddress, StringEquals, aws:SourceVpc, ...) narrows the deny.
    return not operators


def is_full_tls_deny(statement: Any, bucket: str) -> bool:
    statement = unwrap(statement)
    if not isinstance(statement, dict):
        return False
    if any(key in statement for key in ("NotPrincipal", "NotAction", "NotResource")):
        return False
    if unwrap(statement.get("Effect")) != "Deny":
        return False

    principal = unwrap(statement.get("Principal"))
    if isinstance(principal, dict) and set(principal) == {"AWS"}:
        principal = unwrap(principal["AWS"])
    if principal != "*":
        return False

    actions = [unwrap(a) for a in as_list(unwrap(statement.get("Action")))]
    if not any(a in ("s3:*", "*") for a in actions):
        return False

    if not covers_whole_bucket(as_list(unwrap(statement.get("Resource"))), bucket):
        return False

    return condition_is_exactly_tls(statement.get("Condition"))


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
        bucket = bucket_name(conf)
        if policy is None or bucket is None:
            return CheckResult.UNKNOWN
        statements = as_list(unwrap(policy.get("Statement")))
        if any(is_full_tls_deny(s, bucket) for s in statements):
            return CheckResult.PASSED
        return CheckResult.FAILED


check = S3BucketPolicyDeniesInsecureTransport()
