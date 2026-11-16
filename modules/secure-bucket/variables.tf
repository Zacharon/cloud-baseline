variable "bucket_name" {
  description = "Name of the data bucket. The log bucket is named <bucket_name>-access-logs and the reader role <bucket_name>-reader."
  type        = string

  validation {
    # No dots: a dotted name breaks the wildcard TLS certificate on virtual-hosted-style URLs.
    # Max 51 so the 12-character "-access-logs" suffix still fits S3's 63-character limit.
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,49}[a-z0-9]$", var.bucket_name))
    error_message = "bucket_name must be 3 to 51 characters of lowercase letters, digits and hyphens, and must start and end with a letter or digit."
  }

  validation {
    # Reserved by AWS (S3 general purpose bucket naming rules, checked 2026-11-16).
    # ".mrap" is also reserved but cannot occur: dots are already refused above.
    # "-an" is allowed only in the account regional namespace, which this module does
    # not use. The log bucket's name adds "-access-logs", so it inherits the prefixes.
    condition = !anytrue(concat(
      [for prefix in ["xn--", "sthree-", "amzn-s3-demo-"] : startswith(var.bucket_name, prefix)],
      [for suffix in ["-s3alias", "--ol-s3", "--x-s3", "--table-s3", "-an"] : endswith(var.bucket_name, suffix)],
    ))
    error_message = "bucket_name uses a prefix (xn--, sthree-, amzn-s3-demo-) or suffix (-s3alias, --ol-s3, --x-s3, --table-s3, -an) that AWS reserves."
  }
}

variable "account_id" {
  description = "12-digit ID of the AWS account that owns the buckets. Used to pin S3 log delivery to this account (confused-deputy protection)."
  type        = string

  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "account_id must be exactly 12 digits."
  }
}

variable "reader_principal_arns" {
  description = "IAM role or user ARNs allowed to assume the read-only role. Wildcards and account-root ARNs are rejected."
  type        = list(string)

  validation {
    condition     = length(var.reader_principal_arns) > 0
    error_message = "reader_principal_arns must name at least one IAM role or user."
  }

  validation {
    condition     = alltrue([for arn in var.reader_principal_arns : !strcontains(arn, "*")])
    error_message = "reader_principal_arns must not contain a wildcard. A \"*\" principal lets any AWS identity assume the role."
  }

  validation {
    condition = alltrue([
      for arn in var.reader_principal_arns :
      can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:(role|user)/[A-Za-z0-9+=,.@_/-]+$", arn))
    ])
    error_message = "Each reader principal must be a specific IAM role or user ARN (arn:aws:iam::<account>:role/<name>). An account-root ARN trusts every identity in that account and is rejected."
  }

  validation {
    condition = var.reader_external_id != null || alltrue([
      for arn in var.reader_principal_arns : try(split(":", arn)[4], "") == var.account_id
    ])
    error_message = "A reader principal from another AWS account needs reader_external_id to be set."
  }
}

variable "reader_external_id" {
  description = "External ID that callers must pass to assume the reader role. Required when any reader principal is in another AWS account: without it, a cross-account principal is rejected. When set, it applies to every reader."
  type        = string
  default     = null

  validation {
    # Length is checked outside the regex: Terraform's RE2 engine refuses a repeat
    # count above 1000, so "{2,1224}" never compiles and can() is always false.
    condition = var.reader_external_id == null || (
      length(coalesce(var.reader_external_id, "")) >= 2 &&
      length(coalesce(var.reader_external_id, "")) <= 1224 &&
      can(regex("^[A-Za-z0-9+=,.@:/-]+$", coalesce(var.reader_external_id, "")))
    )
    error_message = "reader_external_id must be null, or 2 to 1224 characters from letters, digits and +=,.@:/-."
  }
}

variable "reader_permissions_boundary_arn" {
  description = "Optional IAM managed policy ARN to set as the reader role's permissions boundary. A deploy role that may only create roles carrying a boundary (docs/deploy-with-oidc.md) needs this set to that boundary."
  type        = string
  default     = null

  validation {
    condition     = var.reader_permissions_boundary_arn == null || can(regex("^arn:aws[a-z-]*:iam::([0-9]{12}|aws):policy/[A-Za-z0-9+=,.@_/-]+$", coalesce(var.reader_permissions_boundary_arn, "")))
    error_message = "reader_permissions_boundary_arn must be null or an IAM policy ARN (arn:aws:iam::<account>:policy/<name>)."
  }
}

variable "admin_role_arns" {
  description = <<-EOT
    Optional IAM role ARNs that alone may change either bucket's configuration (the
    actions listed, with reasons, in admin_lock_actions.json: policy, public access
    block, versioning, logging, encryption, lifecycle, ownership, ACL, Requester Pays,
    Object Lock, replication, inventory, notifications, metadata export, tags, deletion)
    or permanently delete object versions and access logs. Empty (the default) adds
    nothing. LOCKOUT WARNING: once set, every other identity is denied those actions,
    including the one running Terraform unless it is listed. A wrong list can leave only
    the account root user able to delete the bucket policy.
  EOT
  type        = list(string)
  default     = []

  validation {
    condition = alltrue([
      for arn in var.admin_role_arns :
      can(regex("^arn:aws[a-z-]*:iam::[0-9]{12}:role/[A-Za-z0-9+=,.@_/-]+$", arn)) && !strcontains(arn, "*")
    ])
    error_message = "Each admin_role_arns entry must be a specific IAM role ARN (arn:aws:iam::<account>:role/<name>), with no wildcard."
  }
}

variable "tags" {
  description = "Tags applied to every taggable resource. Owner, Environment and DataClassification are required."
  type        = map(string)

  validation {
    condition = alltrue([
      for key in ["Owner", "Environment", "DataClassification"] :
      contains(keys(var.tags), key) && try(trimspace(var.tags[key]), "") != ""
    ])
    error_message = "tags must include non-empty Owner, Environment and DataClassification."
  }
}

variable "kms_key_arn" {
  description = "Optional ARN of an existing customer-managed KMS key in the same region as the bucket. Null (the default) uses SSE-S3 (AES256). Set it to encrypt the data bucket with SSE-KMS. The module neither creates the key nor changes its key policy: that policy must let this account's IAM policies grant kms:Decrypt, or name the reader role, for reads to work."
  type        = string
  default     = null

  validation {
    condition     = var.kms_key_arn == null || can(regex("^arn:aws[a-z-]*:kms:[a-z0-9-]+:[0-9]{12}:key/[A-Za-z0-9-]+$", var.kms_key_arn))
    error_message = "kms_key_arn must be null or a full KMS key ARN (arn:aws:kms:<region>:<account>:key/<id>). Aliases are not accepted."
  }
}

variable "noncurrent_version_expiration_days" {
  description = "Days after which a replaced or deleted object version is permanently removed from the data bucket."
  type        = number
  default     = 90

  validation {
    condition     = var.noncurrent_version_expiration_days >= 1 && var.noncurrent_version_expiration_days <= 3650 && floor(var.noncurrent_version_expiration_days) == var.noncurrent_version_expiration_days
    error_message = "noncurrent_version_expiration_days must be a whole number from 1 to 3650."
  }
}

variable "log_retention_days" {
  description = "Days that server access logs are kept in the log bucket before they expire."
  type        = number
  default     = 365

  validation {
    condition     = var.log_retention_days >= 30 && var.log_retention_days <= 3650 && floor(var.log_retention_days) == var.log_retention_days
    error_message = "log_retention_days must be a whole number from 30 to 3650."
  }
}
