variable "bucket_name" {
  description = "Name of the data bucket. The log bucket is named <bucket_name>-access-logs and the reader role <bucket_name>-reader."
  type        = string

  validation {
    # No dots: a dotted name breaks the wildcard TLS certificate on virtual-hosted-style URLs.
    # Max 51 so the 12-character "-access-logs" suffix still fits S3's 63-character limit.
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,49}[a-z0-9]$", var.bucket_name))
    error_message = "bucket_name must be 3 to 51 characters of lowercase letters, digits and hyphens, and must start and end with a letter or digit."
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
  description = "Optional customer-managed KMS key ARN. Null (the default) uses SSE-S3 (AES256), which has no key charge. Set it to encrypt the data bucket with SSE-KMS."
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
