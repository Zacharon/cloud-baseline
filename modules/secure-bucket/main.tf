# A private S3 bucket and its access-log bucket.
#
# None of the security settings below is a variable. A caller cannot switch off the
# public access block, TLS-only policy, versioning, encryption or logging by passing
# an input. They would have to edit this file, and the policy gate reads this file.
# The one optional addition, admin_role_arns, only adds Deny statements.

data "aws_partition" "current" {}

locals {
  log_bucket_name = "${var.bucket_name}-access-logs"
  log_prefix      = "s3-access/"

  # ARNs are built from the names, not read from the bucket resources, so that every
  # policy document is fully known at plan time and a scanner can read it in the plan.
  bucket_arn     = "arn:${data.aws_partition.current.partition}:s3:::${var.bucket_name}"
  log_bucket_arn = "arn:${data.aws_partition.current.partition}:s3:::${local.log_bucket_name}"

  use_kms = var.kms_key_arn != null

  tags = merge(var.tags, { ManagedBy = "terraform" })

  # --- Optional admin lock (var.admin_role_arns) ---------------------------------------
  # Without it, any identity in the account with broad S3 rights can undo the controls
  # below. With it, only the named roles can change a bucket's security configuration
  # or permanently delete data. aws:PrincipalArn is the role ARN for an assumed role,
  # and ArnNotLike is true when the key is absent, so anonymous requests are denied too
  # (IAM condition key and operator documentation, checked 2026-11-16).
  admin_lock = length(var.admin_role_arns) > 0

  # The source of record is admin_lock_actions.json, which classifies every non-read
  # bucket action in AWS's S3 service reference and gives the reason for each. This
  # literal copy exists because Checkov's HCL evaluator cannot read file(): reading the
  # JSON here made both bucket policies unreadable to the HCL scan. The terraform test
  # compares the planned policy with the JSON, and tests/test_admin_lock_actions.py
  # requires this list to equal the JSON's "denied" list exactly.
  bucket_config_actions = [
    "s3:CreateBucketMetadataTableConfiguration",
    "s3:DeleteBucket",
    "s3:DeleteBucketPolicy",
    "s3:PutBucketAbac",
    "s3:PutBucketAcl",
    "s3:PutBucketLogging",
    "s3:PutBucketNotification",
    "s3:PutBucketObjectLockConfiguration",
    "s3:PutBucketOwnershipControls",
    "s3:PutBucketPolicy",
    "s3:PutBucketPublicAccessBlock",
    "s3:PutBucketRequestPayment",
    "s3:PutBucketTagging",
    "s3:PutBucketVersioning",
    "s3:PutEncryptionConfiguration",
    "s3:PutInventoryConfiguration",
    "s3:PutLifecycleConfiguration",
    "s3:PutReplicationConfiguration",
    "s3:TagResource",
    "s3:UntagResource",
    "s3:UpdateBucketMetadataAnnotationTableConfiguration",
    "s3:UpdateBucketMetadataInventoryTableConfiguration",
    "s3:UpdateBucketMetadataJournalTableConfiguration",
  ]

  not_an_admin = { ArnNotLike = { "aws:PrincipalArn" = var.admin_role_arns } }

  bucket_admin_statements = local.admin_lock ? [
    {
      Sid       = "DenyConfigChangesExceptAdmins"
      Effect    = "Deny"
      Principal = "*"
      Action    = local.bucket_config_actions
      Resource  = [local.bucket_arn]
      Condition = local.not_an_admin
    },
    {
      Sid       = "DenyVersionDeletesExceptAdmins"
      Effect    = "Deny"
      Principal = "*"
      Action    = ["s3:DeleteObjectVersion"]
      Resource  = ["${local.bucket_arn}/*"]
      Condition = local.not_an_admin
    },
  ] : []

  log_bucket_admin_statements = local.admin_lock ? [
    {
      Sid       = "DenyConfigChangesExceptAdmins"
      Effect    = "Deny"
      Principal = "*"
      Action    = local.bucket_config_actions
      Resource  = [local.log_bucket_arn]
      Condition = local.not_an_admin
    },
    {
      # Logs are evidence. Lifecycle expiry still removes them on schedule: that is S3
      # acting on the bucket's own rule, not a request this policy evaluates.
      Sid       = "DenyLogDeletesExceptAdmins"
      Effect    = "Deny"
      Principal = "*"
      Action    = ["s3:DeleteObject", "s3:DeleteObjectVersion"]
      Resource  = ["${local.log_bucket_arn}/*"]
      Condition = local.not_an_admin
    },
  ] : []

  # Each policy statement is its own local, and each bucket policy is assembled with
  # concat() inside its resource, so the optional admin-lock statements can be added.
  # Checkov's HCL evaluator does not resolve concat() in a statement list, so CKV_CB_4
  # reads these two policies only in the plan scan. demo.py names that exception
  # (DEFERRED_TO_PLAN_SCAN) and requires both to pass there.

  # --- Data bucket statements ---

  deny_insecure_transport = {
    Sid       = "DenyInsecureTransport"
    Effect    = "Deny"
    Principal = "*"
    Action    = "s3:*"
    Resource  = [local.bucket_arn, "${local.bucket_arn}/*"]
    Condition = { Bool = { "aws:SecureTransport" = "false" } }
  }

  deny_outdated_tls = {
    Sid       = "DenyOutdatedTls"
    Effect    = "Deny"
    Principal = "*"
    Action    = "s3:*"
    Resource  = [local.bucket_arn, "${local.bucket_arn}/*"]
    Condition = { NumericLessThan = { "s3:TlsVersion" = "1.2" } }
  }

  # --- Log bucket statements ---
  #
  # The log bucket's two transport denies exempt AWS service principals, so they
  # cannot block S3 log delivery. The S3 logging guide asks for exactly this care with
  # Deny statements, and the form below is the one the IAM documentation gives for
  # aws:PrincipalIsAWSService. It must be BoolIfExists: anonymous requests carry no
  # such key, and with a plain Bool the deny would stop applying to them.
  # The exemption grants nothing. The only Allow is for log delivery.

  log_deny_insecure_transport = {
    Sid       = "DenyInsecureTransport"
    Effect    = "Deny"
    Principal = "*"
    Action    = "s3:*"
    Resource  = [local.log_bucket_arn, "${local.log_bucket_arn}/*"]
    Condition = {
      Bool         = { "aws:SecureTransport" = "false" }
      BoolIfExists = { "aws:PrincipalIsAWSService" = "false" }
    }
  }

  log_deny_outdated_tls = {
    Sid       = "DenyOutdatedTls"
    Effect    = "Deny"
    Principal = "*"
    Action    = "s3:*"
    Resource  = [local.log_bucket_arn, "${local.log_bucket_arn}/*"]
    Condition = {
      NumericLessThan = { "s3:TlsVersion" = "1.2" }
      BoolIfExists    = { "aws:PrincipalIsAWSService" = "false" }
    }
  }

  # S3 log delivery writes as a service principal. The two conditions restrict it to
  # logs about this data bucket, from this account.
  allow_log_delivery = {
    Sid       = "AllowS3LogDelivery"
    Effect    = "Allow"
    Principal = { Service = "logging.s3.amazonaws.com" }
    Action    = "s3:PutObject"
    Resource  = ["${local.log_bucket_arn}/${local.log_prefix}*"]
    Condition = {
      ArnLike      = { "aws:SourceArn" = local.bucket_arn }
      StringEquals = { "aws:SourceAccount" = var.account_id }
    }
  }
}

# --- Data bucket -------------------------------------------------------------------

resource "aws_s3_bucket" "this" {
  #checkov:skip=CKV_AWS_145:SSE-S3 is the default because SSE-KMS needs a customer-managed key (about 1 USD a month if one is created for this, outside the free tier) and adds KMS request charges. Set kms_key_arn to an existing key to switch this bucket to SSE-KMS.
  #checkov:skip=CKV_AWS_144:Cross-region replication needs a second bucket, a replication role and double the storage. Out of scope for a single-region baseline. Versioning covers accidental deletes.
  #checkov:skip=CKV2_AWS_62:Nothing consumes S3 event notifications in this baseline. Access is recorded by server access logging instead.
  bucket        = var.bucket_name
  force_destroy = false
  tags          = local.tags
}

resource "aws_s3_bucket_public_access_block" "this" {
  bucket = aws_s3_bucket.this.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "this" {
  bucket = aws_s3_bucket.this.id

  rule {
    # Disables ACLs entirely. Access is decided by policies only.
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "this" {
  bucket = aws_s3_bucket.this.id

  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
  bucket = aws_s3_bucket.this.id

  rule {
    bucket_key_enabled = local.use_kms

    apply_server_side_encryption_by_default {
      sse_algorithm     = local.use_kms ? "aws:kms" : "AES256"
      kms_master_key_id = var.kms_key_arn
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "this" {
  bucket = aws_s3_bucket.this.id

  rule {
    id     = "expire-noncurrent-versions"
    status = "Enabled"

    filter {}

    noncurrent_version_expiration {
      noncurrent_days = var.noncurrent_version_expiration_days
    }

    expiration {
      expired_object_delete_marker = true
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  # Noncurrent-version rules only make sense once versioning is on.
  depends_on = [aws_s3_bucket_versioning.this]
}

resource "aws_s3_bucket_logging" "this" {
  bucket = aws_s3_bucket.this.id

  target_bucket = aws_s3_bucket.logs.id
  target_prefix = local.log_prefix

  # Turn logging on only after the log bucket's policy, which is what lets S3 log
  # delivery write there, exists. Nothing else orders the two: the provider retries
  # PutBucketLogging only on NoSuchBucket.
  depends_on = [aws_s3_bucket_policy.logs]
}

resource "aws_s3_bucket_policy" "this" {
  # .bucket, not .id: the name is known at plan time, so the policy check CKV_CB_4 can
  # compare the policy's resources with the bucket it is attached to.
  bucket = aws_s3_bucket.this.bucket
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = concat([local.deny_insecure_transport, local.deny_outdated_tls], local.bucket_admin_statements)
  })

  # Avoids a race between the two bucket-level API calls on first apply.
  depends_on = [aws_s3_bucket_public_access_block.this]
}

# --- Access-log bucket -------------------------------------------------------------

# trivy:ignore reason: This is the log destination. Logging it to itself would loop, and a third bucket to log the log bucket only moves the question. Its bucket policy has one Allow, for S3 log delivery, and the public access block is fully on.
#trivy:ignore:AWS-0089
resource "aws_s3_bucket" "logs" {
  #checkov:skip=CKV_AWS_145:S3 does not support SSE-KMS on a server access logging destination bucket, so this bucket must use SSE-S3.
  #checkov:skip=CKV_AWS_144:Cross-region replication needs a second bucket, a replication role and double the storage. Out of scope for a single-region baseline.
  #checkov:skip=CKV2_AWS_62:Nothing consumes S3 event notifications in this baseline.
  bucket        = local.log_bucket_name
  force_destroy = false
  tags          = merge(local.tags, { Purpose = "s3-access-logs" })
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket = aws_s3_bucket.logs.id

  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "logs" {
  bucket = aws_s3_bucket.logs.id

  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "logs" {
  bucket = aws_s3_bucket.logs.id

  versioning_configuration {
    status = "Enabled"
  }
}

# trivy:ignore reason: S3 does not support SSE-KMS on a server access logging destination bucket, so this bucket must use SSE-S3.
#trivy:ignore:AWS-0132
resource "aws_s3_bucket_server_side_encryption_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id

  rule {
    apply_server_side_encryption_by_default {
      # Always SSE-S3. See DIRECTION.md, Decisions, "Encryption".
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id

  rule {
    id     = "expire-access-logs"
    status = "Enabled"

    filter {}

    expiration {
      days = var.log_retention_days
    }

    noncurrent_version_expiration {
      noncurrent_days = 30
    }

    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  depends_on = [aws_s3_bucket_versioning.logs]
}

resource "aws_s3_bucket_policy" "logs" {
  bucket = aws_s3_bucket.logs.bucket
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = concat(
      [local.log_deny_insecure_transport, local.log_deny_outdated_tls, local.allow_log_delivery],
      local.log_bucket_admin_statements,
    )
  })

  depends_on = [aws_s3_bucket_public_access_block.logs]
}
