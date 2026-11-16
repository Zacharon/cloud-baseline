# A read-only role for the data bucket.
#
# The permissions policy lists exact actions on exact resources: list the one bucket,
# read its objects, and (only when SSE-KMS is on) decrypt with the one key.

locals {
  reader_statements = [
    {
      Sid      = "ListBucket"
      Effect   = "Allow"
      Action   = ["s3:ListBucket"]
      Resource = [local.bucket_arn]
    },
    {
      Sid      = "ReadObjects"
      Effect   = "Allow"
      Action   = ["s3:GetObject"]
      Resource = ["${local.bucket_arn}/*"]
    },
  ]

  # SSE-KMS requires the key to be in the bucket's region, so the key ARN gives it.
  kms_region = local.use_kms ? split(":", var.kms_key_arn)[3] : null

  # kms:Decrypt on a key that may be shared, narrowed to this bucket:
  # - kms:ViaService: only when S3 in that region makes the call for the reader.
  # - kms:EncryptionContext:aws:s3:arn: only for this bucket. With S3 Bucket Keys,
  #   which this module turns on, S3 uses the bucket ARN as the encryption context.
  #   An object written with Bucket Keys turned off for that request carries its own
  #   object ARN instead, which "<bucket ARN>/*" covers. Both match this bucket only.
  # This is reasoning from the AWS documentation, not an observed authorization result.
  reader_kms_statements = local.use_kms ? [
    {
      Sid      = "DecryptThisBucketThroughS3"
      Effect   = "Allow"
      Action   = ["kms:Decrypt"]
      Resource = [var.kms_key_arn]
      Condition = {
        StringEquals = { "kms:ViaService" = "s3.${local.kms_region}.amazonaws.com" }
        StringLike   = { "kms:EncryptionContext:aws:s3:arn" = [local.bucket_arn, "${local.bucket_arn}/*"] }
      }
    },
  ] : []

  reader_policy = {
    Version   = "2012-10-17"
    Statement = concat(local.reader_statements, local.reader_kms_statements)
  }

  # Same-account readers need no condition. A cross-account reader is only accepted
  # with an external ID (enforced by a validation on reader_principal_arns).
  # Not done here, on purpose: requiring MFA (Bool aws:MultiFactorAuthPresent = true)
  # suits human principals but blocks automation roles, which cannot present MFA; and
  # sts:RoleSessionName could pin session names. Both are noted in the README.
  reader_trust_conditions = var.reader_external_id == null ? {} : {
    Condition = { StringEquals = { "sts:ExternalId" = var.reader_external_id } }
  }

  reader_trust_policy = {
    Version = "2012-10-17"
    Statement = [
      merge({
        Sid       = "TrustedReaders"
        Effect    = "Allow"
        Action    = "sts:AssumeRole"
        Principal = { AWS = var.reader_principal_arns }
      }, local.reader_trust_conditions),
    ]
  }
}

resource "aws_iam_policy" "reader" {
  name        = "${var.bucket_name}-read"
  description = "Read-only access to the ${var.bucket_name} bucket."
  policy      = jsonencode(local.reader_policy)
  tags        = local.tags
}

resource "aws_iam_role" "reader" {
  name                 = "${var.bucket_name}-reader"
  description          = "Assumed by named principals to read the ${var.bucket_name} bucket."
  assume_role_policy   = jsonencode(local.reader_trust_policy)
  max_session_duration = 3600
  permissions_boundary = var.reader_permissions_boundary_arn
  tags                 = local.tags
}

resource "aws_iam_role_policy_attachment" "reader" {
  role       = aws_iam_role.reader.name
  policy_arn = aws_iam_policy.reader.arn
}
