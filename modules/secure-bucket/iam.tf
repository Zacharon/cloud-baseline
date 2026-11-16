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

  reader_kms_statements = local.use_kms ? [
    {
      Sid      = "DecryptWithBucketKey"
      Effect   = "Allow"
      Action   = ["kms:Decrypt"]
      Resource = [var.kms_key_arn]
    },
  ] : []

  reader_policy = {
    Version   = "2012-10-17"
    Statement = concat(local.reader_statements, local.reader_kms_statements)
  }

  reader_trust_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "TrustedReaders"
        Effect    = "Allow"
        Action    = "sts:AssumeRole"
        Principal = { AWS = var.reader_principal_arns }
      },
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
  tags                 = local.tags
}

resource "aws_iam_role_policy_attachment" "reader" {
  role       = aws_iam_role.reader.name
  policy_arn = aws_iam_policy.reader.arn
}
