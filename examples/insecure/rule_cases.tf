# NEGATIVE CONTROL, continued. DO NOT APPLY.
#
# One resource per defect, so that each expected (check, resource) pair in
# expected_findings.json stands for exactly one misconfiguration. If a custom rule
# stops checking one public access block setting, or accepts one kind of too-narrow
# TLS deny, the pair for that case stops failing and the build fails.
#
# Every bucket here depends on terraform_data.apply_guard, like those in main.tf.

# --- CKV2_CB_1: each public access block setting on its own -------------------------
#
# Each bucket has a public access block with exactly one of the four settings off.

resource "aws_s3_bucket" "pab_acls_not_blocked" {
  bucket     = "cloud-baseline-insecure-pab-1"
  depends_on = [terraform_data.apply_guard]
}

resource "aws_s3_bucket_public_access_block" "pab_acls_not_blocked" {
  bucket                  = aws_s3_bucket.pab_acls_not_blocked.id
  block_public_acls       = false
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket" "pab_policy_not_blocked" {
  bucket     = "cloud-baseline-insecure-pab-2"
  depends_on = [terraform_data.apply_guard]
}

resource "aws_s3_bucket_public_access_block" "pab_policy_not_blocked" {
  bucket                  = aws_s3_bucket.pab_policy_not_blocked.id
  block_public_acls       = true
  block_public_policy     = false
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket" "pab_acls_not_ignored" {
  bucket     = "cloud-baseline-insecure-pab-3"
  depends_on = [terraform_data.apply_guard]
}

resource "aws_s3_bucket_public_access_block" "pab_acls_not_ignored" {
  bucket                  = aws_s3_bucket.pab_acls_not_ignored.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = false
  restrict_public_buckets = true
}

resource "aws_s3_bucket" "pab_buckets_not_restricted" {
  bucket     = "cloud-baseline-insecure-pab-4"
  depends_on = [terraform_data.apply_guard]
}

resource "aws_s3_bucket_public_access_block" "pab_buckets_not_restricted" {
  bucket                  = aws_s3_bucket.pab_buckets_not_restricted.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = false
}

# --- CKV_CB_4: TLS denies that look right but are not --------------------------------

resource "aws_s3_bucket" "tls_prefix_only" {
  bucket     = "cloud-baseline-insecure-tls-1"
  depends_on = [terraform_data.apply_guard]
}

resource "aws_s3_bucket_policy" "tls_prefix_only" {
  bucket = aws_s3_bucket.tls_prefix_only.bucket

  # Misconfiguration: the deny covers one prefix, not every object.
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransportOnePrefix"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = ["arn:aws:s3:::cloud-baseline-insecure-tls-1", "arn:aws:s3:::cloud-baseline-insecure-tls-1/protected-only/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
    ]
  })
}

resource "aws_s3_bucket" "tls_narrowed" {
  bucket     = "cloud-baseline-insecure-tls-2"
  depends_on = [terraform_data.apply_guard]
}

resource "aws_s3_bucket_policy" "tls_narrowed" {
  bucket = aws_s3_bucket.tls_narrowed.bucket

  # Misconfiguration: an extra condition means plain HTTP is denied only from one
  # network, and allowed from everywhere else.
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransportFromOneNetwork"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = ["arn:aws:s3:::cloud-baseline-insecure-tls-2", "arn:aws:s3:::cloud-baseline-insecure-tls-2/*"]
        Condition = {
          Bool      = { "aws:SecureTransport" = "false" }
          IpAddress = { "aws:SourceIp" = "203.0.113.0/24" }
        }
      },
    ]
  })
}

resource "aws_s3_bucket" "tls_wrong_bucket" {
  bucket     = "cloud-baseline-insecure-tls-3"
  depends_on = [terraform_data.apply_guard]
}

resource "aws_s3_bucket_policy" "tls_wrong_bucket" {
  bucket = aws_s3_bucket.tls_wrong_bucket.bucket

  # Misconfiguration: a complete TLS deny, copied from another bucket's policy and
  # still naming that other bucket. It protects nothing here.
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransportCopiedFromElsewhere"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = ["arn:aws:s3:::cloud-baseline-insecure-tls-1", "arn:aws:s3:::cloud-baseline-insecure-tls-1/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
    ]
  })
}
