# NEGATIVE CONTROL. DO NOT APPLY.
#
# This configuration is deliberately insecure. It exists so the policy gate has
# something it must fail on: tests/test_negative_control.py fails the build if the
# gate passes here. It is never part of the main scan path.
#
# Two things stop it reaching a real account:
#   1. The provider block is set up for credential-less planning only.
#   2. terraform_data.apply_guard fails every apply before any AWS resource is created.
#      tests/apply_guard.tftest.hcl proves that against a mocked provider.

terraform {
  required_version = ">= 1.11.0, < 2.0.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.0.0, < 7.0.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"

  skip_credentials_validation = true
  skip_requesting_account_id  = true
  skip_metadata_api_check     = true
}

resource "terraform_data" "apply_guard" {
  input = "examples/insecure is a scanner fixture"

  lifecycle {
    postcondition {
      # self.id is unknown while planning, so a plan succeeds and can be scanned.
      # During an apply it is a random UUID, so this is always false and the apply
      # stops here. Every AWS resource below depends on this one.
      condition     = self.id == "never-apply-the-insecure-example"
      error_message = "examples/insecure is a deliberately insecure scanner fixture and must never be applied."
    }
  }
}

# --- Bucket 1: public in several ways at once --------------------------------------

resource "aws_s3_bucket" "public" {
  bucket        = "cloud-baseline-insecure-example"
  force_destroy = true
  # Misconfiguration: no tags, no encryption, no versioning, no logging, no lifecycle.

  depends_on = [terraform_data.apply_guard]
}

resource "aws_s3_bucket_public_access_block" "public" {
  bucket = aws_s3_bucket.public.id

  # Misconfiguration: the public access block exists but every setting is off.
  block_public_acls       = false
  block_public_policy     = false
  ignore_public_acls      = false
  restrict_public_buckets = false
}

resource "aws_s3_bucket_ownership_controls" "public" {
  bucket = aws_s3_bucket.public.id

  rule {
    # Misconfiguration: leaves ACLs enabled.
    object_ownership = "BucketOwnerPreferred"
  }
}

resource "aws_s3_bucket_acl" "public" {
  bucket = aws_s3_bucket.public.id

  # Misconfiguration: anyone on the internet can list the bucket.
  acl = "public-read"

  depends_on = [
    aws_s3_bucket_ownership_controls.public,
    aws_s3_bucket_public_access_block.public,
  ]
}

resource "aws_s3_bucket_policy" "public" {
  # .bucket, as in the module, so CKV_CB_4 can resolve which bucket this is.
  bucket = aws_s3_bucket.public.bucket

  # Misconfiguration: anonymous read of every object, and no TLS requirement.
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "PublicRead"
        Effect    = "Allow"
        Principal = "*"
        Action    = "s3:GetObject"
        Resource  = "arn:aws:s3:::cloud-baseline-insecure-example/*"
      },
    ]
  })
}

# --- Bucket 2: nothing configured at all -------------------------------------------

resource "aws_s3_bucket" "forgotten" {
  bucket = "cloud-baseline-insecure-forgotten"
  # Misconfiguration: no public access block, no bucket policy, nothing else.

  # Misconfiguration: DataClassification is present but only whitespace.
  tags = {
    Owner              = "platform-team"
    Environment        = "demo"
    DataClassification = "   "
  }

  depends_on = [terraform_data.apply_guard]
}

# --- IAM: wildcard everything ------------------------------------------------------

resource "aws_iam_policy" "admin" {
  name = "cloud-baseline-insecure-admin"

  # Misconfiguration: every action on every resource.
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "Everything"
        Effect   = "Allow"
        Action   = "*"
        Resource = "*"
      },
    ]
  })

  # Misconfiguration: no Owner tag.
  tags = {
    Environment        = "demo"
    DataClassification = "internal"
  }

  depends_on = [terraform_data.apply_guard]
}

resource "aws_iam_role" "anyone" {
  name = "cloud-baseline-insecure-anyone"

  # Misconfiguration: any AWS principal in any account can assume this role.
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AnyoneCanAssume"
        Effect    = "Allow"
        Action    = "sts:AssumeRole"
        Principal = { AWS = "*" }
      },
    ]
  })

  # Misconfiguration: Environment is present but empty.
  tags = {
    Owner              = "platform-team"
    Environment        = ""
    DataClassification = "internal"
  }

  depends_on = [terraform_data.apply_guard]
}

resource "aws_iam_role_policy_attachment" "anyone_admin" {
  role       = aws_iam_role.anyone.name
  policy_arn = aws_iam_policy.admin.arn
}
