output "bucket_name" {
  description = "Name of the data bucket."
  value       = aws_s3_bucket.this.id
}

output "bucket_arn" {
  description = "ARN of the data bucket."
  value       = local.bucket_arn
}

output "log_bucket_name" {
  description = "Name of the access-log bucket."
  value       = aws_s3_bucket.logs.id
}

output "reader_role_arn" {
  description = "ARN of the read-only role."
  value       = aws_iam_role.reader.arn
}

output "reader_policy_arn" {
  description = "ARN of the read-only permissions policy."
  value       = aws_iam_policy.reader.arn
}

output "sse_algorithm" {
  description = "Default encryption algorithm on the data bucket: AES256 (SSE-S3) or aws:kms (SSE-KMS)."
  value       = local.use_kms ? "aws:kms" : "AES256"
}
