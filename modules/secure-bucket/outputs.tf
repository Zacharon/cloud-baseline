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

# The three outputs below read the planned resources, not the input variables, so a
# caller's test can see that an optional protection actually reached the policy or role.

output "reader_permissions_boundary_arn" {
  description = "Permissions boundary on the reader role, or null."
  value       = aws_iam_role.reader.permissions_boundary
}

output "reader_requires_external_id" {
  description = "True when the reader role's trust policy requires an sts:ExternalId."
  value       = can(jsondecode(aws_iam_role.reader.assume_role_policy).Statement[0].Condition.StringEquals["sts:ExternalId"])
}

output "admin_lock_enabled" {
  description = "True when both bucket policies carry the admin lock (Deny statements conditioned on aws:PrincipalArn)."
  value = alltrue([
    for policy in [aws_s3_bucket_policy.this.policy, aws_s3_bucket_policy.logs.policy] :
    anytrue([for s in jsondecode(policy).Statement : can(s.Condition.ArnNotLike["aws:PrincipalArn"])])
  ])
}

output "sse_algorithm" {
  description = "Default encryption algorithm on the data bucket: AES256 (SSE-S3) or aws:kms (SSE-KMS)."
  value       = local.use_kms ? "aws:kms" : "AES256"
}
