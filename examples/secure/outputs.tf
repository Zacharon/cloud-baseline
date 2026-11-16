output "bucket_name" {
  description = "Name of the data bucket."
  value       = module.bucket.bucket_name
}

output "log_bucket_name" {
  description = "Name of the access-log bucket."
  value       = module.bucket.log_bucket_name
}

output "reader_role_arn" {
  description = "ARN of the read-only role."
  value       = module.bucket.reader_role_arn
}

output "sse_algorithm" {
  description = "Default encryption algorithm on the data bucket."
  value       = module.bucket.sse_algorithm
}
