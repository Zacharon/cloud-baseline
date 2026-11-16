variable "region" {
  description = "AWS region for the buckets."
  type        = string
  default     = "us-east-1"
}

variable "bucket_name" {
  description = "Globally unique name for the data bucket."
  type        = string
}

variable "account_id" {
  description = "12-digit ID of the AWS account being deployed to."
  type        = string
}

variable "reader_principal_arns" {
  description = "IAM role or user ARNs allowed to assume the read-only role."
  type        = list(string)
}

variable "tags" {
  description = "Tags for every resource. Owner, Environment and DataClassification are required."
  type        = map(string)
}

# --- Optional protections, forwarded to the module with the module's defaults ---------
# Validation lives in the module; these only pass values through.

variable "kms_key_arn" {
  description = "Existing customer-managed KMS key ARN for SSE-KMS on the data bucket. Null uses SSE-S3."
  type        = string
  default     = null
}

variable "reader_external_id" {
  description = "External ID required to assume the reader role. Needed when a reader principal is in another account."
  type        = string
  default     = null
}

variable "reader_permissions_boundary_arn" {
  description = "IAM policy ARN to set as the reader role's permissions boundary. Needed when the deploy role may only create roles that carry one (docs/deploy-with-oidc.md)."
  type        = string
  default     = null
}

variable "admin_role_arns" {
  description = "Role ARNs that alone may change the buckets' security settings or delete versions and logs. Empty adds nothing. Read the lockout warning in the module before setting it."
  type        = list(string)
  default     = []
}

variable "offline_plan" {
  description = "True only when producing a plan without credentials for the policy gate. Must be false for a real apply."
  type        = bool
  default     = false
}
