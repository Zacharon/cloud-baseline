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

variable "offline_plan" {
  description = "True only when producing a plan without credentials for the policy gate. Must be false for a real apply."
  type        = bool
  default     = false
}
