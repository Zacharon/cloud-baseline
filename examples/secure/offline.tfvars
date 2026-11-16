# Synthetic inputs for the offline plan and the policy scans. Nothing here is real:
# 111122223333 is the placeholder account ID that AWS uses in its own documentation.
# For a real apply, write your own tfvars file and leave offline_plan out of it.

offline_plan = true

bucket_name           = "cloud-baseline-demo-111122223333"
account_id            = "111122223333"
reader_principal_arns = ["arn:aws:iam::111122223333:role/data-analyst"]

tags = {
  Owner              = "platform-team"
  Environment        = "demo"
  DataClassification = "internal"
}
