# Root configuration that instantiates the secure-bucket module.
#
# This is the configuration the policy gate scans, both as HCL and as a plan. It has
# NOT been applied to any AWS account. See the README section "To apply this for real".

terraform {
  required_version = ">= 1.11.0, < 2.0.0"

  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = ">= 6.0.0, < 7.0.0"
    }
  }

  # No backend block: state would be a local file. A real deployment needs a remote,
  # encrypted, locked backend before the first apply.
}

provider "aws" {
  region = var.region

  # These three flags stop the provider calling STS and the instance metadata service
  # while it starts up. They are on only for the credential-less plan that the policy
  # gate scans (offline.tfvars sets offline_plan = true). Leave it false for an apply.
  skip_credentials_validation = var.offline_plan
  skip_requesting_account_id  = var.offline_plan
  skip_metadata_api_check     = var.offline_plan
}

module "bucket" {
  source = "../../modules/secure-bucket"

  bucket_name           = var.bucket_name
  account_id            = var.account_id
  reader_principal_arns = var.reader_principal_arns
  tags                  = var.tags

  # The optional protections. Each defaults to the module's own default, so the
  # scanned offline plan is unchanged; a real deployment sets them in its tfvars.
  kms_key_arn                     = var.kms_key_arn
  reader_external_id              = var.reader_external_id
  reader_permissions_boundary_arn = var.reader_permissions_boundary_arn
  admin_role_arns                 = var.admin_role_arns
}
