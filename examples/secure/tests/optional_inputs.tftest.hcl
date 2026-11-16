# The example root forwards each optional protection to the module.
#
# Plan-only runs against a mocked AWS provider: no credentials, nothing created. The
# deployment in docs/deploy-with-oidc.md sets these in its tfvars, so each one has to
# reach the module from here.

mock_provider "aws" {
  override_during = plan

  mock_data "aws_partition" {
    defaults = {
      partition = "aws"
    }
  }
}

variables {
  offline_plan          = true
  bucket_name           = "cb-example-data"
  account_id            = "111122223333"
  reader_principal_arns = ["arn:aws:iam::111122223333:role/data-analyst"]
  tags = {
    Owner              = "platform-team"
    Environment        = "test"
    DataClassification = "internal"
  }
}

run "defaults_leave_the_scanned_example_unchanged" {
  command = plan

  assert {
    condition     = output.sse_algorithm == "AES256"
    error_message = "With no kms_key_arn the example must stay on SSE-S3, as scanned."
  }

  assert {
    condition     = module.bucket.reader_permissions_boundary_arn == null && module.bucket.admin_lock_enabled == false && module.bucket.reader_requires_external_id == false
    error_message = "By default no optional protection is on, so the scanned plan is unchanged."
  }
}

run "kms_key_arn_reaches_the_module" {
  command = plan

  variables {
    kms_key_arn = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555"
  }

  assert {
    condition     = output.sse_algorithm == "aws:kms"
    error_message = "kms_key_arn set at the example root must switch the data bucket to SSE-KMS."
  }
}

run "reader_external_id_reaches_the_module" {
  command = plan

  variables {
    reader_principal_arns = ["arn:aws:iam::444455556666:role/partner-reader"]
    reader_external_id    = "cb-partner-7f3a"
  }

  assert {
    condition     = module.bucket.reader_requires_external_id
    error_message = "reader_external_id set at the example root must reach the reader role's trust policy."
  }
}

run "reader_permissions_boundary_arn_reaches_the_module" {
  command = plan

  variables {
    reader_permissions_boundary_arn = "arn:aws:iam::111122223333:policy/workload-boundary"
  }

  assert {
    condition     = module.bucket.reader_permissions_boundary_arn == "arn:aws:iam::111122223333:policy/workload-boundary"
    error_message = "reader_permissions_boundary_arn set at the example root must reach the reader role."
  }
}

run "admin_role_arns_reaches_the_module" {
  command = plan

  variables {
    admin_role_arns = ["arn:aws:iam::111122223333:role/terraform-deploy"]
  }

  assert {
    condition     = module.bucket.admin_lock_enabled
    error_message = "admin_role_arns set at the example root must turn the admin lock on in both bucket policies."
  }
}
