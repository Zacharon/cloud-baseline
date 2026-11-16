# Inputs the module must refuse.
#
# Each run passes one bad value and expects that variable's validation to fail at plan
# time. If a validation is removed or loosened, the matching run fails.

mock_provider "aws" {
  override_during = plan

  mock_data "aws_partition" {
    defaults = {
      partition = "aws"
    }
  }
}

variables {
  bucket_name           = "cb-test-data"
  account_id            = "111122223333"
  reader_principal_arns = ["arn:aws:iam::111122223333:role/analyst"]
  tags = {
    Owner              = "platform-team"
    Environment        = "test"
    DataClassification = "internal"
  }
}

run "baseline_inputs_are_accepted" {
  command = plan
}

run "rejects_wildcard_reader_principal" {
  command = plan

  variables {
    reader_principal_arns = ["*"]
  }

  expect_failures = [var.reader_principal_arns]
}

run "rejects_wildcard_inside_reader_arn" {
  command = plan

  variables {
    reader_principal_arns = ["arn:aws:iam::111122223333:role/*"]
  }

  expect_failures = [var.reader_principal_arns]
}

run "rejects_account_root_reader_principal" {
  command = plan

  variables {
    reader_principal_arns = ["arn:aws:iam::111122223333:root"]
  }

  expect_failures = [var.reader_principal_arns]
}

run "rejects_cross_account_reader_without_external_id" {
  command = plan

  variables {
    reader_principal_arns = ["arn:aws:iam::444455556666:role/partner-reader"]
  }

  expect_failures = [var.reader_principal_arns]
}

run "rejects_malformed_external_id" {
  command = plan

  variables {
    reader_external_id = "x"
  }

  expect_failures = [var.reader_external_id]
}

run "rejects_wildcard_admin_role" {
  command = plan

  variables {
    admin_role_arns = ["arn:aws:iam::111122223333:role/*"]
  }

  expect_failures = [var.admin_role_arns]
}

run "rejects_admin_that_is_not_a_role" {
  command = plan

  variables {
    admin_role_arns = ["arn:aws:iam::111122223333:root"]
  }

  expect_failures = [var.admin_role_arns]
}

run "rejects_empty_reader_list" {
  command = plan

  variables {
    reader_principal_arns = []
  }

  expect_failures = [var.reader_principal_arns]
}

run "rejects_missing_required_tag" {
  command = plan

  variables {
    tags = {
      Owner       = "platform-team"
      Environment = "test"
    }
  }

  expect_failures = [var.tags]
}

run "rejects_blank_required_tag" {
  command = plan

  variables {
    tags = {
      Owner              = "platform-team"
      Environment        = "test"
      DataClassification = " "
    }
  }

  expect_failures = [var.tags]
}

run "rejects_bucket_name_with_uppercase" {
  command = plan

  variables {
    bucket_name = "CB-Test-Data"
  }

  expect_failures = [var.bucket_name]
}

run "rejects_bucket_name_with_dot" {
  command = plan

  variables {
    bucket_name = "cb.test.data"
  }

  expect_failures = [var.bucket_name]
}

run "rejects_bucket_name_too_long_for_log_suffix" {
  command = plan

  variables {
    # 52 characters. The limit is 51 so "-access-logs" still fits in 63.
    bucket_name = "a123456789b123456789c123456789d123456789e123456789f1"
  }

  expect_failures = [var.bucket_name]
}

# AWS-reserved prefixes and suffixes (S3 general purpose bucket naming rules).

run "rejects_reserved_prefix_xn" {
  command = plan

  variables {
    bucket_name = "xn--bad"
  }

  expect_failures = [var.bucket_name]
}

run "rejects_reserved_prefix_sthree" {
  command = plan

  variables {
    bucket_name = "sthree-data"
  }

  expect_failures = [var.bucket_name]
}

run "rejects_reserved_prefix_amzn_s3_demo" {
  command = plan

  variables {
    bucket_name = "amzn-s3-demo-data"
  }

  expect_failures = [var.bucket_name]
}

run "rejects_reserved_suffix_s3alias" {
  command = plan

  variables {
    bucket_name = "data-s3alias"
  }

  expect_failures = [var.bucket_name]
}

run "rejects_reserved_suffix_ol_s3" {
  command = plan

  variables {
    bucket_name = "data--ol-s3"
  }

  expect_failures = [var.bucket_name]
}

run "rejects_reserved_suffix_x_s3" {
  command = plan

  variables {
    bucket_name = "data--x-s3"
  }

  expect_failures = [var.bucket_name]
}

run "rejects_reserved_suffix_table_s3" {
  command = plan

  variables {
    bucket_name = "data--table-s3"
  }

  expect_failures = [var.bucket_name]
}

run "rejects_reserved_suffix_an" {
  command = plan

  variables {
    bucket_name = "data-an"
  }

  expect_failures = [var.bucket_name]
}

run "accepts_names_that_only_contain_reserved_text" {
  command = plan

  # Reserved text in the middle of a name is fine.
  variables {
    bucket_name = "my-xn--x-s3-data-anew"
  }
}

run "rejects_malformed_account_id" {
  command = plan

  variables {
    account_id = "1234"
  }

  expect_failures = [var.account_id]
}

run "rejects_kms_alias_instead_of_key_arn" {
  command = plan

  variables {
    kms_key_arn = "alias/my-key"
  }

  expect_failures = [var.kms_key_arn]
}

run "rejects_zero_day_version_expiry" {
  command = plan

  variables {
    noncurrent_version_expiration_days = 0
  }

  expect_failures = [var.noncurrent_version_expiration_days]
}

run "rejects_log_retention_under_30_days" {
  command = plan

  variables {
    log_retention_days = 7
  }

  expect_failures = [var.log_retention_days]
}
