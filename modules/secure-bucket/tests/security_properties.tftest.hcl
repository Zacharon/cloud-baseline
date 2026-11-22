# Security properties of the secure-bucket module.
#
# Every run is `command = plan` against a mocked AWS provider, so these tests need no
# credentials, contact no cloud API and create nothing. They prove what the Terraform
# configuration asks for. They do not prove what AWS would do with it.

mock_provider "aws" {
  # Give computed attributes (ids, ARNs) a value at plan time, so plan-only runs can
  # read them.
  override_during = plan

  mock_data "aws_partition" {
    defaults = {
      partition = "aws"
    }
  }
}

# A mocked computed attribute is only known at plan time when a value is supplied for
# it and that override itself says `override_during = plan`. Real S3 sets a bucket's
# id to its name, so the two buckets get the same here.
override_resource {
  target          = aws_s3_bucket.this
  override_during = plan
  values = {
    id = "cb-test-data"
  }
}

override_resource {
  target          = aws_s3_bucket.logs
  override_during = plan
  values = {
    id = "cb-test-data-access-logs"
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

run "public_access_is_fully_blocked" {
  command = plan

  assert {
    condition = alltrue([
      aws_s3_bucket_public_access_block.this.block_public_acls,
      aws_s3_bucket_public_access_block.this.block_public_policy,
      aws_s3_bucket_public_access_block.this.ignore_public_acls,
      aws_s3_bucket_public_access_block.this.restrict_public_buckets,
    ])
    error_message = "All four public access block settings must be true on the data bucket."
  }

  assert {
    condition = alltrue([
      aws_s3_bucket_public_access_block.logs.block_public_acls,
      aws_s3_bucket_public_access_block.logs.block_public_policy,
      aws_s3_bucket_public_access_block.logs.ignore_public_acls,
      aws_s3_bucket_public_access_block.logs.restrict_public_buckets,
    ])
    error_message = "All four public access block settings must be true on the log bucket."
  }
}

run "acls_are_disabled" {
  command = plan

  assert {
    condition     = aws_s3_bucket_ownership_controls.this.rule[0].object_ownership == "BucketOwnerEnforced"
    error_message = "The data bucket must use BucketOwnerEnforced so ACLs are disabled."
  }

  assert {
    condition     = aws_s3_bucket_ownership_controls.logs.rule[0].object_ownership == "BucketOwnerEnforced"
    error_message = "The log bucket must use BucketOwnerEnforced so ACLs are disabled."
  }
}

run "non_tls_requests_are_denied" {
  command = plan

  assert {
    condition = anytrue([
      for s in jsondecode(aws_s3_bucket_policy.this.policy).Statement :
      s.Effect == "Deny"
      && s.Principal == "*"
      && s.Action == "s3:*"
      && try(s.Condition.Bool["aws:SecureTransport"], "") == "false"
      && try(length(keys(s.Condition.Bool)), 0) == 1
      && toset(s.Resource) == toset(["arn:aws:s3:::cb-test-data", "arn:aws:s3:::cb-test-data/*"])
    ])
    error_message = "The data bucket policy must deny every S3 action on the bucket and its objects when aws:SecureTransport is false."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement :
      s.Effect == "Deny"
      && s.Principal == "*"
      && s.Action == "s3:*"
      && try(s.Condition.Bool["aws:SecureTransport"], "") == "false"
      && try(length(keys(s.Condition.Bool)), 0) == 1
      && toset(s.Resource) == toset(["arn:aws:s3:::cb-test-data-access-logs", "arn:aws:s3:::cb-test-data-access-logs/*"])
    ])
    error_message = "The log bucket policy must deny every S3 action on the bucket and its objects when aws:SecureTransport is false."
  }

  # The TLS-version denies get the same full check as the plain-HTTP denies: everyone,
  # every S3 action, the bucket and all of its objects. Before the 2026-11-20 review
  # this checked only Effect and the version, so a deny narrowed to one prefix passed,
  # and the log bucket's version was not checked at all.
  assert {
    condition = anytrue([
      for s in jsondecode(aws_s3_bucket_policy.this.policy).Statement :
      s.Effect == "Deny"
      && s.Principal == "*"
      && s.Action == "s3:*"
      && try(s.Condition.NumericLessThan["s3:TlsVersion"], "") == "1.2"
      && try(length(keys(s.Condition.NumericLessThan)), 0) == 1
      && toset(s.Resource) == toset(["arn:aws:s3:::cb-test-data", "arn:aws:s3:::cb-test-data/*"])
    ])
    error_message = "The data bucket policy must deny every S3 action on the bucket and its objects for TLS versions below 1.2."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement :
      s.Effect == "Deny"
      && s.Principal == "*"
      && s.Action == "s3:*"
      && try(s.Condition.NumericLessThan["s3:TlsVersion"], "") == "1.2"
      && try(length(keys(s.Condition.NumericLessThan)), 0) == 1
      && toset(s.Resource) == toset(["arn:aws:s3:::cb-test-data-access-logs", "arn:aws:s3:::cb-test-data-access-logs/*"])
    ])
    error_message = "The log bucket policy must deny every S3 action on the bucket and its objects for TLS versions below 1.2."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_s3_bucket_policy.this.policy).Statement : keys(s.Condition) == ["Bool"] || keys(s.Condition) == ["NumericLessThan"]
      if can(s.Condition.Bool["aws:SecureTransport"]) || can(s.Condition.NumericLessThan["s3:TlsVersion"])
    ])
    error_message = "The data bucket's transport denies must have no exemption or extra condition: nothing on AWS's side needs plain HTTP to it."
  }
}

run "log_bucket_denies_exempt_only_aws_service_principals" {
  command = plan

  # Each of the log bucket's two Deny statements carries its transport condition plus
  # BoolIfExists aws:PrincipalIsAWSService = false, and nothing else. BoolIfExists keeps
  # the deny in force for anonymous requests, which carry no such key.
  assert {
    condition = alltrue([
      for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement :
      length(keys(s.Condition)) == 2 && try(s.Condition.BoolIfExists["aws:PrincipalIsAWSService"], "") == "false" && length(keys(s.Condition.BoolIfExists)) == 1
      if s.Effect == "Deny" && (can(s.Condition.Bool["aws:SecureTransport"]) || can(s.Condition.NumericLessThan["s3:TlsVersion"]))
    ])
    error_message = "Each log bucket deny must exempt AWS service principals with BoolIfExists, and have no other extra condition."
  }

  assert {
    condition = length([
      for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement : s
      if s.Effect == "Deny" && (can(s.Condition.Bool["aws:SecureTransport"]) || can(s.Condition.NumericLessThan["s3:TlsVersion"]))
    ]) == 2
    error_message = "The log bucket must keep both transport denies (plain HTTP, and TLS below 1.2)."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement : !can(s.Condition.Bool["aws:PrincipalIsAWSService"])
    ])
    error_message = "A plain Bool on aws:PrincipalIsAWSService would switch the deny off for anonymous requests. Use BoolIfExists."
  }
}

run "bucket_policies_name_their_bucket_at_plan_time" {
  command = plan

  # The policies reference the bucket's name (.bucket), which is known while planning.
  # That is what lets the policy check CKV_CB_4 match a policy to its bucket in the
  # plan scan. These overrides-free values come from configuration, not from the mock.
  # (terraform test cannot see depends_on; tests/test_secure_gate.py reads the
  # logging-after-policy ordering from the plan's configuration instead.)
  assert {
    condition     = aws_s3_bucket_policy.this.bucket == "cb-test-data"
    error_message = "The data bucket policy must name the data bucket at plan time."
  }

  assert {
    condition     = aws_s3_bucket_policy.logs.bucket == "cb-test-data-access-logs"
    error_message = "The log bucket policy must name the log bucket at plan time."
  }
}

run "data_bucket_policy_grants_nothing" {
  command = plan

  assert {
    condition = alltrue([
      for s in jsondecode(aws_s3_bucket_policy.this.policy).Statement : s.Effect == "Deny"
    ])
    error_message = "The data bucket policy must contain Deny statements only. Access is granted through IAM, not the bucket policy."
  }
}

run "encryption_defaults_to_sse_s3" {
  command = plan

  assert {
    condition     = one(aws_s3_bucket_server_side_encryption_configuration.this.rule).apply_server_side_encryption_by_default[0].sse_algorithm == "AES256"
    error_message = "With no KMS key the data bucket must default to SSE-S3 (AES256)."
  }

  assert {
    condition     = one(aws_s3_bucket_server_side_encryption_configuration.logs.rule).apply_server_side_encryption_by_default[0].sse_algorithm == "AES256"
    error_message = "The log bucket must use SSE-S3 (AES256)."
  }

  assert {
    condition     = output.sse_algorithm == "AES256"
    error_message = "The sse_algorithm output must report AES256."
  }
}

run "kms_key_switches_data_bucket_to_sse_kms" {
  command = plan

  variables {
    kms_key_arn = "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555"
  }

  assert {
    condition     = one(aws_s3_bucket_server_side_encryption_configuration.this.rule).apply_server_side_encryption_by_default[0].sse_algorithm == "aws:kms"
    error_message = "With a KMS key the data bucket must use aws:kms."
  }

  assert {
    condition     = one(aws_s3_bucket_server_side_encryption_configuration.this.rule).apply_server_side_encryption_by_default[0].kms_master_key_id == "arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555"
    error_message = "The data bucket must use the supplied KMS key."
  }

  assert {
    condition     = one(aws_s3_bucket_server_side_encryption_configuration.this.rule).bucket_key_enabled
    error_message = "S3 Bucket Keys must be on with SSE-KMS to cut KMS request charges."
  }

  assert {
    condition     = one(aws_s3_bucket_server_side_encryption_configuration.logs.rule).apply_server_side_encryption_by_default[0].sse_algorithm == "AES256"
    error_message = "The log bucket must stay on SSE-S3 even when the data bucket uses SSE-KMS."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_iam_policy.reader.policy).Statement :
      s.Action == ["kms:Decrypt"] && s.Resource == ["arn:aws:kms:us-east-1:111122223333:key/11111111-2222-3333-4444-555555555555"]
    ])
    error_message = "With SSE-KMS the reader needs kms:Decrypt on that one key, and nothing wider."
  }
}

run "kms_decrypt_is_limited_to_this_bucket_through_s3" {
  command = plan

  variables {
    kms_key_arn = "arn:aws:kms:eu-west-1:111122223333:key/11111111-2222-3333-4444-555555555555"
  }

  # The key may be shared with other buckets or services. The reader may decrypt with
  # it only through S3, in the key's region, for this bucket.
  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_policy.reader.policy).Statement :
      try(s.Condition.StringEquals["kms:ViaService"], "") == "s3.eu-west-1.amazonaws.com"
      if contains(s.Action, "kms:Decrypt")
    ])
    error_message = "kms:Decrypt must require kms:ViaService = s3.<key region>.amazonaws.com."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_policy.reader.policy).Statement :
      toset(try(s.Condition.StringLike["kms:EncryptionContext:aws:s3:arn"], [])) == toset(["arn:aws:s3:::cb-test-data", "arn:aws:s3:::cb-test-data/*"])
      if contains(s.Action, "kms:Decrypt")
    ])
    error_message = "kms:Decrypt must require the S3 encryption context to be this bucket (Bucket Key) or one of its objects."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_policy.reader.policy).Statement :
      length(keys(s.Condition)) == 2 && length(keys(s.Condition.StringEquals)) == 1 && length(keys(s.Condition.StringLike)) == 1
      if contains(s.Action, "kms:Decrypt")
    ])
    error_message = "The kms:Decrypt statement must carry exactly the two conditions, nothing that could widen or blur them."
  }

  assert {
    condition = length([
      for s in jsondecode(aws_iam_policy.reader.policy).Statement : s if contains(s.Action, "kms:Decrypt")
    ]) == 1
    error_message = "There must be exactly one kms:Decrypt statement."
  }
}

run "versioning_is_enabled" {
  command = plan

  assert {
    condition     = aws_s3_bucket_versioning.this.versioning_configuration[0].status == "Enabled"
    error_message = "Versioning must be enabled on the data bucket."
  }

  assert {
    condition     = aws_s3_bucket_versioning.logs.versioning_configuration[0].status == "Enabled"
    error_message = "Versioning must be enabled on the log bucket."
  }
}

run "access_logs_go_to_the_separate_log_bucket" {
  command = plan

  assert {
    condition     = aws_s3_bucket.logs.bucket == "cb-test-data-access-logs"
    error_message = "The log bucket must be a separate bucket named <bucket_name>-access-logs."
  }

  assert {
    condition     = aws_s3_bucket_logging.this.target_bucket == "cb-test-data-access-logs"
    error_message = "Data bucket access logs must be delivered to the log bucket."
  }

  assert {
    condition     = aws_s3_bucket_logging.this.bucket == "cb-test-data"
    error_message = "Logging must be configured on the data bucket, not on the log bucket."
  }

  assert {
    condition     = aws_s3_bucket_logging.this.target_prefix == "s3-access/"
    error_message = "Access logs must be written under the s3-access/ prefix."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement :
      s.Effect == "Allow"
      && try(s.Principal.Service, "") == "logging.s3.amazonaws.com"
      && s.Action == "s3:PutObject"
      && s.Resource == ["arn:aws:s3:::cb-test-data-access-logs/s3-access/*"]
      && try(s.Condition.ArnLike["aws:SourceArn"], "") == "arn:aws:s3:::cb-test-data"
      && try(s.Condition.StringEquals["aws:SourceAccount"], "") == "111122223333"
    ])
    error_message = "The log bucket must let S3 log delivery write only under the log prefix, only for this data bucket, only from this account."
  }

  assert {
    condition = length([
      for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement : s if s.Effect == "Allow"
    ]) == 1
    error_message = "Log delivery must be the only Allow statement in the log bucket policy."
  }
}

run "lifecycle_rules_are_set" {
  command = plan

  assert {
    condition     = aws_s3_bucket_lifecycle_configuration.this.rule[0].status == "Enabled"
    error_message = "The data bucket lifecycle rule must be enabled."
  }

  assert {
    condition     = aws_s3_bucket_lifecycle_configuration.this.rule[0].noncurrent_version_expiration[0].noncurrent_days == 90
    error_message = "Noncurrent versions must expire after the default 90 days."
  }

  assert {
    condition     = aws_s3_bucket_lifecycle_configuration.this.rule[0].abort_incomplete_multipart_upload[0].days_after_initiation == 7
    error_message = "Incomplete multipart uploads must be aborted after 7 days on the data bucket."
  }

  assert {
    condition     = aws_s3_bucket_lifecycle_configuration.logs.rule[0].expiration[0].days == 365
    error_message = "Access logs must expire after the default 365 days."
  }

  assert {
    condition     = aws_s3_bucket_lifecycle_configuration.logs.rule[0].abort_incomplete_multipart_upload[0].days_after_initiation == 7
    error_message = "Incomplete multipart uploads must be aborted after 7 days on the log bucket."
  }
}

run "buckets_cannot_be_force_destroyed" {
  command = plan

  assert {
    condition     = aws_s3_bucket.this.force_destroy == false && aws_s3_bucket.logs.force_destroy == false
    error_message = "force_destroy must be false so a destroy cannot silently delete objects."
  }
}

run "reader_policy_is_least_privilege" {
  command = plan

  assert {
    condition = toset(flatten([
      for s in jsondecode(aws_iam_policy.reader.policy).Statement : s.Action
    ])) == toset(["s3:ListBucket", "s3:GetObject"])
    error_message = "With SSE-S3 the reader policy must allow exactly s3:ListBucket and s3:GetObject."
  }

  assert {
    condition = toset(flatten([
      for s in jsondecode(aws_iam_policy.reader.policy).Statement : s.Resource
    ])) == toset(["arn:aws:s3:::cb-test-data", "arn:aws:s3:::cb-test-data/*"])
    error_message = "The reader policy must name only the data bucket and its objects."
  }

  assert {
    condition = alltrue(flatten([
      for s in jsondecode(aws_iam_policy.reader.policy).Statement : [
        for a in s.Action : !strcontains(a, "*")
      ]
    ]))
    error_message = "The reader policy must not use a wildcard in any action."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_policy.reader.policy).Statement : s.Effect == "Allow" && !contains(s.Resource, "*")
    ])
    error_message = "The reader policy must not use \"*\" as a resource."
  }
}

run "reader_role_trusts_only_named_principals" {
  command = plan

  assert {
    condition     = length(jsondecode(aws_iam_role.reader.assume_role_policy).Statement) == 1
    error_message = "The trust policy must have exactly one statement."
  }

  assert {
    condition     = jsondecode(aws_iam_role.reader.assume_role_policy).Statement[0].Principal.AWS == ["arn:aws:iam::111122223333:role/analyst"]
    error_message = "The trust policy must name exactly the supplied principals."
  }

  assert {
    condition     = jsondecode(aws_iam_role.reader.assume_role_policy).Statement[0].Action == "sts:AssumeRole"
    error_message = "The trust policy must allow sts:AssumeRole only."
  }

  assert {
    condition     = aws_iam_role.reader.max_session_duration == 3600
    error_message = "Reader sessions must be limited to one hour."
  }
}

run "no_admin_lock_by_default" {
  command = plan

  assert {
    condition = alltrue([
      for s in concat(jsondecode(aws_s3_bucket_policy.this.policy).Statement, jsondecode(aws_s3_bucket_policy.logs.policy).Statement) :
      !can(s.Condition.ArnNotLike)
    ])
    error_message = "With admin_role_arns empty, neither bucket policy may contain an admin lock."
  }
}

run "admin_lock_denies_everyone_but_the_named_roles" {
  command = plan

  variables {
    admin_role_arns = ["arn:aws:iam::111122223333:role/platform-admin", "arn:aws:iam::111122223333:role/terraform-deploy"]
  }

  # Data bucket: configuration changes on the bucket. The expected list is the named
  # source, admin_lock_actions.json, not a count.
  assert {
    condition = anytrue([
      for s in jsondecode(aws_s3_bucket_policy.this.policy).Statement :
      s.Effect == "Deny" && s.Principal == "*"
      && toset(s.Action) == toset([for e in jsondecode(file("admin_lock_actions.json")).denied : e.action])
      && s.Resource == ["arn:aws:s3:::cb-test-data"]
      && s.Condition == { ArnNotLike = { "aws:PrincipalArn" = ["arn:aws:iam::111122223333:role/platform-admin", "arn:aws:iam::111122223333:role/terraform-deploy"] } }
    ])
    error_message = "The data bucket must deny every security-configuration action to principals outside admin_role_arns."
  }

  # Data bucket: permanent deletion of object versions.
  assert {
    condition = anytrue([
      for s in jsondecode(aws_s3_bucket_policy.this.policy).Statement :
      s.Effect == "Deny" && s.Principal == "*" && s.Action == ["s3:DeleteObjectVersion"]
      && s.Resource == ["arn:aws:s3:::cb-test-data/*"]
      && s.Condition == { ArnNotLike = { "aws:PrincipalArn" = ["arn:aws:iam::111122223333:role/platform-admin", "arn:aws:iam::111122223333:role/terraform-deploy"] } }
    ])
    error_message = "The data bucket must deny s3:DeleteObjectVersion to principals outside admin_role_arns."
  }

  # Log bucket: configuration changes on the bucket.
  assert {
    condition = anytrue([
      for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement :
      s.Effect == "Deny" && s.Principal == "*"
      && toset(s.Action) == toset([for e in jsondecode(file("admin_lock_actions.json")).denied : e.action])
      && s.Resource == ["arn:aws:s3:::cb-test-data-access-logs"]
      && can(s.Condition.ArnNotLike["aws:PrincipalArn"])
    ])
    error_message = "The log bucket must deny every security-configuration action to principals outside admin_role_arns."
  }

  # Log bucket: the actions AWS documents as breaking log delivery are named here
  # explicitly, so removing one from the JSON file fails this run as well.
  assert {
    condition = anytrue([
      for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement :
      s.Effect == "Deny" && can(s.Condition.ArnNotLike["aws:PrincipalArn"])
      && alltrue([for a in ["s3:PutBucketRequestPayment", "s3:PutBucketObjectLockConfiguration", "s3:PutEncryptionConfiguration", "s3:PutBucketLogging", "s3:PutBucketPolicy"] : contains(s.Action, a)])
    ])
    error_message = "The log bucket lock must deny Requester Pays, Object Lock, encryption, logging and policy changes: each would stop or redirect log delivery."
  }

  # Log bucket: deleting logs at all.
  assert {
    condition = anytrue([
      for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement :
      s.Effect == "Deny" && s.Principal == "*" && toset(s.Action) == toset(["s3:DeleteObject", "s3:DeleteObjectVersion"])
      && s.Resource == ["arn:aws:s3:::cb-test-data-access-logs/*"]
      && can(s.Condition.ArnNotLike["aws:PrincipalArn"])
    ])
    error_message = "The log bucket must deny deleting logs to principals outside admin_role_arns."
  }

  # The lock adds denies only. The data bucket still grants nothing, and log delivery is
  # still the log bucket's only Allow.
  assert {
    condition = alltrue([for s in jsondecode(aws_s3_bucket_policy.this.policy).Statement : s.Effect == "Deny"]) && length([
      for s in jsondecode(aws_s3_bucket_policy.logs.policy).Statement : s if s.Effect == "Allow"
    ]) == 1
    error_message = "The admin lock must add Deny statements only."
  }
}

run "same_account_reader_trust_has_no_condition" {
  command = plan

  assert {
    condition     = !can(jsondecode(aws_iam_role.reader.assume_role_policy).Statement[0].Condition)
    error_message = "Without an external ID the trust policy carries no condition."
  }
}

run "external_id_is_required_in_the_trust_policy_when_set" {
  command = plan

  variables {
    reader_principal_arns = ["arn:aws:iam::444455556666:role/partner-reader"]
    reader_external_id    = "cb-partner-7f3a"
  }

  assert {
    condition     = jsondecode(aws_iam_role.reader.assume_role_policy).Statement[0].Condition == { StringEquals = { "sts:ExternalId" = "cb-partner-7f3a" } }
    error_message = "A configured external ID must be required by the trust policy."
  }
}

run "reader_role_takes_a_permissions_boundary_when_given" {
  command = plan

  variables {
    reader_permissions_boundary_arn = "arn:aws:iam::111122223333:policy/workload-boundary"
  }

  assert {
    condition     = aws_iam_role.reader.permissions_boundary == "arn:aws:iam::111122223333:policy/workload-boundary"
    error_message = "The reader role must carry the supplied permissions boundary."
  }
}

run "required_tags_reach_every_taggable_resource" {
  command = plan

  assert {
    condition = alltrue([
      for tags in [
        aws_s3_bucket.this.tags,
        aws_s3_bucket.logs.tags,
        aws_iam_role.reader.tags,
        aws_iam_policy.reader.tags,
      ] :
      tags["Owner"] == "platform-team" && tags["Environment"] == "test" && tags["DataClassification"] == "internal" && tags["ManagedBy"] == "terraform"
    ])
    error_message = "Owner, Environment, DataClassification and ManagedBy must be on both buckets, the role and the policy."
  }
}
