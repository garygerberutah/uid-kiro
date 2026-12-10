# Plans uid-git offline. Policies are built with jsonencode, so the mock
# provider leaves them intact and every assertion reads the document
# Terraform would send.
#
# Terraform 1.15 crashes while rendering a failed assertion that references
# a resource with deprecated attributes (expected_bucket_owner on the
# versioning and encryption resources), so those are read only through
# static paths such as this["git"].
mock_provider "aws" {
  override_during = plan
  mock_resource "aws_kms_key" {
    defaults = {
      arn    = "arn:aws:kms:us-west-2:705157108110:key/00000000-0000-4000-8000-000000000000"
      key_id = "00000000-0000-4000-8000-000000000000"
    }
  }
  mock_resource "aws_iam_role" {
    defaults = {
      arn = "arn:aws:iam::705157108110:role/uid-git-break-glass"
      id  = "uid-git-break-glass"
    }
  }
}

variables {
  aws_account_id = "705157108110"
  region         = "us-west-2"
  tags           = { Name = "uid-git", Application = "overridden" }
}

run "plans_exactly_the_expected_resources" {
  command = plan

  assert {
    condition     = toset(keys(aws_s3_bucket.this)) == toset(["git", "mirror", "logs"])
    error_message = "The stack plans exactly the git, mirror and access-log buckets."
  }

  assert {
    condition = (
      aws_s3_bucket.this["git"].bucket == "uid-git" &&
      aws_s3_bucket.this["mirror"].bucket == "uid-dev-mirror" &&
      aws_s3_bucket.this["logs"].bucket == "uid-git-access-logs"
    )
    error_message = "Bucket names are uid-git, uid-dev-mirror and uid-git-access-logs."
  }

  assert {
    condition     = alltrue([for bucket in aws_s3_bucket.this : bucket.force_destroy == false])
    error_message = "No bucket may be force-destroyed."
  }

  assert {
    condition     = toset(keys(aws_s3_bucket_logging.this)) == toset(["git", "mirror"])
    error_message = "The git and mirror buckets log to the access-log bucket; the log bucket does not log to itself."
  }

  assert {
    condition     = aws_kms_alias.git.name == "alias/uid-git"
    error_message = "The key alias is alias/uid-git."
  }

  assert {
    condition     = aws_iam_role.break_glass.name == "uid-git-break-glass"
    error_message = "The break-glass role is uid-git-break-glass."
  }
}

run "every_resource_carries_the_four_tags" {
  command = plan

  assert {
    condition = alltrue([
      for tags in concat(
        [for bucket in aws_s3_bucket.this : bucket.tags],
        [aws_kms_key.git.tags, aws_iam_role.break_glass.tags],
      ) :
      tags["Application"] == "uid-git" && tags["Environment"] == "at" &&
      tags["Source"] == "aws/terraform/repos/utahdts/uid-portal/stacks/uid-git/at" &&
      length(tags["Purpose"]) > 0 && tags["Name"] == "uid-git"
    ])
    error_message = "Every bucket, the key and the role carry Application=uid-git, Environment=at, the stack Source and a Purpose; caller tags cannot override them."
  }

  assert {
    condition = (
      aws_s3_bucket.this["git"].tags["Purpose"] == "git-store" &&
      aws_s3_bucket.this["mirror"].tags["Purpose"] == "dependency-mirror" &&
      aws_s3_bucket.this["logs"].tags["Purpose"] == "access-logs" &&
      aws_kms_key.git.tags["Purpose"] == "git-store-key" &&
      aws_iam_role.break_glass.tags["Purpose"] == "break-glass"
    )
    error_message = "Each resource names its purpose."
  }
}

run "key_is_a_single_region_cmk_rotated_every_ninety_days" {
  command = plan

  assert {
    condition = (
      aws_kms_key.git.enable_key_rotation == true &&
      aws_kms_key.git.rotation_period_in_days == 90 &&
      aws_kms_key.git.key_usage == "ENCRYPT_DECRYPT" &&
      aws_kms_key.git.customer_master_key_spec == "SYMMETRIC_DEFAULT" &&
      aws_kms_key.git.multi_region == false &&
      aws_kms_key.git.deletion_window_in_days == 30 &&
      aws_kms_key.git.bypass_policy_lockout_safety_check == false
    )
    error_message = "The key rotates every 90 days, is single-Region symmetric, has a 30-day deletion window and keeps the lockout check."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_kms_key.git.policy).Statement :
      s.Sid == "EnableIamPolicies" && s.Effect == "Allow" &&
      s.Principal.AWS == "arn:aws:iam::705157108110:root" && s.Action == "kms:*" &&
      !can(s.Condition)
    ])
    error_message = "The key policy delegates to IAM through the account root."
  }

  assert {
    condition = length([
      for s in jsondecode(aws_kms_key.git.policy).Statement : s if s.Effect == "Allow"
    ]) == 1
    error_message = "The only Allow in the key policy is the account root delegation."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_kms_key.git.policy).Statement :
      s.Sid == "DenyCryptographyForUnadmittedPrincipals" && s.Effect == "Deny" &&
      contains(s.Action, "kms:Decrypt") && contains(s.Action, "kms:GenerateDataKey") &&
      toset(s.Condition.ArnNotLike["aws:PrincipalArn"]) == toset([
        "arn:aws:iam::705157108110:role/uid-dev-ec2-instance",
        "arn:aws:iam::705157108110:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_UID-Dev-DevOps_*",
        "arn:aws:iam::705157108110:role/uid-git-break-glass",
      ])
    ])
    error_message = "Only the instance role, the owner SSO role and the break-glass role may use the key."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_kms_key.git.policy).Statement :
      s.Sid == "DenyCryptographyOutsideS3" && s.Effect == "Deny" &&
      s.Condition.StringNotEquals["kms:ViaService"] == "s3.us-west-2.amazonaws.com"
    ])
    error_message = "The key is usable only through S3 in us-west-2."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_kms_key.git.policy).Statement :
      s.Sid == "DenyCryptographyForOtherBuckets" && s.Effect == "Deny" &&
      toset(s.Condition.ArnNotLike["kms:EncryptionContext:aws:s3:arn"]) == toset([
        "arn:aws:s3:::uid-git", "arn:aws:s3:::uid-git/*",
        "arn:aws:s3:::uid-dev-mirror", "arn:aws:s3:::uid-dev-mirror/*",
      ])
    ])
    error_message = "The key encrypts only the git and mirror buckets."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_kms_key.git.policy).Statement :
      s.Sid == "DenyKeyAdministrationExceptAdministrators" && s.Effect == "Deny" &&
      contains(s.Action, "kms:PutKeyPolicy") && contains(s.Action, "kms:ScheduleKeyDeletion") &&
      contains(s.Action, "kms:DisableKey") && contains(s.Action, "kms:CreateGrant") &&
      toset(s.Condition.ArnNotLike["aws:PrincipalArn"]) == toset([
        "arn:aws:iam::705157108110:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_UID-Dev-DevOps_*",
        "arn:aws:iam::705157108110:role/uid-git-break-glass",
      ])
    ])
    error_message = "Only the owner SSO role and the break-glass role administer the key."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_kms_key.git.policy).Statement :
      s.Sid == "DenyRotationOtherThanNinetyDays" && s.Effect == "Deny" &&
      s.Action == "kms:EnableKeyRotation" &&
      s.Condition.NumericNotEquals["kms:RotationPeriodInDays"] == "90"
      ]) && anytrue([
      for s in jsondecode(aws_kms_key.git.policy).Statement :
      s.Sid == "DenyKeyMaterialChanges" && s.Effect == "Deny" && !can(s.Condition) &&
      contains(s.Action, "kms:DisableKeyRotation")
    ])
    error_message = "Rotation can only be enabled at 90 days and never disabled."
  }
}

run "buckets_carry_the_baseline" {
  command = plan

  assert {
    condition = alltrue([
      for block in values(aws_s3_bucket_public_access_block.this) :
      block.block_public_acls && block.block_public_policy && block.ignore_public_acls && block.restrict_public_buckets
    ]) && length(aws_s3_bucket_public_access_block.this) == 3
    error_message = "Every bucket blocks all four kinds of public access."
  }

  assert {
    condition = alltrue([
      for controls in values(aws_s3_bucket_ownership_controls.this) :
      controls.rule[0].object_ownership == "BucketOwnerEnforced"
    ]) && length(aws_s3_bucket_ownership_controls.this) == 3
    error_message = "Every bucket disables ACLs with BucketOwnerEnforced."
  }

  assert {
    condition = (
      aws_s3_bucket_versioning.this["git"].versioning_configuration[0].status == "Enabled" &&
      aws_s3_bucket_versioning.this["mirror"].versioning_configuration[0].status == "Enabled" &&
      aws_s3_bucket_versioning.this["logs"].versioning_configuration[0].status == "Enabled"
    )
    error_message = "Every bucket keeps versioning enabled."
  }

  # The rule block is a set and kms_master_key_id is the computed key ARN
  # (known here through the mock), so the rule is read by iterating it.
  assert {
    condition = alltrue([
      for rule in aws_s3_bucket_server_side_encryption_configuration.this["git"].rule :
      rule.bucket_key_enabled == true &&
      alltrue([
        for d in rule.apply_server_side_encryption_by_default :
        d.sse_algorithm == "aws:kms" && d.kms_master_key_id == "arn:aws:kms:us-west-2:705157108110:key/00000000-0000-4000-8000-000000000000"
      ])
    ])
    error_message = "uid-git uses SSE-KMS with the uid-git key and a bucket key."
  }

  assert {
    condition = alltrue([
      for rule in aws_s3_bucket_server_side_encryption_configuration.this["mirror"].rule :
      rule.bucket_key_enabled == true &&
      alltrue([
        for d in rule.apply_server_side_encryption_by_default :
        d.sse_algorithm == "aws:kms" && d.kms_master_key_id == "arn:aws:kms:us-west-2:705157108110:key/00000000-0000-4000-8000-000000000000"
      ])
    ])
    error_message = "uid-dev-mirror uses SSE-KMS with the uid-git key and a bucket key."
  }

  assert {
    condition = alltrue([
      for rule in aws_s3_bucket_server_side_encryption_configuration.this["logs"].rule :
      alltrue([for d in rule.apply_server_side_encryption_by_default : d.sse_algorithm == "AES256"])
    ])
    error_message = "The access-log bucket uses SSE-S3, the only default encryption server access logging delivers to."
  }

  assert {
    condition = (
      aws_s3_bucket_logging.this["git"].target_bucket == "uid-git-access-logs" &&
      aws_s3_bucket_logging.this["git"].target_prefix == "uid-git/" &&
      aws_s3_bucket_logging.this["mirror"].target_bucket == "uid-git-access-logs" &&
      aws_s3_bucket_logging.this["mirror"].target_prefix == "uid-dev-mirror/"
    )
    error_message = "Access logs land in uid-git-access-logs under the source bucket name."
  }
}

run "noncurrent_versions_are_retained" {
  command = plan

  assert {
    condition = alltrue([
      for k in ["git", "mirror"] : anytrue([
        for rule in aws_s3_bucket_lifecycle_configuration.this[k].rule :
        rule.id == "retain-noncurrent-versions" && rule.status == "Enabled" &&
        rule.noncurrent_version_expiration[0].noncurrent_days == 90 &&
        rule.abort_incomplete_multipart_upload[0].days_after_initiation == 7 &&
        length(rule.expiration) == 0
      ])
    ])
    error_message = "Git and mirror versions stay recoverable for 90 days after replacement; current objects never expire."
  }

  # The rule ids are known at plan; the only other rule removes delete
  # markers whose noncurrent versions already expired, so no rule expires a
  # current git or mirror object.
  assert {
    condition = alltrue([
      for k in ["git", "mirror"] :
      toset([for rule in aws_s3_bucket_lifecycle_configuration.this[k].rule : rule.id]) ==
      toset(["retain-noncurrent-versions", "remove-expired-delete-markers"]) &&
      anytrue([
        for rule in aws_s3_bucket_lifecycle_configuration.this[k].rule :
        rule.id == "remove-expired-delete-markers" && rule.expiration[0].expired_object_delete_marker == true
      ])
    ])
    error_message = "No lifecycle rule expires current git or mirror objects."
  }

  assert {
    condition = anytrue([
      for rule in aws_s3_bucket_lifecycle_configuration.this["logs"].rule :
      rule.id == "expire-access-logs" && rule.expiration[0].days == 365
    ])
    error_message = "Access logs are kept 365 days."
  }
}

run "short_noncurrent_retention_is_refused" {
  command = plan
  variables {
    noncurrent_version_days = 7
  }
  expect_failures = [var.noncurrent_version_days]
}

run "unprotected_at_branches_are_refused" {
  command = plan
  variables {
    protected_ref_patterns = ["refs/tags/*"]
  }
  expect_failures = [var.protected_ref_patterns]
}

run "other_accounts_are_refused" {
  command = plan
  variables {
    aws_account_id = "281669077180"
  }
  expect_failures = [var.aws_account_id]
}

run "git_bucket_policy_admits_only_three_principals" {
  command = plan

  assert {
    condition = length([
      for s in jsondecode(aws_s3_bucket_policy.this["git"].policy).Statement : s if s.Effect != "Deny"
    ]) == 0
    error_message = "The git bucket policy is deny-only."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_s3_bucket_policy.this["git"].policy).Statement :
      s.Sid == "DenyUnadmittedPrincipals" && s.Action == "s3:*" && s.Principal == "*" &&
      toset(s.Resource) == toset(["arn:aws:s3:::uid-git", "arn:aws:s3:::uid-git/*"]) &&
      toset(s.Condition.ArnNotLike["aws:PrincipalArn"]) == toset([
        "arn:aws:iam::705157108110:role/uid-dev-ec2-instance",
        "arn:aws:iam::705157108110:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_UID-Dev-DevOps_*",
        "arn:aws:iam::705157108110:role/uid-git-break-glass",
      ]) && length(keys(s.Condition)) == 1
    ])
    error_message = "Every principal but the instance role, the owner SSO role and the break-glass role is denied all S3 actions, with no service exemption."
  }

  assert {
    condition = alltrue([
      for k in ["git", "mirror", "logs"] : anytrue([
        for s in jsondecode(aws_s3_bucket_policy.this[k].policy).Statement :
        s.Sid == "DenyInsecureTransport" && s.Effect == "Deny" && s.Action == "s3:*" &&
        s.Condition == { Bool = { "aws:SecureTransport" = "false" } }
      ])
    ])
    error_message = "Every bucket denies plaintext requests in a statement of its own."
  }

  assert {
    condition = alltrue([
      for k in ["git", "mirror", "logs"] : anytrue([
        for s in jsondecode(aws_s3_bucket_policy.this[k].policy).Statement :
        s.Sid == "DenyTlsBelow12" && s.Effect == "Deny" && s.Action == "s3:*" &&
        s.Condition.NumericLessThan["s3:TlsVersion"] == "1.2" &&
        s.Condition.Bool["aws:PrincipalIsAWSService"] == "false" &&
        !can(s.Condition.Bool["aws:SecureTransport"])
      ])
    ])
    error_message = "Every bucket denies TLS below 1.2 in a separate statement exempting only AWS service principals."
  }
}

run "protected_refs_are_owner_only" {
  command = plan

  assert {
    condition = anytrue([
      for s in jsondecode(aws_s3_bucket_policy.this["git"].policy).Statement :
      s.Sid == "DenyProtectedRefWritesExceptOwner" && s.Effect == "Deny" &&
      toset(s.Action) == toset(["s3:PutObject", "s3:DeleteObject", "s3:PutObjectTagging", "s3:DeleteObjectTagging"]) &&
      s.Condition == {
        ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::705157108110:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_UID-Dev-DevOps_*" }
      } &&
      alltrue([
        for repository in ["uid-insureu.git", "uid-kiro.git", "uid-wasm.git"] :
        contains(s.Resource, "arn:aws:s3:::uid-git/${repository}/refs/heads/at*") &&
        contains(s.Resource, "arn:aws:s3:::uid-git/${repository}/refs/heads/main*") &&
        contains(s.Resource, "arn:aws:s3:::uid-git/${repository}/refs/tags/*") &&
        contains(s.Resource, "arn:aws:s3:::uid-git/${repository}/packed-refs") &&
        contains(s.Resource, "arn:aws:s3:::uid-git/${repository}/HEAD")
      ]) && length(s.Resource) == 15
    ])
    error_message = "Writes and deletes of the at and main branches, tags, packed-refs and HEAD of every repository are denied to all but the owner SSO role (the break-glass role included)."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_s3_bucket_policy.this["git"].policy).Statement :
      s.Sid == "DenyRepositoryWritesExceptOwner" && s.Effect == "Deny" &&
      toset(s.Action) == toset(["s3:PutObject", "s3:DeleteObject", "s3:PutObjectTagging", "s3:DeleteObjectTagging"]) &&
      s.Resource == "arn:aws:s3:::uid-git/*.git/*" &&
      s.Condition == {
        ArnNotLike = { "aws:PrincipalArn" = "arn:aws:iam::705157108110:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_UID-Dev-DevOps_*" }
      }
    ])
    error_message = "Only the owner SSO role (uid-git-publish) may write or delete objects in a bare repository."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_s3_bucket_policy.this["git"].policy).Statement :
      s.Sid == "DenyWritesOutsideOutputPrefixesExceptAdministrators" && s.Effect == "Deny" &&
      contains(s.Action, "s3:PutObject") && contains(s.Action, "s3:DeleteObject") &&
      toset(s.NotResource) == toset([for p in ["ci", "plans", "releases", "sbom", "egress"] : "arn:aws:s3:::uid-git/${p}/*"]) &&
      !contains(toset(s.Condition.ArnNotLike["aws:PrincipalArn"]), "arn:aws:iam::705157108110:role/uid-dev-ec2-instance")
    ])
    error_message = "The instance role writes only the CI output prefixes."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_s3_bucket_policy.this["git"].policy).Statement :
      s.Sid == "DenyOutputDeletionExceptAdministrators" && s.Effect == "Deny" &&
      contains(s.Action, "s3:DeleteObject") &&
      !contains(toset(s.Condition.ArnNotLike["aws:PrincipalArn"]), "arn:aws:iam::705157108110:role/uid-dev-ec2-instance")
    ])
    error_message = "CI outputs are write-new-only for the instance role."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_s3_bucket_policy.this["git"].policy).Statement :
      s.Sid == "DenyVersionDeletionExceptBreakGlass" &&
      contains(s.Action, "s3:DeleteObjectVersion") &&
      s.Condition.ArnNotEquals["aws:PrincipalArn"] == "arn:aws:iam::705157108110:role/uid-git-break-glass"
    ])
    error_message = "Only the break-glass role may delete object versions."
  }

  assert {
    condition = alltrue([
      for k in ["git", "mirror"] : anytrue([
        for s in jsondecode(aws_s3_bucket_policy.this[k].policy).Statement :
        s.Sid == "DenyBucketConfigurationChangesExceptAdministrators" &&
        contains(s.Action, "s3:PutBucketPolicy") && contains(s.Action, "s3:DeleteBucketPolicy") &&
        contains(s.Action, "s3:PutLifecycleConfiguration") && contains(s.Action, "s3:PutBucketVersioning") &&
        contains(s.Action, "s3:PutEncryptionConfiguration") && contains(s.Action, "s3:DeleteBucket") &&
        toset(s.Condition.ArnNotLike["aws:PrincipalArn"]) == toset([
          "arn:aws:iam::705157108110:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_UID-Dev-DevOps_*",
          "arn:aws:iam::705157108110:role/uid-git-break-glass",
        ])
      ])
    ])
    error_message = "The instance role cannot reconfigure the git or mirror bucket."
  }

  assert {
    condition = alltrue([
      for k in ["git", "mirror"] : length([
        for s in jsondecode(aws_s3_bucket_policy.this[k].policy).Statement : s
        if contains(["DenyCustomerProvidedKeys", "DenyEncryptionOtherThanKms", "DenyOtherKmsKeys"], s.Sid) &&
        s.Action == "s3:PutObject" && s.Effect == "Deny"
      ]) == 3
    ])
    error_message = "Git and mirror objects cannot be written with SSE-C, another algorithm or another key."
  }

  assert {
    condition = alltrue([
      for k in ["git", "mirror"] : length([
        for s in jsondecode(aws_s3_bucket_policy.this[k].policy).Statement : s
        if contains(["DenyEncryptionOtherThanKms", "DenyOtherKmsKeys"], s.Sid) &&
        length(s.Condition.Null) == 1 && values(s.Condition.Null)[0] == "false" &&
        !can(s.Condition.StringNotEqualsIfExists)
      ]) == 2
    ])
    error_message = "The algorithm and key denies apply only when the header is sent; a write without it gets the bucket default key."
  }
}

run "mirror_is_owner_written" {
  command = plan

  assert {
    condition = anytrue([
      for s in jsondecode(aws_s3_bucket_policy.this["mirror"].policy).Statement :
      s.Sid == "DenyMirrorWritesExceptOwner" && s.Resource == "arn:aws:s3:::uid-dev-mirror/*" &&
      contains(s.Action, "s3:PutObject") && contains(s.Action, "s3:DeleteObject") &&
      s.Condition.ArnNotLike["aws:PrincipalArn"] == "arn:aws:iam::705157108110:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_UID-Dev-DevOps_*"
    ])
    error_message = "Only the owner SSO role writes the dependency mirror."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_s3_bucket_policy.this["mirror"].policy).Statement :
      s.Sid == "DenyUnadmittedPrincipals" &&
      toset(s.Resource) == toset(["arn:aws:s3:::uid-dev-mirror", "arn:aws:s3:::uid-dev-mirror/*"]) &&
      length(s.Condition.ArnNotLike["aws:PrincipalArn"]) == 3
    ])
    error_message = "The mirror admits the same three principals."
  }
}

run "access_log_bucket_admits_only_log_delivery_and_administrators" {
  command = plan

  assert {
    condition = anytrue([
      for s in jsondecode(aws_s3_bucket_policy.this["logs"].policy).Statement :
      s.Sid == "S3ServerAccessLogDelivery" && s.Effect == "Allow" &&
      s.Principal == { Service = "logging.s3.amazonaws.com" } && s.Action == "s3:PutObject" &&
      toset(s.Condition.ArnLike["aws:SourceArn"]) == toset(["arn:aws:s3:::uid-git", "arn:aws:s3:::uid-dev-mirror"]) &&
      s.Condition.StringEquals["aws:SourceAccount"] == "705157108110"
    ])
    error_message = "Only S3 log delivery for the two source buckets of this account may write logs."
  }

  assert {
    condition = length([
      for s in jsondecode(aws_s3_bucket_policy.this["logs"].policy).Statement : s if s.Effect == "Allow"
    ]) == 1
    error_message = "Log delivery is the only Allow on the log bucket."
  }

  assert {
    condition = anytrue([
      for s in jsondecode(aws_s3_bucket_policy.this["logs"].policy).Statement :
      s.Sid == "DenyUnadmittedPrincipals" &&
      toset(s.Condition.ArnNotLike["aws:PrincipalArn"]) == toset([
        "arn:aws:iam::705157108110:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_UID-Dev-DevOps_*",
        "arn:aws:iam::705157108110:role/uid-git-break-glass",
      ]) && s.Condition.Bool["aws:PrincipalIsAWSService"] == "false"
      ]) && anytrue([
      for s in jsondecode(aws_s3_bucket_policy.this["logs"].policy).Statement :
      s.Sid == "DenyLogDeletionExceptBreakGlass" && contains(s.Action, "s3:DeleteObject")
    ])
    error_message = "Only administrators read logs and only the break-glass role deletes them."
  }
}

run "break_glass_requires_mfa" {
  command = plan

  assert {
    condition = (
      jsondecode(aws_iam_role.break_glass.assume_role_policy).Statement[0].Principal.AWS == "arn:aws:iam::705157108110:root" &&
      jsondecode(aws_iam_role.break_glass.assume_role_policy).Statement[0].Condition.Bool["aws:MultiFactorAuthPresent"] == "true" &&
      jsondecode(aws_iam_role.break_glass.assume_role_policy).Statement[0].Condition.NumericLessThan["aws:MultiFactorAuthAge"] == "3600" &&
      length(jsondecode(aws_iam_role.break_glass.assume_role_policy).Statement) == 1 &&
      aws_iam_role.break_glass.max_session_duration == 3600
    )
    error_message = "The break-glass role trusts the account root only with recent MFA and one-hour sessions."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.break_glass.policy).Statement :
      s.Resource != "*" && !contains(flatten([s.Resource]), "*")
    ])
    error_message = "The break-glass policy names its buckets and key; it never grants account-wide access."
  }
}
