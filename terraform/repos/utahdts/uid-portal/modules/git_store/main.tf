# ---------------------------------------------------------------------------
# uid-git: the AWS-only git store (docs/spec/uid-no-github.md, NG-1.1).
#
#   git     s3://uid-git/<name>.git/, plain bare repositories (LFS objects in
#           <name>.git/lfs/objects/), read through the read-only Mountpoint
#           mount on uid-dev-ec2 and written only by uid-git-publish under
#           the owner SSO role (uid-insureu spec/uid-git-filesystem.md).
#           CI outputs go to ci/, plans/, releases/, sbom/ and egress/.
#           SSE-KMS with the uid-git key and a bucket key.
#   mirror  s3://uid-dev-mirror, the reviewed dependency mirror of P3
#           (NG-3.1). Same key, read by the workstation, written only by the
#           owner's intake.
#   logs    S3 server access logs of both. Server access logging delivers
#           only to a target bucket with SSE-S3 default encryption (SSE-KMS
#           and DSSE-KMS targets are not supported), so this one bucket uses
#           AES256. It holds request metadata, never repository content.
#
# Every bucket: versioning, BucketOwnerEnforced, all four public access
# blocks, a plaintext deny and a separate TLS-below-1.2 deny, noncurrent
# version retention and prevent_destroy.
#
# The bucket policies are deny-only. A Deny on aws:PrincipalArn admits only
# the uid-dev-ec2 instance role, the owner's UID-Dev-DevOps SSO role and the
# uid-git-break-glass role; permissions come from their identity policies.
# A deny-only policy never names a principal ARN directly, so it applies
# before the instance role exists (P2). The account root user can always
# delete a bucket policy: that is the documented lockout recovery.
#
# Every write or delete under a *.git/ prefix is denied to everyone but the
# owner SSO role (uid-git-publish), and the protected refs
# (var.protected_ref_patterns) are denied separately, the break-glass role
# included. Outside the repositories, the instance role may write only the
# CI output prefixes and may never delete there (write-new-only).
#
# Owner decision (2026-12-10): new repository-owned AT keys rotate every 90
# days. The uid-git key is its own key (one key for both content buckets).
# ---------------------------------------------------------------------------

terraform {
  required_version = ">= 1.10, < 2.0"
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 6.0, < 7.0" }
  }
}

locals {
  account_root = "arn:aws:iam::${var.aws_account_id}:root"

  break_glass_role_arn = "arn:aws:iam::${var.aws_account_id}:role/${var.break_glass_role_name}"

  admitted_principal_arns = [
    var.instance_role_arn,
    var.owner_sso_role_arn_pattern,
    local.break_glass_role_arn,
  ]
  administrator_arns = [
    var.owner_sso_role_arn_pattern,
    local.break_glass_role_arn,
  ]

  rotation_period_in_days = 90
  s3_service              = "s3.${var.region}.amazonaws.com"

  base_tags = {
    Application = "uid-git"
    Environment = "at"
    Source      = "aws/terraform/repos/utahdts/uid-portal/stacks/uid-git/at"
  }
  tags = merge(var.tags, local.base_tags)

  buckets = {
    git    = var.git_bucket_name
    mirror = var.mirror_bucket_name
    logs   = var.access_log_bucket_name
  }
  purposes = {
    git    = "git-store"
    mirror = "dependency-mirror"
    logs   = "access-logs"
  }
  content_buckets = toset(["git", "mirror"])

  bucket_arn = { for k, name in local.buckets : k => "arn:aws:s3:::${name}" }

  protected_object_arns = sort(flatten([
    for repository in var.repositories : [
      for pattern in var.protected_ref_patterns :
      "${local.bucket_arn.git}/${repository}/${pattern}"
    ]
  ]))

  # Bucket and object configuration that only the owner or break-glass may
  # change. The instance role can push and fetch, never reconfigure.
  output_prefixes = ["ci", "plans", "releases", "sbom", "egress"]

  object_write_actions = [
    "s3:DeleteObject",
    "s3:DeleteObjectTagging",
    "s3:PutObject",
    "s3:PutObjectTagging",
  ]

  bucket_configuration_actions = [
    "s3:DeleteBucket",
    "s3:DeleteBucketPolicy",
    "s3:PutBucketAcl",
    "s3:PutBucketLogging",
    "s3:PutBucketNotification",
    "s3:PutBucketObjectLockConfiguration",
    "s3:PutBucketOwnershipControls",
    "s3:PutBucketPolicy",
    "s3:PutBucketPublicAccessBlock",
    "s3:PutBucketVersioning",
    "s3:PutEncryptionConfiguration",
    "s3:PutInventoryConfiguration",
    "s3:PutLifecycleConfiguration",
    "s3:PutReplicationConfiguration",
    "s3:PutBucketWebsite",
    "s3:PutBucketCORS",
  ]

  # --- statements shared by every bucket -----------------------------------

  # Two statements, never one: conditions inside a statement are ANDed, and
  # s3:TlsVersion is absent on plaintext requests.
  transport_statements = {
    for k, arn in local.bucket_arn : k => [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [arn, "${arn}/*"]
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
      {
        Sid       = "DenyTlsBelow12"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [arn, "${arn}/*"]
        Condition = {
          NumericLessThan = { "s3:TlsVersion" = "1.2" }
          Bool            = { "aws:PrincipalIsAWSService" = "false" }
        }
      },
    ]
  }

  content_statements = {
    for k in local.content_buckets : k => [
      {
        Sid       = "DenyUnadmittedPrincipals"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:*"
        Resource  = [local.bucket_arn[k], "${local.bucket_arn[k]}/*"]
        Condition = { ArnNotLike = { "aws:PrincipalArn" = local.admitted_principal_arns } }
      },
      {
        # Old versions are the recovery history. Only lifecycle expiry (not
        # subject to bucket policy) and the break-glass role remove them.
        Sid       = "DenyVersionDeletionExceptBreakGlass"
        Effect    = "Deny"
        Principal = "*"
        Action    = ["s3:DeleteObjectVersion", "s3:DeleteObjectVersionTagging"]
        Resource  = "${local.bucket_arn[k]}/*"
        Condition = { ArnNotEquals = { "aws:PrincipalArn" = local.break_glass_role_arn } }
      },
      {
        Sid       = "DenyBucketConfigurationChangesExceptAdministrators"
        Effect    = "Deny"
        Principal = "*"
        Action    = local.bucket_configuration_actions
        Resource  = local.bucket_arn[k]
        Condition = { ArnNotLike = { "aws:PrincipalArn" = local.administrator_arns } }
      },
      {
        Sid       = "DenyCustomerProvidedKeys"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${local.bucket_arn[k]}/*"
        Condition = { Null = { "s3:x-amz-server-side-encryption-customer-algorithm" = "false" } }
      },
      {
        Sid       = "DenyEncryptionOtherThanKms"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${local.bucket_arn[k]}/*"
        # Applies only when the header is present (Null false): a write
        # without it gets the bucket's default SSE-KMS key. IfExists would
        # also match the absent header and refuse the console and Mountpoint.
        Condition = {
          StringNotEquals = { "s3:x-amz-server-side-encryption" = "aws:kms" }
          Null            = { "s3:x-amz-server-side-encryption" = "false" }
        }
      },
      {
        Sid       = "DenyOtherKmsKeys"
        Effect    = "Deny"
        Principal = "*"
        Action    = "s3:PutObject"
        Resource  = "${local.bucket_arn[k]}/*"
        Condition = {
          StringNotEquals = {
            "s3:x-amz-server-side-encryption-aws-kms-key-id" = [aws_kms_key.git.arn, aws_kms_key.git.key_id, "alias/uid-git", "arn:aws:kms:${var.region}:${var.aws_account_id}:alias/uid-git"]
          }
          Null = { "s3:x-amz-server-side-encryption-aws-kms-key-id" = "false" }
        }
      },
    ]
  }

  git_only_statements = [
    {
      Sid       = "DenyProtectedRefWritesExceptOwner"
      Effect    = "Deny"
      Principal = "*"
      Action = [
        "s3:DeleteObject",
        "s3:DeleteObjectTagging",
        "s3:PutObject",
        "s3:PutObjectTagging",
      ]
      Resource  = local.protected_object_arns
      Condition = { ArnNotLike = { "aws:PrincipalArn" = var.owner_sso_role_arn_pattern } }
    },
    {
      # Repositories are published only by uid-git-publish under the owner
      # role, so no other principal can add objects or rewrite history.
      Sid       = "DenyRepositoryWritesExceptOwner"
      Effect    = "Deny"
      Principal = "*"
      Action    = local.object_write_actions
      Resource  = "${local.bucket_arn.git}/*.git/*"
      Condition = { ArnNotLike = { "aws:PrincipalArn" = var.owner_sso_role_arn_pattern } }
    },
    {
      Sid         = "DenyWritesOutsideOutputPrefixesExceptAdministrators"
      Effect      = "Deny"
      Principal   = "*"
      Action      = local.object_write_actions
      NotResource = [for prefix in local.output_prefixes : "${local.bucket_arn.git}/${prefix}/*"]
      Condition   = { ArnNotLike = { "aws:PrincipalArn" = local.administrator_arns } }
    },
    {
      Sid       = "DenyOutputDeletionExceptAdministrators"
      Effect    = "Deny"
      Principal = "*"
      Action    = ["s3:DeleteObject", "s3:DeleteObjectTagging"]
      Resource  = [for prefix in local.output_prefixes : "${local.bucket_arn.git}/${prefix}/*"]
      Condition = { ArnNotLike = { "aws:PrincipalArn" = local.administrator_arns } }
    },
  ]

  mirror_only_statements = [
    {
      # The mirror holds only reviewed versions, filled by the owner's intake
      # during authorized windows (NG-3.1). The workstation only reads.
      Sid       = "DenyMirrorWritesExceptOwner"
      Effect    = "Deny"
      Principal = "*"
      Action = [
        "s3:DeleteObject",
        "s3:DeleteObjectTagging",
        "s3:PutObject",
        "s3:PutObjectTagging",
      ]
      Resource  = "${local.bucket_arn.mirror}/*"
      Condition = { ArnNotLike = { "aws:PrincipalArn" = var.owner_sso_role_arn_pattern } }
    },
  ]

  logs_statements = [
    {
      Sid       = "S3ServerAccessLogDelivery"
      Effect    = "Allow"
      Principal = { Service = "logging.s3.amazonaws.com" }
      Action    = "s3:PutObject"
      Resource = [
        "${local.bucket_arn.logs}/${var.git_bucket_name}/*",
        "${local.bucket_arn.logs}/${var.mirror_bucket_name}/*",
      ]
      Condition = {
        ArnLike      = { "aws:SourceArn" = [local.bucket_arn.git, local.bucket_arn.mirror] }
        StringEquals = { "aws:SourceAccount" = var.aws_account_id }
      }
    },
    {
      # The logging service is exempt (aws:PrincipalArn is absent for a
      # service principal); every other principal must be an administrator.
      Sid       = "DenyUnadmittedPrincipals"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [local.bucket_arn.logs, "${local.bucket_arn.logs}/*"]
      Condition = {
        ArnNotLike = { "aws:PrincipalArn" = local.administrator_arns }
        Bool       = { "aws:PrincipalIsAWSService" = "false" }
      }
    },
    {
      Sid       = "DenyLogDeletionExceptBreakGlass"
      Effect    = "Deny"
      Principal = "*"
      Action    = ["s3:DeleteObject", "s3:DeleteObjectVersion"]
      Resource  = "${local.bucket_arn.logs}/*"
      Condition = { ArnNotEquals = { "aws:PrincipalArn" = local.break_glass_role_arn } }
    },
  ]

  bucket_policies = {
    git    = concat(local.transport_statements.git, local.content_statements.git, local.git_only_statements)
    mirror = concat(local.transport_statements.mirror, local.content_statements.mirror, local.mirror_only_statements)
    logs   = concat(local.transport_statements.logs, local.logs_statements)
  }

  # --- KMS key policy ---------------------------------------------------------

  kms_crypto_actions = [
    "kms:Decrypt",
    "kms:Encrypt",
    "kms:GenerateDataKey",
    "kms:GenerateDataKeyWithoutPlaintext",
    "kms:ReEncryptFrom",
    "kms:ReEncryptTo",
  ]

  key_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        # The AWS default statement: delegate to IAM. Every principal still
        # needs an identity policy, and the denies below bound all of them.
        Sid       = "EnableIamPolicies"
        Effect    = "Allow"
        Principal = { AWS = local.account_root }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "DenyCryptographyOutsideS3"
        Effect    = "Deny"
        Principal = { AWS = "*" }
        Action    = local.kms_crypto_actions
        Resource  = "*"
        Condition = { StringNotEquals = { "kms:ViaService" = local.s3_service } }
      },
      {
        Sid       = "DenyCryptographyForUnadmittedPrincipals"
        Effect    = "Deny"
        Principal = { AWS = "*" }
        Action    = local.kms_crypto_actions
        Resource  = "*"
        Condition = { ArnNotLike = { "aws:PrincipalArn" = local.admitted_principal_arns } }
      },
      {
        Sid       = "DenyCryptographyForOtherBuckets"
        Effect    = "Deny"
        Principal = { AWS = "*" }
        Action    = local.kms_crypto_actions
        Resource  = "*"
        Condition = {
          ArnNotLike = {
            "kms:EncryptionContext:aws:s3:arn" = [
              local.bucket_arn.git,
              "${local.bucket_arn.git}/*",
              local.bucket_arn.mirror,
              "${local.bucket_arn.mirror}/*",
            ]
          }
        }
      },
      {
        Sid       = "DenyKeyAdministrationExceptAdministrators"
        Effect    = "Deny"
        Principal = { AWS = "*" }
        Action = [
          "kms:CancelKeyDeletion",
          "kms:CreateAlias",
          "kms:CreateGrant",
          "kms:DeleteAlias",
          "kms:DisableKey",
          "kms:DisableKeyRotation",
          "kms:EnableKey",
          "kms:EnableKeyRotation",
          "kms:PutKeyPolicy",
          "kms:RevokeGrant",
          "kms:ScheduleKeyDeletion",
          "kms:TagResource",
          "kms:UntagResource",
          "kms:UpdateAlias",
          "kms:UpdateKeyDescription",
        ]
        Resource  = "*"
        Condition = { ArnNotLike = { "aws:PrincipalArn" = local.administrator_arns } }
      },
      {
        Sid       = "DenyRotationOtherThanNinetyDays"
        Effect    = "Deny"
        Principal = { AWS = "*" }
        Action    = "kms:EnableKeyRotation"
        Resource  = "*"
        Condition = {
          NumericNotEquals = { "kms:RotationPeriodInDays" = tostring(local.rotation_period_in_days) }
        }
      },
      {
        Sid       = "DenyKeyMaterialChanges"
        Effect    = "Deny"
        Principal = { AWS = "*" }
        Action    = ["kms:DisableKeyRotation", "kms:ImportKeyMaterial", "kms:DeleteImportedKeyMaterial"]
        Resource  = "*"
      },
    ]
  }
}

# --- key ----------------------------------------------------------------------

resource "aws_kms_key" "git" {
  description                        = "uid-git: SSE-KMS for the uid-git and uid-dev-mirror buckets"
  key_usage                          = "ENCRYPT_DECRYPT"
  customer_master_key_spec           = "SYMMETRIC_DEFAULT"
  multi_region                       = false
  enable_key_rotation                = true
  rotation_period_in_days            = local.rotation_period_in_days
  deletion_window_in_days            = 30
  bypass_policy_lockout_safety_check = false
  policy                             = jsonencode(local.key_policy)
  tags                               = merge(local.tags, { Purpose = "git-store-key" })

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_kms_alias" "git" {
  name          = "alias/uid-git"
  target_key_id = aws_kms_key.git.key_id
}

# --- buckets ------------------------------------------------------------------

resource "aws_s3_bucket" "this" {
  for_each = local.buckets

  bucket        = each.value
  force_destroy = false
  tags          = merge(local.tags, { Purpose = local.purposes[each.key] })

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_s3_bucket_public_access_block" "this" {
  for_each = aws_s3_bucket.this

  bucket                  = each.value.bucket
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_ownership_controls" "this" {
  for_each = aws_s3_bucket.this

  bucket = each.value.bucket
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

resource "aws_s3_bucket_versioning" "this" {
  for_each = aws_s3_bucket.this

  bucket = each.value.bucket
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "this" {
  for_each = aws_s3_bucket.this

  bucket = each.value.bucket
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm     = each.key == "logs" ? "AES256" : "aws:kms"
      kms_master_key_id = each.key == "logs" ? null : aws_kms_key.git.arn
    }
    # One KMS data key per bucket rather than per object: clones through the
    # mount read many objects per command.
    bucket_key_enabled = each.key != "logs"
  }
}

resource "aws_s3_bucket_logging" "this" {
  for_each = local.content_buckets

  bucket        = aws_s3_bucket.this[each.key].bucket
  target_bucket = aws_s3_bucket.this["logs"].bucket
  target_prefix = "${local.buckets[each.key]}/"
}

resource "aws_s3_bucket_lifecycle_configuration" "this" {
  for_each   = aws_s3_bucket.this
  bucket     = each.value.bucket
  depends_on = [aws_s3_bucket_versioning.this]

  rule {
    id     = "retain-noncurrent-versions"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration {
      noncurrent_days = each.key == "logs" ? 30 : var.noncurrent_version_days
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }

  rule {
    id     = "remove-expired-delete-markers"
    status = "Enabled"
    filter {}
    expiration {
      expired_object_delete_marker = true
    }
  }

  dynamic "rule" {
    for_each = each.key == "logs" ? [1] : []
    content {
      id     = "expire-access-logs"
      status = "Enabled"
      filter {}
      expiration {
        days = var.access_log_days
      }
    }
  }
}

resource "aws_s3_bucket_policy" "this" {
  for_each = aws_s3_bucket.this

  bucket = each.value.bucket
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.bucket_policies[each.key]
  })

  depends_on = [aws_s3_bucket_public_access_block.this]
}

# --- break-glass role ---------------------------------------------------------

resource "aws_iam_role" "break_glass" {
  name                 = var.break_glass_role_name
  description          = "uid-git break-glass: recover the git store, its mirror and its key. Assumed only with MFA."
  max_session_duration = 3600
  tags                 = merge(local.tags, { Purpose = "break-glass" })

  # Role sessions (including IAM Identity Center sessions) carry no MFA
  # context, so only an MFA-authenticated IAM user or the root user can
  # assume this role.
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AccountPrincipalsWithRecentMfa"
      Effect    = "Allow"
      Principal = { AWS = local.account_root }
      Action    = "sts:AssumeRole"
      Condition = {
        Bool            = { "aws:MultiFactorAuthPresent" = "true" }
        NumericLessThan = { "aws:MultiFactorAuthAge" = "3600" }
      }
    }]
  })
}

resource "aws_iam_role_policy" "break_glass" {
  name = "uid-git-recovery"
  role = aws_iam_role.break_glass.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "RecoverTheGitStoreBuckets"
        Effect = "Allow"
        Action = "s3:*"
        Resource = flatten([
          for arn in values(local.bucket_arn) : [arn, "${arn}/*"]
        ])
      },
      {
        Sid      = "RecoverTheGitStoreKey"
        Effect   = "Allow"
        Action   = "kms:*"
        Resource = aws_kms_key.git.arn
      },
    ]
  })
}
