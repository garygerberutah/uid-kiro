# ---------------------------------------------------------------------------
# alias/uid-dev-ec2: the workstation's own customer managed key. It encrypts
# the root volume (through EC2), the session log group (through CloudWatch
# Logs) and the Session Manager session data stream (kmsKeyId of the custom
# session document). Owner decision 2026-12-10: new repository-owned AT keys
# rotate every 90 days.
# ---------------------------------------------------------------------------

locals {
  ec2_service  = "ec2.${var.region}.amazonaws.com"
  logs_service = "logs.${var.region}.amazonaws.com"

  session_log_group_arn = "arn:aws:logs:${var.region}:${var.aws_account_id}:log-group:${local.session_log_group}"

  workstation_key_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        # The AWS default statement: delegate to IAM. Every principal still
        # needs an identity policy; the denies below bound all of them.
        Sid       = "EnableIamPolicies"
        Effect    = "Allow"
        Principal = { AWS = local.account_root }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "AllowCloudWatchLogsForTheSessionLogGroup"
        Effect    = "Allow"
        Principal = { Service = local.logs_service }
        Action = [
          "kms:Decrypt",
          "kms:DescribeKey",
          "kms:Encrypt",
          "kms:GenerateDataKey*",
          "kms:ReEncrypt*",
        ]
        Resource = "*"
        Condition = {
          ArnEquals = { "kms:EncryptionContext:aws:logs:arn" = local.session_log_group_arn }
        }
      },
      {
        Sid       = "DenyGrantsNotForAwsResources"
        Effect    = "Deny"
        Principal = { AWS = "*" }
        Action    = "kms:CreateGrant"
        Resource  = "*"
        Condition = { Bool = { "kms:GrantIsForAWSResource" = "false" } }
      },
      {
        Sid       = "DenyKeyAdministrationExceptAdministrators"
        Effect    = "Deny"
        Principal = { AWS = "*" }
        Action = [
          "kms:CancelKeyDeletion",
          "kms:CreateAlias",
          "kms:DeleteAlias",
          "kms:DisableKey",
          "kms:DisableKeyRotation",
          "kms:EnableKey",
          "kms:EnableKeyRotation",
          "kms:PutKeyPolicy",
          "kms:ScheduleKeyDeletion",
          "kms:TagResource",
          "kms:UntagResource",
          "kms:UpdateAlias",
          "kms:UpdateKeyDescription",
        ]
        Resource  = "*"
        Condition = { ArnNotLike = { "aws:PrincipalArn" = local.key_administrators } }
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

resource "aws_kms_key" "workstation" {
  description                        = "uid-dev-ec2: root volume, session logs and session data"
  key_usage                          = "ENCRYPT_DECRYPT"
  customer_master_key_spec           = "SYMMETRIC_DEFAULT"
  multi_region                       = false
  enable_key_rotation                = true
  rotation_period_in_days            = local.rotation_period_in_days
  deletion_window_in_days            = 30
  bypass_policy_lockout_safety_check = false
  policy                             = jsonencode(local.workstation_key_policy)
  tags                               = merge(local.tags, { Purpose = "workstation-key" })

  lifecycle {
    prevent_destroy = true
  }
}

resource "aws_kms_alias" "workstation" {
  name          = "alias/${var.name}"
  target_key_id = aws_kms_key.workstation.key_id
}
