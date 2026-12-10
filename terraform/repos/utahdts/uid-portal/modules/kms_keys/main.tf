# ---------------------------------------------------------------------------
# The three repository-owned customer managed keys of the AT account.
#
#   logs             CloudWatch Logs of this stack, Lambda environment
#                    variables, the release Step Functions state and the
#                    alerts SNS topic (CloudWatch alarms publish to it). All
#                    are operational configuration and telemetry; none holds
#                    a secret (secrets live in Secrets Manager or are sealed).
#   storage          SSE-KMS default for the buckets this stack creates
#                    (artifacts and forms), through S3 only.
#   session-secrets  Envelope key for the session secrets the API seals in
#                    PostgreSQL. Only the sealing functions' roles may use it,
#                    and only with an encryption context.
#
# Owner decision (2026-12-10, supersedes D-093 for AT): new repository-owned
# keys in AT with automatic rotation every 90 days. Production never creates
# keys: its root receives State-owned key ARNs as inputs. This module is
# called from the AT root alone; the State-owned boundary checker refuses any
# aws_kms_* resource elsewhere, untagged, or without 90-day rotation.
#
# Every statement names the account root and narrows it with
# aws:PrincipalArn (the AWS default "account root" statement, limited to the
# deploy role for administration). That delegates to IAM, so each principal
# also needs an identity policy; it also means a key policy never fails on a
# role that does not exist yet.
# ---------------------------------------------------------------------------

terraform {
  required_version = ">= 1.10, < 2.0"
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 6.0, < 7.0" }
  }
}

locals {
  name_prefix     = "uid-portal-at"
  name_tag_prefix = lookup(var.tags, "Name", "")
  account_root    = "arn:aws:iam::${var.aws_account_id}:root"

  # Bootstrap deployment roles (uid-insureu-at-deployment-roles stack).
  deploy_role_arn        = "arn:aws:iam::${var.aws_account_id}:role/uid-insureu-at-terraform-deploy"
  plan_role_arn          = "arn:aws:iam::${var.aws_account_id}:role/uid-insureu-at-terraform-plan"
  lambda_deploy_role_arn = "arn:aws:iam::${var.aws_account_id}:role/uid-insureu-at-lambda-deploy"

  rotation_period_in_days = 90

  # The boundary checker matches these exact tags on every planned key.
  repository_tags = {
    Application = "uid-portal-api"
    Environment = "at"
    Source      = "aws/terraform/repos/utahdts/uid-portal/envs/at"
  }

  descriptions = {
    logs            = "uid-portal AT: CloudWatch Logs, Lambda environment variables, release Step Functions state and the alerts topic"
    storage         = "uid-portal AT: SSE-KMS for the artifacts and forms buckets this stack creates"
    session-secrets = "uid-portal AT: envelope key for session secrets sealed in PostgreSQL"
  }

  # --- statements every key carries ----------------------------------------

  administration_statements = [
    {
      Sid       = "KeyAdministrationByTheDeployRole"
      Effect    = "Allow"
      Principal = { AWS = local.account_root }
      # No cryptographic operation and no DisableKeyRotation: rotation can
      # only be enabled, at exactly 90 days (next statement).
      Action = [
        "kms:CancelKeyDeletion",
        "kms:CreateAlias",
        "kms:DeleteAlias",
        "kms:DescribeKey",
        "kms:GetKeyPolicy",
        "kms:GetKeyRotationStatus",
        "kms:ListGrants",
        "kms:ListKeyRotations",
        "kms:ListResourceTags",
        "kms:PutKeyPolicy",
        "kms:RevokeGrant",
        "kms:ScheduleKeyDeletion",
        "kms:TagResource",
        "kms:UntagResource",
        "kms:UpdateAlias",
        "kms:UpdateKeyDescription",
      ]
      Resource  = "*"
      Condition = { ArnEquals = { "aws:PrincipalArn" = local.deploy_role_arn } }
    },
    {
      Sid       = "RotateEveryNinetyDays"
      Effect    = "Allow"
      Principal = { AWS = local.account_root }
      Action    = "kms:EnableKeyRotation"
      Resource  = "*"
      Condition = {
        ArnEquals     = { "aws:PrincipalArn" = local.deploy_role_arn }
        NumericEquals = { "kms:RotationPeriodInDays" = local.rotation_period_in_days }
      }
    },
    {
      Sid       = "ReadKeyConfigurationForPlans"
      Effect    = "Allow"
      Principal = { AWS = local.account_root }
      Action = [
        "kms:DescribeKey",
        "kms:GetKeyPolicy",
        "kms:GetKeyRotationStatus",
        "kms:ListKeyRotations",
        "kms:ListResourceTags",
      ]
      Resource  = "*"
      Condition = { ArnEquals = { "aws:PrincipalArn" = local.plan_role_arn } }
    },
  ]

  # --- logs key --------------------------------------------------------------

  log_group_arn_patterns = [
    "arn:aws:logs:${var.region}:${var.aws_account_id}:log-group:/aws/lambda/${local.name_prefix}-*",
    "arn:aws:logs:${var.region}:${var.aws_account_id}:log-group:/aws/apigateway/${local.name_prefix}-*",
  ]
  state_machine_arn_pattern = "arn:aws:states:${var.region}:${var.aws_account_id}:stateMachine:${local.name_prefix}-release*"
  alarm_arn_pattern         = "arn:aws:cloudwatch:${var.region}:${var.aws_account_id}:alarm:${local.name_prefix}-*"
  sso_operator_role_pattern = "arn:aws:iam::${var.aws_account_id}:role/aws-reserved/sso.amazonaws.com/*"

  logs_statements_all = concat(
    [
      {
        Sid       = "CloudWatchLogsForThisStackOnly"
        Effect    = "Allow"
        Principal = { Service = "logs.${var.region}.amazonaws.com" }
        Action = [
          "kms:Encrypt",
          "kms:Decrypt",
          "kms:ReEncrypt*",
          "kms:GenerateDataKey*",
          "kms:Describe*",
        ]
        Resource = "*"
        Condition = {
          ArnLike = { "kms:EncryptionContext:aws:logs:arn" = local.log_group_arn_patterns }
        }
      },
      {
        # The alerts topic (uid-portal-at-alerts) encrypts with this key.
        # CloudWatch alarms publish to it as an AWS service, which needs a
        # customer managed key that admits cloudwatch.amazonaws.com; limited
        # to this stack's alarms in this account (confused deputy).
        Sid       = "CloudWatchAlarmsPublishToTheAlertsTopic"
        Effect    = "Allow"
        Principal = { Service = "cloudwatch.amazonaws.com" }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey*"]
        Resource  = "*"
        Condition = {
          StringEquals = { "aws:SourceAccount" = var.aws_account_id }
          ArnLike      = { "aws:SourceArn" = local.alarm_arn_pattern }
        }
      },
      {
        # Lambda creates its own grant from the caller's permissions when a
        # function names this key for its environment variables.
        Sid       = "LambdaEnvironmentGrantsForDeployers"
        Effect    = "Allow"
        Principal = { AWS = local.account_root }
        Action    = "kms:CreateGrant"
        Resource  = "*"
        Condition = {
          ArnEquals    = { "aws:PrincipalArn" = [local.deploy_role_arn, local.lambda_deploy_role_arn] }
          StringEquals = { "kms:ViaService" = "lambda.${var.region}.amazonaws.com" }
          Bool         = { "kms:GrantIsForAWSResource" = "true" }
        }
      },
      {
        Sid       = "LambdaEnvironmentForDeployers"
        Effect    = "Allow"
        Principal = { AWS = local.account_root }
        Action    = ["kms:Encrypt", "kms:Decrypt", "kms:DescribeKey"]
        Resource  = "*"
        Condition = {
          ArnEquals    = { "aws:PrincipalArn" = [local.deploy_role_arn, local.lambda_deploy_role_arn] }
          StringEquals = { "kms:ViaService" = "lambda.${var.region}.amazonaws.com" }
        }
      },
      {
        # Without it a plan reads every function with no environment and
        # proposes to rewrite it.
        Sid       = "LambdaEnvironmentReadForPlans"
        Effect    = "Allow"
        Principal = { AWS = local.account_root }
        Action    = "kms:Decrypt"
        Resource  = "*"
        Condition = {
          ArnEquals    = { "aws:PrincipalArn" = local.plan_role_arn }
          StringEquals = { "kms:ViaService" = "lambda.${var.region}.amazonaws.com" }
        }
      },
    ],
    [
      {
        # Create/UpdateStateMachine need DescribeKey and GenerateDataKey;
        # DescribeStateMachine needs Decrypt.
        Sid       = "StepFunctionsManagementForDeployers"
        Effect    = "Allow"
        Principal = { AWS = local.account_root }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource  = "*"
        Condition = {
          ArnEquals    = { "aws:PrincipalArn" = [local.deploy_role_arn, local.plan_role_arn] }
          StringEquals = { "kms:ViaService" = "states.${var.region}.amazonaws.com" }
        }
      },
      {
        # The reviewed execution roles are external; name them directly so
        # their identity policies need no change.
        Sid    = "StepFunctionsExecutionRoles"
        Effect = "Allow"
        Principal = {
          AWS = [
            try(var.release_orchestration.release_role_arn, ""),
            try(var.release_orchestration.health_role_arn, ""),
          ]
        }
        Action   = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource = "*"
        Condition = {
          StringLike = { "kms:EncryptionContext:aws:states:stateMachineArn" = local.state_machine_arn_pattern }
        }
      },
      {
        # scripts/release_operator.py runs as an SSO operator: StartExecution
        # encrypts the input, DescribeExecution and GetExecutionHistory
        # decrypt it. Only through Step Functions, only these state machines.
        Sid       = "StepFunctionsReleaseOperators"
        Effect    = "Allow"
        Principal = { AWS = local.account_root }
        Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource  = "*"
        Condition = {
          ArnLike      = { "aws:PrincipalArn" = local.sso_operator_role_pattern }
          StringEquals = { "kms:ViaService" = "states.${var.region}.amazonaws.com" }
          StringLike   = { "kms:EncryptionContext:aws:states:stateMachineArn" = local.state_machine_arn_pattern }
        }
      },
    ],
  )

  # Step Functions statements exist only with release orchestration.
  logs_statements = [
    for statement in local.logs_statements_all : statement
    if var.release_orchestration != null || !startswith(statement.Sid, "StepFunctions")
  ]

  # --- storage key -----------------------------------------------------------

  storage_principal_patterns = compact([
    # This stack's execution roles; each also needs its identity grant.
    "arn:aws:iam::${var.aws_account_id}:role/${local.name_prefix}-*",
    # Operators upload reviewed CloudFormation templates to the artifacts
    # bucket, and CloudFormation reads them with the operator's credentials.
    local.sso_operator_role_pattern,
    var.forms_malware_scan_role_arn == null ? "" : var.forms_malware_scan_role_arn,
  ])

  storage_statements = [
    {
      Sid       = "S3ObjectEncryptionThroughS3Only"
      Effect    = "Allow"
      Principal = { AWS = local.account_root }
      Action = [
        "kms:Encrypt",
        "kms:Decrypt",
        "kms:ReEncrypt*",
        "kms:GenerateDataKey*",
        "kms:DescribeKey",
      ]
      Resource = "*"
      Condition = {
        StringEquals = {
          "kms:ViaService"    = "s3.${var.region}.amazonaws.com"
          "kms:CallerAccount" = var.aws_account_id
        }
        ArnLike = { "aws:PrincipalArn" = local.storage_principal_patterns }
      }
    },
  ]

  # --- session-secrets key ---------------------------------------------------

  session_statements = [
    for statement in [{
      Sid       = "SealSessionSecretsWithContext"
      Effect    = "Allow"
      Principal = { AWS = local.account_root }
      Action    = ["kms:GenerateDataKey", "kms:Decrypt"]
      Resource  = "*"
      Condition = {
        ArnEquals = { "aws:PrincipalArn" = sort(distinct(var.session_secret_role_arns)) }
        # The envelope's one encryption context (shared/envelope.py
        # KMS_CONTEXT) must be present, alone; the envelope binds each value
        # to its column and row inside the sealed value.
        Null                        = { "kms:EncryptionContextKeys" = "false" }
        "ForAllValues:StringEquals" = { "kms:EncryptionContextKeys" = ["purpose"] }
        StringEquals                = { "kms:EncryptionContext:purpose" = "uid-portal-session-secrets" }
      }
    }] : statement
    if length(var.session_secret_role_arns) > 0
  ]

  key_statements = {
    logs            = local.logs_statements
    storage         = local.storage_statements
    session-secrets = local.session_statements
  }
}

resource "aws_kms_key" "this" {
  for_each = local.descriptions

  description                        = each.value
  key_usage                          = "ENCRYPT_DECRYPT"
  customer_master_key_spec           = "SYMMETRIC_DEFAULT"
  multi_region                       = false
  is_enabled                         = true
  enable_key_rotation                = true
  rotation_period_in_days            = 90
  deletion_window_in_days            = 30
  bypass_policy_lockout_safety_check = false

  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = concat(local.administration_statements, local.key_statements[each.key])
  })

  tags = merge(
    var.tags,
    local.repository_tags,
    { Purpose = each.key },
    local.name_tag_prefix == "" ? {} : { Name = "${local.name_tag_prefix}-${each.key}-key" },
  )

  lifecycle {
    # Destroying a key makes everything it encrypted unreadable once the
    # deletion window passes. Removing one is a reviewed code change.
    prevent_destroy = true
  }
}

resource "aws_kms_alias" "this" {
  for_each = local.descriptions

  name          = "alias/uid-portal-at-${each.key}"
  target_key_id = aws_kms_key.this[each.key].key_id
}
