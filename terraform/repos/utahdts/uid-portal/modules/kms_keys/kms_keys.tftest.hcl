# Plans the three AT keys offline. The policies are built with jsonencode, so
# the mock provider leaves them intact and every assertion reads the real
# document Terraform would send.
mock_provider "aws" {
  override_during = plan
  mock_resource "aws_kms_key" {
    defaults = {
      arn    = "arn:aws:kms:us-west-2:705157108110:key/00000000-0000-4000-8000-000000000000"
      key_id = "00000000-0000-4000-8000-000000000000"
    }
  }
}

variables {
  region         = "us-west-2"
  aws_account_id = "705157108110"
  session_secret_role_arns = [
    "arn:aws:iam::705157108110:role/uid-portal-at-portal_session_secrets",
  ]
  release_orchestration = {
    validator_role_arn = "arn:aws:iam::705157108110:role/uid-portal-at-release-validator"
    release_role_arn   = "arn:aws:iam::705157108110:role/uid-portal-at-release-execution"
    health_role_arn    = "arn:aws:iam::705157108110:role/uid-portal-at-release-health-execution"
    probe_version_arn  = "arn:aws:lambda:us-west-2:705157108110:function:uid-portal-at-infrastructure_probe:10"
  }
  forms_malware_scan_role_arn = "arn:aws:iam::705157108110:role/uid-insureu-at-forms-malware-scan"
  tags = {
    Name = "uid-dev"
    env  = "dev"
  }
}

run "three_keys_rotate_every_ninety_days" {
  command = plan

  assert {
    condition     = toset(keys(aws_kms_key.this)) == toset(["logs", "storage", "session-secrets"])
    error_message = "Exactly the logs, storage and session-secrets keys exist; minimize key count."
  }

  assert {
    condition = alltrue([
      for key in aws_kms_key.this :
      key.enable_key_rotation == true && key.rotation_period_in_days == 90
    ])
    error_message = "Every key must rotate automatically every 90 days."
  }

  assert {
    condition = alltrue([
      for key in aws_kms_key.this :
      key.key_usage == "ENCRYPT_DECRYPT" && key.customer_master_key_spec == "SYMMETRIC_DEFAULT" &&
      key.multi_region == false && key.deletion_window_in_days == 30 &&
      key.bypass_policy_lockout_safety_check == false
    ])
    error_message = "Keys are single-Region symmetric keys with the longest deletion window and the lockout check on."
  }

  assert {
    condition = alltrue([
      for purpose, key in aws_kms_key.this :
      key.tags["Application"] == "uid-portal-api" && key.tags["Environment"] == "at" &&
      key.tags["Source"] == "aws/terraform/repos/utahdts/uid-portal/envs/at" &&
      key.tags["Purpose"] == purpose && key.tags["Name"] == "uid-dev-${purpose}-key" &&
      key.tags["env"] == "dev"
    ])
    error_message = "Every key carries the repository tags the boundary checker requires and the AT organizational tags."
  }

  assert {
    condition = {
      for purpose, alias in aws_kms_alias.this : purpose => alias.name
      } == {
      logs              = "alias/uid-portal-at-logs"
      storage           = "alias/uid-portal-at-storage"
      "session-secrets" = "alias/uid-portal-at-session-secrets"
    }
    error_message = "Aliases are alias/uid-portal-at-<purpose>."
  }
}

run "administration_is_limited_to_the_deploy_role" {
  command = plan

  assert {
    condition = alltrue([
      for key in aws_kms_key.this :
      [for s in jsondecode(key.policy).Statement : s.Sid if s.Sid == "KeyAdministrationByTheDeployRole" &&
        s.Principal.AWS == "arn:aws:iam::705157108110:root" &&
      s.Condition.ArnEquals["aws:PrincipalArn"] == "arn:aws:iam::705157108110:role/uid-insureu-at-terraform-deploy"] == ["KeyAdministrationByTheDeployRole"]
    ])
    error_message = "Administration names the account root limited to the deploy role."
  }

  assert {
    condition = alltrue(flatten([
      for key in aws_kms_key.this : [
        for s in jsondecode(key.policy).Statement :
        !contains(flatten([s.Action]), "kms:DisableKeyRotation") && !contains(flatten([s.Action]), "kms:*")
      ]
    ]))
    error_message = "No statement may disable rotation or grant every KMS action."
  }

  assert {
    condition = alltrue([
      for key in aws_kms_key.this :
      [for s in jsondecode(key.policy).Statement : s.Condition.NumericEquals["kms:RotationPeriodInDays"] if s.Sid == "RotateEveryNinetyDays"] == [90]
    ])
    error_message = "EnableKeyRotation is allowed only with RotationPeriodInDays = 90."
  }

  assert {
    condition = alltrue([
      for key in aws_kms_key.this :
      [for s in jsondecode(key.policy).Statement : s.Condition.ArnEquals["aws:PrincipalArn"] if s.Sid == "ReadKeyConfigurationForPlans"] == ["arn:aws:iam::705157108110:role/uid-insureu-at-terraform-plan"]
    ])
    error_message = "The plan role may read every key's configuration and nothing else from that statement."
  }

  assert {
    condition = alltrue(flatten([
      for key in aws_kms_key.this : [
        for s in jsondecode(key.policy).Statement : s.Effect == "Allow" && s.Resource == "*"
      ]
    ]))
    error_message = "Key policies only allow, and only on the key itself."
  }
}

run "logs_key_serves_only_this_stack" {
  command = plan

  assert {
    condition = [for s in jsondecode(aws_kms_key.this["logs"].policy).Statement : s.Sid] == [
      "KeyAdministrationByTheDeployRole",
      "RotateEveryNinetyDays",
      "ReadKeyConfigurationForPlans",
      "CloudWatchLogsForThisStackOnly",
      "CloudWatchAlarmsPublishToTheAlertsTopic",
      "LambdaEnvironmentGrantsForDeployers",
      "LambdaEnvironmentForDeployers",
      "LambdaEnvironmentReadForPlans",
      "StepFunctionsManagementForDeployers",
      "StepFunctionsExecutionRoles",
      "StepFunctionsReleaseOperators",
    ]
    error_message = "The logs key carries exactly the logs, Lambda environment and Step Functions statements."
  }

  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.this["logs"].policy).Statement :
      s.Condition.ArnLike["kms:EncryptionContext:aws:logs:arn"] if s.Sid == "CloudWatchLogsForThisStackOnly"
      ]) == [
      "arn:aws:logs:us-west-2:705157108110:log-group:/aws/lambda/uid-portal-at-*",
      "arn:aws:logs:us-west-2:705157108110:log-group:/aws/apigateway/uid-portal-at-*",
    ]
    error_message = "CloudWatch Logs may use the key only for this stack's Lambda and API Gateway log groups."
  }

  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.this["logs"].policy).Statement :
      s.Principal.Service if s.Sid == "CloudWatchLogsForThisStackOnly"
    ]) == "logs.us-west-2.amazonaws.com"
    error_message = "Only the Regional CloudWatch Logs service principal is named."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_kms_key.this["logs"].policy).Statement :
      s.Condition.StringEquals["kms:ViaService"] == "lambda.us-west-2.amazonaws.com"
      if startswith(s.Sid, "LambdaEnvironment")
    ])
    error_message = "Lambda environment statements work only through Lambda."
  }

  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.this["logs"].policy).Statement :
      s.Condition.Bool["kms:GrantIsForAWSResource"] if s.Sid == "LambdaEnvironmentGrantsForDeployers"
    ]) == "true"
    error_message = "Grants are created only for an AWS resource (the function)."
  }

  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.this["logs"].policy).Statement :
      s.Action if s.Sid == "LambdaEnvironmentReadForPlans"
    ]) == "kms:Decrypt"
    error_message = "The plan role may only decrypt environment variables through Lambda."
  }

  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.this["logs"].policy).Statement :
      s.Condition.StringLike["kms:EncryptionContext:aws:states:stateMachineArn"] if s.Sid == "StepFunctionsExecutionRoles"
    ]) == "arn:aws:states:us-west-2:705157108110:stateMachine:uid-portal-at-release*"
    error_message = "Execution roles may use the key only for the release state machines."
  }
}

run "release_operators_use_the_logs_key_only_through_step_functions" {
  command = plan

  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.this["logs"].policy).Statement : s
      if s.Sid == "StepFunctionsReleaseOperators"
      ]) == {
      Sid       = "StepFunctionsReleaseOperators"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::705157108110:root" }
      Action    = ["kms:Decrypt", "kms:GenerateDataKey"]
      Resource  = "*"
      Condition = {
        ArnLike      = { "aws:PrincipalArn" = "arn:aws:iam::705157108110:role/aws-reserved/sso.amazonaws.com/*" }
        StringEquals = { "kms:ViaService" = "states.us-west-2.amazonaws.com" }
        StringLike   = { "kms:EncryptionContext:aws:states:stateMachineArn" = "arn:aws:states:us-west-2:705157108110:stateMachine:uid-portal-at-release*" }
      }
    }
    error_message = "SSO operators may use the logs key only through Step Functions, only for the release state machines."
  }
}

run "cloudwatch_alarms_may_publish_to_the_encrypted_alerts_topic" {
  command = plan

  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.this["logs"].policy).Statement : s
      if s.Sid == "CloudWatchAlarmsPublishToTheAlertsTopic"
      ]) == {
      Sid       = "CloudWatchAlarmsPublishToTheAlertsTopic"
      Effect    = "Allow"
      Principal = { Service = "cloudwatch.amazonaws.com" }
      Action    = ["kms:Decrypt", "kms:GenerateDataKey*"]
      Resource  = "*"
      Condition = {
        StringEquals = { "aws:SourceAccount" = "705157108110" }
        ArnLike      = { "aws:SourceArn" = "arn:aws:cloudwatch:us-west-2:705157108110:alarm:uid-portal-at-*" }
      }
    }
    error_message = "Only this account's uid-portal-at alarms may use the logs key, and only to publish to the encrypted topic."
  }

  assert {
    condition = alltrue([
      for purpose in ["storage", "session-secrets"] :
      length([for s in jsondecode(aws_kms_key.this[purpose].policy).Statement : s if try(s.Principal.Service, "") == "cloudwatch.amazonaws.com"]) == 0
    ])
    error_message = "CloudWatch is admitted to the logs key alone."
  }
}

run "session_key_refuses_the_shared_fleet_role" {
  command = plan

  variables {
    session_secret_role_arns = [
      "arn:aws:iam::705157108110:role/uid-portal-at-portal_database",
    ]
  }

  expect_failures = [var.session_secret_role_arns]
}

run "storage_key_works_only_through_s3" {
  command = plan

  assert {
    condition = [for s in jsondecode(aws_kms_key.this["storage"].policy).Statement : s.Sid] == [
      "KeyAdministrationByTheDeployRole",
      "RotateEveryNinetyDays",
      "ReadKeyConfigurationForPlans",
      "S3ObjectEncryptionThroughS3Only",
    ]
    error_message = "The storage key carries only the S3 statement beyond administration."
  }

  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.this["storage"].policy).Statement :
      s.Condition.StringEquals if s.Sid == "S3ObjectEncryptionThroughS3Only"
      ]) == {
      "kms:ViaService"    = "s3.us-west-2.amazonaws.com"
      "kms:CallerAccount" = "705157108110"
    }
    error_message = "Storage key use is through S3 in this account only."
  }

  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.this["storage"].policy).Statement :
      s.Condition.ArnLike["aws:PrincipalArn"] if s.Sid == "S3ObjectEncryptionThroughS3Only"
      ]) == [
      "arn:aws:iam::705157108110:role/uid-portal-at-*",
      "arn:aws:iam::705157108110:role/aws-reserved/sso.amazonaws.com/*",
      "arn:aws:iam::705157108110:role/uid-insureu-at-forms-malware-scan",
    ]
    error_message = "Only this stack's roles, SSO operators and the malware scanner may use the storage key."
  }
}

run "session_key_is_only_for_the_sealing_roles_with_context" {
  command = plan

  assert {
    condition = [for s in jsondecode(aws_kms_key.this["session-secrets"].policy).Statement : s.Sid] == [
      "KeyAdministrationByTheDeployRole",
      "RotateEveryNinetyDays",
      "ReadKeyConfigurationForPlans",
      "SealSessionSecretsWithContext",
    ]
    error_message = "The session key carries only the sealing statement beyond administration."
  }

  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.this["session-secrets"].policy).Statement : s
      if s.Sid == "SealSessionSecretsWithContext"
      ]) == {
      Sid       = "SealSessionSecretsWithContext"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::705157108110:root" }
      Action    = ["kms:GenerateDataKey", "kms:Decrypt"]
      Resource  = "*"
      Condition = {
        ArnEquals                   = { "aws:PrincipalArn" = ["arn:aws:iam::705157108110:role/uid-portal-at-portal_session_secrets"] }
        Null                        = { "kms:EncryptionContextKeys" = "false" }
        "ForAllValues:StringEquals" = { "kms:EncryptionContextKeys" = ["purpose"] }
        StringEquals                = { "kms:EncryptionContext:purpose" = "uid-portal-session-secrets" }
      }
    }
    error_message = "Only the sealing roles may generate and decrypt data keys, and only with an encryption context."
  }

  assert {
    condition = alltrue([
      for s in jsondecode(aws_kms_key.this["session-secrets"].policy).Statement :
      !contains(flatten([s.Action]), "kms:Encrypt") && !contains(flatten([s.Action]), "kms:CreateGrant")
    ])
    error_message = "The session key is never a Lambda environment or grant key."
  }
}

run "no_sealing_roles_means_no_session_use" {
  command = plan

  variables {
    session_secret_role_arns    = []
    release_orchestration       = null
    forms_malware_scan_role_arn = null
  }

  assert {
    condition = [for s in jsondecode(aws_kms_key.this["session-secrets"].policy).Statement : s.Sid] == [
      "KeyAdministrationByTheDeployRole",
      "RotateEveryNinetyDays",
      "ReadKeyConfigurationForPlans",
    ]
    error_message = "Without sealing roles nobody may use the session key."
  }

  assert {
    condition     = length([for s in jsondecode(aws_kms_key.this["logs"].policy).Statement : s if startswith(s.Sid, "StepFunctions")]) == 0
    error_message = "Without release orchestration the logs key names no Step Functions principal."
  }

  assert {
    condition = one([
      for s in jsondecode(aws_kms_key.this["storage"].policy).Statement :
      s.Condition.ArnLike["aws:PrincipalArn"] if s.Sid == "S3ObjectEncryptionThroughS3Only"
      ]) == [
      "arn:aws:iam::705157108110:role/uid-portal-at-*",
      "arn:aws:iam::705157108110:role/aws-reserved/sso.amazonaws.com/*",
    ]
    error_message = "Without a malware scan role the storage key names only stack roles and operators."
  }
}

run "production_or_another_account_is_refused" {
  command = plan

  variables {
    aws_account_id = "281669077180"
  }

  expect_failures = [var.aws_account_id]
}

run "another_region_is_refused" {
  command = plan

  variables {
    region = "us-east-1"
  }

  expect_failures = [var.region]
}
