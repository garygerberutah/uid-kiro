# The session-secrets key grant (owner decision 2026-12-10): only the
# dedicated routes.yaml profile portal_session_secrets of the sealing
# functions receives it, with the envelope's encryption context, and its
# boundary review admits exactly that grant.
mock_provider "aws" {
  override_during = plan
  mock_data "aws_iam_policy_document" {
    defaults = { json = "{\"Version\":\"2012-10-17\",\"Statement\":[]}" }
  }
}

variables {
  name_prefix           = "uid-portal-at"
  account_id            = "705157108110"
  region                = "us-west-2"
  dead_letter_queue_arn = "arn:aws:sqs:us-west-2:705157108110:test-dlq"
  role_profiles = {
    public = {
      secret_arns       = [], secret_kms_key_arns = [], data_kms_actions = [],
      data_kms_key_arns = [], s3_statements = [], invokable_function_arns = [],
      write_dead_letter = false, vpc_access = false
    }
    portal_database = {
      secret_arns         = ["arn:aws:secretsmanager:us-west-2:705157108110:secret:test-db-abcdef"],
      secret_kms_key_arns = [], data_kms_actions = [], data_kms_key_arns = [],
      s3_statements       = [], invokable_function_arns = [],
      write_dead_letter   = false, vpc_access = true
    }
    status_diagnostics = {
      secret_arns       = [], secret_kms_key_arns = [], data_kms_actions = [],
      data_kms_key_arns = [], s3_statements = [], invokable_function_arns = [],
      write_dead_letter = false, vpc_access = true, read_application_logs = true
    }
    usage_monitor = {
      secret_arns       = [], secret_kms_key_arns = [], data_kms_actions = [],
      data_kms_key_arns = [], s3_statements = [], invokable_function_arns = [],
      write_dead_letter = false, vpc_access = true, read_usage_metrics = true
    }
    infrastructure_monitor = {
      secret_arns       = [], secret_kms_key_arns = [], data_kms_actions = [],
      data_kms_key_arns = [], s3_statements = [], invokable_function_arns = [],
      write_dead_letter = false, vpc_access = true, read_infrastructure = true
    }
  }
  permissions_boundary_arns = {
    public                 = "arn:aws:iam::705157108110:policy/uid-insureu-at-runtime-public"
    portal_database        = "arn:aws:iam::705157108110:policy/uid-insureu-at-runtime-portal_database"
    status_diagnostics     = "arn:aws:iam::705157108110:policy/uid-insureu-at-runtime-status_diagnostics"
    infrastructure_monitor = "arn:aws:iam::705157108110:policy/uid-insureu-at-runtime-infrastructure_monitor"
    usage_monitor          = "arn:aws:iam::705157108110:policy/uid-insureu-at-runtime-usage_monitor"
  }
}

override_data {
  target = data.aws_iam_policy_document.secrets["portal_database"]
  values = {
    json = "{\"Statement\":[{\"Effect\":\"Allow\",\"Action\":[\"secretsmanager:GetSecretValue\"],\"Resource\":[\"arn:aws:secretsmanager:us-west-2:705157108110:secret:test-db-abcdef\"]}]}"
  }
}


run "session_secrets_key_is_granted_and_capped_for_the_sealing_profile_only" {
  command = plan
  variables {
    role_profiles = {
      public = {
        secret_arns       = [], secret_kms_key_arns = [], data_kms_actions = [],
        data_kms_key_arns = [], s3_statements = [], invokable_function_arns = [],
        write_dead_letter = false, vpc_access = false
      }
      portal_database = {
        secret_arns         = ["arn:aws:secretsmanager:us-west-2:705157108110:secret:test-db-abcdef"],
        secret_kms_key_arns = [], data_kms_actions = [], data_kms_key_arns = [],
        s3_statements       = [], invokable_function_arns = [],
        write_dead_letter   = false, vpc_access = true
      }
      portal_session_secrets = {
        secret_arns          = ["arn:aws:secretsmanager:us-west-2:705157108110:secret:test-db-abcdef"],
        secret_kms_key_arns  = [], data_kms_actions = [], data_kms_key_arns = [],
        session_kms_key_arns = ["arn:aws:kms:us-west-2:705157108110:key/11111111-1111-4111-8111-111111111111"],
        s3_statements        = [], invokable_function_arns = [],
        write_dead_letter    = false, vpc_access = true
      }
      status_diagnostics = {
        secret_arns       = [], secret_kms_key_arns = [], data_kms_actions = [],
        data_kms_key_arns = [], s3_statements = [], invokable_function_arns = [],
        write_dead_letter = false, vpc_access = true, read_application_logs = true
      }
      usage_monitor = {
        secret_arns       = [], secret_kms_key_arns = [], data_kms_actions = [],
        data_kms_key_arns = [], s3_statements = [], invokable_function_arns = [],
        write_dead_letter = false, vpc_access = true, read_usage_metrics = true
      }
      infrastructure_monitor = {
        secret_arns       = [], secret_kms_key_arns = [], data_kms_actions = [],
        data_kms_key_arns = [], s3_statements = [], invokable_function_arns = [],
        write_dead_letter = false, vpc_access = true, read_infrastructure = true
      }
    }
    permissions_boundary_arns = {
      public                 = "arn:aws:iam::705157108110:policy/uid-insureu-at-runtime-public"
      portal_database        = "arn:aws:iam::705157108110:policy/uid-insureu-at-runtime-portal_database"
      portal_session_secrets = "arn:aws:iam::705157108110:policy/uid-insureu-at-runtime-portal_session_secrets"
      status_diagnostics     = "arn:aws:iam::705157108110:policy/uid-insureu-at-runtime-status_diagnostics"
      infrastructure_monitor = "arn:aws:iam::705157108110:policy/uid-insureu-at-runtime-infrastructure_monitor"
      usage_monitor          = "arn:aws:iam::705157108110:policy/uid-insureu-at-runtime-usage_monitor"
    }
  }

  assert {
    condition     = keys(aws_iam_role_policy.seal_session_secrets) == ["portal_session_secrets"]
    error_message = "Only the sealing profile receives the session-secrets key grant."
  }

  assert {
    condition = jsondecode(aws_iam_role_policy.seal_session_secrets["portal_session_secrets"].policy).Statement == [{
      Sid      = "SealSessionSecrets"
      Effect   = "Allow"
      Action   = ["kms:GenerateDataKey", "kms:Decrypt"]
      Resource = ["arn:aws:kms:us-west-2:705157108110:key/11111111-1111-4111-8111-111111111111"]
      Condition = {
        Null                        = { "kms:EncryptionContextKeys" = "false" }
        "ForAllValues:StringEquals" = { "kms:EncryptionContextKeys" = ["purpose"] }
        StringEquals                = { "kms:EncryptionContext:purpose" = "uid-portal-session-secrets" }
      }
    }]
    error_message = "The grant is GenerateDataKey and Decrypt on the one key, only with the envelope's encryption context."
  }

  assert {
    condition = (
      contains(jsondecode(output.permissions_boundary_review["portal_session_secrets"].document).Statement, {
        Sid      = "SealSessionSecrets"
        Effect   = "Allow"
        Action   = ["kms:GenerateDataKey", "kms:Decrypt"]
        Resource = ["arn:aws:kms:us-west-2:705157108110:key/11111111-1111-4111-8111-111111111111"]
        Condition = {
          Null                        = { "kms:EncryptionContextKeys" = "false" }
          "ForAllValues:StringEquals" = { "kms:EncryptionContextKeys" = ["purpose"] }
          StringEquals                = { "kms:EncryptionContext:purpose" = "uid-portal-session-secrets" }
        }
      }) &&
      alltrue([
        for profile in ["public", "portal_database", "status_diagnostics", "usage_monitor", "infrastructure_monitor"] :
        !strcontains(output.permissions_boundary_review[profile].document, "kms:")
      ])
    )
    error_message = "The sealing profile's cap admits exactly its grant, and no other cap admits the key."
  }
}

run "reject_session_key_alias_or_wildcard" {
  command = plan
  variables {
    role_profiles = {
      portal_session_secrets = {
        secret_arns          = [], secret_kms_key_arns = [], data_kms_actions = [], data_kms_key_arns = [],
        session_kms_key_arns = ["arn:aws:kms:us-west-2:705157108110:alias/uid-portal-at-session-secrets"],
        s3_statements        = [], invokable_function_arns = [],
        write_dead_letter    = false, vpc_access = true
      }
    }
    permissions_boundary_arns = {
      portal_session_secrets = "arn:aws:iam::705157108110:policy/uid-insureu-at-runtime-portal_session_secrets"
    }
  }
  expect_failures = [var.role_profiles]
}
