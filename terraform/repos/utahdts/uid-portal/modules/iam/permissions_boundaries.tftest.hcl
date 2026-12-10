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

run "attach_each_profile_boundary" {
  command = plan
  assert {
    condition = (
      strcontains(output.permissions_boundary_review["usage_monitor"].document, "cloudwatch:GetMetricData") &&
      !strcontains(output.permissions_boundary_review["usage_monitor"].document, "logs:FilterLogEvents") &&
      !strcontains(output.permissions_boundary_review["usage_monitor"].document, "cloudwatch:PutMetricData") &&
      !strcontains(output.permissions_boundary_review["public"].document, "cloudwatch:GetMetricData") &&
      jsondecode(aws_iam_role_policy.read_usage_metrics["usage_monitor"].policy).Statement[0].Action == ["cloudwatch:GetMetricData"]
    )
    error_message = "Usage monitoring may read metrics only and must preserve profile boundaries."
  }

  assert {
    condition = alltrue([
      for profile, role in aws_iam_role.this :
      role.permissions_boundary == var.permissions_boundary_arns[profile]
    ])
    error_message = "Each execution role must use its own independently owned cap."
  }
  assert {
    condition = (
      !strcontains(output.permissions_boundary_review["public"].document, "secretsmanager:") &&
      strcontains(output.permissions_boundary_review["portal_database"].document, "secretsmanager:GetSecretValue")
    )
    error_message = "The public cap must not inherit another profile's secret access."
  }
  assert {
    condition = (
      strcontains(output.permissions_boundary_review["status_diagnostics"].document, "logs:FilterLogEvents") &&
      !strcontains(output.permissions_boundary_review["status_diagnostics"].document, "cloudwatch:GetMetricData") &&
      strcontains(output.permissions_boundary_review["infrastructure_monitor"].document, "cloudwatch:GetMetricData") &&
      !strcontains(output.permissions_boundary_review["infrastructure_monitor"].document, "logs:FilterLogEvents") &&
      !strcontains(output.permissions_boundary_review["public"].document, "logs:FilterLogEvents") &&
      !strcontains(output.permissions_boundary_review["portal_database"].document, "cloudwatch:")
    )
    error_message = "Each cap must cover its own log and infrastructure reads and no other profile's."
  }
}

run "reject_missing_boundary" {
  command = plan
  variables { permissions_boundary_arns = {} }
  expect_failures = [aws_iam_role.this]
}

run "reject_cross_profile_boundary" {
  command = plan
  variables {
    permissions_boundary_arns = {
      public                 = "arn:aws:iam::705157108110:policy/uid-insureu-at-runtime-portal_database"
      portal_database        = "arn:aws:iam::705157108110:policy/uid-insureu-at-runtime-portal_database"
      status_diagnostics     = "arn:aws:iam::705157108110:policy/uid-insureu-at-runtime-status_diagnostics"
      infrastructure_monitor = "arn:aws:iam::705157108110:policy/uid-insureu-at-runtime-infrastructure_monitor"
      usage_monitor          = "arn:aws:iam::705157108110:policy/uid-insureu-at-runtime-usage_monitor"
    }
  }
  expect_failures = [var.permissions_boundary_arns]
}

run "reject_cross_account_boundary" {
  command = plan
  variables {
    permissions_boundary_arns = {
      public                 = "arn:aws:iam::000000000000:policy/uid-insureu-at-runtime-public"
      portal_database        = "arn:aws:iam::705157108110:policy/uid-insureu-at-runtime-portal_database"
      status_diagnostics     = "arn:aws:iam::705157108110:policy/uid-insureu-at-runtime-status_diagnostics"
      infrastructure_monitor = "arn:aws:iam::705157108110:policy/uid-insureu-at-runtime-infrastructure_monitor"
      usage_monitor          = "arn:aws:iam::705157108110:policy/uid-insureu-at-runtime-usage_monitor"
    }
  }
  expect_failures = [var.permissions_boundary_arns]
}

run "preserve_dev_environment" {
  command = plan
  variables {
    name_prefix               = "uid-portal-dev"
    permissions_boundary_arns = {}
  }
  assert {
    condition     = alltrue([for role in aws_iam_role.this : role.permissions_boundary == null])
    error_message = "Boundaries are required only in AT and production."
  }
}

run "reject_production_without_boundary" {
  command = plan
  variables {
    name_prefix               = "uid-portal-prod"
    account_id                = "281669077180"
    permissions_boundary_arns = {}
  }
  expect_failures = [aws_iam_role.this]
}

run "attach_production_boundary_to_every_role" {
  command = plan
  variables {
    name_prefix = "uid-portal-prod"
    account_id  = "281669077180"
    permissions_boundary_arns = {
      for profile in keys(var.role_profiles) : profile => "arn:aws:iam::281669077180:policy/synthetic-reviewed-boundary"
    }
  }
  assert {
    condition     = alltrue([for role in aws_iam_role.this : role.permissions_boundary == "arn:aws:iam::281669077180:policy/synthetic-reviewed-boundary"])
    error_message = "Every production execution role must carry the reviewed boundary."
  }
}

run "reject_production_boundary_from_another_account" {
  command = plan
  variables {
    name_prefix = "uid-portal-prod"
    account_id  = "281669077180"
    permissions_boundary_arns = {
      for profile in keys(var.role_profiles) : profile => "arn:aws:iam::705157108110:policy/synthetic-reviewed-boundary"
    }
  }
  expect_failures = [var.permissions_boundary_arns]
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
  }

  assert {
    condition     = keys(aws_iam_role_policy.seal_session_secrets) == ["portal_database"]
    error_message = "Only the sealing profile receives the session-secrets key grant."
  }

  assert {
    condition = jsondecode(aws_iam_role_policy.seal_session_secrets["portal_database"].policy).Statement == [{
      Sid       = "SealSessionSecrets"
      Effect    = "Allow"
      Action    = ["kms:GenerateDataKey", "kms:Decrypt"]
      Resource  = ["arn:aws:kms:us-west-2:705157108110:key/11111111-1111-4111-8111-111111111111"]
      Condition = { Null = { "kms:EncryptionContextKeys" = "false" } }
    }]
    error_message = "The grant is GenerateDataKey and Decrypt on the one key, only with an encryption context."
  }

  assert {
    condition = (
      contains(jsondecode(output.permissions_boundary_review["portal_database"].document).Statement, {
        Sid       = "SealSessionSecrets"
        Effect    = "Allow"
        Action    = ["kms:GenerateDataKey", "kms:Decrypt"]
        Resource  = ["arn:aws:kms:us-west-2:705157108110:key/11111111-1111-4111-8111-111111111111"]
        Condition = { Null = { "kms:EncryptionContextKeys" = "false" } }
      }) &&
      alltrue([
        for profile in ["public", "status_diagnostics", "usage_monitor", "infrastructure_monitor"] :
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
      portal_database = {
        secret_arns          = [], secret_kms_key_arns = [], data_kms_actions = [], data_kms_key_arns = [],
        session_kms_key_arns = ["arn:aws:kms:us-west-2:705157108110:alias/uid-portal-at-session-secrets"],
        s3_statements        = [], invokable_function_arns = [],
        write_dead_letter    = false, vpc_access = true
      }
    }
    permissions_boundary_arns = {
      portal_database = "arn:aws:iam::705157108110:policy/uid-insureu-at-runtime-portal_database"
    }
  }
  expect_failures = [var.role_profiles]
}
