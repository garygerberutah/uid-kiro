# ---------------------------------------------------------------------------
# Execution roles for the Lambda functions.
#
# Roles are generated from explicit capability profiles supplied by the stack.
# A route that only queries PostgreSQL must not inherit S3 delete or Lambda
# invoke permissions, and a public health function must not read any secret.
# Keeping the profile on the manifest entry makes that boundary reviewable next
# to the handler and prevents a new public route silently inheriting a broad
# shared "api" role.
# ---------------------------------------------------------------------------

terraform {
  required_version = ">= 1.9"
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5.40, < 7.0" }
  }
}

data "aws_iam_policy_document" "assume" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

locals {
  roles           = toset(keys(var.role_profiles))
  name_tag_prefix = lookup(var.tags, "Name", "")

  # Resource instance keys come only from the manifest-derived capability map.
  # Policy documents can contain bucket, key, function, or queue ARNs that are
  # unknown during a first plan, so their result maps must never determine the
  # for_each shape of the corresponding IAM policy resources.
  secret_profiles = {
    for profile, capabilities in var.role_profiles : profile => capabilities
    if length(capabilities.secret_arns) > 0
  }
  secret_kms_profiles = {
    for profile, capabilities in var.role_profiles : profile => capabilities
    if length(capabilities.secret_kms_key_arns) > 0
  }
  encrypted_data_profiles = {
    for profile, capabilities in var.role_profiles : profile => capabilities
    if length(capabilities.data_kms_actions) > 0 && length(capabilities.data_kms_key_arns) > 0
  }
  session_secret_profiles = {
    for profile, capabilities in var.role_profiles : profile => capabilities
    if length(capabilities.session_kms_key_arns) > 0
  }
  bucket_profiles = {
    for profile, capabilities in var.role_profiles : profile => capabilities
    if length(capabilities.s3_statements) > 0
  }
  invoke_profiles = {
    for profile, capabilities in var.role_profiles : profile => capabilities
    if length(capabilities.invokable_function_arns) > 0
  }
  dead_letter_profiles = {
    for profile, capabilities in var.role_profiles : profile => capabilities
    if capabilities.write_dead_letter
  }
}

resource "aws_iam_role" "this" {
  for_each = local.roles

  name                 = "${var.name_prefix}-${each.value}"
  assume_role_policy   = data.aws_iam_policy_document.assume.json
  permissions_boundary = lookup(var.permissions_boundary_arns, each.value, null)
  tags = merge(
    var.tags,
    { Profile = each.value },
    local.name_tag_prefix == "" ? {} : { Name = "${local.name_tag_prefix}-${each.value}" },
  )

  lifecycle {
    precondition {
      condition     = var.name_prefix != "uid-portal-at" || contains(keys(var.permissions_boundary_arns), each.value)
      error_message = "Every AT execution role requires its independently provisioned permissions boundary."
    }
    precondition {
      condition     = var.name_prefix != "uid-portal-prod" || contains(keys(var.permissions_boundary_arns), each.value)
      error_message = "Every production execution role requires the State-reviewed permissions boundary."
    }
  }
}

# The AWS-managed basic policy grants writes to every Lambda log group in the
# account. All groups in this stack are created explicitly, so the execution
# roles need only streams and events under this application's prefix.
data "aws_iam_policy_document" "logs" {
  statement {
    sid     = "WriteApplicationLogs"
    effect  = "Allow"
    actions = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = [
      "arn:aws:logs:${var.region}:${var.account_id}:log-group:/aws/lambda/${var.name_prefix}-*:log-stream:*",
    ]
  }
}

resource "aws_iam_role_policy" "logs" {
  for_each = aws_iam_role.this

  name   = "write-application-logs"
  role   = each.value.id
  policy = data.aws_iam_policy_document.logs.json
}

# Required for any function with a vpc_config: Lambda manages elastic network
# interfaces in the selected subnets. The AWS-managed VPC policy also grants
# account-wide CloudWatch Logs writes; a custom policy keeps the scoped log
# policy above meaningful. Only profiles explicitly marked for VPC access get
# these EC2 actions; the shared stack marks every profile used by its 49
# VPC-attached functions, including the otherwise resource-empty public role.
data "aws_iam_policy_document" "vpc" {
  statement {
    sid    = "ManageLambdaNetworkInterfaces"
    effect = "Allow"
    actions = [
      "ec2:AssignPrivateIpAddresses",
      "ec2:CreateNetworkInterface",
      "ec2:DeleteNetworkInterface",
      "ec2:DescribeNetworkInterfaces",
      "ec2:UnassignPrivateIpAddresses",
    ]
    # EC2 does not support resource-level constraints for all of these Lambda
    # ENI operations. Restricting which roles get this policy is the boundary.
    resources = ["*"]
  }
}

resource "aws_iam_role_policy" "vpc" {
  for_each = {
    for profile, role in aws_iam_role.this : profile => role
    if var.role_profiles[profile].vpc_access
  }

  name   = "manage-lambda-network-interfaces"
  role   = each.value.id
  policy = data.aws_iam_policy_document.vpc.json
}

resource "aws_iam_role_policy_attachment" "xray" {
  for_each   = aws_iam_role.this
  role       = each.value.name
  policy_arn = "arn:aws:iam::aws:policy/AWSXRayDaemonWriteAccess"
}

# --- secrets ---------------------------------------------------------------

data "aws_iam_policy_document" "secrets" {
  for_each = local.secret_profiles

  statement {
    sid     = "ReadNamedSecrets"
    effect  = "Allow"
    actions = ["secretsmanager:GetSecretValue", "secretsmanager:DescribeSecret"]
    # Enumerated, not "secretsmanager:*" on "*". These functions read a known,
    # short list of secrets; anything else is a bug or a compromise.
    resources = each.value.secret_arns
  }
}

resource "aws_iam_role_policy" "secrets" {
  for_each = local.secret_profiles

  name   = "read-secrets"
  role   = aws_iam_role.this[each.key].id
  policy = data.aws_iam_policy_document.secrets[each.key].json
}

# Secrets may use keys unrelated to the application data/environment key.
# Model them separately so reading one credential does not imply permission to
# encrypt S3 data, and so each profile receives only the key for its secrets.
data "aws_iam_policy_document" "secret_kms" {
  for_each = local.secret_kms_profiles

  statement {
    sid       = "DecryptNamedSecrets"
    effect    = "Allow"
    actions   = ["kms:Decrypt", "kms:DescribeKey"]
    resources = each.value.secret_kms_key_arns
  }
}

resource "aws_iam_role_policy" "secret_kms" {
  for_each = local.secret_kms_profiles

  name   = "decrypt-secret-values"
  role   = aws_iam_role.this[each.key].id
  policy = data.aws_iam_policy_document.secret_kms[each.key].json
}

# S3 KMS actions follow the operation profile too: a poll endpoint needs
# Decrypt, a report writer needs GenerateDataKey, and a retention worker
# deleting object keys needs no KMS permission at all. Lambda's execution role
# does not need this key merely because Lambda encrypts its environment/code at
# rest; the Lambda service grant handles that separately.
data "aws_iam_policy_document" "encrypted_data" {
  for_each = local.encrypted_data_profiles

  statement {
    sid       = "UseEncryptedApplicationData"
    effect    = "Allow"
    actions   = each.value.data_kms_actions
    resources = each.value.data_kms_key_arns
  }
}

resource "aws_iam_role_policy" "encrypted_data" {
  for_each = local.encrypted_data_profiles

  name   = "use-encrypted-application-data"
  role   = aws_iam_role.this[each.key].id
  policy = data.aws_iam_policy_document.encrypted_data[each.key].json
}

# Session secrets (V070) are sealed with an envelope: one data key per value,
# wrapped by the session-secrets key and bound to an encryption context. The
# sealing functions need exactly GenerateDataKey and Decrypt, and never
# without a context. Built with jsonencode so the boundary review repeats the
# same statement and a mock provider plans it intact.
locals {
  session_secret_statements = {
    for profile, capabilities in local.session_secret_profiles : profile => [{
      Sid      = "SealSessionSecrets"
      Effect   = "Allow"
      Action   = ["kms:GenerateDataKey", "kms:Decrypt"]
      Resource = capabilities.session_kms_key_arns
      # Only the envelope's one context (shared/envelope.py KMS_CONTEXT):
      # present, no other key, and the session-secrets purpose.
      Condition = {
        Null                        = { "kms:EncryptionContextKeys" = "false" }
        "ForAllValues:StringEquals" = { "kms:EncryptionContextKeys" = ["purpose"] }
        StringEquals                = { "kms:EncryptionContext:purpose" = "uid-portal-session-secrets" }
      }
    }]
  }
}

resource "aws_iam_role_policy" "seal_session_secrets" {
  for_each = local.session_secret_profiles

  name = "seal-session-secrets"
  role = aws_iam_role.this[each.key].id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.session_secret_statements[each.key]
  })
}

# --- S3 --------------------------------------------------------------------

data "aws_iam_policy_document" "buckets" {
  for_each = local.bucket_profiles

  dynamic "statement" {
    for_each = {
      for index, permission in each.value.s3_statements : tostring(index) => permission
    }
    content {
      sid       = "S3Access${statement.key}"
      effect    = "Allow"
      actions   = statement.value.actions
      resources = statement.value.resources
      dynamic "condition" {
        for_each = statement.value.conditions
        content {
          test     = condition.value.test
          variable = condition.value.variable
          values   = condition.value.values
        }
      }
    }
  }
}

resource "aws_iam_role_policy" "buckets" {
  for_each = local.bucket_profiles

  name   = "sife-buckets"
  role   = aws_iam_role.this[each.key].id
  policy = data.aws_iam_policy_document.buckets[each.key].json
}

# --- downstream invocation -------------------------------------------------

data "aws_iam_policy_document" "invoke" {
  for_each = local.invoke_profiles

  statement {
    sid       = "InvokeWorkers"
    effect    = "Allow"
    actions   = ["lambda:InvokeFunction"]
    resources = each.value.invokable_function_arns
  }
}

resource "aws_iam_role_policy" "invoke" {
  for_each = local.invoke_profiles

  name   = "invoke-workers"
  role   = aws_iam_role.this[each.key].id
  policy = data.aws_iam_policy_document.invoke[each.key].json
}

# Lambda's dead_letter_config names a queue but does not grant permission to
# write it. Only worker-profile functions are invoked asynchronously; sync API
# functions intentionally receive no DLQ config and need no queue permission.
data "aws_iam_policy_document" "dead_letter" {
  for_each = local.dead_letter_profiles

  statement {
    sid       = "WriteDeadLetterQueue"
    effect    = "Allow"
    actions   = ["sqs:SendMessage"]
    resources = [var.dead_letter_queue_arn]
  }
}

resource "aws_iam_role_policy" "dead_letter" {
  for_each = local.dead_letter_profiles

  name   = "write-dead-letter-queue"
  role   = aws_iam_role.this[each.key].id
  policy = data.aws_iam_policy_document.dead_letter[each.key].json
}

# Only the manifest's diagnostics profile may read application error logs.
# The statement lives in a local so the boundary review output caps exactly
# what the role is granted.
locals {
  read_application_logs_statements = [{
    Sid      = "ReadApplicationErrors"
    Effect   = "Allow"
    Action   = ["logs:FilterLogEvents"]
    Resource = ["arn:aws:logs:${var.region}:${var.account_id}:log-group:/aws/lambda/${var.name_prefix}-*:*"]
  }]

  # Discovery APIs do not support resource-level restrictions for every action.
  # The observer validates explicit scope and filters opaque records before use.
  read_infrastructure_statements = [{
    Sid    = "ReadInfrastructureHealth"
    Effect = "Allow"
    Action = [
      "cloudwatch:GetMetricData", "cloudwatch:DescribeAlarms",
      "logs:DescribeLogGroups", "logs:DescribeMetricFilters",
      "ec2:DescribeVpnConnections", "rds:DescribeDBProxies", "rds:DescribeDBProxyTargets",
      "cloudfront:GetDistribution", "cloudfront:ListDistributionTenants"
    ]
    Resource = "*"
  }]
}

resource "aws_iam_role_policy" "read_application_logs" {
  for_each = { for profile, capabilities in var.role_profiles : profile => capabilities if capabilities.read_application_logs }
  name     = "read-application-errors"
  role     = aws_iam_role.this[each.key].id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.read_application_logs_statements
  })
}

resource "aws_iam_role_policy" "read_infrastructure" {
  for_each = { for profile, capabilities in var.role_profiles : profile => capabilities if capabilities.read_infrastructure }
  name     = "read-infrastructure-health"
  role     = aws_iam_role.this[each.key].id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.read_infrastructure_statements
  })
}

# CloudWatch metric reads only; no inventory discovery or log access.
locals {
  read_usage_metrics_statements = [{
    Sid      = "ReadUsageMetrics"
    Effect   = "Allow"
    Action   = ["cloudwatch:GetMetricData"]
    Resource = "*"
    Condition = {
      StringEquals = { "aws:RequestedRegion" = [var.region, "us-east-1"] }
    }
  }]
}
resource "aws_iam_role_policy" "read_usage_metrics" {
  for_each = { for profile, capabilities in var.role_profiles : profile => capabilities if capabilities.read_usage_metrics }
  name     = "read-usage-metrics"
  role     = aws_iam_role.this[each.key].id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.read_usage_metrics_statements
  })
}

# DevOps development cost (AT only, docs/spec/navigation-and-feature-requests.md
# section 4). Cost Explorer has no resource-level permissions and answers only
# from us-east-1; the action list is read-only.
#
# The permissions boundary review output repeats these statements, so each
# role's boundary admits exactly what its own policy grants.
locals {
  read_cost_explorer_statements = [{
    Sid       = "ReadCostAndUsage"
    Effect    = "Allow"
    Action    = ["ce:GetCostAndUsage"]
    Resource  = "*"
    Condition = { StringEquals = { "aws:RequestedRegion" = ["us-east-1"] } }
  }]
  invoke_bedrock_statements = {
    for profile, capabilities in var.role_profiles : profile => [{
      Sid      = "InvokeNamedModels"
      Effect   = "Allow"
      Action   = ["bedrock:InvokeModel"]
      Resource = capabilities.bedrock_model_arns
    }]
    if length(capabilities.bedrock_model_arns) > 0
  }
}

resource "aws_iam_role_policy" "read_cost_explorer" {
  for_each = { for profile, capabilities in var.role_profiles : profile => capabilities if capabilities.read_cost_explorer }
  name     = "read-cost-explorer"
  role     = aws_iam_role.this[each.key].id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = local.read_cost_explorer_statements
  })
}

# Page edit request interpretation: only the named inference profiles and the
# foundation models they route to, never a wildcard model.
resource "aws_iam_role_policy" "invoke_bedrock_models" {
  for_each = local.invoke_bedrock_statements
  name     = "invoke-bedrock-models"
  role     = aws_iam_role.this[each.key].id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = each.value
  })
}
