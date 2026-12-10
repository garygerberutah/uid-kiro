# ---------------------------------------------------------------------------
# Alarm destinations and the shared dead-letter queue.
#
# This is deliberately separate from the observability module. API, Lambda and
# Scheduler alarms all need the topic ARN, while the observability dashboards
# and metric filters need the API and Lambda resources. Keeping the destination
# in a small foundation module makes that dependency one-way instead of forming
# an observability <-> workload cycle.
# ---------------------------------------------------------------------------

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5.40, < 7.0" }
  }
}

locals {
  name_tag_prefix = lookup(var.tags, "Name", "")
}

resource "aws_sns_topic" "alerts" {
  name = "${var.name_prefix}-alerts"
  # CloudWatch alarms are an AWS-service publisher. The AWS-managed SNS key
  # already permits that path; reusing an application CMK would require a key
  # policy this stack does not own and can silently break alarm delivery.
  kms_master_key_id = "alias/aws/sns"
  tags = merge(
    var.tags,
    local.name_tag_prefix == "" ? {} : { Name = "${local.name_tag_prefix}-alerts" },
  )
}

# An alarm without a subscriber still records useful history, so this remains
# a check warning rather than preventing the infrastructure from being built.
# The warning makes the missing last mile explicit at plan time.
check "alerts_reach_somebody" {
  assert {
    condition     = length(var.alert_emails) > 0
    error_message = "${var.name_prefix}: alarms publish to the ${var.name_prefix}-alerts topic and nothing subscribes to it, so no alarm will reach a person. Set alert_emails in this environment's tfvars. Recorded as D-008."
  }
}

resource "aws_sns_topic_subscription" "email" {
  for_each = toset(var.alert_emails)

  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = each.value
}

# Shared by Lambda's asynchronous failure handling and EventBridge Scheduler.
# Writers are granted explicitly in the IAM and scheduling modules; naming a
# queue in dead_letter_config does not grant sqs:SendMessage by itself.
resource "aws_sqs_queue" "dlq" {
  name                      = "${var.name_prefix}-dlq"
  message_retention_seconds = 1209600 # 14 days, the maximum
  sqs_managed_sse_enabled   = true
  tags = merge(
    var.tags,
    local.name_tag_prefix == "" ? {} : { Name = "${local.name_tag_prefix}-dlq" },
  )
}

# --- transport --------------------------------------------------------------
#
# Every request to the topic and the queue must use TLS. Neither SQS nor SNS
# defines a condition key for the TLS version (S3's s3:TlsVersion has no
# counterpart, and IAM has no global one), so the version floor cannot be
# expressed here: AWS has required TLS 1.2 or later on every service API
# endpoint since 2024-02-27, which is the floor for these calls. AWS service
# principals (CloudWatch alarms, Lambda and Scheduler dead-letter delivery)
# already call over TLS and are unaffected.

data "aws_caller_identity" "current" {}
data "aws_region" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
}

# A topic policy replaces the default one, which is what let CloudWatch
# alarms publish. Keep that path explicitly, for this account's alarms only.
resource "aws_sns_topic_policy" "alerts" {
  arn = aws_sns_topic.alerts.arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "CloudWatchAlarmsOfThisAccountPublish"
        Effect    = "Allow"
        Principal = { Service = "cloudwatch.amazonaws.com" }
        Action    = "sns:Publish"
        Resource  = aws_sns_topic.alerts.arn
        Condition = {
          StringEquals = { "aws:SourceAccount" = local.account_id }
          ArnLike      = { "aws:SourceArn" = "arn:aws:cloudwatch:${data.aws_region.current.region}:${local.account_id}:alarm:*" }
        }
      },
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action = [
          "sns:AddPermission",
          "sns:DeleteTopic",
          "sns:GetTopicAttributes",
          "sns:ListSubscriptionsByTopic",
          "sns:Publish",
          "sns:RemovePermission",
          "sns:SetTopicAttributes",
          "sns:Subscribe",
        ]
        Resource  = aws_sns_topic.alerts.arn
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
    ]
  })
}

# Writers are granted by identity policy (IAM and scheduling modules); the
# queue policy only refuses plaintext transport.
resource "aws_sqs_queue_policy" "dlq" {
  queue_url = aws_sqs_queue.dlq.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "sqs:*"
        Resource  = aws_sqs_queue.dlq.arn
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
    ]
  })
}
