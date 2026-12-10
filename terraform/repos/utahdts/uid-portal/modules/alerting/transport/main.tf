# ---------------------------------------------------------------------------
# TLS-only resource policies of the alerts topic and the dead-letter queue.
#
# AT only (owner decision 2026-12-10): envs/at calls this module with the
# stack's own topic and queue. Production does not declare these policies;
# they reach production through the State handoff.
#
# Every request to the topic and the queue must use TLS. Neither SQS nor SNS
# defines a condition key for the TLS version (S3's s3:TlsVersion has no
# counterpart, and IAM has no global one), so the version floor cannot be
# expressed here: AWS has required TLS 1.2 or later on every service API
# endpoint since 2024-02-27, which is the floor for these calls. AWS service
# principals (CloudWatch alarms, Lambda and Scheduler dead-letter delivery)
# already call over TLS and are unaffected.
# ---------------------------------------------------------------------------

terraform {
  required_version = ">= 1.6"
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5.40, < 7.0" }
  }
}

locals {
  alarm_arn_pattern = "arn:aws:cloudwatch:${var.region}:${var.aws_account_id}:alarm:${var.name_prefix}-*"
}

# A topic policy replaces the default one, which is what let CloudWatch
# alarms publish. Keep that path explicitly, for this stack's alarms only.
resource "aws_sns_topic_policy" "alerts" {
  arn = var.topic_arn
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "CloudWatchAlarmsOfThisAccountPublish"
        Effect    = "Allow"
        Principal = { Service = "cloudwatch.amazonaws.com" }
        Action    = "sns:Publish"
        Resource  = var.topic_arn
        Condition = {
          StringEquals = { "aws:SourceAccount" = var.aws_account_id }
          ArnLike      = { "aws:SourceArn" = local.alarm_arn_pattern }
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
        Resource  = var.topic_arn
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
    ]
  })
}

# Writers are granted by identity policy (IAM and scheduling modules); the
# queue policy only refuses plaintext transport.
resource "aws_sqs_queue_policy" "dlq" {
  queue_url = var.dlq_url
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "DenyInsecureTransport"
        Effect    = "Deny"
        Principal = "*"
        Action    = "sqs:*"
        Resource  = var.dlq_arn
        Condition = { Bool = { "aws:SecureTransport" = "false" } }
      },
    ]
  })
}
