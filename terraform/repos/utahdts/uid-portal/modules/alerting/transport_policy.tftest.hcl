# Plans the topic and queue policies offline and reads the documents
# Terraform would send.
mock_provider "aws" {
  override_during = plan
  mock_data "aws_caller_identity" {
    defaults = { account_id = "705157108110" }
  }
  mock_data "aws_region" {
    defaults = { region = "us-west-2" }
  }
  mock_resource "aws_sns_topic" {
    defaults = { arn = "arn:aws:sns:us-west-2:705157108110:uid-portal-at-alerts" }
  }
  mock_resource "aws_sqs_queue" {
    defaults = {
      arn = "arn:aws:sqs:us-west-2:705157108110:uid-portal-at-dlq"
      id  = "https://sqs.us-west-2.amazonaws.com/705157108110/uid-portal-at-dlq"
    }
  }
}

variables {
  name_prefix  = "uid-portal-at"
  alert_emails = ["alerts@example.test"]
  tags         = { Name = "uid-dev" }
}

run "topic_and_queue_refuse_plaintext_transport" {
  command = plan

  assert {
    condition = [for s in jsondecode(aws_sns_topic_policy.alerts.policy).Statement : s.Sid] == [
      "CloudWatchAlarmsOfThisAccountPublish",
      "DenyInsecureTransport",
    ]
    error_message = "The topic keeps the alarm publish path and refuses plaintext transport."
  }

  assert {
    condition = one([
      for s in jsondecode(aws_sns_topic_policy.alerts.policy).Statement : s
      if s.Sid == "CloudWatchAlarmsOfThisAccountPublish"
      ]) == {
      Sid       = "CloudWatchAlarmsOfThisAccountPublish"
      Effect    = "Allow"
      Principal = { Service = "cloudwatch.amazonaws.com" }
      Action    = "sns:Publish"
      Resource  = "arn:aws:sns:us-west-2:705157108110:uid-portal-at-alerts"
      Condition = {
        StringEquals = { "aws:SourceAccount" = "705157108110" }
        ArnLike      = { "aws:SourceArn" = "arn:aws:cloudwatch:us-west-2:705157108110:alarm:*" }
      }
    }
    error_message = "Only this account's CloudWatch alarms may publish through the topic policy."
  }

  assert {
    condition = alltrue([
      for s in concat(
        jsondecode(aws_sns_topic_policy.alerts.policy).Statement,
        jsondecode(aws_sqs_queue_policy.dlq.policy).Statement,
      ) :
      s.Effect == "Deny" && s.Principal == "*" && s.Condition == { Bool = { "aws:SecureTransport" = "false" } }
      if s.Sid == "DenyInsecureTransport"
    ])
    error_message = "Both policies deny every principal any request without TLS."
  }

  assert {
    condition = contains(one([
      for s in jsondecode(aws_sns_topic_policy.alerts.policy).Statement : s.Action
      if s.Sid == "DenyInsecureTransport"
    ]), "sns:Publish")
    error_message = "Plaintext publishing is refused."
  }

  assert {
    condition = jsondecode(aws_sqs_queue_policy.dlq.policy).Statement == [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "sqs:*"
      Resource  = "arn:aws:sqs:us-west-2:705157108110:uid-portal-at-dlq"
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
    error_message = "The dead-letter queue policy only refuses plaintext transport; writers keep their identity grants."
  }

  assert {
    condition     = aws_sqs_queue_policy.dlq.queue_url == "https://sqs.us-west-2.amazonaws.com/705157108110/uid-portal-at-dlq"
    error_message = "The queue policy attaches to the stack's own dead-letter queue."
  }

  assert {
    condition     = aws_sqs_queue.dlq.sqs_managed_sse_enabled == true
    error_message = "The dead-letter queue stays encrypted at rest."
  }
}
