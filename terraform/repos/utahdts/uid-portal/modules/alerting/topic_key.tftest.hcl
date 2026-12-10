# The alerts topic key: the AWS managed key by default (production), a
# customer managed key when the environment passes one (AT logs key).
mock_provider "aws" {}

variables {
  name_prefix  = "uid-portal-at"
  alert_emails = ["alerts@example.test"]
}

run "default_is_the_aws_managed_key" {
  command = plan

  assert {
    condition     = aws_sns_topic.alerts.kms_master_key_id == "alias/aws/sns"
    error_message = "Without a customer managed key the topic keeps alias/aws/sns."
  }

  assert {
    condition     = aws_sqs_queue.dlq.sqs_managed_sse_enabled == true
    error_message = "The dead-letter queue stays encrypted at rest."
  }
}

run "at_topic_uses_the_logs_key" {
  command = plan

  variables {
    topic_kms_key_id = "arn:aws:kms:us-west-2:705157108110:key/0b4e0a8c-1d2e-4f3a-9b8c-7d6e5f4a3b2c"
  }

  assert {
    condition     = aws_sns_topic.alerts.kms_master_key_id == "arn:aws:kms:us-west-2:705157108110:key/0b4e0a8c-1d2e-4f3a-9b8c-7d6e5f4a3b2c"
    error_message = "The AT topic encrypts with the logs key, whose policy admits CloudWatch."
  }
}

run "aliases_other_than_the_managed_key_are_refused" {
  command = plan

  variables {
    topic_kms_key_id = "alias/uid-portal-at-logs"
  }

  expect_failures = [var.topic_kms_key_id]
}
