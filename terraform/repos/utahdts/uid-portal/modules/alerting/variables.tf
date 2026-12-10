variable "name_prefix" {
  type = string
}

variable "alert_emails" {
  description = "Addresses subscribed to the alarm topic. Each must confirm the SNS subscription by email once."
  type        = list(string)
  default     = []
}

variable "tags" {
  type    = map(string)
  default = {}
}

variable "topic_kms_key_id" {
  description = "KMS key of the alerts topic: the AWS managed alias/aws/sns, or a customer managed key ARN whose policy admits cloudwatch.amazonaws.com (the AT logs key)."
  type        = string
  default     = "alias/aws/sns"

  validation {
    condition = var.topic_kms_key_id == "alias/aws/sns" || can(regex(
      "^arn:aws:kms:[a-z0-9-]+:[0-9]{12}:key/[0-9a-f-]{36}$", var.topic_kms_key_id
    ))
    error_message = "topic_kms_key_id must be alias/aws/sns or an exact KMS key ARN."
  }
}
