variable "name_prefix" {
  description = "The AT stack prefix; only alarms named with it may publish."
  type        = string

  validation {
    condition     = var.name_prefix == "uid-portal-at"
    error_message = "The TLS-only topic and queue policies are AT-only."
  }
}

variable "region" {
  type = string
}

variable "aws_account_id" {
  type = string

  validation {
    condition     = var.aws_account_id == "705157108110"
    error_message = "The TLS-only topic and queue policies are AT-only (account 705157108110)."
  }
}

variable "topic_arn" {
  description = "The stack's alerts topic."
  type        = string
}

variable "dlq_arn" {
  description = "The stack's dead-letter queue ARN."
  type        = string
}

variable "dlq_url" {
  description = "The stack's dead-letter queue URL."
  type        = string
}
