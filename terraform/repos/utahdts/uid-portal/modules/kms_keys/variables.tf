variable "region" {
  description = "The AT Region. These keys are AT-only; production keys are a State handoff."
  type        = string

  validation {
    condition     = var.region == "us-west-2"
    error_message = "The repository-owned KMS keys exist only in AT us-west-2."
  }
}

variable "aws_account_id" {
  description = "The AT account. Production never creates keys; it receives State-owned key ARNs."
  type        = string

  validation {
    condition     = var.aws_account_id == "705157108110"
    error_message = "The repository-owned KMS keys exist only in the AT account 705157108110."
  }
}

variable "session_secret_role_arns" {
  description = "Execution roles of the functions that seal session secrets (SESSION_SECRETS_KMS_KEY_ARN). Only these may use the session-secrets key, and only with an encryption context."
  type        = list(string)
  default     = []

  # The sealing functions run as the dedicated routes.yaml profile
  # portal_session_secrets (module.stack.session_sealing_role_arns follows the
  # manifest). Any other role, such as the shared portal_database fleet role,
  # is refused rather than admitted to the key.
  validation {
    condition = length(var.session_secret_role_arns) <= 1 && alltrue([
      for arn in var.session_secret_role_arns :
      arn == "arn:aws:iam::705157108110:role/uid-portal-at-portal_session_secrets"
    ])
    error_message = "session_secret_role_arns must be empty or exactly the uid-portal-at-portal_session_secrets role; move the sealing functions to iam_profile portal_session_secrets in routes.yaml."
  }
}

variable "release_orchestration" {
  description = "The reviewed release orchestration roles, or null. Their state machines encrypt with the logs key."
  type = object({
    validator_role_arn = string
    release_role_arn   = string
    health_role_arn    = string
    probe_version_arn  = string
  })
  default = null
}

variable "forms_malware_scan_role_arn" {
  description = "GuardDuty Malware Protection role that reads Forms uploads; it decrypts them through S3 with the storage key."
  type        = string
  default     = null
}

variable "tags" {
  description = "The AT organizational tags. The module adds the repository tags the State-owned boundary checker requires."
  type        = map(string)
  default     = {}
}
