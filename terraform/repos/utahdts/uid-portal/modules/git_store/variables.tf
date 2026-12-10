variable "aws_account_id" {
  description = "The devops/AT account that holds uid-git. Production never hosts the git store."
  type        = string

  validation {
    condition     = var.aws_account_id == "705157108110"
    error_message = "uid-git exists only in the devops/AT account 705157108110."
  }
}

variable "region" {
  description = "The AT Region."
  type        = string

  validation {
    condition     = var.region == "us-west-2"
    error_message = "uid-git exists only in us-west-2."
  }
}

variable "git_bucket_name" {
  description = "Bucket that holds the git-remote-s3 repositories (s3://<bucket>/<repository>)."
  type        = string
  default     = "uid-git"

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$", var.git_bucket_name))
    error_message = "git_bucket_name must be a DNS-compatible bucket name without dots (TLS virtual-host addressing)."
  }
}

variable "mirror_bucket_name" {
  description = "Bucket for the reviewed dependency mirror (P3, NG-3.1)."
  type        = string
  default     = "uid-dev-mirror"

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$", var.mirror_bucket_name))
    error_message = "mirror_bucket_name must be a DNS-compatible bucket name without dots."
  }
}

variable "access_log_bucket_name" {
  description = "Target bucket of the S3 server access logs of the git and mirror buckets. Server access logging delivers only to SSE-S3 target buckets, so this bucket alone uses AES256."
  type        = string
  default     = "uid-git-access-logs"

  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$", var.access_log_bucket_name))
    error_message = "access_log_bucket_name must be a DNS-compatible bucket name without dots."
  }
}

variable "repositories" {
  description = "Repository prefixes in the git bucket. Each one gets the protected-ref deny."
  type        = list(string)
  default     = ["uid-insureu", "aws", "wasm", "ai-template"]

  validation {
    condition = length(var.repositories) > 0 && alltrue([
      for name in var.repositories : can(regex("^[a-z0-9][a-z0-9-]*$", name))
    ])
    error_message = "repositories must be lowercase names without slashes or wildcards."
  }
}

variable "protected_ref_patterns" {
  description = "Object key patterns, relative to each repository prefix, that only the owner SSO role may write or delete. git-remote-s3 stores a ref as <repo>/<ref>/<sha>.bundle beside its LOCK#.lock and PROTECTED# markers, and the default branch in <repo>/HEAD."
  type        = list(string)
  default = [
    "refs/heads/at*",
    "refs/heads/main/*",
    "refs/tags/*",
    "HEAD",
  ]

  validation {
    condition     = contains(var.protected_ref_patterns, "refs/heads/at*")
    error_message = "The at branches (refs/heads/at*) must stay protected."
  }
}

variable "instance_role_arn" {
  description = "The uid-dev-ec2 instance role (created later by the dev_workstation stack; the deny-only bucket policy does not need it to exist)."
  type        = string
  default     = "arn:aws:iam::705157108110:role/uid-dev-ec2-instance"

  validation {
    condition     = var.instance_role_arn == "arn:aws:iam::705157108110:role/uid-dev-ec2-instance"
    error_message = "instance_role_arn must be the uid-dev-ec2-instance role of the AT account."
  }
}

variable "owner_sso_role_arn_pattern" {
  description = "ArnLike pattern of the owner's AT IAM Identity Center role. The only principal that may write protected refs."
  type        = string
  default     = "arn:aws:iam::705157108110:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_UID-Dev-DevOps_*"

  validation {
    condition     = var.owner_sso_role_arn_pattern == "arn:aws:iam::705157108110:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_UID-Dev-DevOps_*"
    error_message = "owner_sso_role_arn_pattern must be the UID-Dev-DevOps permission set role pattern of the AT account."
  }
}

variable "break_glass_role_name" {
  description = "Name of the break-glass role this module creates. Assumable only from the account with MFA."
  type        = string
  default     = "uid-git-break-glass"

  validation {
    condition     = var.break_glass_role_name == "uid-git-break-glass"
    error_message = "The break-glass role is uid-git-break-glass."
  }
}

variable "noncurrent_version_days" {
  description = "Days a replaced or deleted object version stays recoverable in the git and mirror buckets. Every push replaces a full-history bundle, so this is the main storage cost driver."
  type        = number
  default     = 90

  validation {
    condition     = var.noncurrent_version_days >= 35 && var.noncurrent_version_days <= 3650
    error_message = "noncurrent_version_days must be between 35 (the restore drill window) and 3650."
  }
}

variable "access_log_days" {
  description = "Days the S3 server access logs are kept."
  type        = number
  default     = 365

  validation {
    condition     = var.access_log_days >= 90
    error_message = "Access logs are kept at least 90 days."
  }
}

variable "tags" {
  description = "Tags merged under the module tags. Application, Environment, Source and Purpose are always set by the module."
  type        = map(string)
  default     = {}
}
