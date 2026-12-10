variable "aws_account_id" {
  description = "The devops/AT account that hosts uid-dev-ec2. Production never hosts the workstation."
  type        = string

  validation {
    condition     = var.aws_account_id == "705157108110"
    error_message = "uid-dev-ec2 exists only in the devops/AT account 705157108110."
  }
}

variable "region" {
  description = "The AT Region."
  type        = string

  validation {
    condition     = var.region == "us-west-2"
    error_message = "uid-dev-ec2 exists only in us-west-2."
  }
}

variable "name" {
  description = "Name of the instance and prefix of its resources."
  type        = string
  default     = "uid-dev-ec2"

  validation {
    condition     = var.name == "uid-dev-ec2"
    error_message = "The workstation is uid-dev-ec2 (the uid-git bucket policies admit role uid-dev-ec2-instance by name)."
  }
}

variable "vpc_id" {
  description = "The devops VPC (envs/at/terraform.tfvars vpc_id). Read only: this module never changes the VPC."
  type        = string

  validation {
    condition     = var.vpc_id == "vpc-05d3e6ccb65d2d11c"
    error_message = "vpc_id must be the AT devops VPC vpc-05d3e6ccb65d2d11c."
  }
}

variable "vpc_cidr" {
  description = "The devops VPC CIDR. The only private range the workstation may reach."
  type        = string
  default     = "10.192.6.0/23"

  validation {
    condition     = var.vpc_cidr == "10.192.6.0/23"
    error_message = "vpc_cidr must be the devops VPC CIDR 10.192.6.0/23."
  }
}

variable "vpc_resolver_ip" {
  description = "The VPC (Route 53 Resolver) DNS address: the VPC base address plus two."
  type        = string
  default     = "10.192.6.2"

  validation {
    condition     = var.vpc_resolver_ip == "10.192.6.2"
    error_message = "vpc_resolver_ip must be 10.192.6.2, the resolver of 10.192.6.0/23."
  }
}

variable "subnet_id" {
  description = "One of the two approved private subnets (envs/at/terraform.tfvars private_subnet_ids)."
  type        = string

  validation {
    condition     = contains(["subnet-0c6272b1eea00003c", "subnet-0a1e2c8e6751b6833"], var.subnet_id)
    error_message = "subnet_id must be subnet-0c6272b1eea00003c or subnet-0a1e2c8e6751b6833."
  }
}

variable "instance_type" {
  description = "Instance type. x86_64 only: the native toolchain, emsdk, Playwright Chromium and the Oracle client are x86_64 builds."
  type        = string
  default     = "m7i.2xlarge"

  validation {
    condition     = can(regex("^(m7i|m6i|c7i|r7i)\\.(xlarge|2xlarge|4xlarge)$", var.instance_type))
    error_message = "instance_type must be an m7i, m6i, c7i or r7i xlarge, 2xlarge or 4xlarge (x86_64, Nitro)."
  }
}

variable "root_volume_size_gb" {
  description = "Size of the encrypted gp3 root volume."
  type        = number
  default     = 200

  validation {
    condition     = var.root_volume_size_gb >= 100 && var.root_volume_size_gb <= 1000
    error_message = "root_volume_size_gb must be between 100 and 1000."
  }
}

variable "ami_ssm_parameter" {
  description = "Public SSM parameter of the latest AL2023 x86_64 AMI. Read at plan time and pinned in the launch template."
  type        = string
  default     = "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"

  validation {
    condition     = can(regex("^/aws/service/ami-amazon-linux-latest/al2023-ami-", var.ami_ssm_parameter))
    error_message = "ami_ssm_parameter must be an AL2023 public parameter."
  }
}

variable "ami_id" {
  description = "Owner-authorized image override (for example the uid-dev-ec2 AMI of NG-2.13). Null uses the AL2023 public parameter."
  type        = string
  default     = null

  validation {
    condition     = var.ami_id == null || can(regex("^ami-[0-9a-f]{8,17}$", coalesce(var.ami_id, "x")))
    error_message = "ami_id must be null or an AMI id."
  }
}

variable "user_data" {
  description = "Rendered cloud-init user data (tools/uid-dev-ec2/cloud-init/user-data.yaml.tftpl). At most 16 KiB."
  type        = string

  validation {
    condition     = length(var.user_data) > 0 && length(var.user_data) <= 16384 && startswith(var.user_data, "#cloud-config\n")
    error_message = "user_data must be a #cloud-config document of at most 16 KiB."
  }
}

variable "session_run_as_user" {
  description = "Non-root operating system user that Session Manager shells run as."
  type        = string
  default     = "uiddev"

  validation {
    condition     = can(regex("^[a-z][a-z0-9]{2,15}$", var.session_run_as_user)) && !contains(["root", "ec2-user", "ssm-user"], var.session_run_as_user)
    error_message = "session_run_as_user must be a dedicated non-root user."
  }
}

variable "session_idle_timeout_minutes" {
  description = "Session Manager idle session timeout."
  type        = number
  default     = 20

  validation {
    condition     = var.session_idle_timeout_minutes >= 1 && var.session_idle_timeout_minutes <= 60
    error_message = "session_idle_timeout_minutes must be between 1 and 60."
  }
}

variable "session_max_duration_minutes" {
  description = "Session Manager maximum session duration."
  type        = number
  default     = 480

  validation {
    condition     = var.session_max_duration_minutes >= 30 && var.session_max_duration_minutes <= 720
    error_message = "session_max_duration_minutes must be between 30 and 720."
  }
}

variable "forward_ports" {
  description = "Instance ports the port-forwarding document admits (the local preview servers). The GUI port is added in NG-2.11."
  type        = list(number)
  default     = [4173, 4174, 4176, 5173]

  validation {
    condition     = length(var.forward_ports) > 0 && alltrue([for p in var.forward_ports : p >= 1024 && p <= 65535 && floor(p) == p])
    error_message = "forward_ports must be unprivileged TCP ports."
  }
}

variable "session_log_retention_days" {
  description = "Retention of the session and command log group."
  type        = number
  default     = 365

  validation {
    condition     = contains([90, 120, 150, 180, 365, 400, 545, 731, 1096], var.session_log_retention_days)
    error_message = "session_log_retention_days must be a CloudWatch retention value of at least 90 days."
  }
}

variable "nightly_stop_cron" {
  description = "EventBridge Scheduler cron expression of the nightly stop backstop."
  type        = string
  default     = "cron(0 19 * * ? *)"

  validation {
    condition     = can(regex("^cron\\(.+\\)$", var.nightly_stop_cron))
    error_message = "nightly_stop_cron must be a cron() expression."
  }
}

variable "nightly_stop_timezone" {
  description = "Time zone of the nightly stop."
  type        = string
  default     = "America/Denver"
}

variable "git_bucket_name" {
  description = "The uid-git bucket (stacks/uid-git). The instance role reads and writes its objects."
  type        = string
  default     = "uid-git"
}

variable "mirror_bucket_name" {
  description = "The dependency mirror bucket (stacks/uid-git). The instance role only reads it."
  type        = string
  default     = "uid-dev-mirror"
}

variable "git_kms_alias" {
  description = "Alias of the uid-git key that encrypts both buckets."
  type        = string
  default     = "alias/uid-git"
}

variable "owner_sso_role_arn_pattern" {
  description = "ArnLike pattern of the owner's AT IAM Identity Center role: the key administrator."
  type        = string
  default     = "arn:aws:iam::705157108110:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_UID-Dev-DevOps_*"

  validation {
    condition     = var.owner_sso_role_arn_pattern == "arn:aws:iam::705157108110:role/aws-reserved/sso.amazonaws.com/*AWSReservedSSO_UID-Dev-DevOps_*"
    error_message = "owner_sso_role_arn_pattern must be the UID-Dev-DevOps permission set role pattern of the AT account."
  }
}

variable "break_glass_role_name" {
  description = "The MFA-only break-glass role of stacks/uid-git; the second key administrator."
  type        = string
  default     = "uid-git-break-glass"
}

variable "tags" {
  description = "Tags merged under the module tags. Application, Environment, Source and Purpose are always set."
  type        = map(string)
  default     = {}
}
