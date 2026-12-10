# ---------------------------------------------------------------------------
# uid-dev-ec2 in AT (docs/spec/uid-no-github.md, NG-2.2 to NG-2.8).
#
# Its own state, never envs/at. The coordinator plans it with the owner's
# UID-Dev-DevOps SSO profile and applies only after a reviewed plan; nothing
# is launched before that review. stacks/uid-git/at should be applied first:
# its bucket and key policies already admit role uid-dev-ec2-instance by
# name, and first boot reads the tools bundle from uid-dev-mirror.
#
# This root creates no network traffic resource (VPC, subnet, route table,
# route, gateway, endpoint, ACL): only a security group without ingress. The
# endpoints are the State handoff
# handoff/at/2026-12-10-uid-dev-ec2-endpoints.
# ---------------------------------------------------------------------------

terraform {
  required_version = ">= 1.10, < 2.0"
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 6.0, < 7.0" }
  }

  backend "s3" {
    bucket       = "uid-portal-tfstate"
    key          = "dev-workstation/at/terraform.tfstate"
    region       = "us-west-2"
    encrypt      = true
    use_lockfile = true
  }
}

provider "aws" {
  region = "us-west-2"

  allowed_account_ids         = var.offline_provider_validation ? null : ["705157108110"]
  skip_credentials_validation = var.offline_provider_validation
  skip_requesting_account_id  = var.offline_provider_validation
  skip_metadata_api_check     = var.offline_provider_validation

  default_tags {
    tags = local.tags
  }
}

variable "app_root" {
  description = "Path to the consuming application checkout (TF_VAR_app_root). Null keeps the legacy path.module/../../../../../../../.. location."
  type        = string
  default     = null
}

variable "offline_provider_validation" {
  description = "Disable AWS identity and metadata checks only for credential-free terraform init/validate. Never enable for plan or apply."
  type        = bool
  default     = false
}

variable "tools_bundle_sha256" {
  description = "SHA-256 of the reviewed tools bundle (python3 tools/uid-dev-ec2/build-bundle.py --print-sha256), uploaded by the owner to s3://uid-dev-mirror/uid-dev-ec2/tools-<sha256>.tar.gz."
  type        = string

  validation {
    condition     = can(regex("^[0-9a-f]{64}$", var.tools_bundle_sha256))
    error_message = "tools_bundle_sha256 must be 64 lowercase hex digits."
  }
}

variable "subnet_id" {
  description = "One of the two approved private subnets."
  type        = string
  default     = "subnet-0c6272b1eea00003c"
}

variable "ami_id" {
  description = "Owner-authorized image override (NG-2.13). Null uses the latest AL2023 public parameter at plan time."
  type        = string
  default     = null
}

resource "terraform_data" "reject_offline_provider_validation_in_plans" {
  lifecycle {
    precondition {
      condition     = !var.offline_provider_validation
      error_message = "offline_provider_validation is only for credential-free terraform init/validate; disable it before plan or apply."
    }
  }
}

locals {
  # Application inputs come from var.app_root; null keeps the legacy location.
  app_root = var.app_root != null ? var.app_root : "${path.module}/../../../../../../../.."

  tags = {
    Application = "uid-dev-ec2"
    Environment = "at"
    Source      = "aws/terraform/repos/utahdts/uid-portal/stacks/dev-workstation/at"
    Purpose     = "developer-workstation"
  }

  session_user = "uiddev"

  user_data = templatefile("${local.app_root}/tools/uid-dev-ec2/cloud-init/user-data.yaml.tftpl", {
    bundle_sha256 = var.tools_bundle_sha256
    mirror_bucket = "uid-dev-mirror"
    region        = "us-west-2"
    session_user  = local.session_user
  })
}

module "dev_workstation" {
  source = "../../../modules/dev_workstation"

  aws_account_id      = "705157108110"
  region              = "us-west-2"
  vpc_id              = "vpc-05d3e6ccb65d2d11c"
  subnet_id           = var.subnet_id
  ami_id              = var.ami_id
  user_data           = local.user_data
  session_run_as_user = local.session_user
  tags                = local.tags
}
