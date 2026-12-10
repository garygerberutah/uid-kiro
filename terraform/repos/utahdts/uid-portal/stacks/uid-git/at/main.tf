# ---------------------------------------------------------------------------
# uid-git in AT (uid-insureu spec/uid-no-github.md, NG-1.1;
# spec/uid-git-filesystem.md for the bare-repository layout).
#
# Its own state, never envs/at: the git store must outlive and precede every
# application stack, and the coordinator applies it with the owner's
# UID-Dev-DevOps SSO profile after a reviewed plan. The owner SSO role is the
# key and bucket administrator, so plan and apply with that profile only.
#
# This root creates no network resource. GitHub stays origin and CI until
# NG-4.9; nothing here changes a remote.
# ---------------------------------------------------------------------------

terraform {
  required_version = ">= 1.10, < 2.0"
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 6.0, < 7.0" }
  }

  backend "s3" {
    bucket       = "uid-portal-tfstate"
    key          = "uid-git/at/terraform.tfstate"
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

variable "offline_provider_validation" {
  description = "Disable AWS identity and metadata checks only for credential-free terraform init/validate. Never enable for plan or apply."
  type        = bool
  default     = false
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
  tags = {
    Application = "uid-git"
    Environment = "at"
    Source      = "aws/terraform/repos/utahdts/uid-portal/stacks/uid-git/at"
    Purpose     = "uid-no-github"
    Name        = "uid-git"
  }
}

# The uid-git bucket was created by hand on 2026-12-10, before this stack was
# applied, and adopted with a one-time CLI import (an import block cannot run
# under the tests' mock provider):
#   terraform import 'module.git_store.aws_s3_bucket.this["git"]' uid-git

module "git_store" {
  source = "../../../modules/git_store"

  aws_account_id = "705157108110"
  region         = "us-west-2"
  tags           = local.tags
}
