# ---------------------------------------------------------------------------
# uid-dev-ec2: the hardened developer workstation (docs/spec/uid-no-github.md,
# sections 1 and 5, NG-2.2 to NG-2.8).
#
#   instance   AL2023 x86_64 (the public SSM parameter, read at plan time and
#              pinned in the launch template), one approved private subnet,
#              no public IP, no key pair, IMDSv2 required with hop limit 1,
#              encrypted gp3 root volume (alias/uid-dev-ec2), termination
#              protection, instance-initiated shutdown stops the instance.
#   network    a security group with NO ingress. Egress: TCP 443 to
#              0.0.0.0/0 (there are no VPC endpoints yet; the host nftables
#              ruleset narrows 443 to the addresses of allowlisted names),
#              everything to the devops VPC 10.192.6.0/23, DNS to the VPC
#              resolver. This module creates no VPC, subnet, route table,
#              route, gateway, endpoint or ACL: the endpoints and a dedicated
#              route table are the State handoff of NG-2.14.
#   access     Session Manager only, through the custom documents in ssm.tf.
#              The instance role is least privilege (iam.tf).
#   stop       the host idle watchdog (tools/uid-dev-ec2) powers off, which
#              stops the instance; EventBridge Scheduler stops it nightly as
#              the backstop.
#
# This module never touches account-wide settings (the default Session
# Manager document SSM-SessionManagerRunShell, EBS default encryption, the
# IMDS account defaults or the S3 account public access block).
# ---------------------------------------------------------------------------

terraform {
  required_version = ">= 1.10, < 2.0"
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 6.0, < 7.0" }
  }
}

locals {
  account_root = "arn:aws:iam::${var.aws_account_id}:root"

  instance_role_name = "${var.name}-instance"
  scheduler_role     = "${var.name}-nightly-stop"
  session_log_group  = "/${var.name}/sessions"

  break_glass_role_arn = "arn:aws:iam::${var.aws_account_id}:role/${var.break_glass_role_name}"
  key_administrators   = [var.owner_sso_role_arn_pattern, local.break_glass_role_arn]

  rotation_period_in_days = 90

  base_tags = {
    Application = var.name
    Environment = "at"
    Source      = "aws/terraform/repos/utahdts/uid-portal/stacks/dev-workstation/at"
    Purpose     = "developer-workstation"
  }
  tags = merge(var.tags, local.base_tags)

  ami_id = var.ami_id != null ? var.ami_id : data.aws_ssm_parameter.al2023.insecure_value

  instance_arn_pattern = "arn:aws:ec2:${var.region}:${var.aws_account_id}:instance/*"
}

data "aws_ssm_parameter" "al2023" {
  name = var.ami_ssm_parameter
}

# --- security group: no ingress, narrow egress --------------------------------

resource "aws_security_group" "workstation" {
  name                   = var.name
  description            = "uid-dev-ec2: no ingress; egress 443, the devops VPC and VPC DNS only"
  vpc_id                 = var.vpc_id
  revoke_rules_on_delete = true
  tags                   = merge(local.tags, { Name = var.name })

  # No ingress block and no aws_vpc_security_group_ingress_rule anywhere:
  # Session Manager connects outbound from the agent.
}

resource "aws_vpc_security_group_egress_rule" "https" {
  security_group_id = aws_security_group.workstation.id
  description       = "HTTPS to AWS service endpoints (no VPC endpoints yet); narrowed on the host by nftables"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
  cidr_ipv4         = "0.0.0.0/0"
  tags              = merge(local.tags, { Name = "${var.name}-https" })
}

resource "aws_vpc_security_group_egress_rule" "devops_vpc" {
  security_group_id = aws_security_group.workstation.id
  description       = "Full devops connectivity inside the devops VPC (owner request; port narrowing is a later owner choice)"
  ip_protocol       = "-1"
  cidr_ipv4         = var.vpc_cidr
  tags              = merge(local.tags, { Name = "${var.name}-devops-vpc" })
}

resource "aws_vpc_security_group_egress_rule" "dns" {
  for_each = toset(["udp", "tcp"])

  security_group_id = aws_security_group.workstation.id
  description       = "DNS to the VPC resolver (only the host allowlist resolver may use it)"
  ip_protocol       = each.value
  from_port         = 53
  to_port           = 53
  cidr_ipv4         = "${var.vpc_resolver_ip}/32"
  tags              = merge(local.tags, { Name = "${var.name}-dns-${each.value}" })
}

# --- launch template and instance --------------------------------------------

resource "aws_launch_template" "workstation" {
  name                                 = var.name
  description                          = "uid-dev-ec2 pinned image and hardened settings"
  image_id                             = local.ami_id
  instance_type                        = var.instance_type
  ebs_optimized                        = true
  disable_api_termination              = true
  instance_initiated_shutdown_behavior = "stop"
  update_default_version               = true
  user_data                            = base64encode(var.user_data)
  tags                                 = local.tags

  iam_instance_profile {
    arn = aws_iam_instance_profile.workstation.arn
  }

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
    http_protocol_ipv6          = "disabled"
    instance_metadata_tags      = "disabled"
  }

  block_device_mappings {
    device_name = "/dev/xvda"
    ebs {
      volume_type           = "gp3"
      volume_size           = var.root_volume_size_gb
      encrypted             = true
      kms_key_id            = aws_kms_key.workstation.arn
      delete_on_termination = true
    }
  }

  monitoring {
    enabled = false
  }

  tag_specifications {
    resource_type = "instance"
    tags          = merge(local.tags, { Name = var.name })
  }

  tag_specifications {
    resource_type = "volume"
    tags          = merge(local.tags, { Name = "${var.name}-root" })
  }

  lifecycle {
    precondition {
      condition     = can(regex("^ami-[0-9a-f]{8,17}$", local.ami_id))
      error_message = "The AL2023 parameter or the ami_id override must resolve to an AMI id."
    }
  }
}

resource "aws_instance" "workstation" {
  subnet_id                            = var.subnet_id
  vpc_security_group_ids               = [aws_security_group.workstation.id]
  associate_public_ip_address          = false
  disable_api_termination              = true
  instance_initiated_shutdown_behavior = "stop"
  tags                                 = merge(local.tags, { Name = var.name })

  launch_template {
    id      = aws_launch_template.workstation.id
    version = aws_launch_template.workstation.latest_version
  }

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
    http_protocol_ipv6          = "disabled"
    instance_metadata_tags      = "disabled"
  }

  lifecycle {
    # A new launch template version (a newer AL2023 image or new user data)
    # never replaces the running workstation. A rebuild needs the owner's
    # authorization (NG-0.6) and an explicit -replace in a reviewed plan.
    ignore_changes = [launch_template, ami, user_data, user_data_base64]
  }
}

# --- session and command logs -------------------------------------------------

resource "aws_cloudwatch_log_group" "sessions" {
  name              = local.session_log_group
  retention_in_days = var.session_log_retention_days
  kms_key_id        = aws_kms_key.workstation.arn
  tags              = merge(local.tags, { Purpose = "session-logs" })
}

# --- nightly stop backstop ----------------------------------------------------

resource "aws_scheduler_schedule" "nightly_stop" {
  name                         = "${var.name}-nightly-stop"
  description                  = "Backstop: stop uid-dev-ec2 every night (the host idle watchdog stops it earlier)"
  schedule_expression          = var.nightly_stop_cron
  schedule_expression_timezone = var.nightly_stop_timezone
  state                        = "ENABLED"

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = "arn:aws:scheduler:::aws-sdk:ec2:stopInstances"
    role_arn = aws_iam_role.scheduler.arn
    input    = jsonencode({ InstanceIds = [aws_instance.workstation.id] })

    retry_policy {
      maximum_event_age_in_seconds = 3600
      maximum_retry_attempts       = 3
    }
  }
}
