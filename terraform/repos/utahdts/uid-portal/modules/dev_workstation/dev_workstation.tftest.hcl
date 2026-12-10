# Offline plan of the dev_workstation module against a mocked provider.
mock_provider "aws" {
  override_during = plan

  mock_data "aws_ssm_parameter" {
    defaults = {
      insecure_value = "ami-0123456789abcdef0"
      value          = "ami-0123456789abcdef0"
    }
  }
  mock_resource "aws_kms_key" {
    defaults = {
      arn    = "arn:aws:kms:us-west-2:705157108110:key/11111111-1111-4111-8111-111111111111"
      key_id = "11111111-1111-4111-8111-111111111111"
    }
  }
  mock_resource "aws_instance" {
    defaults = {
      id  = "i-0123456789abcdef0"
      arn = "arn:aws:ec2:us-west-2:705157108110:instance/i-0123456789abcdef0"
    }
  }
  mock_resource "aws_iam_role" {
    defaults = {
      arn = "arn:aws:iam::705157108110:role/mock"
    }
  }
  mock_resource "aws_iam_instance_profile" {
    defaults = {
      arn = "arn:aws:iam::705157108110:instance-profile/uid-dev-ec2-instance"
    }
  }
  mock_resource "aws_security_group" {
    defaults = {
      id = "sg-0123456789abcdef0"
    }
  }
  mock_resource "aws_launch_template" {
    defaults = {
      id             = "lt-0123456789abcdef0"
      latest_version = 1
    }
  }
}

override_resource {
  target          = aws_ssm_document.shell
  override_during = plan
  values          = { arn = "arn:aws:ssm:us-west-2:705157108110:document/uid-dev-ec2-shell" }
}
override_resource {
  target          = aws_ssm_document.port_forward
  override_during = plan
  values          = { arn = "arn:aws:ssm:us-west-2:705157108110:document/uid-dev-ec2-port-forward" }
}
override_resource {
  target          = aws_ssm_document.security_report
  override_during = plan
  values          = { arn = "arn:aws:ssm:us-west-2:705157108110:document/uid-dev-ec2-security-report" }
}
override_resource {
  target          = aws_ssm_document.egress_grant
  override_during = plan
  values          = { arn = "arn:aws:ssm:us-west-2:705157108110:document/uid-dev-ec2-egress-grant" }
}

variables {
  aws_account_id = "705157108110"
  region         = "us-west-2"
  vpc_id         = "vpc-05d3e6ccb65d2d11c"
  subnet_id      = "subnet-0c6272b1eea00003c"
  user_data      = "#cloud-config\nruncmd: []\n"
}

run "instance_is_private_and_imdsv2_only" {
  command = plan

  assert {
    condition     = aws_instance.workstation.associate_public_ip_address == false
    error_message = "The workstation has no public IP."
  }
  assert {
    # The instance's key_name is provider-computed (mocked here); it is
    # inherited from the launch template, which names no key pair.
    # tests/uid_dev_ec2 also proves no key_name argument exists anywhere.
    condition     = aws_launch_template.workstation.key_name == null
    error_message = "The workstation has no key pair."
  }
  assert {
    condition     = aws_instance.workstation.subnet_id == "subnet-0c6272b1eea00003c"
    error_message = "The workstation is in an approved private subnet."
  }
  assert {
    condition = (
      aws_launch_template.workstation.metadata_options[0].http_tokens == "required" &&
      aws_launch_template.workstation.metadata_options[0].http_put_response_hop_limit == 1 &&
      aws_launch_template.workstation.metadata_options[0].http_endpoint == "enabled" &&
      aws_instance.workstation.metadata_options[0].http_tokens == "required" &&
      aws_instance.workstation.metadata_options[0].http_put_response_hop_limit == 1
    )
    error_message = "IMDSv2 is required with hop limit 1 in the launch template and on the instance."
  }
  assert {
    condition = (
      aws_instance.workstation.disable_api_termination == true &&
      aws_launch_template.workstation.disable_api_termination == true &&
      aws_instance.workstation.instance_initiated_shutdown_behavior == "stop" &&
      aws_launch_template.workstation.instance_initiated_shutdown_behavior == "stop"
    )
    error_message = "Termination protection is on and an OS shutdown stops the instance."
  }
  assert {
    condition = (
      aws_launch_template.workstation.image_id == "ami-0123456789abcdef0" &&
      data.aws_ssm_parameter.al2023.name == "/aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64" &&
      aws_instance.workstation.launch_template[0].version == "1"
    )
    error_message = "The AL2023 image comes from the public parameter and is pinned in the launch template version."
  }
  assert {
    condition     = aws_launch_template.workstation.user_data == base64encode("#cloud-config\nruncmd: []\n")
    error_message = "The launch template carries the cloud-init user data."
  }
}

run "root_volume_is_encrypted_gp3_with_the_workstation_key" {
  command = plan

  assert {
    condition = (
      length(aws_launch_template.workstation.block_device_mappings) == 1 &&
      aws_launch_template.workstation.block_device_mappings[0].ebs[0].volume_type == "gp3" &&
      aws_launch_template.workstation.block_device_mappings[0].ebs[0].encrypted == "true" &&
      aws_launch_template.workstation.block_device_mappings[0].ebs[0].kms_key_id == aws_kms_key.workstation.arn
    )
    error_message = "The only block device is gp3, encrypted with the workstation key."
  }
  assert {
    condition = (
      aws_kms_key.workstation.enable_key_rotation == true &&
      aws_kms_key.workstation.rotation_period_in_days == 90 &&
      aws_kms_key.workstation.multi_region == false &&
      aws_kms_alias.workstation.name == "alias/uid-dev-ec2"
    )
    error_message = "alias/uid-dev-ec2 is a single-Region key rotating every 90 days."
  }
  assert {
    condition = contains(
      [for s in jsondecode(aws_kms_key.workstation.policy).Statement : s.Sid if s.Effect == "Allow" && try(s.Principal.Service, "") == "logs.us-west-2.amazonaws.com"],
      "AllowCloudWatchLogsForTheSessionLogGroup"
    )
    error_message = "The key policy admits CloudWatch Logs for the session log group only."
  }
  assert {
    condition = alltrue([
      for s in jsondecode(aws_kms_key.workstation.policy).Statement :
      s.Effect == "Deny" || s.Sid == "EnableIamPolicies" || try(s.Condition.ArnEquals["kms:EncryptionContext:aws:logs:arn"], "") == "arn:aws:logs:us-west-2:705157108110:log-group:/uid-dev-ec2/sessions"
    ])
    error_message = "Every allow beyond IAM delegation is bound to the session log group."
  }
  assert {
    condition = (
      aws_cloudwatch_log_group.sessions.name == "/uid-dev-ec2/sessions" &&
      aws_cloudwatch_log_group.sessions.kms_key_id == aws_kms_key.workstation.arn &&
      aws_cloudwatch_log_group.sessions.retention_in_days >= 90
    )
    error_message = "The session log group is encrypted with the workstation key and retained."
  }
}

run "security_group_has_no_ingress_and_narrow_egress" {
  command = plan

  assert {
    condition     = length(aws_security_group.workstation.ingress) == 0
    error_message = "The security group has no ingress rule."
  }
  assert {
    condition     = aws_security_group.workstation.vpc_id == "vpc-05d3e6ccb65d2d11c"
    error_message = "The security group is in the devops VPC."
  }
  assert {
    condition = (
      aws_vpc_security_group_egress_rule.https.ip_protocol == "tcp" &&
      aws_vpc_security_group_egress_rule.https.from_port == 443 &&
      aws_vpc_security_group_egress_rule.https.to_port == 443 &&
      aws_vpc_security_group_egress_rule.https.cidr_ipv4 == "0.0.0.0/0"
    )
    error_message = "Internet egress is TCP 443 only."
  }
  assert {
    condition = (
      aws_vpc_security_group_egress_rule.devops_vpc.cidr_ipv4 == "10.192.6.0/23" &&
      aws_vpc_security_group_egress_rule.devops_vpc.ip_protocol == "-1"
    )
    error_message = "The devops VPC 10.192.6.0/23 is fully reachable."
  }
  assert {
    condition = alltrue([
      for p in ["udp", "tcp"] :
      aws_vpc_security_group_egress_rule.dns[p].cidr_ipv4 == "10.192.6.2/32" &&
      aws_vpc_security_group_egress_rule.dns[p].from_port == 53 &&
      aws_vpc_security_group_egress_rule.dns[p].to_port == 53
    ]) && length(aws_vpc_security_group_egress_rule.dns) == 2
    error_message = "DNS egress goes only to the VPC resolver."
  }
}

run "instance_role_is_least_privilege" {
  command = plan

  assert {
    condition = (
      aws_iam_role.instance.name == "uid-dev-ec2-instance" &&
      aws_iam_instance_profile.workstation.name == "uid-dev-ec2-instance" &&
      jsondecode(aws_iam_role.instance.assume_role_policy).Statement[0].Principal.Service == "ec2.amazonaws.com"
    )
    error_message = "Role and profile uid-dev-ec2-instance are assumable by EC2 only."
  }
  assert {
    condition = toset([for s in jsondecode(aws_iam_role_policy.instance.policy).Statement : s.Sid]) == toset([
      "SsmAgentCore",
      "SessionManagerChannels",
      "RunCommandMessages",
      "WriteTheSessionLogGroup",
      "DescribeLogGroups",
      "DecryptSessionDataOfAnInstance",
      "ListTheGitStoreBuckets",
      "ReadWriteGitObjects",
      "ReadMirrorObjects",
      "UseTheGitKeyThroughS3",
    ])
    error_message = "The instance policy has exactly the least-privilege statements."
  }
  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.instance.policy).Statement :
      s.Effect == "Allow" && alltrue([
        for a in flatten([s.Action]) :
        can(regex("^(ssm|ssmmessages|ec2messages):[A-Z]", a)) ||
        contains(["logs:CreateLogStream", "logs:DescribeLogStreams", "logs:PutLogEvents", "logs:DescribeLogGroups", "s3:GetBucketLocation", "s3:ListBucket", "s3:GetObject", "s3:PutObject", "s3:DeleteObject", "kms:Decrypt", "kms:GenerateDataKey"], a)
      ])
    ])
    error_message = "The instance role allows only SSM agent, session log, uid-git S3 and key actions (no wildcards, no EC2, no IAM, no STS)."
  }
  assert {
    condition = alltrue([
      for s in jsondecode(aws_iam_role_policy.instance.policy).Statement :
      s.Resource == "*" ? alltrue([for a in flatten([s.Action]) : can(regex("^(ssm|ssmmessages|ec2messages):", a))]) : true
    ])
    error_message = "Only SSM agent actions use Resource *."
  }
  assert {
    condition = one([
      for s in jsondecode(aws_iam_role_policy.instance.policy).Statement : s if s.Sid == "ReadMirrorObjects"
    ]).Action == "s3:GetObject"
    error_message = "The mirror is read only."
  }
  assert {
    condition = (
      one([for s in jsondecode(aws_iam_role_policy.instance.policy).Statement : s if s.Sid == "UseTheGitKeyThroughS3"]).Condition.StringEquals["kms:ViaService"] == "s3.us-west-2.amazonaws.com" &&
      one([for s in jsondecode(aws_iam_role_policy.instance.policy).Statement : s if s.Sid == "UseTheGitKeyThroughS3"]).Condition["ForAnyValue:StringEquals"]["kms:ResourceAliases"] == "alias/uid-git"
    )
    error_message = "The uid-git key is usable only through S3 and only by alias/uid-git."
  }
  assert {
    condition = one([
      for s in jsondecode(aws_iam_role_policy.instance.policy).Statement : s if s.Sid == "DecryptSessionDataOfAnInstance"
    ]).Resource == aws_kms_key.workstation.arn
    error_message = "Session data decryption is bound to the workstation key."
  }
}

run "nightly_stop_uses_its_own_minimal_role" {
  command = plan

  assert {
    condition = (
      aws_scheduler_schedule.nightly_stop.target[0].arn == "arn:aws:scheduler:::aws-sdk:ec2:stopInstances" &&
      jsondecode(aws_scheduler_schedule.nightly_stop.target[0].input).InstanceIds == ["i-0123456789abcdef0"] &&
      aws_scheduler_schedule.nightly_stop.state == "ENABLED"
    )
    error_message = "The nightly schedule stops the workstation."
  }
  assert {
    condition = (
      length(jsondecode(aws_iam_role_policy.scheduler.policy).Statement) == 1 &&
      jsondecode(aws_iam_role_policy.scheduler.policy).Statement[0].Action == "ec2:StopInstances" &&
      jsondecode(aws_iam_role_policy.scheduler.policy).Statement[0].Resource == "arn:aws:ec2:us-west-2:705157108110:instance/i-0123456789abcdef0" &&
      jsondecode(aws_iam_role.scheduler.assume_role_policy).Statement[0].Principal.Service == "scheduler.amazonaws.com" &&
      jsondecode(aws_iam_role.scheduler.assume_role_policy).Statement[0].Condition.StringEquals["aws:SourceArn"] == "arn:aws:scheduler:us-west-2:705157108110:schedule/default/uid-dev-ec2-nightly-stop"
    )
    error_message = "The scheduler role may only stop this instance and trusts only its schedule."
  }
}

run "session_documents_are_custom_and_required" {
  command = plan

  assert {
    condition = (
      jsondecode(aws_ssm_document.shell.content).sessionType == "Standard_Stream" &&
      jsondecode(aws_ssm_document.shell.content).inputs.runAsEnabled == true &&
      jsondecode(aws_ssm_document.shell.content).inputs.runAsDefaultUser == "uiddev" &&
      jsondecode(aws_ssm_document.shell.content).inputs.cloudWatchEncryptionEnabled == true &&
      jsondecode(aws_ssm_document.shell.content).inputs.cloudWatchStreamingEnabled == true &&
      jsondecode(aws_ssm_document.shell.content).inputs.cloudWatchLogGroupName == "/uid-dev-ec2/sessions" &&
      jsondecode(aws_ssm_document.shell.content).inputs.kmsKeyId == aws_kms_key.workstation.arn &&
      jsondecode(aws_ssm_document.shell.content).inputs.idleSessionTimeout == "20"
    )
    error_message = "The shell document runs as uiddev, encrypts session data and streams encrypted logs."
  }
  assert {
    condition = (
      aws_ssm_document.shell.name == "uid-dev-ec2-shell" &&
      aws_ssm_document.shell.name != "SSM-SessionManagerRunShell" &&
      jsondecode(aws_ssm_document.port_forward.content).sessionType == "Port" &&
      jsondecode(aws_ssm_document.port_forward.content).parameters.portNumber.allowedPattern == "^(4173|4174|4176|5173)$"
    )
    error_message = "Custom documents only; port forwarding admits the approved ports only."
  }
  assert {
    condition = one([
      for s in jsondecode(aws_iam_policy.operator.policy).Statement : s if s.Sid == "DenyOtherSessionDocuments"
      ]).Effect == "Deny" && toset(one([
        for s in jsondecode(aws_iam_policy.operator.policy).Statement : s if s.Sid == "DenyOtherSessionDocuments"
      ]).NotResource) == toset([
      "arn:aws:ec2:us-west-2:705157108110:instance/*",
      "arn:aws:ssm:us-west-2:705157108110:managed-instance/*",
      "arn:aws:ssm:us-west-2:705157108110:document/uid-dev-ec2-shell",
      "arn:aws:ssm:us-west-2:705157108110:document/uid-dev-ec2-port-forward",
    ])
    error_message = "The operator policy denies every session document other than the two custom ones."
  }
  assert {
    condition = alltrue(flatten([
      for p in values(jsondecode(aws_ssm_document.egress_grant.content).parameters) : [
        for bad in ["pypi.org' ; id ; '", "x$(id)xxxxxx", "x`id`xxxxxxx", "x\\\"idxxxxxx", "op-0123456789abcdef\nid"] :
        !can(regex(p.allowedPattern, bad))
      ]
    ]))
    error_message = "Egress grant parameters reject quotes, dollar signs, backticks, backslashes and newlines."
  }
  assert {
    condition = (
      can(regex(jsondecode(aws_ssm_document.egress_grant.content).parameters.name.allowedPattern, "pypi.org")) &&
      can(regex(jsondecode(aws_ssm_document.egress_grant.content).parameters.until.allowedPattern, "+4h")) &&
      can(regex(jsondecode(aws_ssm_document.egress_grant.content).parameters.until.allowedPattern, "2026-12-11T08:00:00Z")) &&
      can(regex(jsondecode(aws_ssm_document.egress_grant.content).parameters.operatorId.allowedPattern, "op-0123456789abcdef")) &&
      !can(regex(jsondecode(aws_ssm_document.egress_grant.content).parameters.operatorId.allowedPattern, "owner@example.com"))
    )
    error_message = "Egress grant parameters admit a DNS name, an expiry and an opaque operator id, never an email."
  }
  assert {
    condition = (
      jsondecode(aws_ssm_document.security_report.content).mainSteps[0].inputs.runCommand == ["/usr/local/sbin/uid-security-report --format {{ format }}"] &&
      jsondecode(aws_ssm_document.security_report.content).parameters.format.allowedValues == ["text", "json"]
    )
    error_message = "The report document wraps uid-security-report with text or JSON output."
  }
}

run "tags_are_complete" {
  command = plan

  assert {
    condition = alltrue([
      for t in [aws_instance.workstation.tags, aws_kms_key.workstation.tags, aws_security_group.workstation.tags, aws_iam_role.instance.tags, aws_cloudwatch_log_group.sessions.tags, aws_launch_template.workstation.tags] :
      t.Application == "uid-dev-ec2" && t.Environment == "at" && t.Source == "aws/terraform/repos/utahdts/uid-portal/stacks/dev-workstation/at" && length(t.Purpose) > 0
    ])
    error_message = "Every resource carries Application, Environment, Source and Purpose."
  }
}

run "rejects_unapproved_subnet" {
  command = plan
  variables {
    subnet_id = "subnet-00000000000000000"
  }
  expect_failures = [var.subnet_id]
}

run "rejects_other_vpc" {
  command = plan
  variables {
    vpc_id = "vpc-00000000000000000"
  }
  expect_failures = [var.vpc_id]
}

run "rejects_non_cloud_config_user_data" {
  command = plan
  variables {
    user_data = "#!/bin/sh\necho\n"
  }
  expect_failures = [var.user_data]
}

run "rejects_root_as_session_user" {
  command = plan
  variables {
    session_run_as_user = "root"
  }
  expect_failures = [var.session_run_as_user]
}
