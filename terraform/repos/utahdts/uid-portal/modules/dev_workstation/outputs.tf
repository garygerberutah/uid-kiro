output "instance_id" {
  description = "The uid-dev-ec2 instance."
  value       = aws_instance.workstation.id
}

output "instance_role_arn" {
  description = "The instance role admitted by the uid-git bucket and key policies."
  value       = aws_iam_role.instance.arn
}

output "instance_profile_name" {
  description = "The instance profile."
  value       = aws_iam_instance_profile.workstation.name
}

output "security_group_id" {
  description = "The workstation security group (no ingress)."
  value       = aws_security_group.workstation.id
}

output "launch_template_id" {
  description = "The launch template that pins the image."
  value       = aws_launch_template.workstation.id
}

output "image_id" {
  description = "The AMI pinned in the launch template."
  value       = aws_launch_template.workstation.image_id
}

output "kms_key_arn" {
  description = "The workstation key (alias/uid-dev-ec2)."
  value       = aws_kms_key.workstation.arn
}

output "kms_alias_name" {
  description = "Alias of the workstation key."
  value       = aws_kms_alias.workstation.name
}

output "session_log_group_name" {
  description = "Encrypted log group of sessions and commands."
  value       = aws_cloudwatch_log_group.sessions.name
}

output "session_document_names" {
  description = "Custom session documents: the shell and port forwarding."
  value       = { shell = aws_ssm_document.shell.name, port_forward = aws_ssm_document.port_forward.name }
}

output "command_document_names" {
  description = "Run Command documents: the security report and egress grants."
  value       = { security_report = aws_ssm_document.security_report.name, egress_grant = aws_ssm_document.egress_grant.name }
}

output "operator_policy_name" {
  description = "Customer managed policy for the owner's permission set (Identity Center customer managed policy reference)."
  value       = aws_iam_policy.operator.name
}

output "nightly_stop_schedule_name" {
  description = "The nightly stop schedule."
  value       = aws_scheduler_schedule.nightly_stop.name
}
