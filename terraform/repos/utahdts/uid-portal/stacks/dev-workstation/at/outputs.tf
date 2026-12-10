output "instance_id" {
  description = "The uid-dev-ec2 instance."
  value       = module.dev_workstation.instance_id
}

output "instance_role_arn" {
  description = "The instance role admitted by uid-git."
  value       = module.dev_workstation.instance_role_arn
}

output "image_id" {
  description = "The AMI pinned in the launch template."
  value       = module.dev_workstation.image_id
}

output "kms_alias_name" {
  description = "Alias of the workstation key."
  value       = module.dev_workstation.kms_alias_name
}

output "session_log_group_name" {
  description = "Encrypted session and command log group."
  value       = module.dev_workstation.session_log_group_name
}

output "session_document_names" {
  description = "Custom session documents."
  value       = module.dev_workstation.session_document_names
}

output "command_document_names" {
  description = "Run Command documents."
  value       = module.dev_workstation.command_document_names
}

output "operator_policy_name" {
  description = "Customer managed policy to reference from the owner's permission set."
  value       = module.dev_workstation.operator_policy_name
}

output "user_data_bytes" {
  description = "Size of the rendered user data (EC2 limit 16384)."
  value       = length(local.user_data)
}
