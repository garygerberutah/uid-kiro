output "git_remote_base" {
  description = "Remote base URL; a repository remote is <base>/<repository>."
  value       = "s3://${module.git_store.git_bucket_name}"
}

output "git_bucket_name" {
  description = "The git store bucket."
  value       = module.git_store.git_bucket_name
}

output "mirror_bucket_name" {
  description = "The dependency mirror bucket."
  value       = module.git_store.mirror_bucket_name
}

output "access_log_bucket_name" {
  description = "The access-log bucket."
  value       = module.git_store.access_log_bucket_name
}

output "kms_key_arn" {
  description = "The uid-git key."
  value       = module.git_store.kms_key_arn
}

output "break_glass_role_arn" {
  description = "The MFA-only break-glass role."
  value       = module.git_store.break_glass_role_arn
}

output "protected_object_arns" {
  description = "Object ARN patterns only the owner SSO role may write."
  value       = module.git_store.protected_object_arns
}
