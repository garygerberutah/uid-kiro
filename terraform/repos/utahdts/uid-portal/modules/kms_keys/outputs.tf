output "key_arns" {
  description = "Key ARNs by purpose (logs, storage, session-secrets). Record them in the AT tfvars as kms_key_arn, storage_kms_key_arn and session_secrets_kms_key_arn."
  value       = { for purpose, key in aws_kms_key.this : purpose => key.arn }
}

output "alias_names" {
  value = { for purpose, alias in aws_kms_alias.this : purpose => alias.name }
}
