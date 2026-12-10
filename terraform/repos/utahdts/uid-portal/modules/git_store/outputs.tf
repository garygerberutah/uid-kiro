output "git_bucket_name" {
  description = "The git store bucket; remotes are s3://<name>/<repository>."
  value       = aws_s3_bucket.this["git"].bucket
}

output "mirror_bucket_name" {
  description = "The dependency mirror bucket (P3)."
  value       = aws_s3_bucket.this["mirror"].bucket
}

output "access_log_bucket_name" {
  description = "The S3 server access log bucket of the git and mirror buckets."
  value       = aws_s3_bucket.this["logs"].bucket
}

output "bucket_arns" {
  description = "ARNs of the git, mirror and logs buckets, for the instance role policy of the dev_workstation stack."
  value       = { for k, bucket in aws_s3_bucket.this : k => bucket.arn }
}

output "kms_key_arn" {
  description = "The uid-git customer managed key. Identity policies of admitted principals grant its use through S3."
  value       = aws_kms_key.git.arn
}

output "kms_alias_name" {
  description = "Alias of the uid-git key."
  value       = aws_kms_alias.git.name
}

output "break_glass_role_arn" {
  description = "The MFA-only break-glass role."
  value       = aws_iam_role.break_glass.arn
}

output "protected_object_arns" {
  description = "Object ARN patterns only the owner SSO role may write or delete."
  value       = local.protected_object_arns
}
