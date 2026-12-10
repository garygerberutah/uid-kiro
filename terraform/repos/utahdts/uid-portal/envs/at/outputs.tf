output "api_gateway_url" {
  value = module.stack.api_gateway_url
}

output "runtime_permissions_boundary_review" {
  value = module.stack.runtime_permissions_boundary_review
}

output "api_gateway_name" {
  value = module.stack.api_gateway_name
}

output "api_gateway_custom_domain_target" {
  value = module.stack.api_gateway_custom_domain_target
}

output "api_gateway_id" {
  value = module.stack.api_gateway_id
}

output "api_gateway_routes" {
  value = module.stack.api_gateway_routes
}

output "portal_api_url" {
  value = module.stack.portal_api_url
}

output "portal_routes" {
  value = module.stack.portal_routes
}
output "function_names" {
  value = module.stack.function_names
}

output "lambda_vpc_config" {
  value = module.stack.lambda_vpc_config
}

output "reserved_concurrency_total" {
  value = module.stack.reserved_concurrency_total
}

output "dashboard_url" {
  value = module.stack.dashboard_url
}

output "buckets" {
  value = module.stack.buckets
}

output "release_orchestration" {
  value = module.stack.release_orchestration
}

output "oidc_host_config" {
  value = module.stack.oidc_host_config
}

output "kms_key_arns" {
  description = "Repository-owned AT keys by purpose. Record logs, storage and session-secrets as kms_key_arn, storage_kms_key_arn and session_secrets_kms_key_arn."
  value       = module.kms_keys.key_arns
}
