output "api_gateway_url" {
  description = "Custom-domain URL for the single host-gated HTTP API."
  value       = module.portal_api.invoke_url
}

output "api_gateway_name" {
  value = module.portal_api.api_name
}

output "api_gateway_custom_domain_target" {
  description = "Regional API Gateway origin hostname for the separately owned edge distribution."
  value       = module.portal_api.custom_domain_target
}

output "api_gateway_id" {
  value = module.portal_api.api_id
}

output "api_gateway_routes" {
  description = "All route keys on the one physical HTTP API."
  value       = module.portal_api.routes
}

# Compatibility aliases for existing operators. These all describe the same
# single gateway; no licensee-specific API outputs remain.
output "portal_api_url" {
  value = module.portal_api.custom_domain_url
}

output "portal_api_id" {
  value = module.portal_api.api_id
}

output "portal_routes" {
  description = "Compatibility alias for api_gateway_routes."
  value       = module.portal_api.routes
}

output "function_names" {
  value = { for id, f in module.function : id => f.function_name }
}

output "lambda_vpc_config" {
  description = "Non-sensitive canonical VPC contract expected on every live Lambda alias."
  value = {
    vpc_id             = module.network.vpc_id
    vpc_ipv4_cidr      = module.network.vpc_ipv4_cidr
    subnet_ids         = sort(module.network.private_subnet_ids)
    security_group_ids = sort(module.network.lambda_security_group_ids)
  }
}

output "reserved_concurrency_total" {
  description = "Concurrency reserved by this stack; compare with the account quota and other workloads before apply."
  value = sum([
    for id, f in local.all_functions :
    try(f.vpc, local.defaults.vpc) && local.function_enabled[id]
    ? (
      contains(keys(local.scheduled_functions), id)
      ? 1
      : try(f.concurrency, var.per_function_reserved_concurrency)
    )
    : 0
  ]) + (var.release_orchestration == null ? 0 : 2)
}

output "log_groups" {
  value = { for id, f in module.function : id => f.log_group }
}

output "alert_topic_arn" {
  value = module.alerting.alert_topic_arn
}

output "dead_letter_queue" {
  description = "The stack's dead-letter queue; the AT root attaches its TLS-only policy."
  value = {
    arn = module.alerting.dlq_arn
    url = module.alerting.dlq_url
  }
}

output "dashboard_url" {
  value = "https://${var.region}.console.aws.amazon.com/cloudwatch/home?region=${var.region}#dashboards:name=${module.observability.dashboard_name}"
}

output "buckets" {
  value = {
    uploads   = module.storage.upload_bucket
    downloads = module.storage.download_bucket
    artifacts = module.storage.artifact_bucket
  }
}

output "runtime_permissions_boundary_review" {
  description = "Per-profile policy caps for independent bootstrap review; never provisioned by application Terraform."
  value = var.env_name == "at" ? merge(
    module.iam.permissions_boundary_review,
    { scheduler = module.scheduling.permissions_boundary_review },
  ) : {}
}

output "release_orchestration" {
  description = "Managed coordinator interfaces, or null until reviewed roles enable them."
  value = var.release_orchestration == null ? null : {
    release_state_machine_arn = module.release_orchestration[0].release_state_machine_arn
    health_state_machine_arn  = module.release_orchestration[0].health_state_machine_arn
    evidence_activity_arn     = module.release_orchestration[0].evidence_activity_arn
    validator_version_arn     = module.release_orchestration[0].validator_version_arn
    validator_ingress         = module.release_orchestration[0].validator_ingress
    invoke_policy_review      = module.release_orchestration[0].reviewed_invoke_policy_inputs
  }
}

output "oidc_host_config" {
  description = "Non-secret provider contract bound to the reviewed root app files."
  value = {
    ping_hosts = local.oidc_hosts.ping
    entra      = var.oidc_entra == null ? null : merge(var.oidc_entra, { hosts = local.oidc_hosts.entra })
  }
}

output "session_sealing_role_arns" {
  description = "Execution roles of the functions that seal session secrets. The AT session-secrets key policy admits exactly these; a production key owner grants the same."
  value       = local.session_sealing_role_arns
}
