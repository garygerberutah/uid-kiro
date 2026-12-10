# ---------------------------------------------------------------------------
# at environment.
#
# The stack itself lives in modules/api_environment and is identical across environments.
# This file only forwards variables, so a change to the architecture is made
# once rather than three times and cannot drift between environments.
# ---------------------------------------------------------------------------

module "stack" {
  source = "../../modules/api_environment"

  forms_notify_new            = var.forms_notify_new
  nexus_commissioner_name     = var.nexus_commissioner_name
  nexus_director_name         = var.nexus_director_name
  env_name                    = "at"
  app_root                    = var.app_root
  region                      = var.region
  aws_account_id              = var.aws_account_id
  offline_provider_validation = var.offline_provider_validation
  release_version             = var.release_version
  build_time                  = var.build_time
  log_level                   = var.log_level

  runtime_permissions_boundary_arn = var.runtime_permissions_boundary_arn

  vpc_id                            = var.vpc_id
  vpc_ipv4_cidr                     = var.vpc_ipv4_cidr
  private_subnet_ids                = var.private_subnet_ids
  lambda_security_group_ids         = var.lambda_security_group_ids
  private_route_table_ids           = var.private_route_table_ids
  database_security_group_id        = var.database_security_group_id
  snap_database_security_group_id   = var.snap_database_security_group_id
  oracle_database_security_group_id = var.oracle_database_security_group_id
  oracle_database_port              = var.oracle_database_port
  existing_interface_endpoint_security_group_ids = (
    var.existing_interface_endpoint_security_group_ids
  )

  db_proxy_host                     = var.db_proxy_host
  allow_cluster_db_host             = var.allow_cluster_db_host
  db_port                           = var.db_port
  db_name                           = var.db_name
  db_schema                         = var.db_schema
  per_function_reserved_concurrency = var.per_function_reserved_concurrency

  oidc_entra                  = var.oidc_entra
  oidc_issuer                 = var.oidc_issuer
  oidc_jwks_url               = var.oidc_jwks_url
  oidc_audience               = var.oidc_audience
  oidc_scope_claim            = var.oidc_scope_claim
  oidc_required_scopes        = var.oidc_required_scopes
  oidc_authorized_party_claim = var.oidc_authorized_party_claim
  oidc_authorized_party_value = var.oidc_authorized_party_value
  oidc_token_type_source      = var.oidc_token_type_source
  oidc_token_type_name        = var.oidc_token_type_name
  oidc_token_type_value       = var.oidc_token_type_value
  oidc_utah_id_claim          = var.oidc_utah_id_claim
  portal_origins              = var.portal_origins
  bff_callback_urls           = var.bff_callback_urls
  oidc_revocation_endpoint    = var.oidc_revocation_endpoint
  api_allowed_hosts           = var.api_allowed_hosts
  api_gateway_survivor_id     = var.api_gateway_survivor_id

  portal_secret_name        = var.portal_secret_name
  portal_secret_kms_key_arn = var.portal_secret_kms_key_arn
  sendgrid_secret_arn       = var.sendgrid_secret_arn
  snap_secret_name          = var.snap_secret_name
  snap_secret_kms_key_arn   = var.snap_secret_kms_key_arn
  snap_db_host              = var.snap_db_host
  snap_db_port              = var.snap_db_port
  snap_db_name              = var.snap_db_name
  snap_db_schema            = var.snap_db_schema

  oracle_admin_secret               = var.oracle_admin_secret
  oracle_admin_secret_kms_key_arn   = var.oracle_admin_secret_kms_key_arn
  licensee_sync_stale_seconds       = var.licensee_sync_stale_seconds
  licensee_sync_kill_settle_seconds = var.licensee_sync_kill_settle_seconds

  layer_zip_path      = var.layer_zip_path
  function_zip_path   = var.function_zip_path
  function_image_uris = var.function_image_uris

  api_gateway_name        = var.api_gateway_name
  portal_domain_name      = var.portal_domain_name
  portal_domain_ownership = var.portal_domain_ownership
  certificate_arn         = var.certificate_arn
  hosted_zone_id          = var.hosted_zone_id
  existing_bucket_names   = var.existing_bucket_names

  browser_origins = var.browser_origins

  portal_throttle_burst    = var.portal_throttle_burst
  portal_throttle_rate     = var.portal_throttle_rate
  portal_route_throttles   = var.portal_route_throttles
  licensee_throttle_burst  = var.licensee_throttle_burst
  licensee_throttle_rate   = var.licensee_throttle_rate
  licensee_route_throttles = var.licensee_route_throttles

  release_orchestration        = var.release_orchestration
  usage_metrics_scope          = var.usage_metrics_scope
  infrastructure_monitor_scope = var.infrastructure_monitor_scope
  scheduled_jobs_enabled       = var.scheduled_jobs_enabled
  scheduled_job_intervals      = var.scheduled_job_intervals

  email_from             = var.email_from
  portal_client_url      = var.portal_client_url
  sife_exclude_group_ids = var.sife_exclude_group_ids
  sife_captive_mailbox   = var.sife_captive_mailbox
  alert_emails           = var.alert_emails

  kms_key_arn                          = var.kms_key_arn
  storage_kms_key_arn                  = var.storage_kms_key_arn
  session_secrets_kms_key_arn          = var.session_secrets_kms_key_arn
  forms_malware_scan_role_arn          = var.forms_malware_scan_role_arn
  adopted_bucket_kms_key_arns          = var.adopted_bucket_kms_key_arns
  adopted_buckets_without_customer_kms = var.adopted_buckets_without_customer_kms
  log_retention_days                   = var.log_retention_days
  generated_object_days                = var.generated_object_days
  tags                                 = var.tags
}

# ---------------------------------------------------------------------------
# Repository-owned customer managed keys (AT only).
#
# Owner decision 2026-12-10, superseding D-093 for AT: three keys (logs,
# storage, session secrets) that rotate every 90 days. Production never calls
# this module; its root receives State-owned key ARNs.
#
# Deploy in two applies so the stack never names a key that does not exist:
#   1. With kms_key_arn, storage_kms_key_arn and session_secrets_kms_key_arn
#      null, apply creates the keys (output kms_key_arns).
#   2. Record those ARNs in terraform.tfvars, apply the runtime boundary
#      update from handoff/at/2026-12-10-kms-grant, and apply again.
# The check below warns if a recorded ARN is not the key this root owns.
# ---------------------------------------------------------------------------

locals {
  offline_provider_validation = var.offline_provider_validation
}

# The key module uses the root's default provider; module.stack keeps its own
# configuration. Same account guard and offline-validation escape hatch.
provider "aws" {
  region                      = var.region
  allowed_account_ids         = local.offline_provider_validation ? null : [var.aws_account_id]
  skip_credentials_validation = local.offline_provider_validation
  skip_requesting_account_id  = local.offline_provider_validation
  skip_metadata_api_check     = local.offline_provider_validation
}

module "kms_keys" {
  source = "../../modules/kms_keys"

  region                      = var.region
  aws_account_id              = var.aws_account_id
  release_orchestration       = var.release_orchestration
  forms_malware_scan_role_arn = var.forms_malware_scan_role_arn
  session_secret_role_arns    = module.stack.session_sealing_role_arns
  tags                        = var.tags
}

# TLS-only policies of the stack's alerts topic and dead-letter queue. AT
# only (owner decision 2026-12-10); production receives them through the
# State handoff, so no module production reaches declares them.
module "alerting_transport" {
  source = "../../modules/alerting/transport"

  name_prefix    = "uid-portal-at"
  region         = var.region
  aws_account_id = var.aws_account_id
  topic_arn      = module.stack.alert_topic_arn
  dlq_arn        = module.stack.dead_letter_queue.arn
  dlq_url        = module.stack.dead_letter_queue.url
}

check "recorded_key_arns_are_this_roots_keys" {
  assert {
    condition = alltrue([
      for pair in [
        [var.kms_key_arn, "logs"],
        [var.storage_kms_key_arn, "storage"],
        [var.session_secrets_kms_key_arn, "session-secrets"],
      ] : pair[0] == null || pair[0] == module.kms_keys.key_arns[pair[1]]
    ])
    error_message = "A recorded key ARN is not the matching key in module.kms_keys; copy terraform output kms_key_arns into terraform.tfvars."
  }
}
