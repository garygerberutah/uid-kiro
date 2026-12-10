# ---------------------------------------------------------------------------
# at environment values.
#
# Live inventory on 2026-08-17 confirmed that AT deliberately shares the dev
# account, VPC, databases and SIFE buckets. The concrete identifiers below are
# observed account facts rather than names inferred from the dev convention.
# ---------------------------------------------------------------------------

region         = "us-west-2"
log_level      = "INFO"
aws_account_id = "705157108110"

# --- REQUIRED: existing network ---------------------------------------------
vpc_id                     = "vpc-05d3e6ccb65d2d11c"
vpc_ipv4_cidr              = "10.192.6.0/23"
private_subnet_ids         = ["subnet-0c6272b1eea00003c", "subnet-0a1e2c8e6751b6833"]
lambda_security_group_ids  = ["sg-01e9d097e3d7585ea"]
private_route_table_ids    = ["rtb-05baf67fbb981e644", "rtb-09559281d3a188e63"]
database_security_group_id = "sg-0637efea445216701"

# Live inventory on 2026-08-18 found no Secrets Manager, Logs, Lambda, KMS,
# X-Ray or S3 endpoint. The remaining interface endpoints serve GuardDuty Data,
# RDS Data and a custom PrivateLink service; none is an application dependency
# to adopt here. External AWS-service calls require the separately repaired and
# verified egress path. See F-15 for the exact read-only endpoint inventory.
existing_interface_endpoint_security_group_ids = []

# REQUIRED: adopt the existing SIFE buckets. Creating replacements strands all
# files in flight without producing an API error (D-006).
existing_bucket_names = {
  uploads   = "uid-dev-sife-files"
  downloads = "uid-dev-sife-download-files"
}

# Repository-owned AT keys (module.kms_keys; 90-day rotation). Null on the
# first apply, which creates them. Then record `terraform output kms_key_arns`
# here (logs -> kms_key_arn, storage -> storage_kms_key_arn, session-secrets ->
# session_secrets_kms_key_arn), apply the runtime boundary update in
# handoff/at/2026-12-10-kms-grant, and apply again.
kms_key_arn                 = null
session_secrets_kms_key_arn = null

# Record any customer-managed default key used by each adopted bucket. Empty is
# correct only after confirming the bucket uses SSE-S3/the AWS-managed key.
storage_kms_key_arn                  = null
adopted_bucket_kms_key_arns          = {}
adopted_buckets_without_customer_kms = ["uploads", "downloads"]

# GuardDuty Malware Protection plan role, created by the IAM owner (D-071,
# D-079; handoff/at/2026-11-03-forms-malware-scan). Only it may tag scan results.
forms_malware_scan_role_arn = "arn:aws:iam::705157108110:role/uid-insureu-at-forms-malware-scan"

# --- REQUIRED: existing database --------------------------------------------
# The RDS Proxy endpoint. The Elastic Beanstalk app read this from DB_PROXY_HOST;
# application-dev.properties currently defaults it to the CLUSTER endpoint
# (uid-dev-postgresqlv2.cluster-....rds.amazonaws.com), which bypasses the proxy.
# Put the proxy endpoint here, not the cluster endpoint.
db_proxy_host = "uid-dev-portal-proxy.proxy-cxk41gv3busd.us-west-2.rds.amazonaws.com"
db_name       = "insureu"
db_schema     = "uid_portal"

# --- database secret --------------------------------------------------------
portal_secret_name  = "arn:aws:secretsmanager:us-west-2:705157108110:secret:dev/postgres/portal/rotate-w0w68d"
sendgrid_secret_arn = "arn:aws:secretsmanager:us-west-2:705157108110:secret:prod/sendgrid/new-ri9tTm"

# --- identity ---------------------------------------------------------------
oidc_issuer        = "https://sso.mylogin.utah.gov:443/am/oauth2"
oidc_utah_id_claim = "legacy_sub"
api_allowed_hosts  = ["api.uid-dev.utah.gov"]
# Cloud IAM confirmed this exact shared AT/production Ping access-token
# contract for the public SPA client. These are non-secret verification facts,
# not credentials. Keep every value exact; changing one requires a fresh token
# sample and IAM review under D-026. The authorized-party and token-type
# values were corrected on 2026-09-16 from fresh samples: MyLogin emits
# `client_id` and the payload claim `tokenName=access_token`, never `azp`
# or a protected `typ=at+jwt` header.
oidc_audience               = "7ZokREaGUFCgJprj3JX48Aa2tsrbsRbFwgeE"
oidc_scope_claim            = "scope"
oidc_required_scopes        = ["openid", "profile", "email", "directory"]
oidc_authorized_party_claim = "client_id"
oidc_authorized_party_value = "7ZokREaGUFCgJprj3JX48Aa2tsrbsRbFwgeE"
oidc_token_type_source      = "claim"
oidc_token_type_name        = "tokenName"
oidc_token_type_value       = "access_token"

# --- edge -------------------------------------------------------------------
# The attended 2026-08-19 apply created this reviewed survivor before failing
# on the external domain routing mode and dashboard body. Bind every recovery
# plan to that exact API instead of allowing another fresh create.
api_gateway_survivor_id = "ler9ythto0"
api_gateway_name        = "uid-dev-api-gateway"

# The UI stays on the existing CloudFront distribution at insureu.*.
# The browser calls this API custom domain directly; CORS admits the exact
# UI origin below. DNS, certificates and CloudFront remain State-owned.
portal_domain_name      = "api.uid-dev.utah.gov"
portal_domain_ownership = "external"
certificate_arn         = "arn:aws:acm:us-west-2:705157108110:certificate/789fbf47-d890-4da4-b298-c8996dc1ea16"

# The State-owned custom-domain object is REGIONAL/TLS_1_2 with the reviewed
# certificate, but its routing mode must be mapping-only before the HTTP API can
# use it. Application Terraform reads the domain and may create only the root
# API mapping. It never creates, imports, tags, updates, replaces, or deletes
# the domain or DNS.
hosted_zone_id = ""

# One UI build serves insureu and the portal and nexus tenants of the
# multi-tenant distribution E27M1PAVF6U3YD; the API answers all three.
browser_origins   = ["https://insureu.uid-dev.utah.gov", "https://portal.uid-dev.utah.gov", "https://nexus.uid-dev.utah.gov", "https://forms.uid-dev.utah.gov"]
portal_client_url = "https://insureu.uid-dev.utah.gov"

# Read-only metadata verified on 2026-09-23. Schedules remain disabled until
# owner-managed schema migrations and runtime boundaries are in place.
# Oracle lineage and observer privileges are not yet verified; no inferred IDs.
infrastructure_monitor_scope = {
  postgres_proxies = ["uid-dev-portal-proxy"]
  distributions    = ["E3VBU8PSNYBN8D", "E27M1PAVF6U3YD"]
  log_prefixes     = ["/aws/lambda/uid-portal-at-"]
  alarm_prefixes   = ["uid-portal-at-"]
  health_checks = {
    "distribution:E3VBU8PSNYBN8D"           = "https://insureu.uid-dev.utah.gov/"
    "tenant:dt_3JhyX5qNRHNp5QrrB5cn86Q39TH" = "https://portal.uid-dev.utah.gov/"
    "tenant:dt_3Kkj4w0y9FlJpFMAi0iHqCrVKIC" = "https://nexus.uid-dev.utah.gov/nexus"
  }
}

# AT PostgreSQL always uses the same approved proxy and credential secret.
# Both schemas are verified in insureu; never bypass proxy pooling.
snap_secret_name                = "arn:aws:secretsmanager:us-west-2:705157108110:secret:dev/postgres/portal/rotate-w0w68d"
snap_db_host                    = "uid-dev-portal-proxy.proxy-cxk41gv3busd.us-west-2.rds.amazonaws.com"
snap_database_security_group_id = "sg-0637efea445216701"
snap_db_name                    = "insureu"
snap_db_schema                  = "snapproxy"

# AT mirrors production after the change over: no Oracle. The devops Oracle
# database is being removed (2026-10-15), so no Oracle secret, security group
# or watchdog is configured. Keep licensee_fast_sync disabled until its data
# comes from Vertafore directly and the SendGrid and egress probes pass.
oracle_admin_secret               = ""
oracle_database_security_group_id = ""
oracle_database_port              = 1521
licensee_sync_stale_seconds       = 7200
licensee_sync_kill_settle_seconds = 10

# --- packaging --------------------------------------------------------------
layer_zip_path    = "../../assets/layer-placeholder.zip"
function_zip_path = "../../assets/lambda-placeholder.zip"

# --- capacity ---------------------------------------------------------------
per_function_reserved_concurrency = 5

portal_throttle_burst = 200
portal_throttle_rate  = 100

# The report and the download bundle are the expensive routes: each one is a
# database scan plus an S3 write, so they get their own, much lower, budget.
portal_route_throttles = {
  sife_report          = { burst = 5, rate = 2 }
  sife_create_download = { burst = 10, rate = 5 }
}

# Per-route capacity protection for the licensee paths on the shared stage. The
# handler/database separately preserves the 60 requests/minute Utah-ID limit.
licensee_throttle_burst = 40
licensee_throttle_rate  = 10

licensee_route_throttles = {
  licensee_all_title_agents = { burst = 2, rate = 1 }
  licensee_all_uhe_agents   = { burst = 2, rate = 1 }
}

# --- scheduling -------------------------------------------------------------
# Reporting alone is enabled after V035 installation and verified publication
# from protected API run 37545876042. Collect usage every five minutes.
# Legacy jobs stay disabled until their source schedulers are stopped and
# each job's runtime acceptance gates pass. status_probe runs every five
# minutes so the public /status page has measurements (owner, 2026-10-15);
# the infrastructure observer stays timer-free and runs only when the health
# state machine invokes it.
scheduled_jobs_enabled = {
  dev_cost_collector       = true
  usage_reporter           = true
  infrastructure_probe     = false
  status_probe             = true
  sife_notification        = false
  forms_notification       = false
  forms_download_retention = false
  sife_retention_sweep     = false
  search_log_reaper        = false
  licensee_fast_sync       = false
}

scheduled_job_intervals = {
  dev_cost_collector       = 86400
  usage_reporter           = 300
  infrastructure_probe     = 300
  status_probe             = 300
  sife_notification        = 1800
  forms_notification       = 1800
  forms_download_retention = 7200
  sife_retention_sweep     = 90000
  search_log_reaper        = 7200
  licensee_fast_sync       = 1800
}

# --- misc -------------------------------------------------------------------
email_from             = "noreply@utah.gov"
sife_exclude_group_ids = [31]
sife_captive_mailbox   = "captive@utah.gov"
alert_emails           = []

log_retention_days    = 90
generated_object_days = 7

tags = {
  Owner      = "uid-portal"
  CostCenter = "uid"
  app        = "uid-dev-portal-api"
  contact    = "gary gerber"
  dept       = "uid"
  division   = "dts"
  elcid      = "id6901alaa"
  env        = "dev"
  # Modules expand this reviewed prefix to uid-dev-<resource_id>. Provider
  # defaults retain it as a fail-safe on taggable resources without a more
  # specific Name override.
  Name     = "uid-dev"
  security = "0"
}

# Reviewed bootstrap roles and verified probe version 10 from API run 37545876042.
# Bind validator/probe invocation versions through the separate reviewed IAM update
# after applying the exact saved coordinator plan; configuration is not deployment.
release_orchestration = {
  validator_role_arn = "arn:aws:iam::705157108110:role/uid-portal-at-release-validator"
  release_role_arn   = "arn:aws:iam::705157108110:role/uid-portal-at-release-execution"
  health_role_arn    = "arn:aws:iam::705157108110:role/uid-portal-at-release-health-execution"
  probe_version_arn  = "arn:aws:lambda:us-west-2:705157108110:function:uid-portal-at-infrastructure_probe:10"
}

# Existing sole API and distribution IDs verified read-only. V035 and reporting
# code are installed and verified; this candidate enables only usage collection.
usage_metrics_scope = {
  api_id        = "ler9ythto0"
  distributions = ["E3VBU8PSNYBN8D", "E27M1PAVF6U3YD"]
}

# The translate_text container image (D-080), pinned by digest. Terraform uses
# it only to create the function; deploy_lambda_code.py --image-function owns
# later image versions.
function_image_uris = {
  translate_text = "705157108110.dkr.ecr.us-west-2.amazonaws.com/uid-portal-at-functions@sha256:d2be9362e3e1cda1ef15fe5ed4d03ea2daf987724f7f6f983a5867acd9715205"
}

# Browser session (C5c). The portal's AT host and its sign-in callback route
# (ui/src/routing/routeTable.js). The revocation endpoint stays empty until
# Utah ID publishes one; logout still erases the refresh token.
portal_origins    = ["https://insureu.uid-dev.utah.gov"]
bff_callback_urls = ["https://insureu.uid-dev.utah.gov/login/callback"]
