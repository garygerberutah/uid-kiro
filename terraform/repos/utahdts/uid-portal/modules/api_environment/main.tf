# ---------------------------------------------------------------------------
# The whole environment, assembled from services/api/routes/routes.yaml.
#
# Every environment root validates this shared shape with different tfvars. AT
# is the one non-production deploy owner (dev shares its account and is blocked
# at plan time); production owns the one gateway in its separate account. The
# route list is read once, below, and all resources fan out from it.
#
# Read this file top to bottom and you can see exactly what the manifest turns
# into. Add a route to the YAML and it appears here on the next plan; nothing
# in this file names an individual endpoint.
# ---------------------------------------------------------------------------

terraform {
  required_version = ">= 1.10, < 2.0"
  required_providers {
    aws = { source = "hashicorp/aws", version = ">= 5.40, < 7.0" }
  }
}

provider "aws" {
  region = var.region

  # `terraform validate` needs the provider schema but should not need an AWS
  # identity. This escape hatch is deliberately opt-in and CI scopes it to the
  # no-plan validation step. Real plan/apply runs keep the account guard and
  # all normal credential checks because the variable defaults to false.
  allowed_account_ids         = var.offline_provider_validation ? null : [var.aws_account_id]
  skip_credentials_validation = var.offline_provider_validation
  skip_requesting_account_id  = var.offline_provider_validation
  skip_metadata_api_check     = var.offline_provider_validation

  default_tags {
    tags = local.tags
  }
}

# Provider configuration must be credential-free for `terraform validate`, but
# that mode is never a deploy mode. Unlike variable validation, this lifecycle
# condition is checked while constructing a plan, so even a committed tfvars
# change cannot silently plan/apply without the account guard.
resource "terraform_data" "reject_offline_provider_validation_in_plans" {
  lifecycle {
    precondition {
      condition = var.env_name != "at" || (
        var.aws_account_id == "705157108110" && var.region == "us-west-2" &&
        !var.allow_cluster_db_host &&
        var.db_proxy_host == local.approved_at_db_proxy_host &&
        var.snap_db_host == local.approved_at_db_proxy_host &&
        var.db_port == 5432 && var.snap_db_port == 5432 &&
        var.portal_secret_name == local.approved_at_db_secret_arn &&
        var.snap_secret_name == local.approved_at_db_secret_arn
      )
      error_message = "AT PostgreSQL must use uid-dev-portal-proxy on port 5432 and the exact approved portal rotation secret ARN for both portal and snapproxy. Direct-cluster overrides are forbidden."
    }

    precondition {
      condition     = !var.offline_provider_validation
      error_message = "offline_provider_validation is only for credential-free terraform init/validate; disable it before plan or apply."
    }

    # AT has a confirmed live operator subscription supplied by an ignored
    # local override. A clean CI plan must stop rather than interpret the
    # tracked empty list as authorization to delete that subscription.
    precondition {
      condition     = lower(var.env_name) != "at" || length(var.alert_emails) > 0
      error_message = "AT alert_emails is empty. Supply the approved ignored deployment override before planning so Terraform cannot delete the confirmed live alert subscription."
    }

    precondition {
      condition = !local.developer_email_only || (
        length(var.alert_emails) == 1 && alltrue([
          for address in var.alert_emails :
          can(regex("^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}$", address))
        ])
      )
      error_message = "Developer-only email delivery requires exactly one valid approved alert recipient. Supply the private AT override; no original message recipient may receive nonproduction mail."
    }

    precondition {
      condition = lower(var.env_name) != "at" || alltrue([
        lookup(var.tags, "app", "") == "uid-dev-portal-api",
        lookup(var.tags, "contact", "") == "gary gerber",
        lookup(var.tags, "dept", "") == "uid",
        lookup(var.tags, "division", "") == "dts",
        lookup(var.tags, "elcid", "") == "id6901alaa",
        lookup(var.tags, "env", "") == "dev",
        lookup(var.tags, "Name", "") == "uid-dev",
        lookup(var.tags, "security", "") == "0",
      ])
      error_message = "AT application resources must retain the reviewed UID-Dev organizational tag contract, including the uid-dev Name prefix."
    }
  }
}

locals {
  name_prefix = "uid-portal-${var.env_name}"

  # Owner-approved AT connection boundary, independent of tfvars/CLI overrides.
  # The proxy and its credential secret remain State-owned and read-only.
  approved_at_db_proxy_host = "uid-dev-portal-proxy.proxy-cxk41gv3busd.us-west-2.rds.amazonaws.com"
  approved_at_db_secret_arn = "arn:aws:secretsmanager:us-west-2:705157108110:secret:dev/postgres/portal/rotate-w0w68d"

  # AT is the sole deploy owner for this development account. Reuse its
  # approved private alarm recipient so app email and alarms share one inbox.
  # Production and the historical dev root do not enable this override.
  developer_email_only = var.env_name == "at" && var.aws_account_id == "705157108110"

  # This State-owned non-production domain is a read-only prerequisite, not an
  # application resource. Pin the reviewed contract independently of tfvars so
  # a CLI override cannot bless a different domain or certificate merely
  # because the live object happens to match the override.
  approved_nonprod_api_domain = "api.uid-dev.utah.gov"
  approved_nonprod_api_certificate_arn = (
    "arn:aws:acm:us-west-2:705157108110:certificate/789fbf47-d890-4da4-b298-c8996dc1ea16"
  )

  # Keep the existing portal module/resource addresses while allowing the
  # account-facing API name to follow the platform naming convention. An empty
  # override preserves the historical name in environments that have not yet
  # scheduled their rename.
  api_gateway_name = var.api_gateway_name != "" ? var.api_gateway_name : "${local.name_prefix}-portal"
  expected_api_gateway_name = (
    var.env_name == "prod" ? "uid-prod-api-gateway" : "uid-dev-api-gateway"
  )

  # Cloud IAM-approved Ping access-token contract shared by AT and production.
  # Pin it independently of tfvars so a CLI override cannot substitute a
  # different but merely nonempty audience, scope, client, or token type.
  #
  # The authorized-party and token-type halves were corrected on 2026-09-16
  # against the live provider. A MyLogin access token carries no `azp`: the
  # client travels in `client_id`, and the access-token discriminator is the
  # signed payload claim `tokenName`, under a generic `typ=JWT` header. RFC
  # 9068, which defines `typ=at+jwt`, requires `client_id` rather than `azp`
  # too, so the former pin could not have matched a compliant token either.
  # Evidence: the 2026-09-08 browser-token diagnostic in
  # docs/apigw-migration/03-local-dev.md, and AT `auth.denied` records naming
  # this exact check while every earlier clause passed. Audience and scope are
  # unchanged; live AT tokens satisfy both.
  approved_ping_audience               = "7ZokREaGUFCgJprj3JX48Aa2tsrbsRbFwgeE"
  approved_ping_scope_claim            = "scope"
  approved_ping_required_scopes        = toset(["openid", "profile", "email", "directory"])
  approved_ping_authorized_party_claim = "client_id"
  approved_ping_authorized_party_value = "7ZokREaGUFCgJprj3JX48Aa2tsrbsRbFwgeE"
  approved_ping_token_type_source      = "claim"
  approved_ping_token_type_name        = "tokenName"
  approved_ping_token_type_value       = "access_token"

  # API Gateway permits duplicate display names, so inventory both the tag
  # contract and every name this repository has used. The set union counts a
  # physical API only once when it matches more than one lookup.
  uid_portal_api_names = toset([
    "uid-dev-api-gateway",
    "uid-prod-api-gateway",
    "uid-portal-dev-portal",
    "uid-portal-dev-licensee",
    "uid-portal-at-portal",
    "uid-portal-at-licensee",
    "uid-portal-prod-portal",
    "uid-portal-prod-licensee",
  ])

  # Application inputs come from var.app_root; null keeps the legacy location.
  app_root        = var.app_root != null ? var.app_root : "${path.root}/../../../../../../.."
  manifest_source = yamldecode(file("${local.app_root}/services/api/routes/routes.yaml"))

  # `environments` limits an entry to some environments (AT-only tools such as
  # page edit requests). Absent means every environment. Everything below reads
  # only this environment's entries, so an AT-only route or worker is never
  # planned in production. shared/manifest.py for_environment is the same rule.
  manifest_environments = toset(["dev", "at", "prod"])
  manifest_entries      = concat(flatten([for api in values(local.manifest_source.apis) : api.routes]), local.manifest_source.scheduled)
  manifest = merge(local.manifest_source, {
    apis = {
      for api_name, api in local.manifest_source.apis : api_name => merge(api, {
        routes = [for r in api.routes : r if contains(try(r.environments, tolist(local.manifest_environments)), var.env_name)]
      })
    }
    scheduled = [for s in local.manifest_source.scheduled : s if contains(try(s.environments, tolist(local.manifest_environments)), var.env_name)]
  })

  # One app label per line. These files are the only provider-to-host mapping.
  oidc_apps = {
    ping  = compact(split("\n", file("${local.app_root}/apps-pingidp.csv")))
    entra = compact(split("\n", file("${local.app_root}/apps-entraid.csv")))
  }
  oidc_domain = var.env_name == "prod" ? "uid.utah.gov" : "uid-dev.utah.gov"
  oidc_hosts = {
    for provider, apps in local.oidc_apps :
    provider => [for app in apps : "${app}.${local.oidc_domain}"]
  }
  oidc_allowed_hosts = concat(local.oidc_hosts.ping, local.oidc_hosts.entra)

  defaults = local.manifest.defaults

  # IAM rejects tag keys differing only by case, and this account's convention
  # supplies `managedby`. Only add ours when the caller has not, or every
  # aws_iam_role in the stack fails with "Duplicate tag keys found".
  managed_by = anytrue([for k in keys(var.tags) : lower(k) == "managedby"]) ? {} : { ManagedBy = "terraform" }

  tags = merge(var.tags, local.managed_by, {
    Application = "uid-portal-api"
    Environment = var.env_name
    Source      = "aws/terraform/repos/utahdts/uid-portal/envs/${var.env_name}"
  })

  # --- every function the manifest asks for -------------------------------
  # Route entries with method NONE are the async workers: no gateway route,
  # but they still need a function. Every routed endpoint is a Python Lambda;
  # there is no hidden proxy/container target outside this expansion.
  route_functions = merge([
    for api_name, api in local.manifest.apis : {
      for r in api.routes : r.id => merge(r, {
        api     = api_name
        profile = r.iam_profile
      })
      if try(r.target, local.defaults.target) == "python"
    }
  ]...)

  scheduled_functions = {
    for s in local.manifest.scheduled : s.id => merge(s, {
      api     = "scheduled"
      profile = s.iam_profile
      roles   = []
    })
  }

  authorizer_functions = {
    for api_name, api in local.manifest.apis : api.authorizer.id => merge(api.authorizer, {
      api     = api_name
      profile = api.authorizer.iam_profile
      roles   = []
    })
  }

  # The custom authorizer is the first role gate. Keep its route contract
  # derived from the same manifest that supplies REQUIRED_ROLES to each handler,
  # so neither side can be widened independently. Public and worker entries do
  # not belong in an authorization decision keyed by an HTTP route.
  # A grouped entry is one function serving several routes. Each method and
  # path is keyed "<id>__<action>", the same key the HTTP API module derives.
  # A route's own roles replace the entry's for that route only
  # (shared/manifest.py pair_roles).
  grouped_http_routes = merge([
    for r in local.manifest.apis.portal.routes : {
      for pair in r.routes : "${r.id}__${pair.action}" => {
        function_id = r.id
        route_key   = "${upper(pair.method)} ${pair.path}"
        auth        = try(r.auth, "none")
        roles       = try(pair.roles, r.roles, local.defaults.roles)
      }
    }
    if can(r.routes)
  ]...)

  all_functions = merge(local.route_functions, local.scheduled_functions, local.authorizer_functions)

  # Manifest `package: image` functions run a container image instead of the
  # shared ZIP and layer. Each needs a digest-pinned image from this
  # environment's own ECR repository before Terraform can create it.
  image_functions = {
    for id, f in local.all_functions : id => f
    if try(f.package, "zip") == "image"
  }
  function_image_repository = "${var.aws_account_id}.dkr.ecr.${var.region}.amazonaws.com/${local.name_prefix}-functions"

  # Keep the unmerged ids as well. `merge` necessarily overwrites a duplicate,
  # so validating only all_functions would make the very defect we need to
  # detect disappear before the assertion sees it.
  manifest_function_ids = concat(
    flatten([
      for api_name, api in local.manifest.apis : concat(
        [for route in api.routes : route.id],
        [api.authorizer.id],
      )
    ]),
    [for schedule in local.manifest.scheduled : schedule.id],
  )

  # Disabled scheduled jobs reserve zero as a second safety belt. The reviewed
  # coordinator can invoke its infrastructure observer once without enabling
  # any timer. Mutating jobs still require their schedule activation gate.
  function_enabled = merge(
    { for id, f in local.route_functions : id => true },
    {
      for id, f in local.scheduled_functions : id => (
        try(var.scheduled_jobs_enabled[id], false) ||
        (id == "infrastructure_probe" && var.release_orchestration != null)
      )
    },
    { for id, f in local.authorizer_functions : id => true },
  )

  # "handlers.meta:root" in the manifest is "handlers.meta.root" to Lambda.
  # Keeping the colon in the manifest makes the module/function split explicit
  # for the local gateway's importer, which has to split it anyway.
  handler_for = { for id, f in local.all_functions : id => replace(f.handler, ":", ".") }

  # --- environment variables ----------------------------------------------
  base_environment = {
    UID_RUNTIME    = "aws"
    UID_ENV        = var.env_name
    UID_SERVICE    = "uid-portal-api"
    UID_VERSION    = var.release_version
    UID_BUILD_TIME = var.build_time
    LOG_LEVEL      = var.log_level

    OIDC_ISSUER        = var.oidc_issuer
    OIDC_JWKS_URL      = var.oidc_jwks_url
    OIDC_AUDIENCE      = var.oidc_audience
    OIDC_UTAH_ID_CLAIM = var.oidc_utah_id_claim
    API_ALLOWED_HOSTS  = join(",", local.oidc_allowed_hosts)
    # Browser session (C5c): exact origins and callbacks; empty fails closed.
    PORTAL_ORIGINS           = join(",", var.portal_origins)
    BFF_CALLBACK_URLS        = join(",", var.bff_callback_urls)
    OIDC_REVOCATION_ENDPOINT = var.oidc_revocation_endpoint

    PORTAL_SECRET_NAME = var.portal_secret_name
    # The RDS Proxy endpoint, not the cluster endpoint. Pointing at the cluster
    # bypasses the proxy and every Lambda opens its own database connection.
    PORTAL_DB_HOST   = var.db_proxy_host
    PORTAL_DB_PORT   = tostring(var.db_port)
    PORTAL_DB_NAME   = var.db_name
    PORTAL_DB_SCHEMA = var.db_schema
    # Every non-loopback PostgreSQL connection verifies the server certificate
    # and host name; the package carries the CA bundle (DB_SSLROOTCERT).
    DB_SSLMODE = "verify-full"

    UPLOAD_BUCKET    = module.storage.upload_bucket
    DOWNLOAD_BUCKET  = module.storage.download_bucket
    ARTIFACT_BUCKET  = module.storage.artifact_bucket
    FORMS_BUCKET     = module.storage.forms_bucket
    FORMS_KMS_KEY_ID = var.storage_kms_key_arn == null ? "" : var.storage_kms_key_arn
    # Runtime writes choose a key by the actual destination bucket. A single
    # global value is unsafe in a mixed environment: it can force the managed
    # bucket key onto an adopted bucket whose policy requires a different CMK.
    UPLOAD_KMS_KEY_ID = (
      local.effective_storage_kms_key_arns["uploads"] == null ?
      "" : local.effective_storage_kms_key_arns["uploads"]
    )
    DOWNLOAD_KMS_KEY_ID = (
      local.effective_storage_kms_key_arns["downloads"] == null ?
      "" : local.effective_storage_kms_key_arns["downloads"]
    )
    ARTIFACT_KMS_KEY_ID = (
      local.effective_storage_kms_key_arns["artifacts"] == null ?
      "" : local.effective_storage_kms_key_arns["artifacts"]
    )

    ZIP_LAMBDA_NAME = "${local.name_prefix}-sife_zip_worker"
    # Unqualified, like every other caller: the configuration Terraform
    # applied is the configuration the next invocation runs.
    NEXUS_REPORT_WORKER_LAMBDA_NAME = "${local.name_prefix}-nexus_report_worker"
    FORMS_NOTIFY_NEW                = tostring(var.forms_notify_new)
    NEXUS_COMMISSIONER_NAME         = var.nexus_commissioner_name
    NEXUS_DIRECTOR_NAME             = var.nexus_director_name
    FORMS_PDF_WORKER_LAMBDA_NAME    = "${local.name_prefix}-forms_pdf_worker"
    REPORT_WORKER_LAMBDA_NAME       = "${local.name_prefix}-sife_report_worker"

    # snapproxy: the Vertafore replica the ported licensee handlers read. A
    # second database entirely -- different host, different credentials -- and
    # unset in an environment that has not been given one, where the handlers
    # say so rather than failing like an outage.
    SNAP_SECRET_NAME = var.snap_secret_name
    SNAP_DB_HOST     = var.snap_db_host
    SNAP_DB_PORT     = tostring(var.snap_db_port)
    SNAP_DB_NAME     = var.snap_db_name
    SNAP_DB_SCHEMA   = var.snap_db_schema

    ORACLE_ADMIN_SECRET               = var.oracle_admin_secret
    LICENSEE_SYNC_STALE_SECONDS       = tostring(var.licensee_sync_stale_seconds)
    LICENSEE_SYNC_KILL_SETTLE_SECONDS = tostring(var.licensee_sync_kill_settle_seconds)

    SENDGRID_SECRET_ARN    = var.sendgrid_secret_arn
    ALERT_EMAILS           = join(",", var.alert_emails)
    EMAIL_FROM             = var.email_from
    DEV_EMAIL_RECIPIENT    = local.developer_email_only ? try(var.alert_emails[0], "") : ""
    PORTAL_CLIENT_URL      = var.portal_client_url
    SIFE_EXCLUDE_GROUP_IDS = join(",", [for g in var.sife_exclude_group_ids : tostring(g)])
    SIFE_CAPTIVE_MAILBOX   = var.sife_captive_mailbox
  }

  # Lambda limits the complete environment to 4 KB. The route functions need
  # the full runtime map, but the authorizer needs only identity, host and portal
  # role-database configuration. Selecting those keys here keeps unrelated S3,
  # snapproxy, Oracle and notification settings off the authorizer.
  #
  # The authorizer's route-role contract no longer travels here (D-110). Even
  # gzipped it filled the 4 KB budget, so the package build writes it from
  # routes.yaml to shared/route_role_contracts/<env>.json, filtered by
  # environments exactly as local.manifest is, and the authorizer reads the
  # file for its own UID_ENV. The ingress audit refuses an authorizer that
  # still carries API_ROUTE_ROLES.
  portal_authorizer_environment_keys = toset([
    "UID_RUNTIME",
    "UID_ENV",
    "UID_SERVICE",
    "UID_VERSION",
    "UID_BUILD_TIME",
    "LOG_LEVEL",
    "OIDC_ISSUER",
    "OIDC_JWKS_URL",
    "OIDC_AUDIENCE",
    "OIDC_UTAH_ID_CLAIM",
    "API_ALLOWED_HOSTS",
    # The authorizer holds cookie requests to the CSRF origin check.
    "PORTAL_ORIGINS",
    "PORTAL_SECRET_NAME",
    "PORTAL_DB_HOST",
    "PORTAL_DB_PORT",
    "PORTAL_DB_NAME",
    "PORTAL_DB_SCHEMA",
    "DB_SSLMODE",
  ])
  portal_authorizer_environment = merge(
    {
      for key, value in local.base_environment : key => value
      if contains(local.portal_authorizer_environment_keys, key)
    },
    {
      OIDC_ENTRA_CONFIG           = var.oidc_entra == null ? "" : jsonencode(merge(var.oidc_entra, { hosts = local.oidc_hosts.entra }))
      OIDC_SCOPE_CLAIM            = var.oidc_scope_claim
      OIDC_REQUIRED_SCOPES        = join(" ", var.oidc_required_scopes)
      OIDC_AUTHORIZED_PARTY_CLAIM = var.oidc_authorized_party_claim
      OIDC_AUTHORIZED_PARTY_VALUE = var.oidc_authorized_party_value
      OIDC_TOKEN_TYPE_SOURCE      = var.oidc_token_type_source
      OIDC_TOKEN_TYPE_NAME        = var.oidc_token_type_name
      OIDC_TOKEN_TYPE_VALUE       = var.oidc_token_type_value
    },
  )

  portal_secret_arns = var.portal_secret_name == "" ? [] : [
    startswith(var.portal_secret_name, "arn:") ? var.portal_secret_name :
    "arn:aws:secretsmanager:${var.region}:${var.aws_account_id}:secret:${var.portal_secret_name}-??????",
  ]
  snap_secret_arns = var.snap_secret_name == "" ? [] : [
    startswith(var.snap_secret_name, "arn:") ? var.snap_secret_name :
    "arn:aws:secretsmanager:${var.region}:${var.aws_account_id}:secret:${var.snap_secret_name}-??????",
  ]
  oracle_admin_secret_arns = var.oracle_admin_secret == "" ? [] : [
    "arn:aws:secretsmanager:${var.region}:${var.aws_account_id}:secret:${var.oracle_admin_secret}-??????",
  ]
  sendgrid_secret_arns = [var.sendgrid_secret_arn]
  portal_secret_kms_key_arns = var.portal_secret_kms_key_arn == null ? [] : [
    var.portal_secret_kms_key_arn,
  ]
  snap_secret_kms_key_arns = var.snap_secret_kms_key_arn == null ? [] : [
    var.snap_secret_kms_key_arn,
  ]
  oracle_admin_secret_kms_key_arns = var.oracle_admin_secret_kms_key_arn == null ? [] : [
    var.oracle_admin_secret_kms_key_arn,
  ]

  # `storage_kms_key_arn` belongs only to buckets this stack creates. An adopted
  # bucket instead uses only its separately inventoried key, or null after it
  # has been explicitly classified as SSE-S3/AWS-managed. Never combine both:
  # doing so grants and sends a key that the destination bucket does not use.
  effective_storage_kms_key_arns = {
    for purpose in ["uploads", "downloads", "artifacts"] : purpose => (
      try(var.existing_bucket_names[purpose], "") != "" ?
      lookup(var.adopted_bucket_kms_key_arns, purpose, null) :
      var.storage_kms_key_arn
    )
  }

  # Profiles below receive only the effective key for the buckets they touch.
  storage_data_kms_key_arns = {
    for purpose, key_arn in local.effective_storage_kms_key_arns :
    purpose => key_arn == null ? [] : [key_arn]
  }

  # Session secrets (V070): the PKCE verifier and nonce of a pending sign-in
  # and a browser session's refresh token (portal_auth), the form-draft keys
  # (portal_drafts_key) and the outbox epochs' private keys
  # (portal_preferences) are sealed under SESSION_SECRETS_KMS_KEY_ARN. Only
  # these functions receive the key ARN, and only their execution roles may
  # use the key: the key policy and the identity grant both follow the
  # manifest profile of these ids, so moving them to a dedicated profile in
  # routes.yaml narrows both without another change here.
  session_sealing_function_ids = toset(["portal_auth", "portal_drafts_key", "portal_preferences"])
  session_sealing_profiles = toset([
    for id in local.session_sealing_function_ids : local.all_functions[id].profile
    if contains(keys(local.all_functions), id)
  ])
  session_sealing_role_arns = sort([
    for profile in local.session_sealing_profiles :
    "arn:aws:iam::${var.aws_account_id}:role/${local.name_prefix}-${profile}"
  ])
  session_secrets_kms_key_arns = var.session_secrets_kms_key_arn == null ? [] : [
    var.session_secrets_kms_key_arn,
  ]

  # Each orchestrator may invoke exactly one worker, named exactly. With no
  # alias there is no narrower grant than the unqualified function ARN, so
  # the scoping that remains is the function identity itself: these two
  # statements never widen to a wildcard or to every function in the stack.
  report_worker_arn = "arn:aws:lambda:${var.region}:${var.aws_account_id}:function:${local.name_prefix}-sife_report_worker"
  zip_worker_arn    = "arn:aws:lambda:${var.region}:${var.aws_account_id}:function:${local.name_prefix}-sife_zip_worker"

  empty_iam_profile = {
    secret_arns             = []
    secret_kms_key_arns     = []
    data_kms_actions        = []
    data_kms_key_arns       = []
    s3_statements           = []
    invokable_function_arns = []
    write_dead_letter       = false
    vpc_access              = false
  }

  # Capability sets named by `iam_profile` in routes.yaml. These are execution
  # permissions, not application roles: REQUIRED_ROLES still controls who may
  # call a route. Keeping both beside each route makes it possible to audit the
  # caller boundary and the AWS-resource boundary independently.
  iam_role_profiles = {
    public = merge(local.empty_iam_profile, {
      # Public means unauthenticated/resource-empty, not outside the network
      # boundary. All Lambdas are VPC-attached and therefore need ENI access.
      vpc_access = true
    })
    portal_authorizer = merge(local.empty_iam_profile, {
      secret_arns         = local.portal_secret_arns
      secret_kms_key_arns = local.portal_secret_kms_key_arns
      vpc_access          = true
    })
    infrastructure_monitor = merge(local.empty_iam_profile, {
      read_infrastructure   = true
      read_application_logs = true
      secret_arns           = concat(local.portal_secret_arns, local.snap_secret_arns, compact([var.infrastructure_monitor_scope.oracle_secret_arn]))
      secret_kms_key_arns   = concat(local.portal_secret_kms_key_arns, local.snap_secret_kms_key_arns, var.infrastructure_monitor_scope.oracle_kms_key_arns)
      vpc_access            = true
    })
    usage_monitor = merge(local.empty_iam_profile, {
      read_usage_metrics  = true
      secret_arns         = local.portal_secret_arns
      secret_kms_key_arns = local.portal_secret_kms_key_arns
      vpc_access          = true
    })
    status_diagnostics = merge(local.empty_iam_profile, {
      read_application_logs = true
      vpc_access            = true
    })
    nexus_reports = merge(local.empty_iam_profile, {
      invokable_function_arns = ["arn:aws:lambda:${var.region}:${var.aws_account_id}:function:${local.name_prefix}-nexus_report_worker"]
      secret_arns             = local.portal_secret_arns
      secret_kms_key_arns     = local.portal_secret_kms_key_arns
      vpc_access              = true
    })
    nexus_report_worker = merge(local.empty_iam_profile, {
      secret_arns         = local.portal_secret_arns
      secret_kms_key_arns = local.portal_secret_kms_key_arns
      s3_statements = [{
        actions   = ["s3:PutObject"]
        resources = ["${module.storage.bucket_arns["artifacts"]}/jobs/*"]
      }]
      data_kms_actions  = ["kms:GenerateDataKey"]
      data_kms_key_arns = local.storage_data_kms_key_arns["artifacts"]
      vpc_access        = true
    })
    # DevOps-account tools (routes.yaml devops_only): the manifest plans these
    # entries only in dev and at, so production never creates their roles.
    feature_request = merge(local.empty_iam_profile, {
      invokable_function_arns = ["arn:aws:lambda:${var.region}:${var.aws_account_id}:function:${local.name_prefix}-feature_request_worker"]
      secret_arns             = local.portal_secret_arns
      secret_kms_key_arns     = local.portal_secret_kms_key_arns
      vpc_access              = true
    })
    feature_request_worker = merge(local.empty_iam_profile, {
      # Ergo, the first rung (spec 3.5): the us. profile and the regional
      # models it routes to. No global. profile.
      bedrock_model_arns = concat(
        ["arn:aws:bedrock:${var.region}:${var.aws_account_id}:inference-profile/us.amazon.ergo-1.0"],
        [for region in ["us-east-1", "us-east-2", "us-west-1", "us-west-2"] : "arn:aws:bedrock:${region}::foundation-model/amazon.ergo-1.0"],
      )
      secret_arns         = local.portal_secret_arns
      secret_kms_key_arns = local.portal_secret_kms_key_arns
      vpc_access          = true
    })
    dev_cost = merge(local.empty_iam_profile, {
      secret_arns         = local.portal_secret_arns
      secret_kms_key_arns = local.portal_secret_kms_key_arns
      vpc_access          = true
    })
    dev_cost_collector = merge(local.empty_iam_profile, {
      read_cost_explorer  = true
      secret_arns         = local.portal_secret_arns
      secret_kms_key_arns = local.portal_secret_kms_key_arns
      vpc_access          = true
    })
    forms_pdf_worker = merge(local.empty_iam_profile, {
      # Translated PDF copies: the worker sends narrative text to the one
      # translate function by direct invocation, never through the gateway.
      invokable_function_arns = ["arn:aws:lambda:${var.region}:${var.aws_account_id}:function:${local.name_prefix}-translate_text"]
      secret_arns             = local.portal_secret_arns
      secret_kms_key_arns     = local.portal_secret_kms_key_arns
      s3_statements = [
        { actions = ["s3:GetObject"], resources = ["${module.storage.bucket_arns["forms"]}/applications/*"] },
        { actions = ["s3:PutObject"], resources = ["${module.storage.bucket_arns["artifacts"]}/forms-downloads/*"] },
      ]
      data_kms_actions  = ["kms:Decrypt", "kms:GenerateDataKey"]
      data_kms_key_arns = distinct(concat(var.storage_kms_key_arn == null ? [] : [var.storage_kms_key_arn], local.storage_data_kms_key_arns["artifacts"]))
      vpc_access        = true
    })
    forms_download_retention = merge(local.empty_iam_profile, {
      secret_arns         = local.portal_secret_arns
      secret_kms_key_arns = local.portal_secret_kms_key_arns
      s3_statements = [
        {
          actions   = ["s3:ListBucketVersions"]
          resources = [module.storage.bucket_arns["artifacts"]]
          conditions = [{
            test     = "StringLike"
            variable = "s3:prefix"
            values   = ["forms-downloads/*"]
          }]
        },
        {
          actions   = ["s3:DeleteObjectVersion"]
          resources = ["${module.storage.bucket_arns["artifacts"]}/forms-downloads/*"]
        },
      ]
      write_dead_letter = true
      vpc_access        = true
    })
    forms_applications = merge(local.empty_iam_profile, {
      invokable_function_arns = ["arn:aws:lambda:${var.region}:${var.aws_account_id}:function:${local.name_prefix}-forms_pdf_worker"]
      secret_arns             = local.portal_secret_arns
      secret_kms_key_arns     = local.portal_secret_kms_key_arns
      s3_statements = [{
        # GetObjectTagging reads the malware scan verdict (D-071).
        actions   = ["s3:GetObject", "s3:GetObjectTagging", "s3:PutObject"]
        resources = ["${module.storage.bucket_arns["forms"]}/applications/*"]
      }]
      data_kms_actions  = ["kms:GenerateDataKey", "kms:Decrypt"]
      data_kms_key_arns = var.storage_kms_key_arn == null ? [] : [var.storage_kms_key_arn]
      vpc_access        = true
    })
    portal_database = merge(local.empty_iam_profile, {
      secret_arns         = local.portal_secret_arns
      secret_kms_key_arns = local.portal_secret_kms_key_arns
      vpc_access          = true
    })
    # portal_database plus the session-secrets key: the sealing functions
    # (local.session_sealing_function_ids) alone use this profile, so the
    # module "iam" call below grants the key to this role only.
    portal_session_secrets = merge(local.empty_iam_profile, {
      secret_arns         = local.portal_secret_arns
      secret_kms_key_arns = local.portal_secret_kms_key_arns
      vpc_access          = true
    })
    licensee_database = merge(local.empty_iam_profile, {
      secret_arns = concat(local.portal_secret_arns, local.snap_secret_arns)
      secret_kms_key_arns = concat(
        local.portal_secret_kms_key_arns,
        local.snap_secret_kms_key_arns,
      )
      vpc_access = true
    })
    licensee_snap = merge(local.empty_iam_profile, {
      secret_arns         = local.snap_secret_arns
      secret_kms_key_arns = local.snap_secret_kms_key_arns
      vpc_access          = true
    })
    portal_upload = merge(local.empty_iam_profile, {
      secret_arns         = local.portal_secret_arns
      secret_kms_key_arns = local.portal_secret_kms_key_arns
      s3_statements = [
        {
          actions   = ["s3:GetBucketLocation"]
          resources = [module.storage.bucket_arns["uploads"]]
        },
        {
          # HeadObject is authorized by s3:GetObject. The same function signs
          # the browser's exact-size conditional PUT, so PutObject is intentional here.
          actions   = ["s3:GetObject", "s3:PutObject"]
          resources = ["${module.storage.bucket_arns["uploads"]}/*"]
        },
      ]
      # HeadObject does not decrypt content; the only data-key permission this
      # function needs is for the browser's presigned PutObject.
      data_kms_actions  = ["kms:GenerateDataKey"]
      data_kms_key_arns = local.storage_data_kms_key_arns["uploads"]
      vpc_access        = true
    })
    portal_job_reader = merge(local.empty_iam_profile, {
      secret_arns         = local.portal_secret_arns
      secret_kms_key_arns = local.portal_secret_kms_key_arns
      s3_statements = [
        {
          actions = ["s3:GetObject"]
          resources = [
            "${module.storage.bucket_arns["downloads"]}/*",
            "${module.storage.bucket_arns["artifacts"]}/*",
          ]
        },
      ]
      data_kms_actions = ["kms:Decrypt"]
      data_kms_key_arns = distinct(concat(
        local.storage_data_kms_key_arns["downloads"],
        local.storage_data_kms_key_arns["artifacts"],
      ))
      vpc_access = true
    })
    download_orchestrator = merge(local.empty_iam_profile, {
      secret_arns             = local.portal_secret_arns
      secret_kms_key_arns     = local.portal_secret_kms_key_arns
      invokable_function_arns = [local.zip_worker_arn, local.report_worker_arn]
      vpc_access              = true
    })
    report_orchestrator = merge(local.empty_iam_profile, {
      secret_arns             = local.portal_secret_arns
      secret_kms_key_arns     = local.portal_secret_kms_key_arns
      invokable_function_arns = [local.report_worker_arn]
      vpc_access              = true
    })
    report_worker = merge(local.empty_iam_profile, {
      secret_arns         = local.portal_secret_arns
      secret_kms_key_arns = local.portal_secret_kms_key_arns
      s3_statements = [{
        actions   = ["s3:PutObject"]
        resources = ["${module.storage.bucket_arns["artifacts"]}/*"]
      }]
      data_kms_actions        = ["kms:GenerateDataKey"]
      data_kms_key_arns       = local.storage_data_kms_key_arns["artifacts"]
      invokable_function_arns = [local.zip_worker_arn]
      write_dead_letter       = true
      vpc_access              = true
    })
    retention_worker = merge(local.empty_iam_profile, {
      secret_arns         = local.portal_secret_arns
      secret_kms_key_arns = local.portal_secret_kms_key_arns
      s3_statements = [
        {
          actions = ["s3:DeleteObject"]
          resources = [
            "${module.storage.bucket_arns["uploads"]}/*",
            "${module.storage.bucket_arns["downloads"]}/*",
            "${module.storage.bucket_arns["artifacts"]}/*",
          ]
        },
      ]
      write_dead_letter = true
      vpc_access        = true
    })
    zip_worker = merge(local.empty_iam_profile, {
      s3_statements = [
        {
          actions = ["s3:GetBucketLocation"]
          resources = [
            module.storage.bucket_arns["uploads"],
            module.storage.bucket_arns["downloads"],
          ]
        },
        {
          # Source objects are read-only. Keeping this separate from the
          # destination statement prevents the ZIP worker from overwriting an
          # uploaded source file.
          actions   = ["s3:GetObject"]
          resources = ["${module.storage.bucket_arns["uploads"]}/*"]
        },
        {
          actions   = ["s3:GetObject", "s3:PutObject", "s3:AbortMultipartUpload"]
          resources = ["${module.storage.bucket_arns["downloads"]}/*"]
        },
      ]
      # Multipart SSE-KMS writes require GenerateDataKey and source reads
      # require Decrypt. kms:Encrypt is not part of the S3 request contract.
      data_kms_actions = ["kms:Decrypt", "kms:GenerateDataKey"]
      data_kms_key_arns = distinct(concat(
        local.storage_data_kms_key_arns["uploads"],
        local.storage_data_kms_key_arns["downloads"],
      ))
      vpc_access = true
    })
    notification_worker = merge(local.empty_iam_profile, {
      secret_arns         = concat(local.portal_secret_arns, local.sendgrid_secret_arns)
      secret_kms_key_arns = local.portal_secret_kms_key_arns
      write_dead_letter   = true
      vpc_access          = true
    })
    licensee_worker = merge(local.empty_iam_profile, {
      # search_log_reaper closes replica search logs, then independently reaps
      # temp IDs and principal rate windows from the portal database. It must
      # be able to finish the portal cleanup even when the replica half fails.
      secret_arns = concat(
        local.portal_secret_arns,
        local.snap_secret_arns,
      )
      secret_kms_key_arns = concat(
        local.portal_secret_kms_key_arns,
        local.snap_secret_kms_key_arns,
      )
      write_dead_letter = true
      vpc_access        = true
    })
    licensee_sync = merge(local.empty_iam_profile, {
      secret_arns = concat(
        local.snap_secret_arns,
        local.oracle_admin_secret_arns,
        local.sendgrid_secret_arns,
      )
      secret_kms_key_arns = concat(
        local.snap_secret_kms_key_arns,
        local.oracle_admin_secret_kms_key_arns,
      )
      write_dead_letter = true
      vpc_access        = true
    })
  }
}

# Inventory the account/Region before the gateway graph is allowed to run.
# The tag query catches the current contract even after a future rename; the
# exact-name queries also catch pre-consolidation APIs that lack that tag.
data "aws_apigatewayv2_apis" "uid_portal_tagged" {
  protocol_type = "HTTP"
  tags = {
    Application = "uid-portal-api"
  }
}

data "aws_apigatewayv2_apis" "uid_portal_named" {
  for_each = local.uid_portal_api_names

  name          = each.value
  protocol_type = "HTTP"
}

locals {
  existing_uid_portal_api_ids = setunion(
    data.aws_apigatewayv2_apis.uid_portal_tagged.ids,
    [for inventory in data.aws_apigatewayv2_apis.uid_portal_named : inventory.ids]...
  )
  sole_existing_uid_portal_api_id = (
    length(local.existing_uid_portal_api_ids) == 1
    ? one(local.existing_uid_portal_api_ids)
    : ""
  )
}

# These are hard lifecycle preconditions, not warning-only `check` assertions.
# Zero APIs is valid only for a first deployment with no survivor declaration.
# One is valid only when its exact, independently reviewed id is declared; each
# environment root then plans an import into the stable module address instead
# of a create. This prevents an empty or wrong state from planning a second API.
resource "terraform_data" "single_uid_portal_api" {
  input = {
    discovered_ids = sort(tolist(local.existing_uid_portal_api_ids))
    survivor_id    = var.api_gateway_survivor_id
  }

  lifecycle {
    precondition {
      condition     = length(local.existing_uid_portal_api_ids) <= 1
      error_message = "More than one UID Portal HTTP API exists in this account/Region. Reconcile the dev/AT states and retire or import historical APIs before planning any gateway change."
    }

    precondition {
      condition = (
        length(local.existing_uid_portal_api_ids) == 0
        ? var.api_gateway_survivor_id == ""
        : var.api_gateway_survivor_id == local.sole_existing_uid_portal_api_id
      )
      error_message = "The reviewed api_gateway_survivor_id must be empty when no UID Portal HTTP API exists, or exactly match the sole live API id. Inventory the target account/Region and import/adopt that survivor; never plan a replacement API beside it."
    }
  }
}

# Networking for VPC-attached Lambdas is State-owned infrastructure, not
# something this application state may create or repair. Read every explicitly
# selected private route table to prove that the chosen Lambda subnets use the
# reviewed VPC-local route and have one existing IPv4 default route. The State
# network owner, not this stack, chooses and maintains the non-local targets.
data "aws_route_table" "lambda_private" {
  for_each = toset(var.private_route_table_ids)

  route_table_id = each.value
}

# aws_route_table.routes omits AWS-created local routes in AWS provider 6.58.
# An exact route lookup still returns that route, so use it to verify the local
# target instead of treating an incomplete aggregate route list as inventory.
data "aws_route" "lambda_local" {
  for_each = toset(var.private_route_table_ids)

  route_table_id         = each.value
  destination_cidr_block = var.vpc_ipv4_cidr
}

# Do not trust a caller-supplied list that happens to name a safe route table
# while the actual Lambda subnets use another one. Every selected subnet must
# have one explicit association, and the discovered set must exactly equal the
# route tables inspected below. A subnet using the VPC main table fails closed
# until that table is explicitly inventoried/associated.
data "aws_route_tables" "lambda_subnet" {
  for_each = toset(var.private_subnet_ids)

  filter {
    name   = "association.subnet-id"
    values = [each.value]
  }
}

locals {
  dev_at_vpc_ipv4_cidr = "10.192.6.0/23"
  dev_at_private_subnet_ids = toset([
    "subnet-0c6272b1eea00003c",
    "subnet-0a1e2c8e6751b6833",
  ])
  vpc_ipv4_prefix_length = tonumber(split("/", var.vpc_ipv4_cidr)[1])
  vpc_ipv4_first_address_number = sum([
    for index, octet in split(".", cidrhost(var.vpc_ipv4_cidr, 0)) :
    tonumber(octet) * pow(256, 3 - index)
  ])
  vpc_ipv4_last_address_number = sum([
    for index, octet in split(".", cidrhost(var.vpc_ipv4_cidr, -1)) :
    tonumber(octet) * pow(256, 3 - index)
  ])
  lambda_subnet_route_table_ids = toset(flatten([
    for result in data.aws_route_tables.lambda_subnet : result.ids
  ]))
  lambda_ipv4_default_routes = {
    for route_table_id, route_table in data.aws_route_table.lambda_private :
    route_table_id => [
      for route in route_table.routes : route
      if try(route.cidr_block, "") == "0.0.0.0/0"
    ]
  }
  lambda_ipv4_routes = flatten([
    for route_table_id, route_table in data.aws_route_table.lambda_private : [
      for route in route_table.routes : {
        route_table_id = route_table_id
        destination_cidr_block = coalesce(
          try(route.cidr_block, null),
          "__not_an_ipv4_cidr__",
        )
        gateway_id = coalesce(try(route.gateway_id, null), "__not_a_gateway__")
      }
      if try(route.cidr_block, null) != null
    ]
  ])
  lambda_ipv4_routes_with_ranges = [
    for route in local.lambda_ipv4_routes : merge(route, {
      destination_ipv4_prefix_length = try(
        tonumber(split("/", route.destination_cidr_block)[1]),
        null,
      )
      destination_ipv4_first_address_number = try(
        sum([
          for index, octet in split(".", cidrhost(route.destination_cidr_block, 0)) :
          tonumber(octet) * pow(256, 3 - index)
        ]),
        null,
      )
    })
  ]
}

resource "terraform_data" "lambda_external_egress" {
  input = {
    vpc_id                 = module.network.vpc_id
    vpc_ipv4_cidr          = module.network.vpc_ipv4_cidr
    existing_subnet_ids    = sort(module.network.private_subnet_ids)
    subnet_route_table_ids = sort(tolist(local.lambda_subnet_route_table_ids))
    route_table_ids        = sort(var.private_route_table_ids)
    ipv4_default_route_counts = {
      for route_table_id, routes in local.lambda_ipv4_default_routes :
      route_table_id => length(routes)
    }
  }

  lifecycle {
    precondition {
      condition = alltrue([
        for id, function in local.all_functions : try(function.vpc, local.defaults.vpc) == true
      ])
      error_message = "Every UID Portal Lambda, including public handlers, workers, schedules and the authorizer, must be VPC-attached. A manifest vpc=false override is forbidden."
    }

    precondition {
      condition     = toset(module.network.private_subnet_ids) == toset(var.private_subnet_ids)
      error_message = "Every Lambda must remain in the exact existing private_subnet_ids selected from the reviewed VPC; application Terraform cannot create, substitute or repair a subnet."
    }

    precondition {
      condition = !contains(["dev", "at"], var.env_name) || (
        var.vpc_ipv4_cidr == local.dev_at_vpc_ipv4_cidr &&
        toset(var.private_subnet_ids) == local.dev_at_private_subnet_ids
      )
      error_message = "Dev/AT is pinned to VPC CIDR 10.192.6.0/23 and the approved existing subnet pair; an application plan cannot substitute either."
    }

    precondition {
      condition     = length(var.private_route_table_ids) > 0
      error_message = "private_route_table_ids must explicitly name every Lambda subnet route table so the read-only network guard cannot pass without inspecting a route."
    }

    precondition {
      condition = (
        alltrue([
          for result in data.aws_route_tables.lambda_subnet : length(result.ids) == 1
        ]) &&
        local.lambda_subnet_route_table_ids == toset(var.private_route_table_ids)
      )
      error_message = "private_route_table_ids must exactly match the one explicitly associated route table for every Lambda subnet. A missing association or unrelated route table cannot satisfy the read-only network guard."
    }

    precondition {
      condition = alltrue([
        for route_table_id, local_route in data.aws_route.lambda_local : try(
          local_route.destination_cidr_block == var.vpc_ipv4_cidr &&
          local_route.gateway_id == "local",
          false,
        )
      ])
      error_message = "Every Lambda subnet route table must resolve the reviewed vpc_ipv4_cidr to its exact AWS local route. Secondary IPv4 CIDRs and IPv6 associations are forbidden by the existing-VPC guard."
    }

    precondition {
      condition = alltrue([
        for route in local.lambda_ipv4_routes_with_ranges :
        (
          route.gateway_id == "local" &&
          route.destination_cidr_block == var.vpc_ipv4_cidr
          ) || try(
          route.destination_ipv4_prefix_length <= local.vpc_ipv4_prefix_length ||
          route.destination_ipv4_first_address_number < local.vpc_ipv4_first_address_number ||
          route.destination_ipv4_first_address_number > local.vpc_ipv4_last_address_number,
          false,
        )
      ])
      error_message = "A more-specific IPv4 route must not divert traffic inside the reviewed vpc_ipv4_cidr away from its exact AWS local route. Non-local route targets remain State-owned and are validated operationally rather than managed by this stack."
    }

    precondition {
      condition = alltrue([
        for route_table_id, default_routes in local.lambda_ipv4_default_routes :
        length(default_routes) == 1
      ])
      error_message = "Every Lambda private route table must contain exactly one existing 0.0.0.0/0 route. Its State-owned target and live reachability must be verified outside this application stack."
    }
  }
}

check "manifest_is_python_only" {
  assert {
    condition = alltrue(flatten([
      for api_name, api in local.manifest.apis : [
        for route in api.routes : try(route.target, local.defaults.target) == "python"
      ]
    ]))
    error_message = "Every API route must target its own Python Lambda; container/java/proxy targets are not supported."
  }
}

check "manifest_iam_profiles_exist" {
  assert {
    condition = alltrue([
      for id, function in local.all_functions : contains(keys(local.iam_role_profiles), function.profile)
    ])
    error_message = "Every route, scheduled job and authorizer iam_profile must name a profile in local.iam_role_profiles."
  }
}

check "vpc_functions_have_vpc_iam" {
  assert {
    condition = alltrue([
      for id, function in local.all_functions :
      !try(function.vpc, local.defaults.vpc) || try(local.iam_role_profiles[function.profile].vpc_access, false)
    ])
    error_message = "Every function with vpc=true must use an IAM profile that grants Lambda ENI operations."
  }
}

check "adopted_bucket_keys_name_adopted_buckets" {
  assert {
    condition = alltrue([
      for bucket in keys(var.adopted_bucket_kms_key_arns) :
      try(var.existing_bucket_names[bucket], "") != ""
    ])
    error_message = "adopted_bucket_kms_key_arns may name only a non-empty bucket in existing_bucket_names; managed buckets use storage_kms_key_arn."
  }
}

# ---------------------------------------------------------------------------
# foundations
# ---------------------------------------------------------------------------

# The API states historically created these shared-network objects. Forget
# every legacy address without destroying the live object. The network owner
# can inventory/adopt them independently; this application state must never
# regain lifecycle control. The saved-plan boundary permits Terraform's
# `forget` action but rejects any network create, update, replacement or delete.
removed {
  from = module.network.aws_security_group.lambda

  lifecycle {
    destroy = false
  }
}

removed {
  from = module.network.aws_vpc_security_group_ingress_rule.database_from_lambda

  lifecycle {
    destroy = false
  }
}

removed {
  from = module.network.aws_vpc_security_group_ingress_rule.snap_database_from_lambda

  lifecycle {
    destroy = false
  }
}

removed {
  from = module.network.aws_vpc_security_group_ingress_rule.oracle_database_from_lambda

  lifecycle {
    destroy = false
  }
}

removed {
  from = module.network.aws_security_group.endpoints

  lifecycle {
    destroy = false
  }
}

removed {
  from = module.network.aws_vpc_endpoint.interface

  lifecycle {
    destroy = false
  }
}

removed {
  from = module.network.aws_vpc_security_group_ingress_rule.existing_endpoint_from_lambda

  lifecycle {
    destroy = false
  }
}

removed {
  from = module.network.aws_vpc_endpoint.s3

  lifecycle {
    destroy = false
  }
}

module "network" {
  source = "../network"

  vpc_id                            = var.vpc_id
  vpc_ipv4_cidr                     = var.vpc_ipv4_cidr
  private_subnet_ids                = var.private_subnet_ids
  lambda_security_group_ids         = var.lambda_security_group_ids
  database_security_group_id        = var.database_security_group_id
  snap_database_security_group_id   = var.snap_database_security_group_id
  oracle_database_security_group_id = var.oracle_database_security_group_id
  existing_interface_endpoint_security_group_ids = (
    var.existing_interface_endpoint_security_group_ids
  )
}

module "storage" {
  source = "../storage"

  upload_bucket_name    = "${local.name_prefix}-sife-uploads"
  download_bucket_name  = "${local.name_prefix}-sife-downloads"
  artifact_bucket_name  = "${local.name_prefix}-artifacts"
  forms_bucket_name     = "${local.name_prefix}-forms"
  browser_origins       = var.browser_origins
  kms_key_arn           = var.storage_kms_key_arn
  generated_object_days = var.generated_object_days
  tags                  = local.tags

  # SIFE's buckets predate this migration. Naming them here uses them in place
  # instead of creating empty replacements alongside the files in flight.
  existing_bucket_names = var.existing_bucket_names

  # Malware scan gate (D-071): the PDF worker merges uploads, so it may read
  # one only after it is scanned clean.
  forms_scan_gated_principal_arns = [
    "arn:aws:iam::${var.aws_account_id}:role/${local.name_prefix}-forms_pdf_worker",
  ]
  forms_malware_scan_role_arn = var.forms_malware_scan_role_arn
}

module "alerting" {
  source = "../alerting"

  name_prefix  = local.name_prefix
  alert_emails = var.alert_emails
  # AT: the logs key, whose policy admits cloudwatch.amazonaws.com so alarm
  # delivery works. Production keeps alias/aws/sns until the State key owner
  # admits CloudWatch on a production key.
  topic_kms_key_id = var.env_name == "at" && var.kms_key_arn != null ? var.kms_key_arn : "alias/aws/sns"
  tags             = local.tags
}

module "iam" {
  source = "../iam"

  name_prefix = local.name_prefix
  region      = var.region
  account_id  = var.aws_account_id
  role_profiles = {
    for profile, capabilities in local.iam_role_profiles : profile => merge(capabilities, {
      session_kms_key_arns = contains(local.session_sealing_profiles, profile) ? local.session_secrets_kms_key_arns : []
    })
  }
  permissions_boundary_arns = var.env_name == "at" ? {
    for profile in keys(local.iam_role_profiles) : profile =>
    "arn:aws:iam::${var.aws_account_id}:policy/uid-insureu-at-runtime-${profile}"
    } : {
    for profile in keys(local.iam_role_profiles) : profile => var.runtime_permissions_boundary_arn
    if var.runtime_permissions_boundary_arn != null
  }
  dead_letter_queue_arn = module.alerting.dlq_arn
  tags                  = local.tags
}

module "observability" {
  source = "../observability"

  name_prefix            = local.name_prefix
  region                 = var.region
  alert_topic_arn        = module.alerting.alert_topic_arn
  alert_topic_name       = module.alerting.alert_topic_name
  dead_letter_queue_name = module.alerting.dlq_name
  api_ids                = [module.portal_api.api_id]
  authorizer_function_names = [
    for id, f in local.authorizer_functions : module.function[id].function_name
  ]
  # Map keys come from the manifest and are known during planning. Log-group
  # names are module outputs and may remain unknown until apply; using them as
  # set keys would make a first plan impossible.
  authorizer_log_groups = {
    for id, f in local.authorizer_functions : id => module.function[id].log_group
  }
  handler_log_groups = {
    for id, f in local.route_functions : id => module.function[id].log_group
  }
  report_worker_log_groups = {
    sife_report_worker = module.function["sife_report_worker"].log_group
  }
  notification_log_groups = {
    sife_notification  = module.function["sife_notification"].log_group
    forms_notification = module.function["forms_notification"].log_group
  }
  licensee_sync_log_groups = {
    licensee_fast_sync = module.function["licensee_fast_sync"].log_group
  }
  tags = local.tags
}

# ---------------------------------------------------------------------------
# dependency layer
# ---------------------------------------------------------------------------

# Terraform creates the layer with a committed placeholder. Application CI
# publishes dependency layers and updates function configuration afterwards.
resource "aws_lambda_layer_version" "deps" {
  layer_name               = "${local.name_prefix}-deps"
  filename                 = var.layer_zip_path
  source_code_hash         = filebase64sha256(var.layer_zip_path)
  compatible_runtimes      = ["python3.13"]
  compatible_architectures = ["arm64"]
  description              = "psycopg3, PyJWT, cryptography, PyYAML, openpyxl and python-oracledb for the UID portal API."

  # Unlike top-level `check` blocks (which intentionally warn), these are hard
  # preconditions. An invalid manifest/environment contract must stop the plan
  # before any AWS resource change can be approved.
  lifecycle {
    ignore_changes = [filename, source_code_hash]

    precondition {
      condition = alltrue([
        for id, f in local.all_functions : contains(["zip", "image"], try(f.package, "zip"))
      ])
      error_message = "A manifest package must be zip (the default) or image."
    }

    precondition {
      condition = (
        length(setsubtract(keys(var.function_image_uris), keys(local.image_functions))) == 0 &&
        length(setsubtract(keys(local.image_functions), keys(var.function_image_uris))) == 0
      )
      error_message = "function_image_uris must name exactly the manifest package: image functions. Build and push each image to the environment ECR repository first, then record its digest-pinned URI."
    }

    precondition {
      condition = alltrue([
        for id, uri in var.function_image_uris :
        startswith(uri, "${local.function_image_repository}@sha256:")
      ])
      error_message = "Every function image must come from this environment's uid-portal functions ECR repository and be pinned by sha256 digest."
    }

    precondition {
      condition     = var.env_name != "dev"
      error_message = "The dev and AT roots share one AWS account. AT is the sole non-production API Gateway owner; reconcile the historical dev state instead of planning this root."
    }

    precondition {
      condition     = local.api_gateway_name == local.expected_api_gateway_name
      error_message = "The sole gateway name must be uid-dev-api-gateway for AT or uid-prod-api-gateway for production."
    }

    precondition {
      condition = (
        alltrue([for apps in values(local.oidc_apps) : length(apps) == length(distinct(apps))]) &&
        alltrue([for app in concat(local.oidc_apps.ping, local.oidc_apps.entra) : length(app) <= 63 && can(regex("^[a-z0-9]([a-z0-9-]*[a-z0-9])?$", app))]) &&
        length(setintersection(toset(local.oidc_apps.ping), toset(local.oidc_apps.entra))) == 0 &&
        length(setsubtract(toset(var.api_allowed_hosts), toset(local.oidc_allowed_hosts))) == 0
      )
      error_message = "Provider CSV files must contain unique lowercase app labels, never share a label, and assign the canonical API host to exactly one provider."
    }

    precondition {
      condition     = (length(local.oidc_apps.entra) == 0) == (var.oidc_entra == null)
      error_message = "A nonempty apps-entraid.csv requires the complete Entra API audience and delegated scopes; an empty file requires oidc_entra = null."
    }
    precondition {
      condition     = !contains(["at", "prod"], var.env_name) || var.oidc_audience == local.approved_ping_audience
      error_message = "AT and production oidc_audience must exactly match the Cloud IAM-approved shared Ping access-token audience recorded by D-026. A different nonempty value is not an acceptable override."
    }

    precondition {
      condition = !contains(["at", "prod"], var.env_name) || (
        var.oidc_scope_claim == local.approved_ping_scope_claim &&
        length(var.oidc_required_scopes) == length(local.approved_ping_required_scopes) &&
        toset(var.oidc_required_scopes) == local.approved_ping_required_scopes &&
        var.oidc_authorized_party_claim == local.approved_ping_authorized_party_claim &&
        var.oidc_authorized_party_value == local.approved_ping_authorized_party_value &&
        var.oidc_token_type_source == local.approved_ping_token_type_source &&
        var.oidc_token_type_name == local.approved_ping_token_type_name &&
        var.oidc_token_type_value == local.approved_ping_token_type_value
      )
      error_message = "AT and production must use the exact Cloud IAM-approved Ping scope, authorized-party, and signed token-type contract recorded by D-026. A different merely nonempty contract is forbidden."
    }

    precondition {
      condition = !contains(["at", "prod"], var.env_name) || (
        var.oidc_issuer == "https://sso.mylogin.utah.gov:443/am/oauth2" &&
        contains([
          "",
          "https://sso.mylogin.utah.gov:443/am/oauth2/connect/jwk_uri",
        ], var.oidc_jwks_url) &&
        var.oidc_utah_id_claim == "legacy_sub"
      )
      error_message = "AT and production are Ping-only until D-026 is resolved. Keep the exact mylogin issuer/JWKS and legacy_sub identity claim; do not switch providers or identity keys in Terraform."
    }

    precondition {
      condition = alltrue([
        for entry in local.manifest_entries :
        try(length(entry.environments) > 0 && length(setsubtract(toset(entry.environments), local.manifest_environments)) == 0, !can(entry.environments))
        ]) && alltrue([
        for api in values(local.manifest_source.apis) : !can(api.authorizer.environments)
      ])
      error_message = "A routes.yaml environments list must be a non-empty subset of dev, at and prod, and an authorizer serves every environment."
    }

    precondition {
      condition     = length(keys(local.manifest.apis)) == 1 && contains(keys(local.manifest.apis), "portal")
      error_message = "routes.yaml must declare exactly one API named portal; every HTTP route is maintained by the single module.portal_api instance."
    }

    precondition {
      # C5b: a cookie-only call carries no Authorization header, and a missing
      # identity source is a 401 before the authorizer runs. With the domain
      # alone a cached decision would serve every caller of a host, so these
      # sources are allowed only with caching off.
      condition = (
        local.manifest.apis.portal.authorizer.identity_sources == ["$context.domainName"] &&
        local.manifest.apis.portal.authorizer.ttl == 0
      )
      error_message = "The portal authorizer identity source must be exactly the API Gateway context domainName, with ttl 0 so no decision is cached."
    }

    precondition {
      # C5c: a sign-in may only return to a page whose origin may then use
      # the session cookie.
      condition = alltrue([
        for url in var.bff_callback_urls :
        contains(var.portal_origins, regex("^https://[^/]+", url))
      ])
      error_message = "Every bff_callback_urls entry must be on one of portal_origins."
    }

    precondition {
      condition     = var.portal_domain_name == "" || contains(var.api_allowed_hosts, lower(var.portal_domain_name))
      error_message = "portal_domain_name must be present in api_allowed_hosts whenever this stack publishes an API mapping."
    }

    precondition {
      condition = (
        contains(["at", "dev"], var.env_name)
        ? var.portal_domain_ownership == "external"
        : var.env_name != "prod" || var.portal_domain_ownership == "managed"
      )
      error_message = "AT/dev must read the external API Gateway custom domain; production must retain managed custom-domain ownership."
    }

    precondition {
      condition = !contains(["at", "dev"], var.env_name) || (
        var.aws_account_id == "705157108110" &&
        var.region == "us-west-2" &&
        var.portal_domain_name == local.approved_nonprod_api_domain &&
        var.certificate_arn == local.approved_nonprod_api_certificate_arn
      )
      error_message = "AT/dev must use the reviewed read-only api.uid-dev.utah.gov domain and exact us-west-2 ACM certificate; CLI overrides cannot substitute another external domain contract."
    }

    precondition {
      condition = alltrue(flatten([
        for api_name, api in local.manifest.apis : [
          for route in api.routes : try(route.target, local.defaults.target) == "python"
        ]
      ]))
      error_message = "Every API route must target a Python Lambda."
    }

    precondition {
      condition     = length(local.manifest_function_ids) == length(distinct(local.manifest_function_ids))
      error_message = "Route, worker, schedule and authorizer ids must be globally unique; duplicate ids are overwritten by Terraform maps."
    }

    precondition {
      condition = alltrue([
        for id, function in local.all_functions : contains(keys(local.iam_role_profiles), function.profile)
      ])
      error_message = "Every manifest function must name a defined IAM profile."
    }

    precondition {
      condition = alltrue([
        for id, function in local.all_functions :
        !try(function.vpc, local.defaults.vpc) || try(local.iam_role_profiles[function.profile].vpc_access, false)
      ])
      error_message = "Every VPC-attached function must use a VPC-capable IAM profile."
    }

    precondition {
      condition = alltrue([
        for api_name, api in local.manifest.apis :
        length([for route in api.routes : "${try(route.method, "NONE")} ${try(route.path, "")}" if try(route.method, "NONE") != "NONE"]) ==
        length(distinct([for route in api.routes : "${try(route.method, "NONE")} ${try(route.path, "")}" if try(route.method, "NONE") != "NONE"]))
      ])
      error_message = "HTTP method/path route keys must be unique within each API."
    }

    precondition {
      condition = length(distinct(concat(
        [for route in local.manifest.apis.portal.routes : "${upper(route.method)} ${route.path}" if try(route.method, "NONE") != "NONE"],
        [for key, route in local.grouped_http_routes : route.route_key],
        ))) == (
        length([for route in local.manifest.apis.portal.routes : route.id if try(route.method, "NONE") != "NONE"]) +
        length(local.grouped_http_routes)
      )
      error_message = "A method and path may be served by exactly one manifest entry, grouped or not."
    }

    precondition {
      condition = alltrue([
        for route in local.manifest.apis.portal.routes :
        !can(route.method) && !can(route.path) && can(route.concurrency) && length(route.routes) > 0 &&
        length(distinct([for pair in route.routes : pair.action])) == length(route.routes) &&
        alltrue([
          for pair in route.routes :
          (sort(keys(pair)) == tolist(["action", "method", "path"]) || sort(keys(pair)) == tolist(["action", "method", "path", "roles"])) &&
          can(regex("^[a-z][a-z0-9_]*$", pair.action)) &&
          contains(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"], upper(pair.method)) && startswith(pair.path, "/") &&
          (!can(pair.roles) || (
            try(route.auth, "none") == "jwt" && length(pair.roles) > 0 &&
            length(distinct(pair.roles)) == length(pair.roles) &&
            !(contains(pair.roles, "ROLE_AUTHENTICATED") && length(pair.roles) > 1)
          ))
        ])
        if can(route.routes)
      ])
      error_message = "A grouped entry sets concurrency, has no method or path of its own, and lists unique actions whose routes hold method, path, action and optional roles only. A route's own roles, on an authenticated entry, are a non-empty list of distinct roles, never ROLE_AUTHENTICATED beside another, and replace the entry's roles for that route only. Authentication, profile and sizing cannot vary inside a group."
    }

    precondition {
      condition = (
        length(setsubtract(toset(keys(local.scheduled_functions)), toset(keys(var.scheduled_jobs_enabled)))) == 0 &&
        length(setsubtract(toset(keys(var.scheduled_jobs_enabled)), toset(keys(local.scheduled_functions)))) == 0 &&
        length(setsubtract(toset(keys(local.scheduled_functions)), toset(keys(var.scheduled_job_intervals)))) == 0 &&
        length(setsubtract(toset(keys(var.scheduled_job_intervals)), toset(keys(local.scheduled_functions)))) == 0
      )
      error_message = "scheduled_jobs_enabled and scheduled_job_intervals must each name every manifest schedule exactly once."
    }

    precondition {
      condition = var.session_secrets_kms_key_arn == null || alltrue([
        for id in local.session_sealing_function_ids : contains(keys(local.all_functions), id)
      ])
      error_message = "session_secrets_kms_key_arn is set, so portal_auth, portal_drafts_key and portal_preferences must all be manifest functions; a renamed sealing function would silently lose its key."
    }

    precondition {
      # The session key and its identity grant follow the sealing functions'
      # profile; only the dedicated profile keeps the key off the CRUD fleet.
      condition     = var.session_secrets_kms_key_arn == null || local.session_sealing_profiles == toset(["portal_session_secrets"])
      error_message = "session_secrets_kms_key_arn is set, so portal_auth, portal_drafts_key and portal_preferences must all use iam_profile portal_session_secrets in routes.yaml, and no other profile may receive the session-secrets key."
    }

    precondition {
      condition = length(setsubtract(
        toset(try(local.manifest.apis.portal.cors.allow_origins_by_env[var.env_name], [])),
        toset(var.browser_origins),
      )) == 0
      error_message = "browser_origins must include every portal API CORS origin so direct presigned S3 uploads work from the same UI origins."
    }

  }
}

# ---------------------------------------------------------------------------
# functions -- one per manifest entry
# ---------------------------------------------------------------------------

module "function" {
  source   = "../lambda_function"
  for_each = local.all_functions

  name                   = "${local.name_prefix}-${each.key}"
  handler                = local.handler_for[each.key]
  package_zip_path       = var.function_zip_path
  layer_arns             = [aws_lambda_layer_version.deps.arn]
  timeout                = try(each.value.timeout, local.defaults.timeout)
  memory_size            = try(each.value.memory, local.defaults.memory)
  ephemeral_storage_size = try(each.value.ephemeral_storage, 512)
  role_arn               = module.iam.role_arns[each.value.profile]

  # A missing image URI must fail the module's digest validation, never fall
  # back to creating a ZIP function for an image entry.
  image_uri = contains(keys(local.image_functions), each.key) ? try(var.function_image_uris[each.key], "missing") : null

  vpc_enabled = try(each.value.vpc, local.defaults.vpc)
  vpc_config  = try(each.value.vpc, local.defaults.vpc) ? module.network.vpc_config : null

  environment = each.key == "portal_jwt" ? local.portal_authorizer_environment : merge(
    local.base_environment, {
      # This stays on every route Lambda as a second authorization check after
      # the authorizer's manifest-derived route decision.
      REQUIRED_ROLES         = join(",", try(each.value.roles, local.defaults.roles))
      REQUIRE_AUTHENTICATION = tostring(try(each.value.auth, "none") != "none")
    },
    # An entry the manifest limits to some environments (the DevOps-account
    # tools) carries that list; the common handler gate answers 404 anywhere
    # else, whatever roles the caller holds.
    can(each.value.environments) ? {
      DEPLOY_ENVIRONMENTS                = join(",", each.value.environments)
      FEATURE_REQUEST_WORKER_LAMBDA_NAME = "${local.name_prefix}-feature_request_worker"
    } : {},
    # Only a grouped function needs to know which action each of its routes
    # runs; a single-route function receives no new variable.
    can(each.value.routes) ? {
      ROUTE_ACTIONS = jsonencode({
        for pair in each.value.routes : "${upper(pair.method)} ${pair.path}" => pair.action
      })
    } : {},
    # The routes of a grouped function that carry their own roles: the common
    # handler gate uses these in place of REQUIRED_ROLES for those route keys
    # only. Absent when no route of the function carries its own roles.
    can(each.value.routes) && length([for pair in try(each.value.routes, []) : pair if can(pair.roles)]) > 0 ? {
      REQUIRED_ROLES_BY_ROUTE = jsonencode({
        for pair in each.value.routes : "${upper(pair.method)} ${pair.path}" => pair.roles
        if can(pair.roles)
      })
    } : {},
    # A13: the routes of this function that need a fresh sign-in, as the
    # manifest's step_up lists them (true on a single route, else actions).
    try(each.value.step_up, false) != false ? {
      STEP_UP_ROUTES = jsonencode(sort(can(each.value.routes) ? [
        for pair in each.value.routes : "${upper(pair.method)} ${pair.path}"
        if contains(each.value.step_up, pair.action)
      ] : ["${upper(each.value.method)} ${each.value.path}"]))
    } : {},
    # Only the functions that seal session secrets learn the key.
    contains(local.session_sealing_function_ids, each.key) && var.session_secrets_kms_key_arn != null ? {
      SESSION_SECRETS_KMS_KEY_ARN = var.session_secrets_kms_key_arn
    } : {},
    # Only the Forms PDF worker invokes the translate function.
    each.key == "forms_pdf_worker" ? {
      TRANSLATE_LAMBDA_NAME = "${local.name_prefix}-translate_text"
    } : {},
    each.key == "system_status_api_errors" ? {
      STATUS_LOG_PREFIX = "/aws/lambda/${local.name_prefix}-"
    } : {},
    each.key == "infrastructure_probe" ? {
      STATUS_FUNCTION_PREFIX = "${local.name_prefix}-"
      STATUS_INFRASTRUCTURE_SCOPE = jsonencode(merge(var.infrastructure_monitor_scope, {
        log_prefixes   = length(var.infrastructure_monitor_scope.log_prefixes) > 0 ? var.infrastructure_monitor_scope.log_prefixes : ["/aws/lambda/${local.name_prefix}-"]
        alarm_prefixes = length(var.infrastructure_monitor_scope.alarm_prefixes) > 0 ? var.infrastructure_monitor_scope.alarm_prefixes : [local.name_prefix]
      }))
    } : {},
    each.key == "usage_reporter" ? {
      USAGE_METRICS_SCOPE = jsonencode({
        api_id          = var.usage_metrics_scope.api_id
        stage           = "$default"
        region          = var.region
        function_prefix = local.name_prefix
        distributions   = var.usage_metrics_scope.distributions
        buckets         = var.usage_metrics_scope.buckets
        instances       = var.usage_metrics_scope.instances
      })
    } : {},
    each.key == "status_probe" ? {
      STATUS_API_ORIGIN = "https://${var.api_allowed_hosts[0]}"
      } : {
    },
  )

  log_retention_days = var.log_retention_days
  kms_key_arn        = var.kms_key_arn

  # Bound the number of database connections the whole fleet can demand. The
  # RDS Proxy has a finite pool; without a cap, one traffic spike on one route
  # starves every other route of connections.
  # A route may reserve less than the fleet default. The generic table CRUD
  # routes do: there are 110 of them, they are administrative and low traffic,
  # and at the default they would reserve 550 of the account's 1,000 concurrent
  # executions to sit idle, starving every other workload in the account.
  reserved_concurrency = try(each.value.vpc, local.defaults.vpc) ? (
    !local.function_enabled[each.key] ? 0 : (
      contains(keys(local.scheduled_functions), each.key)
      ? 1
      : try(each.value.concurrency, var.per_function_reserved_concurrency)
    )
  ) : -1

  # Only the authorizer gets pre-warmed: it is on the critical path of every
  # protected request, so its cold start is everyone's cold start.

  # Only functions invoked asynchronously can use a Lambda DLQ. Attaching one
  # to synchronous API handlers and authorizers is decorative and forces queue
  # permissions onto roles that never send a message.
  dead_letter_enabled = local.iam_role_profiles[each.value.profile].write_dead_letter
  dead_letter_arn     = local.iam_role_profiles[each.value.profile].write_dead_letter ? module.alerting.dlq_arn : null
  alarm_topic_arn     = module.alerting.alert_topic_arn
  tags                = merge(local.tags, { Route = each.key, Api = each.value.api })

  # A role ARN alone does not depend on its policies. VPC-attached Lambda
  # creation can otherwise race AWSLambdaVPCAccessExecutionRole propagation.
  depends_on = [terraform_data.lambda_external_egress, module.iam, aws_lambda_layer_version.deps]
}

# ---------------------------------------------------------------------------
# the APIs
# ---------------------------------------------------------------------------

module "portal_api" {
  source = "../http_api"

  depends_on = [terraform_data.single_uid_portal_api, terraform_data.lambda_external_egress]

  # Keep this module block name stable: it owns the surviving physical API and
  # changing the module address would turn a consolidation into a replacement.
  # `name` stays stable because it is also the access-log/alarm/permission
  # prefix; `api_name` changes only the HTTP API's display name in place.
  name       = "${local.name_prefix}-portal"
  api_name   = local.api_gateway_name
  api_key    = "portal"
  manifest   = local.manifest
  env_name   = var.env_name
  region     = var.region
  account_id = var.aws_account_id

  integrations = merge(
    {
      for r in local.manifest.apis.portal.routes :
      r.id => module.function[r.id].invoke_arn
      if try(r.method, "NONE") != "NONE"
    },
    { for key, route in local.grouped_http_routes : key => module.function[route.function_id].invoke_arn },
  )
  integration_function_names = merge(
    {
      for r in local.manifest.apis.portal.routes :
      r.id => module.function[r.id].function_name
      if try(r.method, "NONE") != "NONE"
    },
    { for key, route in local.grouped_http_routes : key => module.function[route.function_id].function_name },
  )

  authorizer = {
    invoke_arn    = module.function["portal_jwt"].invoke_arn
    function_name = module.function["portal_jwt"].function_name
  }

  domain_name      = var.portal_domain_name
  domain_ownership = var.portal_domain_ownership
  certificate_arn  = var.certificate_arn
  hosted_zone_id   = var.hosted_zone_id

  throttle_burst = var.portal_throttle_burst
  throttle_rate  = var.portal_throttle_rate
  route_throttles = merge(
    {
      for r in local.manifest.apis.portal.routes : r.id => {
        burst = var.licensee_throttle_burst
        rate  = var.licensee_throttle_rate
      }
      if startswith(r.id, "licensee_") && try(r.method, "NONE") != "NONE"
    },
    var.portal_route_throttles,
    var.licensee_route_throttles,
  )
  log_retention_days = var.log_retention_days
  kms_key_arn        = var.kms_key_arn
  alarm_topic_arn    = module.alerting.alert_topic_arn
  tags               = local.tags
}

# ---------------------------------------------------------------------------
# scheduled work
# ---------------------------------------------------------------------------

resource "terraform_data" "usage_metrics_scope" {
  input = var.usage_metrics_scope
  lifecycle {
    precondition {
      condition     = !try(var.scheduled_jobs_enabled["usage_reporter"], false) || var.usage_metrics_scope.api_id == module.portal_api.api_id
      error_message = "Enabled usage reporting must name this environment's sole API Gateway ID."
    }
  }
}

module "scheduling" {
  depends_on = [terraform_data.usage_metrics_scope]
  source     = "../scheduling"

  name_prefix              = local.name_prefix
  account_id               = var.aws_account_id
  permissions_boundary_arn = var.env_name == "at" ? "arn:aws:iam::${var.aws_account_id}:policy/uid-insureu-at-runtime-scheduler" : var.runtime_permissions_boundary_arn

  schedules = {
    for s in local.manifest.scheduled : s.id => {
      schedule      = s.schedule
      timezone      = try(s.timezone, "America/Denver")
      target_arn    = module.function[s.id].function_arn
      function_name = module.function[s.id].function_name
      # Disabled unless an environment explicitly opts in. A newly added
      # manifest job must never become live in every account merely because an
      # environment map has not caught up yet.
      enabled                   = try(var.scheduled_jobs_enabled[s.id], false)
      alarm_on_missing          = true
      expected_interval_seconds = try(var.scheduled_job_intervals[s.id], 86400 + 3600)
    }
  }

  dead_letter_enabled = true
  dead_letter_arn     = module.alerting.dlq_arn
  alarm_topic_arn     = module.alerting.alert_topic_arn
  tags                = local.tags
}
