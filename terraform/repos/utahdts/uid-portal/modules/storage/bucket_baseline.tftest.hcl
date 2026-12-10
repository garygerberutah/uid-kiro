# Plans the baseline every bucket this module creates must carry: all public
# access blocked, ACLs off (BucketOwnerEnforced), versioning on, and default
# encryption (SSE-S3, or SSE-KMS with a bucket key when a key is supplied).
# Adopted buckets belong to their owners and get none of it.
mock_provider "aws" {
  override_during = plan
  mock_resource "aws_s3_bucket" {
    defaults = { arn = "arn:aws:s3:::uid-portal-at-mock", id = "uid-portal-at-mock" }
  }
  mock_data "aws_s3_bucket" {
    defaults = { arn = "arn:aws:s3:::uid-portal-at-adopted", id = "uid-portal-at-adopted" }
  }
}

variables {
  upload_bucket_name   = "uid-portal-at-uploads"
  download_bucket_name = "uid-portal-at-downloads"
  artifact_bucket_name = "uid-portal-at-artifacts"
  forms_bucket_name    = "uid-portal-at-forms"
  browser_origins      = ["https://forms.at.insureu.uid.utah.gov"]
  kms_key_arn          = null
  existing_bucket_names = {
    uploads   = ""
    downloads = ""
    artifacts = ""
  }
}

# Terraform 1.15 crashes (exit 11, after printing the run as "fail") while
# rendering a failed assertion that references a resource with deprecated
# attributes, such as expected_bucket_owner on the versioning and encryption
# resources. Assertions therefore reference those resources only through
# static paths (this["uploads"].x), which render cleanly in every case but a
# versioning or encryption resource appearing on an adopted bucket; that one
# still fails the run, only without the message.
run "created_buckets_carry_every_baseline_control" {
  command = plan

  assert {
    condition = (
      keys(aws_s3_bucket_public_access_block.this) == ["artifacts", "downloads", "forms", "uploads"] &&
      keys(aws_s3_bucket_ownership_controls.this) == ["artifacts", "downloads", "forms", "uploads"] &&
      keys(aws_s3_bucket_policy.tls_only) == ["artifacts", "downloads", "forms", "uploads"]
    )
    error_message = "Every created bucket must get public access blocks, ownership controls and the TLS policy."
  }

  assert {
    condition = alltrue([
      for block in values(aws_s3_bucket_public_access_block.this) : (
        block.block_public_acls == true &&
        block.block_public_policy == true &&
        block.ignore_public_acls == true &&
        block.restrict_public_buckets == true
      )
    ])
    error_message = "Every created bucket must block all four kinds of public access."
  }

  assert {
    condition = alltrue([
      for controls in values(aws_s3_bucket_ownership_controls.this) :
      controls.rule[0].object_ownership == "BucketOwnerEnforced"
    ])
    error_message = "Every created bucket must disable ACLs with BucketOwnerEnforced."
  }

  assert {
    condition = (
      aws_s3_bucket_versioning.this["artifacts"].versioning_configuration[0].status == "Enabled" &&
      aws_s3_bucket_versioning.this["downloads"].versioning_configuration[0].status == "Enabled" &&
      aws_s3_bucket_versioning.this["forms"].versioning_configuration[0].status == "Enabled" &&
      aws_s3_bucket_versioning.this["uploads"].versioning_configuration[0].status == "Enabled"
    )
    error_message = "Every created bucket must keep versioning enabled."
  }

  # The rule block is a set and kms_master_key_id is computed, so a plan can
  # only read the rule by iterating it, and the key id only when it is set.
  assert {
    condition = alltrue(flatten([
      [length([for rule in aws_s3_bucket_server_side_encryption_configuration.this["artifacts"].rule : rule]) == 1],
      [for rule in aws_s3_bucket_server_side_encryption_configuration.this["artifacts"].rule : (rule.apply_server_side_encryption_by_default[0].sse_algorithm == "AES256" && rule.bucket_key_enabled == false)],
      [length([for rule in aws_s3_bucket_server_side_encryption_configuration.this["downloads"].rule : rule]) == 1],
      [for rule in aws_s3_bucket_server_side_encryption_configuration.this["downloads"].rule : (rule.apply_server_side_encryption_by_default[0].sse_algorithm == "AES256" && rule.bucket_key_enabled == false)],
      [length([for rule in aws_s3_bucket_server_side_encryption_configuration.this["forms"].rule : rule]) == 1],
      [for rule in aws_s3_bucket_server_side_encryption_configuration.this["forms"].rule : (rule.apply_server_side_encryption_by_default[0].sse_algorithm == "AES256" && rule.bucket_key_enabled == false)],
      [length([for rule in aws_s3_bucket_server_side_encryption_configuration.this["uploads"].rule : rule]) == 1],
      [for rule in aws_s3_bucket_server_side_encryption_configuration.this["uploads"].rule : (rule.apply_server_side_encryption_by_default[0].sse_algorithm == "AES256" && rule.bucket_key_enabled == false)],
    ]))
    error_message = "Without a customer key every created bucket must default to SSE-S3 (AES256)."
  }
}

run "a_customer_key_turns_on_sse_kms_with_a_bucket_key" {
  command = plan

  variables {
    kms_key_arn = "arn:aws:kms:us-west-2:705157108110:key/00000000-0000-0000-0000-000000000000"
  }

  assert {
    condition = alltrue(flatten([
      [length([for rule in aws_s3_bucket_server_side_encryption_configuration.this["artifacts"].rule : rule]) == 1],
      [for rule in aws_s3_bucket_server_side_encryption_configuration.this["artifacts"].rule : (rule.apply_server_side_encryption_by_default[0].sse_algorithm == "aws:kms" && rule.apply_server_side_encryption_by_default[0].kms_master_key_id == var.kms_key_arn && rule.bucket_key_enabled == true)],
      [length([for rule in aws_s3_bucket_server_side_encryption_configuration.this["downloads"].rule : rule]) == 1],
      [for rule in aws_s3_bucket_server_side_encryption_configuration.this["downloads"].rule : (rule.apply_server_side_encryption_by_default[0].sse_algorithm == "aws:kms" && rule.apply_server_side_encryption_by_default[0].kms_master_key_id == var.kms_key_arn && rule.bucket_key_enabled == true)],
      [length([for rule in aws_s3_bucket_server_side_encryption_configuration.this["forms"].rule : rule]) == 1],
      [for rule in aws_s3_bucket_server_side_encryption_configuration.this["forms"].rule : (rule.apply_server_side_encryption_by_default[0].sse_algorithm == "aws:kms" && rule.apply_server_side_encryption_by_default[0].kms_master_key_id == var.kms_key_arn && rule.bucket_key_enabled == true)],
      [length([for rule in aws_s3_bucket_server_side_encryption_configuration.this["uploads"].rule : rule]) == 1],
      [for rule in aws_s3_bucket_server_side_encryption_configuration.this["uploads"].rule : (rule.apply_server_side_encryption_by_default[0].sse_algorithm == "aws:kms" && rule.apply_server_side_encryption_by_default[0].kms_master_key_id == var.kms_key_arn && rule.bucket_key_enabled == true)],
    ]))
    error_message = "A customer key must make every created bucket default to SSE-KMS with that key and a bucket key."
  }
}

run "adopted_buckets_are_left_alone" {
  command = plan

  variables {
    existing_bucket_names = {
      uploads   = "uid-dev-sife-files"
      downloads = "uid-dev-sife-download-files"
      artifacts = ""
    }
  }

  assert {
    condition = (
      keys(aws_s3_bucket_public_access_block.this) == ["artifacts", "forms"] &&
      keys(aws_s3_bucket_ownership_controls.this) == ["artifacts", "forms"] &&
      keys(aws_s3_bucket_policy.tls_only) == ["artifacts", "forms"]
    )
    error_message = "Adopted buckets are State-owned: no public access block, ownership control or bucket policy may be written to them."
  }

  assert {
    condition = (
      !can(aws_s3_bucket_versioning.this["uploads"].bucket) &&
      !can(aws_s3_bucket_versioning.this["downloads"].bucket) &&
      can(aws_s3_bucket_versioning.this["artifacts"].bucket) &&
      can(aws_s3_bucket_versioning.this["forms"].bucket) &&
      !can(aws_s3_bucket_server_side_encryption_configuration.this["uploads"].bucket) &&
      !can(aws_s3_bucket_server_side_encryption_configuration.this["downloads"].bucket) &&
      can(aws_s3_bucket_server_side_encryption_configuration.this["artifacts"].bucket) &&
      can(aws_s3_bucket_server_side_encryption_configuration.this["forms"].bucket)
    )
    error_message = "Adopted buckets are State-owned: their versioning and default encryption must not be rewritten."
  }
}
