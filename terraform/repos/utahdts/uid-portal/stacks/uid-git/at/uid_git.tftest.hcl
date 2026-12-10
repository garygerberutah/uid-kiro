# Plans the AT root offline: the module call, the fixed account and the
# offline-validation guard. The module's own test covers every setting.
mock_provider "aws" {
  override_during = plan
  mock_resource "aws_kms_key" {
    defaults = {
      arn    = "arn:aws:kms:us-west-2:705157108110:key/00000000-0000-4000-8000-000000000000"
      key_id = "00000000-0000-4000-8000-000000000000"
    }
  }
}

run "plans_the_git_store_with_stack_tags" {
  command = plan

  assert {
    condition = (
      output.git_remote_base == "s3://uid-git" &&
      output.git_bucket_name == "uid-git" &&
      output.mirror_bucket_name == "uid-dev-mirror" &&
      output.access_log_bucket_name == "uid-git-access-logs"
    )
    error_message = "The AT root plans uid-git, uid-dev-mirror and uid-git-access-logs."
  }

  assert {
    condition = (
      contains(output.protected_object_arns, "arn:aws:s3:::uid-git/uid-insureu.git/refs/heads/at*") &&
      contains(output.protected_object_arns, "arn:aws:s3:::uid-git/uid-kiro.git/refs/heads/at*") &&
      contains(output.protected_object_arns, "arn:aws:s3:::uid-git/uid-wasm.git/refs/heads/at*")
    )
    error_message = "The at branches of uid-insureu, uid-kiro (aws) and uid-wasm are protected."
  }
}

run "offline_validation_cannot_plan" {
  command = plan
  variables {
    offline_provider_validation = true
  }
  expect_failures = [terraform_data.reject_offline_provider_validation_in_plans]
}
