# Plans the AT root offline: the module call, the rendered cloud-init from
# tools/uid-dev-ec2, the fixed account and the offline-validation guard. The
# module's own test covers every setting.
mock_provider "aws" {
  override_during = plan

  mock_data "aws_ssm_parameter" {
    defaults = {
      insecure_value = "ami-0123456789abcdef0"
      value          = "ami-0123456789abcdef0"
    }
  }
  mock_resource "aws_kms_key" {
    defaults = {
      arn    = "arn:aws:kms:us-west-2:705157108110:key/11111111-1111-4111-8111-111111111111"
      key_id = "11111111-1111-4111-8111-111111111111"
    }
  }
  mock_resource "aws_iam_role" {
    defaults = {
      arn = "arn:aws:iam::705157108110:role/uid-dev-ec2-instance"
    }
  }
  mock_resource "aws_iam_instance_profile" {
    defaults = {
      arn = "arn:aws:iam::705157108110:instance-profile/uid-dev-ec2-instance"
    }
  }
  mock_resource "aws_instance" {
    defaults = {
      id  = "i-0123456789abcdef0"
      arn = "arn:aws:ec2:us-west-2:705157108110:instance/i-0123456789abcdef0"
    }
  }
  mock_resource "aws_launch_template" {
    defaults = {
      id             = "lt-0123456789abcdef0"
      latest_version = 1
    }
  }
}

variables {
  tools_bundle_sha256 = "0000000000000000000000000000000000000000000000000000000000000000"
}

run "plans_the_workstation_with_the_rendered_cloud_init" {
  command = plan

  assert {
    condition = (
      startswith(local.user_data, "#cloud-config\n") &&
      strcontains(local.user_data, "UID_DEV_BUNDLE_URI=s3://uid-dev-mirror/uid-dev-ec2/tools-0000000000000000000000000000000000000000000000000000000000000000.tar.gz") &&
      strcontains(local.user_data, "  - name: uiddev\n") &&
      !strcontains(local.user_data, "- default") &&
      output.user_data_bytes <= 16384
    )
    error_message = "The user data is the tools/uid-dev-ec2 cloud-init with the pinned bundle and the uiddev user, within 16 KiB."
  }

  assert {
    condition = (
      output.kms_alias_name == "alias/uid-dev-ec2" &&
      output.session_log_group_name == "/uid-dev-ec2/sessions" &&
      output.session_document_names.shell == "uid-dev-ec2-shell" &&
      output.operator_policy_name == "uid-dev-ec2-operator" &&
      output.image_id == "ami-0123456789abcdef0"
    )
    error_message = "The AT root plans the workstation, its key, logs, documents and operator policy."
  }
}

run "rejects_unreviewed_bundle_digest" {
  command = plan
  variables {
    tools_bundle_sha256 = "latest"
  }
  expect_failures = [var.tools_bundle_sha256]
}

run "offline_validation_cannot_plan" {
  command = plan
  variables {
    offline_provider_validation = true
  }
  expect_failures = [terraform_data.reject_offline_provider_validation_in_plans]
}
