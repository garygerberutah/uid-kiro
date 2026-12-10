# ---------------------------------------------------------------------------
# Identities of uid-dev-ec2. Least privilege; nothing else.
#
#   uid-dev-ec2-instance      the instance role: the Session Manager and Run
#                             Command agent, the session log group, read and
#                             write of uid-git objects, read of uid-dev-mirror
#                             objects, the uid-git key only through S3 for
#                             those buckets, and the workstation key only for
#                             Session Manager session data of an instance.
#                             It cannot stop itself: the idle watchdog powers
#                             the host off and instance-initiated shutdown
#                             stops the instance.
#   uid-dev-ec2-nightly-stop  EventBridge Scheduler: ec2:StopInstances on
#                             this instance only.
#   uid-dev-ec2-operator      a customer managed policy for the owner's
#                             permission set (an Identity Center customer
#                             managed policy reference by name; a State
#                             Identity Center action). It requires the custom
#                             session documents: any other session document,
#                             including SSM-SessionManagerRunShell, is denied.
# ---------------------------------------------------------------------------

locals {
  s3_service = "s3.${var.region}.amazonaws.com"

  git_bucket_arn    = "arn:aws:s3:::${var.git_bucket_name}"
  mirror_bucket_arn = "arn:aws:s3:::${var.mirror_bucket_name}"

  account_key_arns = "arn:aws:kms:${var.region}:${var.aws_account_id}:key/*"

  session_document_arns = [
    aws_ssm_document.shell.arn,
    aws_ssm_document.port_forward.arn,
  ]
  command_document_arns = [
    aws_ssm_document.security_report.arn,
    aws_ssm_document.egress_grant.arn,
  ]

  instance_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        # The agent actions of AmazonSSMManagedInstanceCore that Session
        # Manager and Run Command need. No inventory, patching or parameters.
        Sid    = "SsmAgentCore"
        Effect = "Allow"
        Action = [
          "ssm:DescribeAssociation",
          "ssm:DescribeDocument",
          "ssm:GetDocument",
          "ssm:ListAssociations",
          "ssm:ListInstanceAssociations",
          "ssm:UpdateAssociationStatus",
          "ssm:UpdateInstanceAssociationStatus",
          "ssm:UpdateInstanceInformation",
        ]
        Resource = "*"
      },
      {
        Sid    = "SessionManagerChannels"
        Effect = "Allow"
        Action = [
          "ssmmessages:CreateControlChannel",
          "ssmmessages:CreateDataChannel",
          "ssmmessages:OpenControlChannel",
          "ssmmessages:OpenDataChannel",
        ]
        Resource = "*"
      },
      {
        Sid    = "RunCommandMessages"
        Effect = "Allow"
        Action = [
          "ec2messages:AcknowledgeMessage",
          "ec2messages:DeleteMessage",
          "ec2messages:FailMessage",
          "ec2messages:GetEndpoint",
          "ec2messages:GetMessages",
          "ec2messages:SendReply",
        ]
        Resource = "*"
      },
      {
        Sid    = "WriteTheSessionLogGroup"
        Effect = "Allow"
        Action = [
          "logs:CreateLogStream",
          "logs:DescribeLogStreams",
          "logs:PutLogEvents",
        ]
        Resource = [local.session_log_group_arn, "${local.session_log_group_arn}:*"]
      },
      {
        # The agent checks that the session log group is encrypted before it
        # streams; DescribeLogGroups has no narrower resource.
        Sid      = "DescribeLogGroups"
        Effect   = "Allow"
        Action   = "logs:DescribeLogGroups"
        Resource = "arn:aws:logs:${var.region}:${var.aws_account_id}:log-group:*"
      },
      {
        Sid      = "DecryptSessionDataOfAnInstance"
        Effect   = "Allow"
        Action   = "kms:Decrypt"
        Resource = aws_kms_key.workstation.arn
        Condition = {
          StringLike = { "kms:EncryptionContext:aws:ssm:TargetId" = "i-*" }
        }
      },
      {
        Sid      = "ListTheGitStoreBuckets"
        Effect   = "Allow"
        Action   = ["s3:GetBucketLocation", "s3:ListBucket"]
        Resource = [local.git_bucket_arn, local.mirror_bucket_arn]
      },
      {
        # git-remote-s3 writes bundles and LOCK#.lock objects and deletes
        # superseded ones. The uid-git bucket policy still denies protected
        # refs to everyone but the owner.
        Sid      = "ReadWriteGitObjects"
        Effect   = "Allow"
        Action   = ["s3:DeleteObject", "s3:GetObject", "s3:PutObject"]
        Resource = "${local.git_bucket_arn}/*"
      },
      {
        Sid      = "ReadMirrorObjects"
        Effect   = "Allow"
        Action   = "s3:GetObject"
        Resource = "${local.mirror_bucket_arn}/*"
      },
      {
        # The uid-git key is created by stacks/uid-git; it is selected by
        # alias, used only through S3 and only for the two buckets.
        Sid      = "UseTheGitKeyThroughS3"
        Effect   = "Allow"
        Action   = ["kms:Decrypt", "kms:GenerateDataKey"]
        Resource = local.account_key_arns
        Condition = {
          StringEquals               = { "kms:ViaService" = local.s3_service }
          "ForAnyValue:StringEquals" = { "kms:ResourceAliases" = var.git_kms_alias }
          ArnLike                    = { "kms:EncryptionContext:aws:s3:arn" = [local.git_bucket_arn, "${local.git_bucket_arn}/*", local.mirror_bucket_arn, "${local.mirror_bucket_arn}/*"] }
        }
      },
    ]
  }

  operator_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid      = "StartSessionsWithTheCustomDocuments"
        Effect   = "Allow"
        Action   = "ssm:StartSession"
        Resource = concat([aws_instance.workstation.arn], local.session_document_arns)
        Condition = {
          BoolIfExists = { "ssm:SessionDocumentAccessCheck" = "true" }
        }
      },
      {
        # Required document: a session with any other document (the default
        # SSM-SessionManagerRunShell, AWS-StartSSHSession, AWS-StartPortForwardingSession, ...) is denied.
        Sid    = "DenyOtherSessionDocuments"
        Effect = "Deny"
        Action = "ssm:StartSession"
        NotResource = concat(
          [local.instance_arn_pattern, "arn:aws:ssm:${var.region}:${var.aws_account_id}:managed-instance/*"],
          local.session_document_arns,
        )
      },
      {
        Sid      = "ManageOwnSessions"
        Effect   = "Allow"
        Action   = ["ssm:ResumeSession", "ssm:TerminateSession"]
        Resource = "arn:aws:ssm:${var.region}:${var.aws_account_id}:session/$${aws:userid}-*"
      },
      {
        Sid      = "SendTheWorkstationCommands"
        Effect   = "Allow"
        Action   = "ssm:SendCommand"
        Resource = concat([aws_instance.workstation.arn], local.command_document_arns)
      },
      {
        Sid    = "ReadStatus"
        Effect = "Allow"
        Action = [
          "ec2:DescribeInstanceStatus",
          "ec2:DescribeInstances",
          "ssm:DescribeInstanceInformation",
          "ssm:DescribeSessions",
          "ssm:GetCommandInvocation",
          "ssm:GetConnectionStatus",
          "ssm:ListCommandInvocations",
        ]
        Resource = "*"
      },
      {
        Sid      = "StartAndStopTheWorkstation"
        Effect   = "Allow"
        Action   = ["ec2:StartInstances", "ec2:StopInstances"]
        Resource = aws_instance.workstation.arn
      },
      {
        # Starting an instance whose root volume uses the workstation key.
        Sid    = "UseTheWorkstationKeyThroughEc2"
        Effect = "Allow"
        Action = [
          "kms:CreateGrant",
          "kms:Decrypt",
          "kms:DescribeKey",
          "kms:GenerateDataKeyWithoutPlaintext",
          "kms:ReEncryptFrom",
          "kms:ReEncryptTo",
        ]
        Resource = aws_kms_key.workstation.arn
        Condition = {
          StringEquals = { "kms:ViaService" = local.ec2_service }
          Bool         = { "kms:GrantIsForAWSResource" = "true" }
        }
      },
      {
        Sid      = "EncryptSessionData"
        Effect   = "Allow"
        Action   = "kms:GenerateDataKey"
        Resource = aws_kms_key.workstation.arn
        Condition = {
          StringLike = { "kms:EncryptionContext:aws:ssm:TargetId" = "i-*" }
        }
      },
      {
        Sid      = "ReadSessionAndCommandLogs"
        Effect   = "Allow"
        Action   = ["logs:FilterLogEvents", "logs:GetLogEvents"]
        Resource = [local.session_log_group_arn, "${local.session_log_group_arn}:*"]
      },
    ]
  }
}

# --- instance role ------------------------------------------------------------

resource "aws_iam_role" "instance" {
  name                 = local.instance_role_name
  description          = "uid-dev-ec2 instance role: SSM agent, session logs, uid-git objects, uid-dev-mirror reads"
  max_session_duration = 3600
  tags                 = merge(local.tags, { Purpose = "instance-role" })

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "Ec2Instances"
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = { StringEquals = { "aws:SourceAccount" = var.aws_account_id } }
    }]
  })
}

resource "aws_iam_role_policy" "instance" {
  name   = "${var.name}-least-privilege"
  role   = aws_iam_role.instance.id
  policy = jsonencode(local.instance_policy)
}

resource "aws_iam_instance_profile" "workstation" {
  name = local.instance_role_name
  role = aws_iam_role.instance.name
  tags = merge(local.tags, { Purpose = "instance-profile" })
}

# --- scheduler role -----------------------------------------------------------

resource "aws_iam_role" "scheduler" {
  name                 = local.scheduler_role
  description          = "EventBridge Scheduler: stop uid-dev-ec2 nightly"
  max_session_duration = 3600
  tags                 = merge(local.tags, { Purpose = "nightly-stop" })

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "TheNightlyStopSchedule"
      Effect    = "Allow"
      Principal = { Service = "scheduler.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = {
        StringEquals = {
          "aws:SourceAccount" = var.aws_account_id
          "aws:SourceArn"     = "arn:aws:scheduler:${var.region}:${var.aws_account_id}:schedule/default/${var.name}-nightly-stop"
        }
      }
    }]
  })
}

resource "aws_iam_role_policy" "scheduler" {
  name = "${var.name}-stop-only"
  role = aws_iam_role.scheduler.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid      = "StopTheWorkstation"
      Effect   = "Allow"
      Action   = "ec2:StopInstances"
      Resource = aws_instance.workstation.arn
    }]
  })
}

# --- operator policy ----------------------------------------------------------

resource "aws_iam_policy" "operator" {
  name        = "${var.name}-operator"
  path        = "/"
  description = "uid-dev-ec2 operator: custom session documents only, start and stop, the report and egress commands"
  policy      = jsonencode(local.operator_policy)
  tags        = merge(local.tags, { Purpose = "operator-policy" })
}
