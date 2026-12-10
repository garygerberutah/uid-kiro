# ---------------------------------------------------------------------------
# Custom Systems Manager documents of uid-dev-ec2 (NG-2.3, NG-2.6, NG-2.8).
#
# The account default session document (SSM-SessionManagerRunShell) is never
# changed: these documents are the workstation's own, and the operator
# policy in iam.tf denies every other session document.
#
#   uid-dev-ec2-shell          interactive shell as the non-root user, idle
#                              timeout, maximum duration, session data KMS
#                              encryption, streamed to the encrypted log group.
#   uid-dev-ec2-port-forward   local port forwarding to var.forward_ports only.
#   uid-dev-ec2-security-report  Run Command: the host security report.
#   uid-dev-ec2-egress-grant   Run Command: one expiring, logged egress grant
#                              (uid-egress allow), authorized by the operator
#                              policy; the instance role cannot send commands.
#
# Every Run Command parameter has an allowedPattern without quotes, dollar
# signs, backticks or backslashes, so the interpolated shell line cannot be
# escaped.
# ---------------------------------------------------------------------------

locals {
  forward_port_pattern = "^(${join("|", [for p in sort([for p in var.forward_ports : tostring(p)]) : p])})$"

  shell_document = {
    schemaVersion = "1.0"
    description   = "uid-dev-ec2 shell: non-root, KMS-encrypted, logged to CloudWatch"
    sessionType   = "Standard_Stream"
    inputs = {
      s3BucketName                = ""
      s3KeyPrefix                 = ""
      s3EncryptionEnabled         = true
      cloudWatchLogGroupName      = aws_cloudwatch_log_group.sessions.name
      cloudWatchEncryptionEnabled = true
      cloudWatchStreamingEnabled  = true
      kmsKeyId                    = aws_kms_key.workstation.arn
      runAsEnabled                = true
      runAsDefaultUser            = var.session_run_as_user
      idleSessionTimeout          = tostring(var.session_idle_timeout_minutes)
      maxSessionDuration          = tostring(var.session_max_duration_minutes)
      shellProfile = {
        windows = ""
        linux   = "cd ~ && exec bash -l"
      }
    }
  }

  port_forward_document = {
    schemaVersion = "1.0"
    description   = "uid-dev-ec2 port forwarding to the approved local ports only"
    sessionType   = "Port"
    parameters = {
      portNumber = {
        type           = "String"
        description    = "Instance port (one of the approved local service ports)."
        allowedPattern = local.forward_port_pattern
      }
      localPortNumber = {
        type           = "String"
        description    = "Port on the operator's machine (0 picks a free port)."
        allowedPattern = "^([0-9]|[1-9][0-9]{1,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])$"
        default        = "0"
      }
    }
    properties = {
      portNumber      = "{{ portNumber }}"
      type            = "LocalPortForwarding"
      localPortNumber = "{{ localPortNumber }}"
    }
  }

  security_report_document = {
    schemaVersion = "2.2"
    description   = "uid-dev-ec2 security report (nftables, routes, listeners, SELinux, auditd, sessions, egress grants, DNS allowlist, rpm -Va, AIDE, SSM agent)"
    parameters = {
      format = {
        type          = "String"
        description   = "text or json"
        allowedValues = ["text", "json"]
        default       = "text"
      }
    }
    mainSteps = [{
      action = "aws:runShellScript"
      name   = "securityReport"
      inputs = {
        timeoutSeconds = "600"
        runCommand     = ["/usr/local/sbin/uid-security-report --format {{ format }}"]
      }
    }]
  }

  egress_grant_document = {
    schemaVersion = "2.2"
    description   = "uid-dev-ec2 egress grant: allow one DNS name until an expiry, with a reason and the owner's approval reference"
    parameters = {
      name = {
        type           = "String"
        description    = "DNS name to allow (its subdomains are included)."
        allowedPattern = "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?([.][a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$"
      }
      reason = {
        type           = "String"
        description    = "Why the grant is needed."
        allowedPattern = "^[A-Za-z0-9 .,:;_()/+-]{8,200}$"
      }
      until = {
        type           = "String"
        description    = "Expiry: +<n>m, +<n>h or an ISO 8601 UTC time (at most 24 hours ahead)."
        allowedPattern = "^([+][0-9]{1,4}[mh]|[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}(:[0-9]{2})?Z)$"
      }
      approvalRef = {
        type           = "String"
        description    = "Reference of the owner's approval record."
        allowedPattern = "^[A-Za-z0-9._:/#-]{3,80}$"
      }
      operatorId = {
        type           = "String"
        description    = "Opaque operator id (op- and 16 hex digits; never a name or email)."
        allowedPattern = "^op-[0-9a-f]{16}$"
      }
    }
    mainSteps = [{
      action = "aws:runShellScript"
      name   = "egressGrant"
      inputs = {
        timeoutSeconds = "120"
        runCommand = [
          "/usr/local/sbin/uid-egress allow '{{ name }}' --reason '{{ reason }}' --until '{{ until }}' --approval-ref '{{ approvalRef }}' --operator-id '{{ operatorId }}'",
        ]
      }
    }]
  }
}

resource "aws_ssm_document" "shell" {
  name            = "${var.name}-shell"
  document_type   = "Session"
  document_format = "JSON"
  content         = jsonencode(local.shell_document)
  tags            = merge(local.tags, { Purpose = "session-document" })
}

resource "aws_ssm_document" "port_forward" {
  name            = "${var.name}-port-forward"
  document_type   = "Session"
  document_format = "JSON"
  content         = jsonencode(local.port_forward_document)
  tags            = merge(local.tags, { Purpose = "session-document" })
}

resource "aws_ssm_document" "security_report" {
  name            = "${var.name}-security-report"
  document_type   = "Command"
  document_format = "JSON"
  target_type     = "/AWS::EC2::Instance"
  content         = jsonencode(local.security_report_document)
  tags            = merge(local.tags, { Purpose = "security-report" })
}

resource "aws_ssm_document" "egress_grant" {
  name            = "${var.name}-egress-grant"
  document_type   = "Command"
  document_format = "JSON"
  target_type     = "/AWS::EC2::Instance"
  content         = jsonencode(local.egress_grant_document)
  tags            = merge(local.tags, { Purpose = "egress-grant" })
}
