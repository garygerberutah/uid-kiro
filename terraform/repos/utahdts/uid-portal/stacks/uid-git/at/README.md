# uid-git (AT)

This root owns the AWS-only git store of the uid-no-GitHub goal
([spec](../../../../../../../../docs/spec/uid-no-github.md), NG-1.1) through
[`modules/git_store`](../../../modules/git_store/main.tf):

- `uid-git`: git-remote-s3 repositories at `s3://uid-git/<repository>`;
- `uid-dev-mirror`: the reviewed dependency mirror (P3);
- `uid-git-access-logs`: S3 server access logs of both (SSE-S3, the only
  default encryption log delivery supports);
- the customer managed key `alias/uid-git` (90-day rotation);
- the MFA-only role `uid-git-break-glass`.

State: `s3://uid-portal-tfstate/uid-git/at/terraform.tfstate`, separate from
`envs/at`. Plan and apply only with the owner's UID-Dev-DevOps SSO profile:
that role administers the key and the bucket policies, and the protected refs
deny every other writer. The coordinator applies it after a reviewed plan.

Offline checks:

```bash
terraform init -backend=false
terraform validate
terraform test
```

Usage, review model and restore drill:
[docs/howto/uid-git.md](../../../../../../../../docs/howto/uid-git.md).
