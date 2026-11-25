# Production function images

This root owns the ECR repository `uid-portal-prod-functions` in account
`281669077180` for manifest `package: image` functions (D-080). Today that is
only `translate_text`, the MADLAD-400 translation route.

It has its own state because the repository must exist and hold the image
before `envs/prod` can create an image function. `envs/prod` reads only the
digest-pinned image URI through `function_image_uris`, which the cloud group
records in `config/prod-inputs.json`.

Production never builds an image. After the AT rehearsal of the release
commit, [promote_function_image.py](../../../../../../../../scripts/promote_function_image.py)
copies the exact image that the AT function runs into this repository through
the ECR API. The manifest bytes are unchanged, so the digest is the same one AT
tested.

- Images are immutable and scanned on push, with AWS-managed AES-256
  encryption. This root creates no KMS key and no network resource.
- The repository policy lets only the Lambda service pull, and only for the
  exact image functions derived from `services/api/routes/routes.yaml`.
- The lifecycle policy keeps the 20 most recent images, so published Lambda
  versions keep their rollback targets.
- `prevent_destroy` protects the repository.

The cloud group plans, reviews and applies it in section C of
[the production steps](../../../../../../../../handoff/prod-release/STEPS-FOR-CLOUD-GROUP.md).
The plan must create exactly `aws_ecr_repository.functions`,
`aws_ecr_repository_policy.lambda_pull`, `aws_ecr_lifecycle_policy.functions`
and `terraform_data.reject_offline_provider_validation_in_plans`.

The person who runs the promotion needs, in AT, `lambda:GetFunction` on
`uid-portal-at-translate_text` and `ecr:BatchGetImage` and
`ecr:GetDownloadUrlForLayer` on `uid-portal-at-functions`; in production,
`ecr:BatchCheckLayerAvailability`, `ecr:InitiateLayerUpload`,
`ecr:UploadLayerPart`, `ecr:CompleteLayerUpload`, `ecr:PutImage` and
`ecr:DescribeImages` on `uid-portal-prod-functions`. The production apply and
Lambda deploy roles need the ECR read grants listed in
[the AT translation handoff](../../../../../../../../handoff/at/2026-11-04-translate-image/README.md),
scoped to this repository.
