output "repository_url" {
  description = "scripts/promote_function_image.py copies the AT image here; record the printed URI in the production release input function_image_uris."
  value       = aws_ecr_repository.functions.repository_url
}

output "image_function_ids" {
  description = "Manifest functions allowed to pull from this repository."
  value       = local.image_function_ids
}
