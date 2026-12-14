output "cluster_name" {
  description = "EKS cluster: aws eks update-kubeconfig --name <this> --region <region>"
  value       = module.eks.cluster_name
}

output "ecr_registry" {
  description = "Push the platform images here (infro/scripts/push-images.sh)."
  value       = "${data.aws_caller_identity.current.account_id}.dkr.ecr.${var.region}.amazonaws.com/${var.name}"
}

output "database_endpoint" {
  description = "RDS endpoint (private)."
  value       = aws_db_instance.pg.address
}

output "db_master_secret_arn" {
  description = "Secrets Manager ARN of the RDS master credentials."
  value       = aws_db_instance.pg.master_user_secret[0].secret_arn
}

output "platform_secret_arn" {
  description = "Secrets Manager ARN of the generated API keys."
  value       = try(aws_secretsmanager_secret.platform[0].arn, null)
}

output "gateway" {
  description = "kubectl -n ceg get svc <this> shows the internal load balancer address."
  value       = try(module.ceg[0].gateway_service, null)
}
