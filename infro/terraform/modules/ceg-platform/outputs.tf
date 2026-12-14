output "namespace" {
  description = "Namespace of the platform."
  value       = kubernetes_namespace_v1.this.metadata[0].name
}

output "gateway_service" {
  description = "Gateway Service name (port 80): every API is routed through it."
  value       = "${helm_release.ceg.name}-gateway"
}

output "platform_secret" {
  description = "Secret holding the API keys and the MCP token."
  value       = kubernetes_secret_v1.platform.metadata[0].name
}

output "mcp_analyst_token" {
  description = "Bearer token of the \"analyst\" principal for /mcp/intel and /mcp/investigation."
  value       = random_password.mcp_token.result
  sensitive   = true
}

output "api_keys" {
  description = "Generated service API keys."
  value       = { for k in local.api_keys : k => random_password.api[k].result if k != "postgres-password" }
  sensitive   = true
}
