locals {
  chart_path  = coalesce(var.chart_path, "${path.module}/../../../helm/ceg")
  secret_name = "${var.release_name}-platform"
  keys_name   = "${var.release_name}-keys"
  api_keys    = toset(["postgres-password", "intel-api-key", "temporal-read-keys", "temporal-write-keys", "stablecoin-api-keys", "travelrule-tokens", "attest-api-keys"])
}

resource "kubernetes_namespace_v1" "this" {
  metadata {
    name = var.namespace
    labels = {
      "pod-security.kubernetes.io/enforce"         = "restricted"
      "pod-security.kubernetes.io/enforce-version" = "latest"
      "pod-security.kubernetes.io/audit"           = "restricted"
      "pod-security.kubernetes.io/warn"            = "restricted"
    }
  }
}

resource "random_password" "api" {
  for_each = local.api_keys
  length   = 40
  special  = false
}

resource "random_password" "mcp_token" {
  length  = 48
  special = false
}

resource "random_password" "payment_token" {
  length  = 40
  special = false
}

resource "kubernetes_secret_v1" "platform" {
  metadata {
    name      = local.secret_name
    namespace = kubernetes_namespace_v1.this.metadata[0].name
  }
  type = "Opaque"
  data = merge(
    { for k in local.api_keys : k => random_password.api[k].result },
    {
      "payment-gateway-tokens" = "research-bot:${random_password.payment_token.result}"
      "mcp-tokens.json"        = jsonencode({ (sha256(random_password.mcp_token.result)) = "analyst" })
      "mcp-analyst-token"      = random_password.mcp_token.result
    },
    var.database_url == null ? {} : { "database-url" = var.database_url },
  )
}

resource "kubernetes_secret_v1" "keys" {
  metadata {
    name      = local.keys_name
    namespace = kubernetes_namespace_v1.this.metadata[0].name
  }
  type = "Opaque"
  data = {
    "evidence-key.json" = var.keys.evidence_key_json
    "pay-key"           = var.keys.pay_key
    "pay-log-key.json"  = var.keys.pay_log_key_json
  }
}

resource "helm_release" "ceg" {
  name             = var.release_name
  namespace        = kubernetes_namespace_v1.this.metadata[0].name
  chart            = local.chart_path
  create_namespace = false
  atomic           = true
  cleanup_on_fail  = true
  timeout          = 600

  values = concat([yamlencode({
    global   = { registry = var.registry, tag = var.image_tag }
    secrets  = { existingSecret = kubernetes_secret_v1.platform.metadata[0].name }
    keys     = { existingSecret = kubernetes_secret_v1.keys.metadata[0].name }
    postgres = { enabled = var.database_url == null }
    gateway = {
      service = { type = var.gateway_service_type, annotations = var.gateway_service_annotations }
      ingress = {
        enabled     = var.ingress.enabled
        className   = var.ingress.class_name
        host        = var.ingress.host
        tlsSecret   = var.ingress.tls_secret
        annotations = var.ingress.annotations
      }
    }
    networkPolicy = { restrictEgress = var.restrict_egress }
    services = {
      "intel-collector"    = { enabled = var.enable.soc_pipeline }
      "siem-connector"     = { enabled = var.enable.soc_pipeline }
      "crosschain-monitor" = { enabled = var.enable.crosschain_monitor }
    }
    cronJobs = {
      riskdiff        = { enabled = var.enable.cron_jobs }
      "custody-chaos" = { enabled = var.enable.cron_jobs }
    }
  })], var.extra_values)
}
