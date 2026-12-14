# Deploys ChainEvidence Guard into any existing Kubernetes cluster (kind, k3s, GKE, AKS, EKS…).
#
#   infro/scripts/gen-keys.sh                 # signing keys into infro/.keys
#   cd infro/terraform/kubernetes
#   terraform init && terraform apply -var kube_context=my-cluster
terraform {
  required_version = ">= 1.6.0"
  required_providers {
    kubernetes = { source = "hashicorp/kubernetes", version = "~> 3.6" }
    helm       = { source = "hashicorp/helm", version = "~> 3.3" }
    random     = { source = "hashicorp/random", version = "~> 3.9" }
  }
}

variable "kubeconfig" {
  description = "Path to the kubeconfig file."
  type        = string
  default     = "~/.kube/config"
}

variable "kube_context" {
  description = "kubeconfig context to deploy into (null = current context)."
  type        = string
  default     = null
}

variable "keys_dir" {
  description = "Directory written by infro/scripts/gen-keys.sh."
  type        = string
  default     = "../../.keys"
}

variable "registry" {
  description = "Registry prefix the platform images were pushed to."
  type        = string
  default     = "ceg"
}

variable "image_tag" {
  description = "Image tag to deploy."
  type        = string
  default     = "0.1.2"
}

variable "database_url" {
  description = "External PostgreSQL URL; null runs PostgreSQL in the cluster."
  type        = string
  default     = null
  sensitive   = true
}

provider "kubernetes" {
  config_path    = pathexpand(var.kubeconfig)
  config_context = var.kube_context
}

provider "helm" {
  kubernetes = {
    config_path    = pathexpand(var.kubeconfig)
    config_context = var.kube_context
  }
}

module "ceg" {
  source       = "../modules/ceg-platform"
  registry     = var.registry
  image_tag    = var.image_tag
  database_url = var.database_url
  keys = {
    evidence_key_json = file("${var.keys_dir}/evidence-key.json")
    pay_key           = file("${var.keys_dir}/pay-key")
    pay_log_key_json  = file("${var.keys_dir}/pay-log-key.json")
  }
}

output "namespace" {
  value = module.ceg.namespace
}

output "gateway" {
  description = "Reach the gateway with: kubectl -n <namespace> port-forward svc/<gateway> 8080:80"
  value       = module.ceg.gateway_service
}

output "mcp_analyst_token" {
  value     = module.ceg.mcp_analyst_token
  sensitive = true
}
