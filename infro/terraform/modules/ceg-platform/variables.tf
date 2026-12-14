variable "namespace" {
  description = "Namespace for the platform (created with the Pod Security \"restricted\" profile)."
  type        = string
  default     = "ceg"
}

variable "release_name" {
  description = "Helm release name; prefixes every object."
  type        = string
  default     = "ceg"
}

variable "chart_path" {
  description = "Path to the ChainEvidence Guard chart. Defaults to infro/helm/ceg in this repository."
  type        = string
  default     = null
}

variable "registry" {
  description = "Image registry prefix for the images built from infro/docker (e.g. an ECR registry URL + /ceg)."
  type        = string
  default     = "ceg"
}

variable "image_tag" {
  description = "Image tag deployed for every platform image."
  type        = string
  default     = "0.1.2"
}

variable "database_url" {
  description = "PostgreSQL URL for N4 and H1. null = run PostgreSQL in the cluster (development only)."
  type        = string
  default     = null
  sensitive   = true
}

variable "keys" {
  description = "Signing keys from infro/scripts/gen-keys.sh: evidence-key.json, pay-key, pay-log-key.json contents."
  type = object({
    evidence_key_json = string
    pay_key           = string
    pay_log_key_json  = string
  })
  sensitive = true
}

variable "gateway_service_type" {
  description = "Service type of the gateway: ClusterIP (with an ingress) or LoadBalancer."
  type        = string
  default     = "ClusterIP"
  validation {
    condition     = contains(["ClusterIP", "LoadBalancer", "NodePort"], var.gateway_service_type)
    error_message = "gateway_service_type must be ClusterIP, LoadBalancer or NodePort."
  }
}

variable "gateway_service_annotations" {
  description = "Annotations for the gateway Service (e.g. AWS load balancer settings)."
  type        = map(string)
  default     = {}
}

variable "ingress" {
  description = "Optional ingress in front of the gateway."
  type = object({
    enabled     = bool
    class_name  = optional(string, "")
    host        = optional(string, "ceg.example.com")
    tls_secret  = optional(string, "")
    annotations = optional(map(string), {})
  })
  default = { enabled = false }
}

variable "enable" {
  description = "Optional components."
  type = object({
    soc_pipeline       = optional(bool, false) # E4 intel-collector + H3 siem-connector
    crosschain_monitor = optional(bool, false) # H6 (configure sources via extra_values)
    cron_jobs          = optional(bool, true)  # N10 riskdiff, N3 custody chaos
  })
  default = {}
}

variable "restrict_egress" {
  description = "Allow only DNS and in-namespace egress (no external providers or RPCs)."
  type        = bool
  default     = false
}

variable "extra_values" {
  description = "Extra Helm values documents (YAML strings), applied last."
  type        = list(string)
  default     = []
}
