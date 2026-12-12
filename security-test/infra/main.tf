# ChainEvidence Guard — IaC (Terraform) for a staging deployment target
# Scanned by Checkov + Trivy (fs) + TFLint (optional).

terraform {
  required_version = ">= 1.5"
  required_providers {
    docker = { source = "kreuzwerker/docker", version = "~> 3.0" }
  }
}

# SECURITY-DEMO: public SSH ingress (0.0.0.0/0) — Checkov/Trivy IaC should flag.
resource "docker_network" "ceg_staging" {
  name = "ceg-staging"
}

locals {
  # SECURITY-DEMO: overly permissive default; restrict CIDR in prod.
  allow_cidr = "0.0.0.0/0"
}

output "staging_network" {
  value = docker_network.ceg_staging.name
}
