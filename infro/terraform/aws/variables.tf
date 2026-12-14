variable "region" {
  description = "AWS region."
  type        = string
  default     = "eu-west-1"
}

variable "name" {
  description = "Name prefix for every resource."
  type        = string
  default     = "ceg"
}

variable "vpc_cidr" {
  description = "VPC CIDR block."
  type        = string
  default     = "10.42.0.0/16"
}

variable "single_nat_gateway" {
  description = "One NAT gateway (cheaper) instead of one per AZ (resilient)."
  type        = bool
  default     = true
}

variable "kubernetes_version" {
  description = "EKS Kubernetes version."
  type        = string
  default     = "1.33"
}

variable "cluster_endpoint_public_access_cidrs" {
  description = "CIDRs allowed to reach the EKS API. Empty = private endpoint only (reach it through a VPN/bastion)."
  type        = list(string)
  default     = []
}

variable "node_instance_types" {
  description = "Instance types of the managed node group."
  type        = list(string)
  default     = ["m7g.large"]
}

variable "node_ami_type" {
  description = "AMI type of the node group (must match the instance architecture)."
  type        = string
  default     = "AL2023_ARM_64_STANDARD"
}

variable "node_count" {
  description = "Desired, minimum and maximum node count."
  type        = object({ desired = number, min = number, max = number })
  default     = { desired = 2, min = 2, max = 4 }
}

variable "db_instance_class" {
  description = "RDS instance class."
  type        = string
  default     = "db.t4g.medium"
}

variable "db_multi_az" {
  description = "Multi-AZ RDS deployment."
  type        = bool
  default     = true
}

variable "db_deletion_protection" {
  description = "Protect the database from deletion (disable only to tear down)."
  type        = bool
  default     = true
}

variable "keys_dir" {
  description = "Directory written by infro/scripts/gen-keys.sh."
  type        = string
  default     = "../../.keys"
}

variable "image_tag" {
  description = "Image tag pushed to ECR and deployed."
  type        = string
  default     = "0.1.2"
}

variable "deploy_platform" {
  description = "Install the platform into the cluster. Set false for the first apply, push images to ECR, then true."
  type        = bool
  default     = true
}

variable "tags" {
  description = "Tags for every resource."
  type        = map(string)
  default     = { project = "chainevidence-guard" }
}
