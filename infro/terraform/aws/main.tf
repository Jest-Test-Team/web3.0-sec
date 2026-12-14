# ChainEvidence Guard on AWS: VPC → EKS → RDS PostgreSQL → ECR → Secrets Manager → platform.
#
#   infro/scripts/gen-keys.sh
#   cd infro/terraform/aws && cp backend.tf.example backend.tf   # edit
#   terraform init
#   terraform apply -var deploy_platform=false     # infrastructure first
#   ../../scripts/push-images.sh "$(terraform output -raw ecr_registry)" 0.1.2
#   terraform apply                                 # then the platform
provider "aws" {
  region = var.region
  default_tags { tags = var.tags }
}

data "aws_availability_zones" "available" {
  state = "available"
}

data "aws_caller_identity" "current" {}

locals {
  azs    = slice(data.aws_availability_zones.available.names, 0, 3)
  images = ["intel-api", "intel-mcp", "investigation-mcp", "temporal-intel", "stablecoin-risk", "travelrule", "payment-gateway", "runtime-attestation", "intel-collector", "siem-connector", "crosschain-monitor", "ceg"]
}

# ---------------------------------------------------------------- encryption
resource "aws_kms_key" "ceg" {
  description         = "${var.name}: EKS secrets, RDS, ECR, Secrets Manager, logs"
  enable_key_rotation = true
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid       = "AccountAdmin"
        Effect    = "Allow"
        Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
        Action    = "kms:*"
        Resource  = "*"
      },
      {
        Sid       = "CloudWatchLogs"
        Effect    = "Allow"
        Principal = { Service = "logs.${var.region}.amazonaws.com" }
        Action    = ["kms:Encrypt*", "kms:Decrypt*", "kms:ReEncrypt*", "kms:GenerateDataKey*", "kms:Describe*"]
        Resource  = "*"
      },
    ]
  })
}

resource "aws_kms_alias" "ceg" {
  name          = "alias/${var.name}"
  target_key_id = aws_kms_key.ceg.key_id
}

# ---------------------------------------------------------------- network
module "vpc" {
  source  = "terraform-aws-modules/vpc/aws"
  version = "~> 6.9"

  name             = var.name
  cidr             = var.vpc_cidr
  azs              = local.azs
  private_subnets  = [for i, _ in local.azs : cidrsubnet(var.vpc_cidr, 4, i)]
  public_subnets   = [for i, _ in local.azs : cidrsubnet(var.vpc_cidr, 8, 48 + i)]
  database_subnets = [for i, _ in local.azs : cidrsubnet(var.vpc_cidr, 8, 64 + i)]

  enable_nat_gateway                 = true
  single_nat_gateway                 = var.single_nat_gateway
  create_database_subnet_group       = true
  create_database_subnet_route_table = true
  manage_default_security_group      = true
  default_security_group_ingress     = []
  default_security_group_egress      = []

  enable_flow_log                                 = true
  create_flow_log_cloudwatch_log_group            = true
  create_flow_log_cloudwatch_iam_role             = true
  flow_log_cloudwatch_log_group_retention_in_days = 365
  flow_log_cloudwatch_log_group_kms_key_id        = aws_kms_key.ceg.arn

  public_subnet_tags  = { "kubernetes.io/role/elb" = 1 }
  private_subnet_tags = { "kubernetes.io/role/internal-elb" = 1 }
}

# ---------------------------------------------------------------- Kubernetes
module "eks" {
  source  = "terraform-aws-modules/eks/aws"
  version = "~> 21.30"

  name                                     = var.name
  kubernetes_version                       = var.kubernetes_version
  vpc_id                                   = module.vpc.vpc_id
  subnet_ids                               = module.vpc.private_subnets
  endpoint_public_access                   = length(var.cluster_endpoint_public_access_cidrs) > 0
  endpoint_public_access_cidrs             = var.cluster_endpoint_public_access_cidrs
  enable_cluster_creator_admin_permissions = true
  enable_irsa                              = true

  create_kms_key = false
  encryption_config = {
    provider_key_arn = aws_kms_key.ceg.arn
    resources        = ["secrets"]
  }
  enabled_log_types                      = ["api", "audit", "authenticator", "controllerManager", "scheduler"]
  cloudwatch_log_group_retention_in_days = 365
  cloudwatch_log_group_kms_key_id        = aws_kms_key.ceg.arn

  addons = {
    coredns                = {}
    kube-proxy             = {}
    vpc-cni                = { before_compute = true, configuration_values = jsonencode({ enableNetworkPolicy = "true" }) }
    eks-pod-identity-agent = { before_compute = true }
    aws-ebs-csi-driver     = {}
  }

  eks_managed_node_groups = {
    default = {
      ami_type       = var.node_ami_type
      instance_types = var.node_instance_types
      desired_size   = var.node_count.desired
      min_size       = var.node_count.min
      max_size       = var.node_count.max
      metadata_options = {
        http_endpoint               = "enabled"
        http_tokens                 = "required"
        http_put_response_hop_limit = 1
      }
      iam_role_additional_policies = {
        ebs = "arn:aws:iam::aws:policy/service-role/AmazonEBSCSIDriverPolicy"
      }
    }
  }
}

# ---------------------------------------------------------------- PostgreSQL
resource "aws_security_group" "db" {
  name        = "${var.name}-db"
  description = "PostgreSQL, reachable only from EKS nodes"
  vpc_id      = module.vpc.vpc_id

  ingress {
    description     = "PostgreSQL from EKS nodes"
    from_port       = 5432
    to_port         = 5432
    protocol        = "tcp"
    security_groups = [module.eks.node_security_group_id]
  }
}

resource "aws_db_parameter_group" "pg" {
  name   = "${var.name}-pg17"
  family = "postgres17"
  parameter {
    name  = "rds.force_ssl"
    value = "1"
  }
  parameter {
    name  = "log_connections"
    value = "1"
  }
}

resource "aws_iam_role" "rds_monitoring" {
  name = "${var.name}-rds-monitoring"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Principal = { Service = "monitoring.rds.amazonaws.com" }, Action = "sts:AssumeRole" }]
  })
}

resource "aws_iam_role_policy_attachment" "rds_monitoring" {
  role       = aws_iam_role.rds_monitoring.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AmazonRDSEnhancedMonitoringRole"
}

resource "aws_db_instance" "pg" {
  identifier     = "${var.name}-pg"
  engine         = "postgres"
  engine_version = "17"
  instance_class = var.db_instance_class

  db_name  = "ceg"
  username = "ceg"
  # The master password is generated and rotated by RDS in Secrets Manager.
  manage_master_user_password   = true
  master_user_secret_kms_key_id = aws_kms_key.ceg.arn

  allocated_storage     = 20
  max_allocated_storage = 200
  storage_type          = "gp3"
  storage_encrypted     = true
  kms_key_id            = aws_kms_key.ceg.arn

  db_subnet_group_name   = module.vpc.database_subnet_group_name
  vpc_security_group_ids = [aws_security_group.db.id]
  publicly_accessible    = false
  multi_az               = var.db_multi_az
  parameter_group_name   = aws_db_parameter_group.pg.name

  iam_database_authentication_enabled   = true
  backup_retention_period               = 14
  copy_tags_to_snapshot                 = true
  deletion_protection                   = var.db_deletion_protection
  skip_final_snapshot                   = false
  final_snapshot_identifier             = "${var.name}-pg-final"
  auto_minor_version_upgrade            = true
  enabled_cloudwatch_logs_exports       = ["postgresql", "upgrade"]
  performance_insights_enabled          = true
  performance_insights_kms_key_id       = aws_kms_key.ceg.arn
  performance_insights_retention_period = 7
  monitoring_interval                   = 60
  monitoring_role_arn                   = aws_iam_role.rds_monitoring.arn
}

data "aws_secretsmanager_secret_version" "db_master" {
  secret_id = aws_db_instance.pg.master_user_secret[0].secret_arn
}

locals {
  db_password  = jsondecode(data.aws_secretsmanager_secret_version.db_master.secret_string)["password"]
  database_url = "postgres://ceg:${urlencode(local.db_password)}@${aws_db_instance.pg.address}:5432/ceg?sslmode=require"
}

# ---------------------------------------------------------------- images
resource "aws_ecr_repository" "images" {
  for_each             = toset(local.images)
  name                 = "${var.name}/${each.key}"
  image_tag_mutability = "IMMUTABLE"
  force_delete         = false
  image_scanning_configuration {
    scan_on_push = true
  }
  encryption_configuration {
    encryption_type = "KMS"
    kms_key         = aws_kms_key.ceg.arn
  }
}

resource "aws_ecr_lifecycle_policy" "images" {
  for_each   = aws_ecr_repository.images
  repository = each.value.name
  policy = jsonencode({
    rules = [{
      rulePriority = 1
      description  = "Expire untagged images after 14 days"
      selection    = { tagStatus = "untagged", countType = "sinceImagePushed", countUnit = "days", countNumber = 14 }
      action       = { type = "expire" }
    }]
  })
}

# ---------------------------------------------------------------- platform
provider "kubernetes" {
  host                   = module.eks.cluster_endpoint
  cluster_ca_certificate = base64decode(module.eks.cluster_certificate_authority_data)
  exec {
    api_version = "client.authentication.k8s.io/v1beta1"
    command     = "aws"
    args        = ["eks", "get-token", "--cluster-name", module.eks.cluster_name, "--region", var.region]
  }
}

provider "helm" {
  kubernetes = {
    host                   = module.eks.cluster_endpoint
    cluster_ca_certificate = base64decode(module.eks.cluster_certificate_authority_data)
    exec = {
      api_version = "client.authentication.k8s.io/v1beta1"
      command     = "aws"
      args        = ["eks", "get-token", "--cluster-name", module.eks.cluster_name, "--region", var.region]
    }
  }
}

module "ceg" {
  count  = var.deploy_platform ? 1 : 0
  source = "../modules/ceg-platform"

  registry     = "${data.aws_caller_identity.current.account_id}.dkr.ecr.${var.region}.amazonaws.com/${var.name}"
  image_tag    = var.image_tag
  database_url = local.database_url
  keys = {
    evidence_key_json = file("${var.keys_dir}/evidence-key.json")
    pay_key           = file("${var.keys_dir}/pay-key")
    pay_log_key_json  = file("${var.keys_dir}/pay-log-key.json")
  }
  # An internal NLB: put your WAF/ALB, VPN or Zero Trust proxy in front of it.
  gateway_service_type = "LoadBalancer"
  gateway_service_annotations = {
    "service.beta.kubernetes.io/aws-load-balancer-scheme" = "internal"
    "service.beta.kubernetes.io/aws-load-balancer-type"   = "nlb"
  }
  depends_on = [module.eks]
}

# A copy of the generated API keys for operators, encrypted with the platform key.
resource "aws_secretsmanager_secret" "platform" {
  count                   = var.deploy_platform ? 1 : 0
  name                    = "${var.name}/platform-api-keys"
  description             = "ChainEvidence Guard API keys and MCP token (mirrors the Kubernetes secret)"
  kms_key_id              = aws_kms_key.ceg.arn
  recovery_window_in_days = 7
}

resource "aws_secretsmanager_secret_version" "platform" {
  count     = var.deploy_platform ? 1 : 0
  secret_id = aws_secretsmanager_secret.platform[0].id
  secret_string = jsonencode(merge(module.ceg[0].api_keys, {
    "mcp-analyst-token" = module.ceg[0].mcp_analyst_token
  }))
}
